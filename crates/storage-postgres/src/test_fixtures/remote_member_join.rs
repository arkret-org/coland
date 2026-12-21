//! Signed join from a Device at another Station with its original projection.
use coland_storage::EventCommitRequest;

use super::ordinary_realm;
use crate::PgPool;

pub async fn prepare_remote_member_join(
    home: &PgPool,
    destination: &arkret_wire::DidCoreId,
    join: &mut EventCommitRequest,
) {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
    use arkret_models_kernel::authority_commit::{
        AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody,
    };
    use coland_storage::{ForwardedProducerDeviceEvidence, PersistenceStore};

    let tx = &mut join.authority_commit;
    let submission = join
        .realm_fanout_source
        .clone()
        .unwrap_or_else(|| arkret_wire::EventAdmissionSubmission::new(tx.event.clone()));
    let service_resolution = historical_claim_issuer_resolution();
    let mut forward = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
        PeerAuthorityForwardEventRequestBody {
            session_anchor_at: None,
            claim_issuer_resolution: None,
            endpoint_auth_bundles: Vec::new(),
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission: submission.clone(),
            mls_group_state_material: None,
            content_backup_sources: None,
            producer_device_evidence: None,
            service_resolutions: vec![service_resolution.clone()],
            producer_agent_evidence: None,
            successor_device_evidence: None,
        },
    );
    let store = coland_storage_postgres::PgPersistenceStore::new(home.clone());
    let origin = store.account_device_signer_evidence();
    let mut source = origin
        .prepare_forward_request(&forward, destination, None)
        .await
        .unwrap()
        .unwrap();
    {
        let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(body) = &mut forward else {
            unreachable!()
        };
        body.endpoint_auth_bundles = vec![source.endpoint_bundle.clone()];
        source.event_authorization.forward_body_digest =
            arkret_models_kernel::authority_commit::authority_forward_body_digest(body).unwrap();
    }

    let key = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        source.endpoint_bundle_id.clone(),
        source.device_authorize_event_id.clone(),
        source.attested_at,
        source.expires_at,
        source.min_chain_cert_expires_at,
        None,
        arkret_wire::DidUrl::new(format!("did:key:{multibase}#{multibase}")).unwrap(),
        &key,
    )
    .unwrap();
    let evidence = arkret_models_identity::ForwardAccountDeviceSignerEvidence {
        endpoint_liveness_attestation: attestation,
        service_resolution_index: 0,
        event_authorization: source.event_authorization,
    };
    let attested_at = evidence.endpoint_liveness_attestation.attested_at;
    let fact = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
        (
            &evidence,
            std::slice::from_ref(&service_resolution),
            std::slice::from_ref(&source.endpoint_bundle),
        ),
        &tx.event,
        &service_resolution.service_id,
        destination,
        &evidence.event_authorization.forward_body_digest,
        arkret_canonical::DigestSuite::Sha256,
        attested_at,
    )
    .unwrap()
    .into_fact();
    let PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(body) = &mut forward else {
        unreachable!()
    };
    body.producer_device_evidence = Some(evidence.clone());
    body.validate().unwrap();
    origin.retain_forward_request(&forward).await.unwrap();
    tx.commit.committed_at = attested_at;
    tx.commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    tx.producer_signer_fact = Some(fact.clone().into());
    ordinary_realm::seal_final_commit(&mut tx.commit);
    join.self_producer_guard = None;
    let mut retained =
        ForwardedProducerDeviceEvidence::new(evidence, vec![service_resolution], fact).unwrap();
    retained.endpoint_auth_bundle = Some(source.endpoint_bundle);
    join.forwarded_producer_evidence = Some(retained);
    join.realm_fanout_source = Some(submission);
}

pub fn historical_claim_issuer_resolution() -> arkret_models_identity::AuthenticatedServiceResolution
{
    use arkret_identity::{DidKeyResolver, DidResolver};
    use arkret_models_identity::{
        AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
        ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence, W3cDidDocument,
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes());
    let did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let station = arkret_wire::project_did_to_core_id(&did).unwrap();
    let document: W3cDidDocument = DidKeyResolver::new().resolve_did(&did).unwrap().document;
    let digest = arkret_models_identity::normalized_did_document_digest(&document).unwrap();
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    AuthenticatedServiceResolution {
        service_id: station,
        service_kind: "station".to_owned(),
        normalized_did_document: document.try_into().unwrap(),
        method_history_evidence: ResolutionMethodHistoryEvidence::DidKeyExpansion {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: head.clone(),
                to_method_history_head: head,
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "key".to_owned(),
                document_digest: digest,
                method_proofs: vec![],
            },
        },
    }
}
