//! A portable claim signed by the same fixture issuer as its batch.
use arkret_models_crypto::{KeyOperationSignature, KeyPackageClaimAttestation};
use arkret_wire::*;
use chrono::{DateTime, Utc};

#[allow(clippy::too_many_arguments)]
pub fn issue(
    scope: &ScopeRef,
    requester: &ActorId,
    target: &ActorId,
    endpoint: MlsWelcomeRecipientEndpoint,
    authorization: &EventId,
    request_id: &Base64UrlString,
    digest: Hash,
    claim_id: &KeypackageClaimId,
    package_ref: &str,
    leaf: Base64UrlString,
    at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    method: &str,
    seed: &[u8; 32],
) -> KeyPackageClaimAttestation {
    let mut proof = KeyPackageClaimAttestation {
        leaf_allocation_digest: None,
        issuer_station_id: target.as_account_id().unwrap().station_id.clone(),
        source_station_id: requester.as_account_id().unwrap().station_id.clone(),
        claim_request_id: request_id.clone(),
        request_digest: digest,
        claim_id: claim_id.clone(),
        intended_realm_id: scope.realm_id_opt().unwrap().clone(),
        effective_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id().unwrap(),
        target_membership_commit_id: None,
        requester_actor_id: requester.clone(),
        actor_id: target.clone(),
        endpoint,
        authorization_event_ref: authorization.clone(),
        keypackage_ref: NonEmptyString::new(package_ref).unwrap(),
        leaf_signature_key_base64url: leaf,
        claim_authority_ref: None,
        claimed_at: at,
        expires_at,
        signature: KeyOperationSignature {
            kid: NonEmptyString::new(method).unwrap(),
            signature_algorithm: Some(NonEmptyString::new("Ed25519").unwrap()),
            signature: Base64UrlString::new("AA").unwrap(),
        },
    };
    proof.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        seed,
        method,
        &proof.signing_bytes().unwrap(),
    )
    .unwrap();
    proof
}

/// Immutable Station history for the fixture claim signing key.
pub fn historical_claim_issuer_resolution() -> arkret_models_identity::AuthenticatedServiceResolution
{
    use arkret_identity::{DidKeyResolver, DidResolver};
    use arkret_models_identity::{
        AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
        DidDocument, ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&[19; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(signer.verifying_key().as_bytes());
    let did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let station = arkret_wire::project_did_to_core_id(&did).unwrap();
    let document: DidDocument = DidKeyResolver::new().resolve_did(&did).unwrap().document;
    let digest = arkret_models_identity::normalized_did_document_digest(&document).unwrap();
    let head = arkret_canonical::sha256_digest(did.as_str().as_bytes());
    let version = format!(
        "synthetic-did-sha256:{}",
        head.trim_start_matches("sha256:")
    );
    AuthenticatedServiceResolution {
        service_id: station,
        service_kind: "station".to_owned(),
        normalized_did_document: document,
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
