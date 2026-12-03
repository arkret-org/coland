//! RFC group material and the original Station claim for Direct Conversation tests.
use arkret_mls::{ArkretMlsGroup, ArkretMlsIdentity, ArkretMlsSigner};
use arkret_models_collaboration::authority_commit::MlsAddClaimSource;
use arkret_models_crypto::{KeyPackagesClaimResponseBody, MlsGovernanceBindingPayload};
use arkret_models_identity::{
    AuthenticatedServiceResolution, DidBindingEvidenceKind, DidBindingEvidenceReceipt,
    ResolutionMethodEvidenceBoundary, ResolutionMethodHistoryEvidence,
    normalized_did_document_digest,
};
use arkret_wire::{
    Base64UrlString, CommittedEventFullView, DetachedSignatureContext, DeviceId, EventKind,
    MlsWelcomeDelivery, MlsWelcomeDeliveryId,
};
use coland_storage::{
    AuthorityCommitStore, AuthorityCommitTransaction, DirectConversationFoundingFacts,
    EventCommitRequest, MlsKeyPackageStore, MlsWelcomeClaimLedgerKey, VerifiedMlsWelcome,
};
use diesel::sql_types::{Binary, Text};
use diesel_async::RunQueryDsl;
use mls_public_fixture::MlsFixture;

use super::{
    Cites, Pair, boxed_source, claim_human_peer_package, mls_public_fixture, now, sourced_cited_at,
};

fn station_resolution(pair: &Pair) -> AuthenticatedServiceResolution {
    let did = &pair.station_did;
    let method = format!("{did}#authority");
    let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]).verifying_key();
    let host = did.as_str().strip_prefix("did:web:").unwrap();
    let document = serde_json::from_value(serde_json::json!({
        "id":did,
        "verificationMethod":[{"id":method,"type":"Multikey","controller":did,
          "publicKeyMultibase":arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.as_bytes())}],
        "assertionMethod":[method],
        "service":[{"id":format!("{did}#service"),"type":"ArkretService","service_kind":"station","serviceEndpoint":format!("https://{host}/")}]
    })).unwrap();
    let digest = normalized_did_document_digest(&document).unwrap();
    let version = format!(
        "synthetic-jcs-sha256:{}",
        digest.as_str().trim_start_matches("sha256:")
    );
    AuthenticatedServiceResolution {
        service_id: pair.station.clone(),
        service_kind: "station".into(),
        normalized_did_document: document,
        method_history_evidence: ResolutionMethodHistoryEvidence::DidWebDocument {
            boundary: ResolutionMethodEvidenceBoundary {
                from_method_history_head: digest.to_string(),
                to_method_history_head: digest.to_string(),
                from_version_id: version.clone(),
                to_version_id: version,
            },
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "web".into(),
                document_digest: digest,
                method_proofs: vec![],
            },
        },
    }
}

pub async fn genesis(
    pair: &Pair,
    head: &AuthorityCommitTransaction,
) -> (MlsFixture, EventCommitRequest) {
    let mls = MlsFixture::new_with_seed(pair.pool.clone(), head, pair.founder_signing_seed);
    let at = head.commit.committed_at;
    let payload = mls.genesis_payload(&head.event.realm_id, at);
    let request = boxed_source(|| {
        sourced_cited_at(
            pair,
            head,
            EventKind::MlsGenesis,
            pair.founder_actor(),
            payload,
            Cites::Nothing,
            at,
        )
    })
    .await;
    let request = mls.with_installation(request, None, 0);
    (mls, request)
}

pub fn peer_identity(pair: &Pair) -> ArkretMlsIdentity {
    let endpoint = pair.peer_guard.as_ref().expect("accepted peer Device");
    ArkretMlsIdentity::new_human_device(
        pair.peer_actor(),
        DeviceId::new(&endpoint.device_id).unwrap(),
        ArkretMlsSigner::from_ed25519_signing_key(ed25519_dalek::SigningKey::from_bytes(
            &pair.peer_signing_seed,
        )),
    )
    .unwrap()
}

pub async fn add(
    pair: &Pair,
    mls: &MlsFixture,
    head: &AuthorityCommitTransaction,
    base: &EventCommitRequest,
    facts: &DirectConversationFoundingFacts,
    cites: Cites<'_>,
    identity: &ArkretMlsIdentity,
) -> EventCommitRequest {
    let group = Box::pin(mls.accepted_private_group(&base.authority_commit.event.event_id)).await;
    Box::pin(add_from_group(
        pair, mls, head, base, facts, cites, identity, group,
    ))
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "The live sender carries message state since the accepted predecessor; all inputs name a distinct protocol fact."
)]
pub async fn add_from_group(
    pair: &Pair,
    mls: &MlsFixture,
    head: &AuthorityCommitTransaction,
    base: &EventCommitRequest,
    facts: &DirectConversationFoundingFacts,
    cites: Cites<'_>,
    identity: &ArkretMlsIdentity,
    mut group: ArkretMlsGroup,
) -> EventCommitRequest {
    let scope = &head.event.scope_ref;
    let package = boxed_source(|| {
        claim_human_peer_package(
            pair,
            scope,
            &facts.pair_key,
            &facts.main_strand_id,
            identity.key_package_record().unwrap(),
        )
    })
    .await;
    let claim_id = package.claim_id.as_deref().unwrap();
    let record = (coland_storage_postgres::PgMlsKeyPackageStore {
        pool: pair.pool.clone(),
    })
    .get_peer_claim_by_claim_id(claim_id)
    .await
    .unwrap()
    .unwrap();
    let outcome: KeyPackagesClaimResponseBody =
        serde_json::from_value(record.outcome.unwrap()).unwrap();
    let history = station_resolution(pair);
    arkret::verify_keypackage_claim_outcome(&outcome, &history).unwrap();
    let claim = outcome.claims[0].claim_attestation.clone();
    let base_id = &base.authority_commit.event.event_id;
    let epoch = base.authority_commit.mls_state.as_ref().unwrap().epoch;
    assert_eq!(group.scope(), scope);
    assert_eq!(group.epoch(), epoch);
    let binding = MlsGovernanceBindingPayload::realm(
        head.event.realm_id.clone(),
        Some(base_id.clone()),
        epoch,
        epoch + 1,
        0,
    )
    .unwrap();
    let actor = pair.peer_actor();
    let added = if group
        .member_endpoint_replacement_actor(&package.endpoint, &actor)
        .unwrap()
        .is_some()
    {
        group
            .replace_member_endpoint(&package, &actor, Some(&binding))
            .unwrap()
    } else {
        group
            .add_member_with_governance_binding(&package, &binding)
            .unwrap()
    };
    let mut tracker = mls.tracker(base_id);
    let proposals = mls_public_fixture::consume(&mut tracker, &added.commit);
    mls.register_package(&package, &proposals, &claim.authorization_event_ref);
    let payload = mls.publish_commit(group, tracker, added.commit, binding, base_id, proposals);
    let request = boxed_source(|| {
        sourced_cited_at(
            pair,
            head,
            EventKind::MlsCommit,
            pair.founder_actor(),
            payload,
            cites,
            now(),
        )
    })
    .await;
    let mut request = mls.with_installation(request, Some((base_id, epoch)), epoch + 1);
    let event = &request.authority_commit.event;
    let mut delivery = MlsWelcomeDelivery {
        welcome_id: MlsWelcomeDeliveryId::new(format!(
            "ak:mls_welcome_delivery:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),
        realm_id: event.realm_id.clone(),
        effective_scope: scope.clone(),
        commit_event_ref: event.event_id.clone(),
        recipient_actor_id: actor,
        recipient_endpoint: claim.endpoint.clone(),
        keypackage_claim_ref: added.welcome.keypackage_claim_ref.clone(),
        ciphertext_base64url: added.welcome.ciphertext_base64url.clone(),
        producer_proof: request.authority_commit.commit.signature.clone(),
    };
    delivery.producer_proof.verification_method = pair.founder_method.clone();
    mls.seal_welcome(&mut delivery, &added.welcome);
    request.authority_commit.welcomes = vec![VerifiedMlsWelcome {
        delivery,
        claim: Some(MlsWelcomeClaimLedgerKey {
            source_id: record.source_id,
            claim_request_id: record.claim_request_id,
            request_digest: record.request_digest,
        }),
        applet_device_scope_guard: None,
        claim_source: Some(MlsAddClaimSource {
            claim_attestation: claim,
            claim_issuer_resolution: history,
            leaf_allocation: None,
        }),
    }];
    request.authority_commit.recipient_queue_capacity = 10;
    request
}

pub async fn accepted_peer_group(
    pair: &Pair,
    identity: ArkretMlsIdentity,
    add: &EventCommitRequest,
    group_info: &[u8],
    ratchet_tree: &[u8],
) -> ArkretMlsGroup {
    use arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialResponseBody;
    use arkret_models_collaboration::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody;
    use coland_services::authority_commit::{
        AuthorityCommitApplication, MlsRosterAuthorityApplicationRead, MlsRosterAuthorityPreflight,
    };
    use coland_storage::MlsMemberRosterSelectorRead;

    let expected = &add.authority_commit.welcomes[0].delivery;
    #[derive(diesel::QueryableByName)]
    struct Original {
        #[diesel(sql_type=Binary)]
        delivery_canonical_json: Vec<u8>,
    }
    let store = pair.store();
    let original = store
        .committed_event(&expected.commit_event_ref)
        .await
        .unwrap()
        .unwrap();
    let accepted = CommittedEventFullView {
        event: original.event,
        commit: original.commit,
    };
    let mut conn = pair.pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT delivery_canonical_json FROM mls_welcome_provenance
         WHERE welcome_id=$1 AND commit_event_ref=$2",
    )
    .bind::<Text, _>(expected.welcome_id.as_str())
    .bind::<Text, _>(accepted.event.event_id.as_str())
    .get_result::<Original>(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    let delivery: MlsWelcomeDelivery =
        serde_json::from_slice(&row.delivery_canonical_json).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&delivery).unwrap(),
        row.delivery_canonical_json
    );
    assert_eq!(&delivery, expected);
    let producer = store
        .producer_signer_fact(&accepted.event, &accepted.commit)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted.commit.producer_signer_fact_digest,
        Some(producer.digest().unwrap())
    );
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        &accepted.event,
        &producer,
        accepted.event.event_id.digest_suite_code().digest_suite(),
    )
    .unwrap();
    let signer = producer.as_account_device().unwrap();
    assert_eq!(
        delivery.producer_proof.verification_method,
        signer.verification_method
    );
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(signer.key.public_key_base64url.as_str())
            .unwrap(),
    };
    arkret_signatures::detached_object::verify_detached_object_signature(
        &delivery.producer_proof,
        &arkret_canonical::canonical::unsigned_value(&delivery, &["producer_proof"]).unwrap(),
        DetachedSignatureContext::MlsWelcomeDelivery,
        &key,
    )
    .unwrap();
    let mut group =
        ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &delivery, &accepted)
            .unwrap();
    let app = AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::new(std::sync::Arc::new(
            coland_storage_postgres::PgPersistenceStore::new(pair.pool.clone()),
        )),
        10,
    );
    let member = MlsMemberRosterAuthorityReadRequestBody {
        realm_id: accepted.event.realm_id.clone(),
        effective_scope: accepted.event.scope_ref.clone(),
        mls_group_id: group.group_id(),
        target_commit_event_ref: accepted.event.event_id.clone(),
        target_epoch: group.epoch(),
        caller_actor_id: pair.peer_actor(),
        cursor: None,
    };
    let MlsMemberRosterSelectorRead::Authorized {
        request,
        governance_station_id,
    } = app
        .mls_member_roster_selector(&member, &pair.station)
        .await
        .unwrap()
    else {
        panic!("missing authorized peer roster selector")
    };
    assert_eq!(governance_station_id, pair.station);
    let MlsRosterAuthorityPreflight::Authorized {
        authority_head_commit_event_ref: head,
    } = app
        .mls_roster_authority_attestors(&request, &pair.station, None)
        .await
        .unwrap()
    else {
        panic!("missing accepted roster head")
    };
    let mut pages = Vec::new();
    let mut page_request = request.clone();
    let method = arkret_wire::DidUrl::new(format!("{}#authority", pair.station_did)).unwrap();
    let station_key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    loop {
        let MlsRosterAuthorityApplicationRead::Page(page) = app
            .mls_roster_authority_read(
                &page_request,
                &pair.station,
                None,
                &head,
                &method,
                &station_key,
                now(),
            )
            .await
            .unwrap()
        else {
            panic!("missing signed roster page")
        };
        page_request.cursor = page.next_cursor.clone();
        pages.push(page);
        if page_request.cursor.is_none() {
            break;
        }
    }
    let genesis = store
        .committed_event(&request.genesis_event_ref)
        .await
        .unwrap()
        .unwrap();
    let payload = genesis.event.as_mls_genesis().unwrap();
    let material = MlsGroupStateMaterialResponseBody {
        realm_id: request.realm_id.clone(),
        effective_scope: request.effective_scope.clone(),
        mls_group_id: request.mls_group_id.clone(),
        epoch: 0,
        group_state_event_id: genesis.event.event_id.clone(),
        group_info_ref: payload.group_info_ref,
        group_info_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(group_info))
            .unwrap(),
        ratchet_tree_ref: payload.ratchet_tree_ref,
        ratchet_tree_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
            ratchet_tree,
        ))
        .unwrap(),
    };
    arkret::install_verified_mls_roster_bindings(
        &mut group,
        &pages,
        &request,
        &pair.station,
        &head,
        &station_resolution(pair),
        &material,
    )
    .unwrap();
    group
}
