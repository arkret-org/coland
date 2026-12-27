//! Origin source publication cannot outrun its discoverable original intent.

use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_identity::ForwardAccountDeviceSignerEvidence;
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, MlsGroupStateMaterial, PeerAuthorityForwardEventRequestBody,
    authority_forward_body_digest,
};
use arkret_wire::{Did, DidUrl, EventAdmissionSubmission};
use coland_storage::AccountDeviceSignerEvidenceStore as _;
use coland_storage_postgres::PgAccountDeviceSignerEvidenceArchive;
use diesel::sql_types::{Binary, Text};
use diesel_async::SimpleAsyncConnection as _;
use serde_json::json;

use super::*;

async fn source(
    pool: &PgPool,
    prepared: &PreparedGroup,
    inception: &arkret_signatures::webvh::PreparedInception,
) -> PeerAuthorityForwardEventRequestBody {
    let event = &prepared.request.authority_commit.event;
    let (info, tree) = prepared.group.public_group_state_bytes().unwrap();
    let mut request = PeerAuthorityForwardEventRequestBody {
        session_anchor_at: None,
        endpoint_auth_bundles: Vec::new(),
        branch: AuthorityForwardBranch::AuthorityForward,
        event_submission: EventAdmissionSubmission::new(event.clone()),
        mls_group_state_material: Some(MlsGroupStateMaterial {
            group_info_base64url: arkret_canonical::base64url_encode(info),
            ratchet_tree_base64url: arkret_canonical::base64url_encode(tree),
        }),
        producer_device_evidence: None,
        producer_service_resolution: None,
        producer_agent_evidence: None,

        successor_device_evidence: None,
    };
    let account = event.actual_signer().as_account_id().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&inception.did_key_seed);
    let method = DidUrl::new(inception.did_key_id.clone()).unwrap();
    let resolution = arkret_identity::build_authenticated_webvh_service_resolution(
        account.station_id.clone(),
        "station".into(),
        serde_json::from_value(inception.log_entry["state"].clone()).unwrap(),
        vec![inception.log_entry.clone()],
        vec![],
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    let archive = PgAccountDeviceSignerEvidenceArchive::new(pool.clone());
    request.producer_service_resolution = Some(resolution);
    let mut prepared = archive
        .prepare_non_managed_forward_current(
            event,
            &account.station_id,
            &authority_forward_body_digest(&request).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    request.endpoint_auth_bundles = vec![prepared.endpoint_bundle.clone()];
    prepared.event_authorization.forward_body_digest =
        authority_forward_body_digest(&request).unwrap();
    request.producer_device_evidence = Some(ForwardAccountDeviceSignerEvidence {
        endpoint_liveness_attestation:
            arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
                prepared.endpoint_bundle_ref,
                prepared.device_authorize_event_id,
                prepared.attested_at,
                prepared.expires_at,
                prepared.min_chain_cert_expires_at,
                None,
                method,
                &key,
            )
            .unwrap(),
        event_authorization: prepared.event_authorization,
    });
    request.validate().unwrap();
    request
}

async fn queued(pool: &PgPool, event: &arkret_wire::Event) -> Option<Value> {
    let mut conn = pool.get().await.unwrap();
    use horme::OptionalExtension as _;
    diesel::sql_query("SELECT jsonb_build_object('state',e.state,'original',e.envelope,'source_count',(SELECT count(*) FROM account_device_signer_evidence s WHERE s.forward_event_pk=e.pk),'attempt_count',(SELECT count(*) FROM authority_forward_attempts f WHERE f.event_pk=e.pk)) AS payload FROM canonical_events e WHERE e.id=$1")
        .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
        .get_result::<BindingRow>(&mut *conn).await.optional().unwrap().map(|row| row.payload)
}

async fn registered_request(
    database: &TestDatabase,
    label: &str,
) -> PeerAuthorityForwardEventRequestBody {
    use arkret_models_identity::service_identity::CanonicalServiceUrl;
    use arkret_signatures::webvh::{ServiceInceptionInput, prepare_service_inception};
    let registration = CanonicalServiceUrl::new("https://forward-intent.example/").unwrap();
    let inception = prepare_service_inception(
        &mut rand::rng(),
        &ServiceInceptionInput {
            principal_endpoint: &registration.as_url(),
            local_id: "service",
            also_known_as: &[],
            version_created_at: "2026-09-01T00:00:00Z".parse().unwrap(),
            did_key_fragment: None,
        },
    )
    .unwrap();
    let did = Did::new(inception.did.clone()).unwrap();
    let station = arkret_wire::project_did_to_core_id(&did).unwrap();
    database.bind_device_inventory_station(station.as_str());
    let pool = database.pool();
    let discussion = Box::pin(ordinary_realm::open_discussion_for_station(
        &pool, label, &station, &did,
    ))
    .await;
    let prepared = Box::pin(prepared_group_from_discussion(&pool, discussion, false)).await;
    Box::pin(source(&pool, &prepared, &inception)).await
}

#[tokio::test]
async fn registered_account_publishes_its_original_forward_intent() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let archive = PgAccountDeviceSignerEvidenceArchive::new(pool.clone());
    let request = Box::pin(registered_request(&database, "registered-forward-intent")).await;
    let event = request.event_submission.event.clone();
    let request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request);
    assert_eq!(queued(&pool, &event).await, None);
    let reference = archive.retain_forward_request(&request).await.unwrap();
    let original = queued(&pool, &event).await.unwrap();
    assert_eq!(original["original"], serde_json::to_value(&event).unwrap());
    assert_eq!(original["state"], "queued");
    assert_eq!(original["source_count"], 1);
    assert_eq!(original["attempt_count"], 0);
    assert_eq!(
        archive.retain_forward_request(&request).await.unwrap(),
        reference
    );
    assert_eq!(queued(&pool, &event).await.unwrap(), original);
}

#[tokio::test]
async fn signed_forward_source_retains_exact_unaccepted_original_atomically() {
    for full_request in [false, true] {
        let database = TestDatabase::lease().await;
        let pool = database.pool();
        let archive = PgAccountDeviceSignerEvidenceArchive::new(pool.clone());
        let request = Box::pin(registered_request(
            &database,
            &format!("source-intent-{full_request}"),
        ))
        .await;
        let event = &request.event_submission.event;
        let evidence = request.producer_device_evidence.as_ref().unwrap();
        let destination = &event.actual_signer().as_account_id().unwrap().station_id;
        let digest = authority_forward_body_digest(&request).unwrap();
        assert_eq!(queued(&pool, event).await, None);

        let other =
            arkret_wire::DidCoreId::new("ak:did_core:web:another-destination.example").unwrap();
        assert!(
            archive
                .retain_forward_current(
                    event,
                    &other,
                    &digest,
                    evidence,
                    &request.producer_service_resolution
                )
                .await
                .is_err()
        );
        let mut bad = evidence.clone();
        bad.event_authorization.forward_body_digest =
            arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"changed-body")).unwrap();
        assert!(
            archive
                .retain_forward_current(
                    event,
                    destination,
                    &digest,
                    &bad,
                    &request.producer_service_resolution
                )
                .await
                .is_err()
        );
        assert_eq!(
            queued(&pool, event).await,
            None,
            "invalid source leaves no intent"
        );

        if full_request {
            // The ordinary Realm founder already has a registered local Account.
            // Present the same signed request to a separate, unprovisioned store
            // to verify the missing-owner boundary without disturbing that founder.
            let unregistered = TestDatabase::lease().await;
            let empty = unregistered.pool();
            let unregistered_archive = PgAccountDeviceSignerEvidenceArchive::new(empty.clone());
            let request = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request.clone());
            let denied = unregistered_archive
                .retain_forward_request(&request)
                .await
                .unwrap_err();
            assert!(
                denied
                    .to_string()
                    .contains("private owner Account is unavailable"),
                "{denied}"
            );
            assert_eq!(queued(&empty, event).await, None);
            assert_eq!(queued(&pool, event).await, None);
        }
        let mut writer = pool.get().await.unwrap();
        writer.batch_execute("CREATE FUNCTION test_forward_source_writer_abort() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NOT EXISTS(SELECT 1 FROM canonical_events e WHERE (e.envelope->>'event_id')=(NEW.evidence_json #>> '{evidence,event_authorization,event_id}') AND e.state='queued') THEN RAISE EXCEPTION 'test source lacks queued original'; END IF; RAISE EXCEPTION 'test injected source writer failure'; END $$; CREATE TRIGGER test_forward_source_writer_abort BEFORE INSERT ON account_device_signer_evidence FOR EACH ROW EXECUTE FUNCTION test_forward_source_writer_abort();")
            .await.unwrap();
        let failed = if full_request {
            archive
                .retain_forward_request(&PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
                    request.clone(),
                ))
                .await
        } else {
            archive
                .retain_forward_current(
                    event,
                    destination,
                    &digest,
                    evidence,
                    &request.producer_service_resolution,
                )
                .await
        };
        writer.batch_execute("DROP TRIGGER test_forward_source_writer_abort ON account_device_signer_evidence; DROP FUNCTION test_forward_source_writer_abort();")
            .await.unwrap();
        drop(writer);
        let error = failed.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("test injected source writer failure"),
            "{error}"
        );
        assert_eq!(
            queued(&pool, event).await,
            None,
            "post-queue failure rolls the exact original back"
        );

        // No caller queue/transport write occurs: a crash immediately after
        // source publication still leaves the actual target discoverable.
        let reference = if full_request {
            archive
                .retain_forward_request(&PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
                    request.clone(),
                ))
                .await
                .unwrap()
        } else {
            archive
                .retain_forward_current(
                    event,
                    destination,
                    &digest,
                    evidence,
                    &request.producer_service_resolution,
                )
                .await
                .unwrap()
        };
        let retained = queued(&pool, event).await.unwrap();
        assert_eq!(retained["original"], serde_json::to_value(event).unwrap());
        assert_eq!(retained["state"], "queued");
        assert_eq!(retained["source_count"], 1);
        assert_eq!(retained["attempt_count"], 0);
        assert_eq!(
            archive
                .retain_forward_current(
                    event,
                    destination,
                    &digest,
                    evidence,
                    &request.producer_service_resolution
                )
                .await
                .unwrap(),
            reference
        );
        assert_eq!(queued(&pool, event).await.unwrap(), retained);

        // The source FK prevents GC of an unresolved original. No current
        // membership, accepted Commit or current MLS binding was fabricated.
        let mut conn = pool.get().await.unwrap();
        let error = diesel::sql_query("DELETE FROM canonical_events WHERE id=$1")
            .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
            .execute(&mut *conn)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                horme::Error::Query(diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::ForeignKeyViolation,
                    _
                ))
            ),
            "{error}"
        );
        let sources = diesel::sql_query("SELECT jsonb_build_object('commits',(SELECT count(*) FROM stream_commits c WHERE c.event_pk=e.pk),'bindings',(SELECT count(*) FROM mls_endpoint_current_bindings b WHERE b.current_event_ref=$2)) AS payload FROM canonical_events e WHERE e.id=$1")
            .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
            .bind::<Text, _>(event.event_id.as_str())
            .get_result::<BindingRow>(&mut *conn).await.unwrap();
        assert_eq!(sources.payload, json!({"commits":0,"bindings":0}));
    }
}
