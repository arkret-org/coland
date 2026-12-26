//! Real PostgreSQL source/CAS/Snapshot boundaries; no database fallback.
use diesel::sql_types::Binary;
use diesel_async::SimpleAsyncConnection;

use super::*;

fn fixture() -> Value {
    arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
        .expect("pinned signed Call fixture")["capture_transcripts"]
        .clone()
}

fn row(fixture: &Value, index: usize) -> (Event, StreamCommit) {
    (
        serde_json::from_value(fixture["original_rows"][index]["event"].clone()).unwrap(),
        serde_json::from_value(fixture["original_rows"][index]["commit"].clone()).unwrap(),
    )
}

async fn seed_sources(conn: &mut AsyncPgConnection, fixture: &Value) {
    // These are already accepted, signed original inputs. This test exercises
    // the durable materializer; it does not pretend to re-run producer admission.
    for source in std::iter::once(&fixture["initiator_grant_source"])
        .chain(fixture["original_rows"].as_array().unwrap().iter())
    {
        let event: Event = serde_json::from_value(source["event"].clone()).unwrap();
        let commit: StreamCommit = serde_json::from_value(source["commit"].clone()).unwrap();
        let token = crate::ids::event_token_part_expect_internal(event.event_id.as_str(), "event");
        sql_query("INSERT INTO canonical_events(id,digest_suite,digest,actor_id,realm_id,scope_ref,kind,canonical_bytes,envelope,state,received_at,committed_at) VALUES($1,1,$2,$3,$4,$5,$6,$7,$8,'committed',$9,$9)")
            .bind::<Binary,_>(token.to_vec()).bind::<Binary,_>(token[1..].to_vec())
            .bind::<Text,_>(event.actor_id.to_string()).bind::<Text,_>(event.require_realm_id().expect("Realm fixture").as_str())
            .bind::<Jsonb,_>(json!(event.scope_ref)).bind::<Text,_>(event.kind.as_str())
            .bind::<Binary,_>(arkret_canonical::canonical_json_bytes(&event).unwrap())
            .bind::<Jsonb,_>(json!(event)).bind::<Timestamptz,_>(commit.committed_at)
            .execute(&mut *conn).await.unwrap();
        sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,event_pk,governance_generation,commit_json,committed_at) SELECT $1,$2,$3,$4,$5,$6,pk,1,$7,$8 FROM canonical_events WHERE id=$9")
            .bind::<Text,_>(commit.commit_id.as_str()).bind::<Text,_>(commit.require_realm_id().expect("Realm fixture").as_str())
            .bind::<Text,_>(crate::authority_commit::stream_key(&commit.stream_ref).unwrap())
            .bind::<Jsonb,_>(json!(commit.stream_ref)).bind::<BigInt,_>(commit.stream_position as i64)
            .bind::<diesel::sql_types::Nullable<Text>,_>(commit.previous_commit_ref.as_ref().map(|id| id.as_str()))
            .bind::<Jsonb,_>(json!(commit)).bind::<Timestamptz,_>(commit.committed_at)
            .bind::<Binary,_>(token.to_vec()).execute(&mut *conn).await.unwrap();
    }
}

async fn seed_checkpoint(conn: &mut AsyncPgConnection, fixture: &Value, index: usize) {
    let (event, _) = row(fixture, 0);
    for entry in fixture["checkpoints"][index]["current_state_entries"]
        .as_array()
        .unwrap()
    {
        let commit_id: arkret_wire::StreamCommitId =
            serde_json::from_value(entry["revision"]["commit_id"].clone()).unwrap();
        let commit: StreamCommit = fixture["original_rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["commit"]["commit_id"] == json!(commit_id))
            .map(|row| serde_json::from_value(row["commit"].clone()).unwrap())
            .unwrap();
        let call: CallId = serde_json::from_value(entry["selector"]["call_id"].clone()).unwrap();
        let selector: CurrentSelector = serde_json::from_value(entry["selector"].clone()).unwrap();
        write(
            conn,
            &event,
            &commit,
            &call,
            &selector,
            entry["value"].clone(),
        )
        .await
        .unwrap();
    }
}

fn current(_payload: &CallStatePayload, commit: &StreamCommit) -> coland_storage::CallCurrentCut {
    coland_storage::CallCurrentCut {
        scope_ref: ScopeRef::Realm {
            realm_id: commit.require_realm_id().expect("Realm fixture").clone(),
        },
        head: arkret_wire::CommitStreamHead {
            stream_ref: commit.stream_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_position: commit.stream_position,
        },
        generation: 1,
        lifecycle: CallLifecycleState::Active,
        focus: Some(CallFocus {
            mode: CallMode::Sfu,
            session_focus: Some(arkret_wire::NonEmptyString::new("fra-1").unwrap()),
        }),
        participants: Vec::new(),
        moderation: Vec::new(),
        roster_revision: None,
        moderation_revision: None,
        moderation_current: None,
    }
}

#[tokio::test]
async fn native_stop_and_result_cas_are_separate_and_failed_does_not_reopen_capture() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    seed_sources(&mut conn, &fixture).await;
    seed_checkpoint(&mut conn, &fixture, 6).await;
    let (event, commit) = row(&fixture, 8);
    let payload: CallStatePayload = serde_json::from_value(json!(event.payload)).unwrap();
    let transition = payload.recording_transition.as_ref().unwrap();
    assert!(
        result_basis(
            &mut conn,
            &event,
            &commit,
            &payload.call_id,
            &transition.recording_id,
            false,
            transition.expected_commit_id.as_ref().unwrap()
        )
        .await
        .is_err()
    );
    seed_checkpoint(&mut conn, &fixture, 7).await;
    let (_, _, stop, _) = result_basis(
        &mut conn,
        &event,
        &commit,
        &payload.call_id,
        &transition.recording_id,
        false,
        transition.expected_commit_id.as_ref().unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(stop, row(&fixture, 7).0.event_id);
    let mut late = commit.clone();
    late.committed_at = row(&fixture, 7).1.committed_at + jiff::SignedDuration::from_secs(120);
    assert!(
        result_basis(
            &mut conn,
            &event,
            &late,
            &payload.call_id,
            &transition.recording_id,
            false,
            transition.expected_commit_id.as_ref().unwrap(),
        )
        .await
        .err()
        .unwrap()
        .to_string()
        .contains("finalization window closed")
    );
    // The signed failure checkpoint is a materialization input. Its Event
    // alone is not an authenticated live submission.
    assert!(
        transition_recording(
            &mut conn,
            &event,
            &commit,
            &payload,
            transition,
            Some(&current(&payload, &commit))
        )
        .await
        .is_err()
    );
    seed_checkpoint(&mut conn, &fixture, 8).await;
    let state = axis(
        &mut conn,
        &commit.stream_ref,
        &selector(
            RecordingCaptureKind::Recording,
            false,
            &payload.call_id,
            &transition.recording_id,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(state.value, json!("stopped"));
    assert_eq!(
        state.current_commit_id,
        row(&fixture, 7).1.commit_id.as_str()
    );
    assert!(
        result_basis(
            &mut conn,
            &event,
            &commit,
            &payload.call_id,
            &transition.recording_id,
            false,
            transition.expected_commit_id.as_ref().unwrap()
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn a_stop_from_another_kind_cannot_authorize_a_recording_result() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    seed_sources(&mut conn, &fixture).await;
    seed_checkpoint(&mut conn, &fixture, 1).await;
    let (event, commit) = row(&fixture, 2);
    let payload: CallStatePayload = serde_json::from_value(json!(event.payload)).unwrap();
    let transition = payload.recording_transition.as_ref().unwrap();
    let mut state = axis(
        &mut conn,
        &commit.stream_ref,
        &selector(
            RecordingCaptureKind::Recording,
            false,
            &payload.call_id,
            &transition.recording_id,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    state.current_commit_id = row(&fixture, 4).1.commit_id.to_string();
    state.current_stream_position = row(&fixture, 4).1.stream_position as i64;
    assert!(
        stop_source(
            &mut conn,
            &state,
            &payload.call_id,
            &transition.recording_id,
            false,
            &commit.stream_ref
        )
        .await
        .is_err()
    );
    state.current_commit_id = arkret_wire::StreamCommitId::from_digest([99; 32]).to_string();
    assert!(
        stop_source(
            &mut conn,
            &state,
            &payload.call_id,
            &transition.recording_id,
            false,
            &commit.stream_ref
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn complete_capture_snapshot_installs_both_axes_and_refuses_partial_replacement_atomically() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    let checkpoint = fixture["checkpoints"].as_array().unwrap().last().unwrap();
    let entries: Vec<arkret_wire::CurrentState> =
        serde_json::from_value(checkpoint["current_state_entries"].clone()).unwrap();
    let head: arkret_wire::CommitStreamHead =
        serde_json::from_value(checkpoint["source_head"].clone()).unwrap();
    for _ in 0..2 {
        crate::replica_current::install_snapshot_in_connection(
            &mut conn,
            head.stream_ref.require_realm_id().expect("Realm fixture"),
            &head,
            &entries,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap();
    }
    let mut partial = entries.clone();
    partial.pop();
    conn.batch_execute("BEGIN").await.unwrap();
    assert!(
        crate::replica_current::install_snapshot_in_connection(
            &mut conn,
            head.stream_ref.require_realm_id().unwrap(),
            &head,
            &partial,
            arkret_canonical::Timestamp::now()
        )
        .await
        .is_err()
    );
    conn.batch_execute("ROLLBACK").await.unwrap();
    for entry in entries {
        let arkret_wire::CurrentState::Value {
            selector,
            revision,
            value,
            ..
        } = entry;
        let retained = axis(&mut conn, &head.stream_ref, &selector)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(retained.value, value);
        assert_eq!(retained.current_commit_id, revision.commit_id.as_str());
    }
}

#[test]
fn retention_and_legal_hold_cannot_disappear_during_result_publication() {
    let now = arkret_canonical::Timestamp::now();
    let retention = CallRecordingRetention {
        retention_expires_at: Some(now + jiff::SignedDuration::from_hours(1)),
        deletion_trigger: None,
        audit_lock: Some(true),
        consent_confirmed: Some(true),
    };
    let mut next = retention.clone();
    next.consent_confirmed = None;
    assert!(super::retention(&retention, &next, now).is_err());
    next = retention.clone();
    next.audit_lock = Some(false);
    assert!(super::retention(&retention, &next, now).is_err());
    next = retention.clone();
    next.retention_expires_at = None;
    assert!(super::retention(&retention, &next, now).is_err());
    assert!(
        retained_result(
            &json!({"status":"failed","details":{"retention":retention}}),
            None,
            now
        )
        .is_err()
    );
}

#[tokio::test]
async fn concurrent_result_writer_observes_committed_checkpoint_after_axis_lock() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let fixture = fixture();
    let mut first = pool.get().await.unwrap();
    seed_sources(&mut first, &fixture).await;
    seed_checkpoint(&mut first, &fixture, 1).await;
    let (event, commit) = row(&fixture, 2);
    let payload: CallStatePayload = serde_json::from_value(json!(event.payload)).unwrap();
    let transition = payload.recording_transition.as_ref().unwrap();
    first.batch_execute("BEGIN").await.unwrap();
    result_basis(
        &mut first,
        &event,
        &commit,
        &payload.call_id,
        &transition.recording_id,
        false,
        transition.expected_commit_id.as_ref().unwrap(),
    )
    .await
    .unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let other_pool = pool.clone();
    let other_fixture = fixture.clone();
    let mut waiter = tokio::spawn(async move {
        let mut conn = other_pool.get().await.unwrap();
        conn.batch_execute("BEGIN").await.unwrap();
        let (event, commit) = row(&other_fixture, 2);
        let payload: CallStatePayload = serde_json::from_value(json!(event.payload)).unwrap();
        let _ = started_tx.send(());
        let result = transition_recording(
            &mut conn,
            &event,
            &commit,
            &payload,
            payload.recording_transition.as_ref().unwrap(),
            Some(&current(&payload, &commit)),
        )
        .await;
        conn.batch_execute("ROLLBACK").await.unwrap();
        result
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), &mut waiter)
            .await
            .is_err(),
        "competing writer must wait for the held native row lock"
    );
    // A Ready without authorized media and upload sources cannot win.
    let denied = transition_recording(
        &mut first,
        &event,
        &commit,
        &payload,
        transition,
        Some(&current(&payload, &commit)),
    )
    .await
    .unwrap_err();
    assert!(
        denied.to_string().contains("Capture service unavailable"),
        "{denied}"
    );
    // Project the already committed fixture under the held result lock.
    // The competing live writer must observe the terminal revision.
    seed_checkpoint(&mut first, &fixture, 2).await;
    first.batch_execute("COMMIT").await.unwrap();
    let loser = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        loser.conflict_code(),
        Some(coland_storage::ConflictCode::RecordingStateTransitionInvalid),
        "{loser}"
    );
}

#[tokio::test]
async fn recording_public_metadata_checks_real_blob_and_never_substitutes_for_service_producer() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    seed_sources(&mut conn, &fixture).await;
    let (start, _) = row(&fixture, 0);
    let opening: CallRecordingStartPayload = serde_json::from_value(json!(start.payload)).unwrap();
    let (ready, commit) = row(&fixture, 2);
    let payload: CallStatePayload = serde_json::from_value(json!(ready.payload)).unwrap();
    let artifact = payload
        .recording_transition
        .as_ref()
        .unwrap()
        .capture_metadata
        .as_ref()
        .unwrap()
        .artifact
        .as_ref()
        .unwrap();
    let grant = &fixture["initiator_grant_source"]["current"];
    let grant_commit: StreamCommit =
        serde_json::from_value(fixture["initiator_grant_source"]["commit"].clone()).unwrap();
    let root = &grant["authority_root_ref"];
    // Accepted authorization/media inputs of this materializer test. Their
    // independent signature/admission paths are not replaced by this seed.
    sql_query("INSERT INTO realm_authority_root_current_states(realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref,current_commit_id,current_stream_position,updated_at) VALUES($1,$2,0,1,$3,$4,19,$5)")
        .bind::<Text,_>(start.require_realm_id().unwrap().as_str()).bind::<Jsonb,_>(json!(start.actor_id))
        .bind::<Text,_>(root["authority_event_id"].as_str().unwrap()).bind::<Text,_>(grant_commit.commit_id.as_str())
        .bind::<Timestamptz,_>(grant_commit.committed_at).execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO capability_grant_current_states(realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value,updated_at) VALUES($1,$2,'active',$3,$4,$5,19,$6,$7)")
        .bind::<Text,_>(start.require_realm_id().unwrap().as_str()).bind::<Text,_>(artifact.recording_initiator_capability_ref.as_ref().unwrap().as_str())
        .bind::<Text,_>(grant_commit.event_ref.as_str()).bind::<Text,_>(grant_commit.commit_id.as_str())
        .bind::<Jsonb,_>(json!(grant_commit.stream_ref)).bind::<Jsonb,_>(grant)
        .bind::<Timestamptz,_>(grant_commit.committed_at).execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO realm_media_service_current_states(realm_id,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,19,$4,$5)")
        .bind::<Text,_>(start.require_realm_id().unwrap().as_str()).bind::<Jsonb,_>(json!(commit.stream_ref))
        .bind::<Text,_>(grant_commit.commit_id.as_str())
        .bind::<Jsonb,_>(json!({"service_id":"ak:did_core:web:media.example","recording_supported":true,"foci":[{"focus_handle":"fra-1","focus_kind":"livekit","token_endpoint":"https://media.example/token","connect_url":"wss://media.example/connect"}]}))
        .bind::<Timestamptz,_>(grant_commit.committed_at).execute(&mut *conn).await.unwrap();
    let sha256 = artifact
        .blob_ref
        .content_digest()
        .as_str()
        .trim_start_matches("sha256:")
        .to_owned();
    let record = coland_storage::BlobRecord {
        sha256,
        size_bytes: artifact.size_bytes as i64, storage_backend: "test-private".into(), storage_key: "ciphertext".into(),
        media_type: "application/octet-stream".into(), filename: None, scope_ref: Some(start.scope_ref.clone()),
        encryption: Some(arkret_models_collaboration::objects::blob::BlobStorageEncryption { scheme: arkret_models_collaboration::objects::blob::BlobStorageEncryptionScheme::StreamV1 }),
        legal_hold: false, redacted: false,
        visibility: arkret_models_collaboration::objects::blob::BlobVisibility::RealmBound,
        uploaded_by: ready.actor_id.signing_principal_id().unwrap().to_string(), created_at: commit.committed_at,
    };
    crate::blobs::put_blob_if_absent_in_connection(&mut conn, artifact.blob_ref.as_str(), &record)
        .await
        .unwrap();
    let (stop, stopped) = row(&fixture, 1);
    let frozen = CaptureBlobArtifact::Recording(Box::new(artifact.clone()));
    let CaptureProducer::MediaService { service_id } = &artifact.produced_by else {
        panic!()
    };
    let governor = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let intent = upload::test_intent(
        &frozen,
        &stopped.commit_id,
        service_id,
        &governor,
        "metadata-only",
    );
    assert!(
        require_capture_upload(&mut conn, &commit, &start.event_id, &stop.event_id, &frozen)
            .await
            .unwrap_err()
            .to_string()
            .contains("media_permission_denied")
    );
    upload::install_test_policy(&mut conn, &intent).await;
    assert!(
        require_capture_upload(&mut conn, &commit, &start.event_id, &stop.event_id, &frozen)
            .await
            .unwrap_err()
            .to_string()
            .contains("Missing authorized capture upload")
    );
    let cut = current(&payload, &commit);
    validate_recording_artifact(&mut conn, &commit, &start, &opening, Some(&cut), artifact)
        .await
        .unwrap();
    for mutation in [
        "wrong_call",
        "wrong_start",
        "wrong_label",
        "wrong_size",
        "wrong_prefix_width",
    ] {
        let mut changed = artifact.clone();
        match mutation {
            "wrong_call" => changed.call_id = CallId::from_event_id(&row(&fixture, 1).0.event_id),
            "wrong_start" => changed.recording_start_event_id = row(&fixture, 1).0.event_id,
            "wrong_label" => changed.encryption.exporter_label = "ak.rtc.transcript_key.v1".into(),
            "wrong_size" => changed.size_bytes += 1,
            _ => {
                changed.encryption.nonce_prefix =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0; 18]))
                        .unwrap()
            }
        }
        assert!(
            validate_recording_artifact(&mut conn, &commit, &start, &opening, Some(&cut), &changed)
                .await
                .is_err(),
            "{mutation}"
        );
    }
    assert!(
        require_ready_producer(&mut conn, &ready, &commit, &opening, &artifact.produced_by)
            .await
            .is_err(),
        "public ciphertext metadata is not a real Service producer fact"
    );
}

#[tokio::test]
async fn private_capture_commit_binds_original_stop_and_entire_artifact() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    seed_sources(&mut conn, &fixture).await;
    for (index, transition) in [(2, "recording_transition"), (5, "transcript_transition")] {
        let (start, _) = row(&fixture, index - 2);
        let (stop, stopped) = row(&fixture, index - 1);
        let (_, commit) = row(&fixture, index);
        let value = fixture["original_rows"][index]["event"]["payload"][transition]["capture_metadata"]["artifact"].clone();
        let artifact: CaptureBlobArtifact = serde_json::from_value(value.clone()).unwrap();
        let encoded = if index == 2 {
            &fixture["recording_codec_kat"]["vectors"][0]
        } else {
            &fixture["transcript_codec_kat"]
        };
        let bytes =
            arkret_canonical::base64url_decode(encoded["expected"]["ciphertext"].as_str().unwrap())
                .unwrap();
        upload::test_commit(&mut conn, &artifact, &stopped, &commit, &bytes).await;
        require_capture_upload(
            &mut conn,
            &commit,
            &start.event_id,
            &stop.event_id,
            &artifact,
        )
        .await
        .unwrap();
        assert!(
            require_capture_upload(
                &mut conn,
                &commit,
                &start.event_id,
                &start.event_id,
                &artifact
            )
            .await
            .is_err()
        );
        let mut changed = value;
        changed["created_at"] = json!(
            (stopped.committed_at + jiff::SignedDuration::from_millis(1))
                .utc_datetime()
                .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
                .to_string()
        );
        let altered = serde_json::from_value(changed).unwrap();
        assert!(
            require_capture_upload(
                &mut conn,
                &commit,
                &start.event_id,
                &stop.event_id,
                &altered
            )
            .await
            .is_err()
        );
        if index == 5 {
            let mut other = pool.get().await.unwrap();
            let n = sql_query(
                "UPDATE realm_policy_bundle_current_states SET value=$2 WHERE realm_id=$1",
            )
            .bind::<Text, _>(start.require_realm_id().unwrap().as_str())
            .bind::<Jsonb, _>(json!(
                arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload::new(2)
            ))
            .execute(&mut *other)
            .await
            .unwrap();
            assert_eq!(n, 1);
            let error = require_capture_upload(
                &mut conn,
                &commit,
                &start.event_id,
                &stop.event_id,
                &artifact,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("media_permission_denied"));
        }
    }
}

#[tokio::test]
async fn ready_result_is_terminal_and_rejects_resigned_or_retention_mutations_without_writes() {
    let database = crate::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    let fixture = fixture();
    seed_sources(&mut conn, &fixture).await;
    seed_checkpoint(&mut conn, &fixture, 2).await;

    let (ready_event, ready_commit) = row(&fixture, 2);
    let base_payload: CallStatePayload =
        serde_json::from_value(json!(ready_event.payload)).unwrap();
    let base_transition = base_payload.recording_transition.as_ref().unwrap().clone();
    let result_key = selector(
        RecordingCaptureKind::Recording,
        true,
        &base_payload.call_id,
        &base_transition.recording_id,
    );
    let before = axis(&mut conn, &ready_commit.stream_ref, &result_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.value["status"], json!("ready"));
    assert_eq!(before.current_commit_id, ready_commit.commit_id.as_str());

    for invalid_from in ["ready", "failed"] {
        let mut raw_payload = json!(base_payload);
        raw_payload["recording_transition"]["from"] = json!(invalid_from);
        assert!(
            arkret_event_draft::validate_event_payload(
                &arkret_wire::EventKind::CallState,
                &raw_payload
            )
            .is_err(),
            "from={invalid_from} must be rejected at schema validation"
        );
    }

    let next_commit = StreamCommit {
        commit_id: arkret_wire::StreamCommitId::from_digest([77; 32]),
        stream_position: ready_commit.stream_position + 1,
        previous_commit_ref: Some(ready_commit.commit_id.clone()),
        committed_at: ready_commit.committed_at + jiff::SignedDuration::from_secs(1),
        ..ready_commit.clone()
    };
    for variant in [
        "identical_artifact",
        "extend_retention_expires_at",
        "enable_audit_locked",
        "disable_audit_locked",
        "replace_blob_ref",
        "clear_consent_confirmed",
        "ready_to_failed",
    ] {
        let mut transition = base_transition.clone();
        transition.expected_commit_id = Some(ready_commit.commit_id.clone());
        if variant == "ready_to_failed" {
            transition.to = CallRecordingState::Failed;
            transition.capture_metadata = Some(
                serde_json::from_value(json!({
                    "failure_reason_code": "storage_failed"
                }))
                .unwrap(),
            );
        } else {
            let artifact = transition
                .capture_metadata
                .as_mut()
                .unwrap()
                .artifact
                .as_mut()
                .unwrap();
            match variant {
                "identical_artifact" => {}
                "extend_retention_expires_at" => {
                    artifact.retention.retention_expires_at =
                        Some(next_commit.committed_at + jiff::SignedDuration::from_hours(48));
                }
                "enable_audit_locked" => {
                    artifact.retention.audit_lock = Some(true);
                }
                "disable_audit_locked" => {
                    artifact.retention.audit_lock = Some(false);
                }
                "replace_blob_ref" => {
                    let mut token = [0_u8; 33];
                    token[0] = 1;
                    token[1..].copy_from_slice(&[0x5a; 32]);
                    artifact.blob_ref =
                        BlobRef::new(arkret_identifiers::encode_digest_token("ak:blob:", token))
                            .unwrap();
                }
                "clear_consent_confirmed" => {
                    artifact.retention.consent_confirmed = None;
                }
                _ => unreachable!(),
            }
        }
        let mut resigned = ready_event.clone();
        resigned.event_id = EventId::from_token_bytes({
            let mut t = [0_u8; 33];
            t[0] = 1;
            t[1..].copy_from_slice(&[88; 32]);
            t
        })
        .unwrap();
        let mut next_payload = base_payload.clone();
        next_payload.recording_transition = Some(transition.clone());
        resigned.payload = serde_json::from_value(json!(next_payload)).unwrap();
        let mut commit = next_commit.clone();
        commit.event_ref = resigned.event_id.clone();

        let err = transition_recording(
            &mut conn,
            &resigned,
            &commit,
            &next_payload,
            &transition,
            Some(&current(&next_payload, &commit)),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.conflict_code(),
            Some(coland_storage::ConflictCode::RecordingStateTransitionInvalid),
            "{variant}: {err}"
        );
        let after = axis(&mut conn, &ready_commit.stream_ref, &result_key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.value, before.value, "{variant}");
        assert_eq!(
            after.current_commit_id, before.current_commit_id,
            "{variant}"
        );
        assert_eq!(
            after.current_stream_position, before.current_stream_position,
            "{variant}"
        );
    }
}
