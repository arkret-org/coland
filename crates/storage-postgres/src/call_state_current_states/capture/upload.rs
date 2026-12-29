//! Capture admission and quota are checked twice. A reservation holds no
//! database connection while the producer transfers its ciphertext.
use arkret_canonical::Timestamp;
use arkret_canonical::canonical::{canonical_json_bytes, sha256_hex};
use arkret_models_collaboration::objects::blob::{
    BlobStorageEncryption, BlobStorageEncryptionScheme, BlobVisibility,
};
use coland_storage::{BlobRecord, CaptureAttempt, CaptureIntent};
use diesel::sql_types::{Binary, Uuid as SqlUuid};
use diesel_async::AsyncConnection as _;

use super::*;
use crate::{PgBlobStore, PgTransactionError, Uuid, pg_conn};

fn duplicate() -> PersistenceError {
    PersistenceError::Conflict("duplicate_conflict: competing capture intent".into())
}
pub(super) fn denied() -> PersistenceError {
    PersistenceError::Conflict("media_permission_denied: capture permission lost".into())
}
fn quota() -> PersistenceError {
    PersistenceError::Conflict("blob_quota_exceeded: capture budget".into())
}

#[derive(QueryableByName)]
struct Authority {
    #[diesel(sql_type = BigInt)]
    generation: i64,
}
struct Cut {
    generation: i64,
    deadline: Timestamp,
}
async fn admission(conn: &mut AsyncPgConnection, i: &CaptureIntent<'_>) -> PersistenceResult<Cut> {
    i.artifact
        .validate_service(i.source)
        .map_err(|_| denied())?;
    let (scope, call, segment, start_id, grant, origin, retained, created, kind) = match i.artifact
    {
        CaptureBlobArtifact::Recording(a) => (
            &a.scope_ref,
            &a.call_id,
            &a.recording_id,
            &a.recording_start_event_id,
            a.recording_initiator_capability_ref.as_ref(),
            &a.encryption.context.origin,
            &a.retention,
            a.created_at,
            RecordingCaptureKind::Recording,
        ),
        CaptureBlobArtifact::Transcript(a) => (
            &a.scope_ref,
            &a.call_id,
            &a.recording_id,
            &a.transcript_start_event_id,
            a.transcript_initiator_capability_ref.as_ref(),
            &a.encryption.context.origin,
            &a.retention,
            a.created_at,
            RecordingCaptureKind::Transcript,
        ),
    };
    let realm = scope
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let stream = StreamRef::from_scope(scope, None).map_err(PersistenceError::wire_validation)?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let generation = sql_query(
        "SELECT generation FROM realm_authorities WHERE realm_id=$1 AND service_id=$2 FOR SHARE",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(i.governor.as_str())
    .get_result::<Authority>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(denied)?
    .generation;
    crate::project_head::require_current(conn, realm, i.governor).await?;
    let (start, opening) = original_start(conn, call, segment, &stream).await?;
    let accepted = crate::committed_disclosure::accepted_full_event_in_connection(conn, start_id)
        .await?
        .ok_or_else(denied)?;
    if accepted.event != start || accepted.commit.stream_ref != stream {
        return Err(denied());
    }
    let now = Timestamp::now();
    if start.event_id != *start_id
        || start.scope_ref != *scope
        || opening.capture_kind != kind
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent
            .accepts_at(start.created_at, created)
        || !arkret_wire::ProtocolTimeToleranceScenario::CaptureEvent.accepts_at(created, now)
    {
        return Err(denied());
    }
    match i.artifact {
        CaptureBlobArtifact::Recording(a) => {
            a.encryption.validate_start_binding(start_id, &opening)
        }
        CaptureBlobArtifact::Transcript(a) => {
            a.encryption.validate_start_binding(start_id, &opening)
        }
    }
    .map_err(|_| denied())?;
    let current = Box::pin(super::super::read_in_connection(
        conn,
        realm,
        call,
        &start.actor_id,
    ))
    .await?
    .ok_or_else(denied)?;
    require_capture_origin(conn, Some(&current), &opening, origin)
        .await
        .map_err(|_| denied())?;
    Box::pin(source_authority::require_source(
        conn,
        &start,
        grant.ok_or_else(denied)?,
        now,
    ))
    .await
    .map_err(|_| denied())?;
    retention(&opening.capture_metadata.retention, retained, now)?;
    let state = axis(conn, &stream, &selector(kind, false, call, segment))
        .await?
        .ok_or_else(denied)?;
    let result = axis(conn, &stream, &selector(kind, true, call, segment))
        .await?
        .ok_or_else(denied)?;
    if state.current_commit_id != i.stop.as_str()
        || result.current_commit_id != accepted.commit.commit_id.as_str()
        || result.current_stream_position != accepted.commit.stream_position as i64
        || state.current_stream_position <= result.current_stream_position
        || result.value.get("status") != Some(&json!("pending"))
        || result.source_stream_ref != json!(stream)
    {
        return Err(conflict("Capture is not pending at this Stop"));
    }
    let (_, at) = stop_source(
        conn,
        &state,
        call,
        segment,
        kind == RecordingCaptureKind::Transcript,
        &stream,
    )
    .await?;
    let deadline = at + jiff::SignedDuration::from_millis(120_000);
    if !(at..deadline).contains(&arkret_canonical::Timestamp::now()) {
        return Err(conflict("Capture deadline elapsed"));
    }
    // Coordinate both reservation and publication with native Device writers.
    // This lock ends with the transaction, before any network read.
    sql_query("LOCK TABLE blobs IN ROW EXCLUSIVE MODE")
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(Cut {
        generation,
        deadline,
    })
}

#[derive(QueryableByName)]
struct Count {
    #[diesel(sql_type=BigInt)]
    used: i64,
}

fn coordinates<'a>(i: &'a CaptureIntent<'_>) -> (&'a EventId, &'a ScopeRef) {
    match i.artifact {
        CaptureBlobArtifact::Recording(a) => (&a.recording_start_event_id, &a.scope_ref),
        CaptureBlobArtifact::Transcript(a) => (&a.transcript_start_event_id, &a.scope_ref),
    }
}

async fn lock_budget(
    conn: &mut AsyncPgConnection,
    i: &CaptureIntent<'_>,
    cut: &Cut,
) -> PersistenceResult<String> {
    let (start, scope) = coordinates(i);
    let digest = sha256_hex(
        canonical_json_bytes(&json!([
            i.governor,
            i.governor_did,
            cut.generation,
            i.stop,
            i.artifact
        ]))
        .map_err(PersistenceError::database)?,
    );
    for lock in [
        format!("capture-key:{}:{}", i.source, i.key),
        format!(
            "capture-scope:{}",
            scope
                .require_realm_id()
                .map_err(PersistenceError::wire_validation)?
        ),
    ] {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(lock)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    let realm = scope
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    if !media_capture_permitted(conn, &realm, i.source, arkret_canonical::Timestamp::now()).await? {
        return Err(denied());
    }
    let mismatch=sql_query("SELECT EXISTS(SELECT 1 FROM capture_blob_attempts WHERE source_service_id=$1 AND idempotency_key=$2 AND intent_hash<>$3) AS present")
        .bind::<Text,_>(i.source.as_str()).bind::<Text,_>(i.key).bind::<Text,_>(&digest)
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if mismatch {
        return Err(duplicate());
    }
    sql_query("UPDATE capture_blob_attempts SET attempt_id=NULL,reserved_bytes=0 WHERE start_event_id=$1 AND expires_at<=$2 AND attempt_id IS NOT NULL")
        .bind::<Text,_>(start.as_str()).bind::<Timestamptz,_>(Timestamp::now()).execute(conn).await.map_err(PersistenceError::database)?;
    Ok(digest)
}

async fn check_quota(conn: &mut AsyncPgConnection, i: &CaptureIntent<'_>) -> PersistenceResult<()> {
    let (start, scope) = coordinates(i);
    let size = i.artifact.commitment().1;
    if !(16..=10485760).contains(&size) {
        return Err(quota());
    }
    let used=sql_query("SELECT (
        COALESCE((SELECT SUM(size_bytes) FROM blobs WHERE realm_id=($1::jsonb->>'realm_id') AND storage_backend<>'capture'),0)
        + COALESCE((SELECT SUM(charged_bytes) FROM capture_blob_commits WHERE artifact->'scope_ref'=$1),0)
        + (SELECT COALESCE(sum(reserved_bytes),0) FROM resumable_blob_reservations WHERE realm_id=($1::jsonb->>'realm_id') AND expires_at>$3)
        + COALESCE((SELECT SUM(reserved_bytes) FROM capture_blob_attempts WHERE scope_ref=$1 AND start_event_id<>$2 AND expires_at>$3),0))::bigint AS used")
        .bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(start.as_str()).bind::<Timestamptz,_>(Timestamp::now()).get_result::<Count>(conn).await.map_err(PersistenceError::database)?.used;
    if used.checked_add(size as i64).is_none_or(|n| n > i.quota) {
        return Err(quota());
    }
    Ok(())
}

async fn reserve(
    conn: &mut AsyncPgConnection,
    i: &CaptureIntent<'_>,
    cut: &Cut,
) -> PersistenceResult<CaptureAttempt> {
    let (start, scope) = coordinates(i);
    let digest = lock_budget(conn, i, cut).await?;
    let committed = sql_query(
        "SELECT EXISTS(SELECT 1 FROM capture_blob_commits WHERE start_event_id=$1) AS present",
    )
    .bind::<Text, _>(start.as_str())
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if committed {
        check_replay(conn, i, cut).await?;
        return Ok(CaptureAttempt::Replay);
    }
    let busy=sql_query("SELECT EXISTS(SELECT 1 FROM capture_blob_attempts WHERE start_event_id=$1 AND attempt_id IS NOT NULL) AS present")
        .bind::<Text,_>(start.as_str()).get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if busy {
        return Err(duplicate());
    }
    check_quota(conn, i).await?;
    let id = Uuid::new_v4();
    let n=sql_query("INSERT INTO capture_blob_attempts(source_service_id,idempotency_key,start_event_id,scope_ref,intent_hash,attempt_id,expires_at,reserved_bytes)
        SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE $9<$7
        ON CONFLICT(source_service_id,idempotency_key) DO UPDATE SET attempt_id=$6,expires_at=$7,reserved_bytes=$8
        WHERE capture_blob_attempts.intent_hash=$5 AND capture_blob_attempts.attempt_id IS NULL")
        .bind::<Text,_>(i.source.as_str()).bind::<Text,_>(i.key).bind::<Text,_>(start.as_str()).bind::<Jsonb,_>(json!(scope))
        .bind::<Text,_>(digest).bind::<SqlUuid,_>(id).bind::<Timestamptz,_>(cut.deadline).bind::<BigInt,_>(i.artifact.commitment().1 as i64).bind::<Timestamptz,_>(Timestamp::now())
        .execute(conn).await.map_err(PersistenceError::database)?;
    if n != 1 {
        return Err(duplicate());
    }
    Ok(CaptureAttempt::Reserved(id))
}

async fn check_replay(
    conn: &mut AsyncPgConnection,
    i: &CaptureIntent<'_>,
    cut: &Cut,
) -> PersistenceResult<()> {
    let ok=sql_query("SELECT EXISTS(SELECT 1 FROM capture_blob_commits u JOIN blobs b ON b.id=u.blob_ref
        WHERE u.start_event_id=$1 AND u.source_service_id=$2 AND u.idempotency_key=$3 AND u.artifact=$4
        AND u.stopped_state_commit_id=$5 AND u.governor_did=$6 AND u.governance_generation=$7
        AND NOT b.redacted AND b.capture_bytes IS NOT NULL AND $9<$8
        AND octet_length(b.capture_bytes)=u.size_bytes
        AND u.blob_ref='ak:blob:' || translate(replace(encode('\x01'::bytea || sha256(b.capture_bytes), 'base64'), E'\n', ''), '+/', '-_')) AS present")
        .bind::<Text,_>(coordinates(i).0.as_str()).bind::<Text,_>(i.source.as_str()).bind::<Text,_>(i.key)
        .bind::<Jsonb,_>(json!(i.artifact)).bind::<Text,_>(i.stop.as_str()).bind::<Text,_>(i.governor_did)
        .bind::<BigInt,_>(cut.generation).bind::<Timestamptz,_>(cut.deadline).bind::<Timestamptz,_>(Timestamp::now())
        .get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
    if !ok {
        return Err(duplicate());
    }
    Ok(())
}

async fn finish(
    conn: &mut AsyncPgConnection,
    i: &CaptureIntent<'_>,
    cut: &Cut,
    attempt: CaptureAttempt,
    content: &[u8],
) -> PersistenceResult<()> {
    let (start, scope) = coordinates(i);
    let (reference, size) = i.artifact.commitment();
    let hash = sha256_hex(content);
    let expected_ref = {
        use sha2::{Digest, Sha256};
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&Sha256::digest(content));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    if size != content.len() as u64 || reference.as_str() != expected_ref {
        return Err(PersistenceError::Conflict(
            "blob_digest_mismatch: capture bytes".into(),
        ));
    }
    let digest = lock_budget(conn, i, cut).await?;
    let CaptureAttempt::Reserved(id) = attempt else {
        return check_replay(conn, i, cut).await;
    };
    let n=sql_query("UPDATE capture_blob_attempts SET attempt_id=NULL,reserved_bytes=0 WHERE source_service_id=$1 AND idempotency_key=$2
        AND attempt_id=$3 AND intent_hash=$4 AND expires_at>$6 AND reserved_bytes=$5")
        .bind::<Text,_>(i.source.as_str()).bind::<Text,_>(i.key).bind::<SqlUuid,_>(id)
        .bind::<Text,_>(digest).bind::<BigInt,_>(size as i64).bind::<Timestamptz,_>(Timestamp::now()).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if n != 1 {
        return Err(duplicate());
    }
    check_quota(conn, i).await?;
    let record = BlobRecord {
        sha256: hash.clone(),
        size_bytes: size as i64,
        storage_backend: "capture".into(),
        storage_key: format!("capture/{}", reference.as_str()),
        media_type: "application/octet-stream".into(),
        filename: None,
        scope_ref: Some(scope.clone()),
        encryption: Some(BlobStorageEncryption {
            scheme: BlobStorageEncryptionScheme::StreamV1,
        }),
        legal_hold: false,
        redacted: false,
        visibility: BlobVisibility::RealmBound,
        uploaded_by: i.source.to_string(),
        created_at: arkret_canonical::Timestamp::now(),
    };
    crate::blobs::put_blob_if_absent_in_connection(conn, reference.as_str(), &record).await?;
    let n=sql_query("UPDATE blobs SET capture_bytes=COALESCE(capture_bytes,$2) WHERE id=$1 AND NOT redacted
        AND (capture_bytes IS NULL OR capture_bytes=$2) AND visibility='realm_bound' AND payload->'scope_ref'=$3
        AND payload#>>'{encryption,encryption_profile}'='ak.blob.stream_aead.v1'
        AND sha256=$4 AND size_bytes=$5 AND media_type='application/octet-stream'")
        .bind::<Text,_>(reference.as_str()).bind::<Binary,_>(content).bind::<Jsonb,_>(json!(scope))
        .bind::<Text,_>(hash).bind::<BigInt,_>(size as i64).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if n != 1 {
        return Err(conflict("Capture Blob classification mismatch"));
    }
    let n=sql_query("INSERT INTO capture_blob_commits(artifact,stopped_state_commit_id,start_event_id,source_service_id,governor_did,governance_generation,idempotency_key,blob_ref,size_bytes,charged_bytes,committed_at)
        SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$11 WHERE $11<$10 ON CONFLICT DO NOTHING")
        .bind::<Jsonb,_>(json!(i.artifact)).bind::<Text,_>(i.stop.as_str()).bind::<Text,_>(start.as_str())
        .bind::<Text,_>(i.source.as_str()).bind::<Text,_>(i.governor_did).bind::<BigInt,_>(cut.generation)
        .bind::<Text,_>(i.key).bind::<Text,_>(reference.as_str()).bind::<BigInt,_>(size as i64)
        .bind::<Timestamptz,_>(cut.deadline).bind::<Timestamptz,_>(Timestamp::now()).execute(conn).await.map_err(PersistenceError::database)?;
    if n != 1 {
        return Err(conflict("Capture commit expired or superseded"));
    }
    Ok(())
}

pub(crate) async fn begin(
    store: &PgBlobStore,
    i: &CaptureIntent<'_>,
) -> PersistenceResult<CaptureAttempt> {
    let mut conn = pg_conn(&store.pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let cut = Box::pin(admission(conn, i)).await?;
        Ok(reserve(conn, i, &cut).await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn commit(
    store: &PgBlobStore,
    i: &CaptureIntent<'_>,
    attempt: CaptureAttempt,
    content: &[u8],
) -> PersistenceResult<()> {
    let mut conn = pg_conn(&store.pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let cut = Box::pin(admission(conn, i)).await?;
        Ok(finish(conn, i, &cut, attempt, content).await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[cfg(test)]
pub(super) fn test_intent<'a>(
    artifact: &'a CaptureBlobArtifact,
    stop: &'a arkret_wire::StreamCommitId,
    source: &'a arkret_wire::DidCoreId,
    governor: &'a arkret_wire::DidCoreId,
    key: &'a str,
) -> CaptureIntent<'a> {
    CaptureIntent {
        artifact,
        stop,
        source,
        governor,
        governor_did: "did:webvh:z6mkfixturestationa:station-a.example",
        key,
        quota: 104857600,
    }
}

#[cfg(test)]
pub(super) async fn install_test_policy(conn: &mut AsyncPgConnection, i: &CaptureIntent<'_>) {
    use arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload;
    let realm = coordinates(i).1.require_realm_id().unwrap();
    let mut bundle = RealmPolicyBundlePayload::new(1);
    bundle.media_service_decryption_allowed = Some(true);
    sql_query("INSERT INTO realm_policy_bundle_current_states(realm_id,current_commit_id,current_stream_position,value,updated_at)
        VALUES($1,$2,1,$3,now()) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(i.stop.as_str()).bind::<Jsonb,_>(json!(bundle))
        .execute(&mut *conn).await.unwrap();
    sql_query("INSERT INTO realm_bootstrap_current_states(realm_id,state_family,current_commit_id,current_stream_position,value,updated_at)
        VALUES($1,'realm_settings',$2,2,$3,now()) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(i.stop.as_str())
        .bind::<Jsonb,_>(json!({"plaintext_visible_services":[{"service_id":i.source,"service_kind":"media_service","purposes":["recording"],
            "data_classes":[arkret_wire::PlaintextDataClassKind::MediaPlaintext],"visibility":"private_plaintext"}]}))
        .execute(conn).await.unwrap();
}

#[cfg(test)]
pub(super) async fn test_commit(
    conn: &mut AsyncPgConnection,
    artifact: &CaptureBlobArtifact,
    stop: &StreamCommit,
    ready: &StreamCommit,
    bytes: &[u8],
) {
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let governor = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let i = test_intent(
        artifact,
        &stop.commit_id,
        &source,
        &governor,
        stop.commit_id.as_str(),
    );
    install_test_policy(conn, &i).await;
    let cut = Cut {
        generation: ready.governance_generation as i64,
        deadline: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(120),
    };
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let attempt = reserve(conn, &i, &cut).await?;
        finish(conn, &i, &cut, attempt, bytes).await?;
        // Replay the historical fixture's native clock after testing today's insert.
        sql_query(
            "UPDATE capture_blob_commits SET committed_at=$1 WHERE stopped_state_commit_id=$2",
        )
        .bind::<Timestamptz, _>(stop.committed_at)
        .bind::<Text, _>(stop.commit_id.as_str())
        .execute(conn)
        .await?;
        Ok(())
    })
    .await
    .map_err(PgTransactionError::into_persistence)
    .unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn capture_budget_serializes_changed_keys_and_replays_exact_bytes() {
    use coland_storage::BlobStore as _;
    let db = crate::test_database::TestDatabase::lease().await;
    let store = PgBlobStore {
        pool: db.pool().clone(),
    };
    let mut conn = pg_conn(&store.pool).await.unwrap();
    let mut other = pg_conn(&store.pool).await.unwrap();
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .unwrap();
    let f = &fixture["capture_transcripts"];
    let a:CaptureBlobArtifact=serde_json::from_value(f["original_rows"][2]["event"]["payload"]["recording_transition"]["capture_metadata"]["artifact"].clone()).unwrap();
    let stop =
        serde_json::from_value(f["original_rows"][1]["commit"]["commit_id"].clone()).unwrap();
    let bytes = arkret_canonical::base64url_decode(
        f["recording_codec_kat"]["vectors"][0]["expected"]["ciphertext"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let g = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let i = test_intent(&a, &stop, &source, &g, "first");
    let j = test_intent(&a, &stop, &source, &g, "second");
    let cut = Cut {
        generation: 1,
        deadline: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(120),
    };
    // No authoritative assignment exists in this database. Production must
    // refuse the request both before and after a reservation.
    a.validate_service(&source).unwrap();
    assert!(
        store
            .reserve_capture(&i)
            .await
            .unwrap_err()
            .to_string()
            .contains("stale_authority:")
    );
    install_test_policy(&mut conn, &i).await;
    let mut limited = test_intent(&a, &stop, &source, &g, "limited");
    limited.quota = bytes.len() as i64 - 1;
    assert!(
        reserve(&mut conn, &limited, &cut)
            .await
            .unwrap_err()
            .to_string()
            .contains("blob_quota_exceeded")
    );
    let old = reserve(&mut conn, &i, &cut).await.unwrap();
    assert!(
        store
            .finish_capture(&i, old, &bytes)
            .await
            .unwrap_err()
            .to_string()
            .contains("stale_authority:")
    );
    let CaptureAttempt::Reserved(old_id) = old else {
        panic!()
    };
    store.cancel_capture(old_id).await.unwrap();
    let (left, right) = tokio::join!(
        conn.transaction::<_, PgTransactionError, _>(async |c| Ok(reserve(c, &i, &cut).await?)),
        other.transaction::<_, PgTransactionError, _>(async |c| Ok(reserve(c, &j, &cut).await?))
    );
    let (winner, loser, attempt) = match (left, right) {
        (Ok(v), Err(e)) => {
            assert!(
                e.into_persistence()
                    .to_string()
                    .contains("duplicate_conflict")
            );
            (&i, &j, v)
        }
        (Err(e), Ok(v)) => {
            assert!(
                e.into_persistence()
                    .to_string()
                    .contains("duplicate_conflict")
            );
            (&j, &i, v)
        }
        _ => panic!("expected exactly one reservation"),
    };
    assert!(finish(&mut conn, &i, &cut, old, &bytes).await.is_err());
    assert!(
        finish(&mut conn, winner, &cut, attempt, &bytes[1..])
            .await
            .is_err()
    );
    let mut reduced = test_intent(&a, &stop, &source, &g, winner.key);
    reduced.quota = bytes.len() as i64 - 1;
    let rejected = conn
        .transaction::<_, PgTransactionError, _>(async |c| {
            Ok(finish(c, &reduced, &cut, attempt, &bytes).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence);
    assert!(
        rejected
            .unwrap_err()
            .to_string()
            .contains("blob_quota_exceeded")
    );
    assert!(
        store
            .capture_bytes(a.commitment().0.as_str())
            .await
            .unwrap()
            .is_none()
    );
    conn.transaction::<_, PgTransactionError, _>(async |c| {
        Ok(finish(c, winner, &cut, attempt, &bytes).await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
    .unwrap();
    assert!(reserve(&mut conn, loser, &cut).await.is_err());
    let actor = serde_json::from_value(f["original_rows"][0]["event"]["actor_id"].clone()).unwrap();
    let endpoint = arkret_wire::EndpointId::AgentRuntime {
        verification_method: arkret_wire::DidUrl::new("did:web:alice.example#agent").unwrap(),
    };
    assert_eq!(
        capture_blob_access(
            &mut conn,
            coordinates(winner).1,
            &actor,
            &endpoint,
            a.commitment().0
        )
        .await
        .unwrap(),
        Some(false)
    );
    let retry = reserve(&mut conn, winner, &cut).await.unwrap();
    assert_eq!(retry, CaptureAttempt::Replay);
    finish(&mut conn, winner, &cut, retry, &bytes)
        .await
        .unwrap();
    let original = a.commitment().0.as_str();
    sql_query("UPDATE blobs SET capture_bytes=set_byte(capture_bytes,0,255-get_byte(capture_bytes,0)) WHERE id=$1")
        .bind::<Text,_>(original).execute(&mut *other).await.unwrap();
    assert!(reserve(&mut conn, winner, &cut).await.is_err());
    sql_query("UPDATE blobs SET capture_bytes=$2 WHERE id=$1")
        .bind::<Text, _>(original)
        .bind::<Binary, _>(&bytes)
        .execute(&mut *other)
        .await
        .unwrap();
    let wrong_stop = arkret_wire::StreamCommitId::from_digest([9; 32]);
    let changed = test_intent(&a, &wrong_stop, &source, &g, winner.key);
    assert!(reserve(&mut conn, &changed, &cut).await.is_err());
    let expired = Cut {
        generation: 1,
        deadline: arkret_canonical::Timestamp::now(),
    };
    assert!(reserve(&mut conn, winner, &expired).await.is_err());
    let total=sql_query("SELECT (SUM(charged_bytes)+(SELECT SUM(reserved_bytes) FROM capture_blob_attempts))::bigint AS used FROM capture_blob_commits").get_result::<Count>(&mut *conn).await.unwrap();
    assert_eq!(total.used, bytes.len() as i64);
    assert_eq!(
        store
            .capture_bytes(a.commitment().0.as_str())
            .await
            .unwrap()
            .unwrap(),
        bytes
    );
    sql_query("DELETE FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
        .bind::<Text,_>(coordinates(winner).1.require_realm_id().unwrap().as_str()).execute(&mut *other).await.unwrap();
    assert!(
        reserve(&mut conn, winner, &cut)
            .await
            .unwrap_err()
            .to_string()
            .contains("media_permission_denied")
    );
    assert!(
        finish(&mut conn, winner, &cut, retry, &bytes)
            .await
            .unwrap_err()
            .to_string()
            .contains("media_permission_denied")
    );
}

#[cfg(test)]
#[tokio::test]
async fn service_removed_between_reservation_and_finish_cannot_commit_or_retry() {
    use coland_storage::BlobStore as _;
    let db = crate::test_database::TestDatabase::lease().await;
    let store = PgBlobStore {
        pool: db.pool().clone(),
    };
    let mut conn = pg_conn(&store.pool).await.unwrap();
    let mut other = pg_conn(&store.pool).await.unwrap();
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
            .unwrap();
    let f = &fixture["capture_transcripts"];
    let a:CaptureBlobArtifact=serde_json::from_value(f["original_rows"][2]["event"]["payload"]["recording_transition"]["capture_metadata"]["artifact"].clone()).unwrap();
    let stop =
        serde_json::from_value(f["original_rows"][1]["commit"]["commit_id"].clone()).unwrap();
    let bytes = arkret_canonical::base64url_decode(
        f["recording_codec_kat"]["vectors"][0]["expected"]["ciphertext"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let source = arkret_wire::DidCoreId::new("ak:did_core:web:media.example").unwrap();
    let g = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let i = test_intent(&a, &stop, &source, &g, "first");

    install_test_policy(&mut conn, &i).await;
    let cut = Cut {
        generation: 1,
        deadline: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(120),
    };
    let attempt = conn
        .transaction::<_, PgTransactionError, _>(async |c| Ok(reserve(c, &i, &cut).await?))
        .await
        .map_err(PgTransactionError::into_persistence)
        .unwrap();
    let CaptureAttempt::Reserved(token) = attempt else {
        panic!()
    };
    let realm = coordinates(&i).1.require_realm_id().unwrap();
    let n = sql_query("UPDATE realm_bootstrap_current_states SET value=jsonb_set(value,'{plaintext_visible_services}',$2) WHERE realm_id=$1 AND state_family='realm_settings'")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!([])).execute(&mut *other).await.unwrap();
    assert_eq!(n, 1);
    let err = conn
        .transaction::<_, PgTransactionError, _>(async |c| {
            Ok(finish(c, &i, &cut, attempt, &bytes).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
        .unwrap_err();
    assert!(err.to_string().contains("media_permission_denied"));
    store.cancel_capture(token).await.unwrap();
    assert!(
        reserve(&mut conn, &i, &cut)
            .await
            .unwrap_err()
            .to_string()
            .contains("media_permission_denied")
    );
    assert!(
        store
            .capture_bytes(a.commitment().0.as_str())
            .await
            .unwrap()
            .is_none()
    );
    let remaining=sql_query("SELECT ((SELECT count(*) FROM capture_blob_commits)+COALESCE(SUM(reserved_bytes),0))::bigint AS used FROM capture_blob_attempts")
        .get_result::<Count>(&mut *conn).await.unwrap();
    assert_eq!(remaining.used, 0);
}

/// A short, subscribe-only lease is independent of the artifact encryption key.
/// No network I/O runs inside the authorization transaction.
pub(crate) async fn recording_lease(
    store: &PgBlobStore,
    start_id: &EventId,
    cut: &arkret_wire::StreamCommitId,
    governor: &arkret_wire::DidCoreId,
    service: &arkret_wire::DidCoreId,
    focus: &str,
    issue: &(dyn Fn(String, Timestamp) -> Vec<u8> + Send + Sync),
) -> PersistenceResult<Vec<u8>> {
    let mut conn = pg_conn(&store.pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let accepted = crate::committed_disclosure::accepted_full_event_in_connection(conn, start_id)
            .await?
            .ok_or_else(denied)?;
        let start = &accepted.event;
        let realm = start
            .scope_ref
            .require_realm_id()
            .map_err(PersistenceError::wire_validation)?;
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
        let authority = sql_query(
            "SELECT generation FROM realm_authorities WHERE realm_id=$1 AND service_id=$2 FOR SHARE",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(governor.as_str())
        .get_result::<Authority>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(denied)?;
        crate::project_head::require_current(conn, realm, governor).await?;
        if start.kind != EventKind::CallRecordingStart
            || &start.event_id != start_id
            || &accepted.commit.commit_id != cut
            || authority.generation as u64 != accepted.commit.governance_generation
        {
            return Err(denied().into());
        }
        let opening: CallRecordingStartPayload =
            serde_json::from_value(json!(start.payload)).map_err(PersistenceError::database)?;
        let call = &opening.call_id;
        if opening.mode != RecordingMode::AudioOnly
            || !matches!(&opening.capture_producer,CaptureProducer::MediaService{service_id} if service_id==service)
        {
            return Err(denied().into());
        }
        let current = Box::pin(super::super::read_in_connection(
            conn,
            realm,
            call,
            &start.actor_id,
        ))
        .await?
        .ok_or_else(denied)?;
        if current.lifecycle != CallLifecycleState::Active
            || current.generation != accepted.commit.governance_generation
        {
            return Err(denied().into());
        }
        let origin = CaptureOrigin::MediaService {
            focus_handle: focus.to_owned(),
            media_service_id: service.clone(),
        };
        require_capture_origin(conn, Some(&current), &opening, &origin).await?;
        let media = media_in_connection(conn, realm).await?.ok_or_else(denied)?;
        if !media.foci.iter().any(|f| {
            f.focus_handle.as_str() == focus
                && f.focus_kind == arkret_models_kernel::objects::media_types::MediaBackendKind::Livekit
        }) {
            return Err(denied().into());
        }
        let scope = ScopeRef::Call {
            parent_scope: Box::new(start.scope_ref.clone()),
            call_id: call.clone(),
        };
        Box::pin(
            super::super::check_media_service_decryption_gate_in_connection(
                conn,
                realm,
                &scope,
                service,
                arkret_canonical::Timestamp::now(),
                super::super::MediaDecryptionMlsContext::RecordingStart,
            ),
        )
        .await?;
        key_source::require_current(conn, start, &accepted.commit, &opening).await?;
        let axis = axis(
            conn,
            &accepted.commit.stream_ref,
            &selector(opening.capture_kind, false, call, &opening.recording_id),
        )
        .await?
        .ok_or_else(denied)?;
        let active = match opening.capture_kind {
            RecordingCaptureKind::Recording if media.recording_supported == Some(true) => "recording",
            RecordingCaptureKind::Transcript if media.transcription_supported == Some(true) => "transcribing",
            _ => return Err(denied().into()),
        };
        if axis.current_commit_id != cut.as_str() || axis.value != json!(active) {
            return Err(denied().into());
        }
        let cited = GrantId::new(
            start
                .authorization_ref
                .as_ref()
                .ok_or_else(denied)?
                .as_str()
                .to_owned(),
        )
        .map_err(|_| denied())?;
        let grant = Box::pin(source_authority::require_source(
            conn,
            start,
            &cited,
            arkret_canonical::Timestamp::now(),
        ))
        .await?;
        let policy = &opening.capture_metadata.retention;
        retention(policy, policy, arkret_canonical::Timestamp::now())?;
        let start_rule = arkret_wire::ProtocolTimeToleranceScenario::CaptureStart;
        let max_lifetime = start_rule.rule().max_lifetime_ms.expect("capture delivery lifetime");
        // The Start delivery window limits admission. The subscriber lease
        // also covers connection, a full segment and native shutdown.
        let opened = accepted.commit.committed_at;
        let delivery_end = opened + jiff::SignedDuration::from_millis(max_lifetime);
        let lease_secs = coland_storage::RECORDING_SUBSCRIBER_LEASE_SECS;
        let lease = jiff::SignedDuration::from_secs(lease_secs);
        let mut until = (opened + lease).min(Timestamp::now() + lease);
        if let Some(bound) = policy.retention_expires_at {
            until = until.min(bound);
        }
        for constraint in &grant.constraints {
            if constraint.recurrence.is_some() {
                return Err(denied().into());
            }
            if let Some(bound) = constraint.expires_at {
                until = until.min(bound);
            }
            if let Some(ms) = constraint.max_duration_ms {
                until = until.min(
                    accepted.commit.committed_at
                        + jiff::SignedDuration::from_millis(ms.min(lease_secs as u64 * 1000) as i64),
                );
            }
        }
        if !start_rule.accepts_window(opened, delivery_end.min(until), Timestamp::now()) {
            return Err(denied().into());
        }
        let room = coland_storage::livekit_room_name(realm.as_str(), call.as_str(), focus);
        Ok(issue(room, until))
    }).await.map_err(PgTransactionError::into_persistence)
}
