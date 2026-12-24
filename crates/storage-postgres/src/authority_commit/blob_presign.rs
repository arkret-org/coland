//! Presign admission against one current Station database snapshot.

use arkret_models_applet::exact_current_state::{ModerationAssertionValue, ModerationStateValue};
use arkret_models_kernel::governance::erasure::{
    ErasedClass, ErasureAttemptOutcome, ErasureReceipt, ErasureStorageBoundary, ErasureSubjectKind,
};
use arkret_models_kernel::governance::realm_lifecycle::RealmAssetPrivacyPolicyValue;
use arkret_wire::{ActorId, BlobRef, CurrentState, DidCoreId, RealmId};
use coland_storage::{BlobPresignDenial as Denial, BlobRecord};
use diesel::sql_types::{Bool, Nullable};
use diesel_async::AsyncConnection;

use super::*;

pub(super) async fn check(
    pool: &PgPool,
    station: &DidCoreId,
    reference: &BlobRef,
    blob: &BlobRecord,
    nonce: Option<&str>,
) -> PersistenceResult<Option<Denial>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        check_at_snapshot(conn, station, reference, blob, nonce)
            .await
            .map_err(Into::into)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[derive(QueryableByName)]
struct JsonValue {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct RealmFacts {
    #[diesel(sql_type = Text)]
    governor: String,
    #[diesel(sql_type = Bool)]
    redacted: bool,
}

async fn check_at_snapshot(
    conn: &mut AsyncPgConnection,
    station: &DidCoreId,
    reference: &BlobRef,
    expected: &BlobRecord,
    nonce: Option<&str>,
) -> PersistenceResult<Option<Denial>> {
    let Some(blob) = crate::blobs::blob_at_snapshot(conn, reference).await? else {
        return Ok(Some(Denial::Unconfirmed));
    };
    if blob.legal_hold {
        return Ok(Some(Denial::LegalHold));
    }
    if blob.redacted {
        return Ok(Some(Denial::Redacted));
    }
    if &blob != expected {
        return Ok(Some(Denial::Unconfirmed));
    }
    // Issuance has no prior nonce, but still requires an available index so
    // every link it produces can be verified by the delivery path.
    let revoked = sql_query(
        "SELECT EXISTS(SELECT 1 FROM blob_presign_revocations \
         WHERE issuer_id=$1 AND nonce=$2) AS present",
    )
    .bind::<Text, _>(station.as_str())
    .bind::<Nullable<Text>, _>(nonce)
    .get_result::<crate::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if revoked.present {
        return Ok(Some(Denial::NonceRevoked));
    }
    let realm = blob
        .realm_id()
        .map(RealmId::new)
        .transpose()
        .map_err(PersistenceError::database)?;
    if let Some(realm) = realm.as_ref()
        && let Some(denial) = realm_denial(conn, station, realm, reference).await?
    {
        return Ok(Some(denial));
    }
    if completed_erasure(conn, station, realm.as_ref(), reference).await? {
        return Ok(Some(Denial::Erased));
    }
    Ok(None)
}

async fn realm_denial(
    conn: &mut AsyncPgConnection,
    station: &DidCoreId,
    realm: &RealmId,
    reference: &BlobRef,
) -> PersistenceResult<Option<Denial>> {
    // Only the current governor can prove that an absent Realm decision is
    // current. A negative lookup on a replica is insufficient.
    let facts = sql_query(
        "SELECT a.service_id AS governor, EXISTS (SELECT 1 FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id \
         WHERE e.realm_id=a.realm_id AND e.kind='ak.redaction' AND e.state='committed' \
         AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',a.realm_id) \
         AND e.envelope->'payload'->>'target_ref'=$2) AS redacted \
         FROM realm_authorities a WHERE a.realm_id=$1",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(reference.as_str())
    .get_result::<RealmFacts>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(facts) = facts.filter(|facts| facts.governor == station.as_str()) else {
        return Ok(Some(Denial::Unconfirmed));
    };
    if facts.redacted {
        return Ok(Some(Denial::Redacted));
    }

    if blocked_by_moderation(conn, realm, reference).await? {
        return Ok(Some(Denial::ReadBanned));
    }

    let Some(_) =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &realm.event_id())
            .await?
    else {
        return Ok(Some(Denial::Unconfirmed));
    };
    match crate::realm_bootstrap_current_states::asset_privacy_policy_at_snapshot(conn, realm)
        .await?
    {
        Some(CurrentState::Value {
            selector: arkret_wire::CurrentSelector::RealmSettings,
            value,
            ..
        }) => {
            let policy: RealmAssetPrivacyPolicyValue =
                serde_json::from_value(value["asset_privacy_policy"].clone())
                    .map_err(PersistenceError::database)?;
            if policy.routing_unlinkability_required == Some(true) {
                Ok(Some(Denial::RoutingUnlinkability))
            } else if policy.permits_direct_download() {
                Ok(None)
            } else {
                Ok(Some(Denial::DirectDownloadDisallowed))
            }
        }
        _ => Ok(Some(Denial::DirectDownloadDisallowed)),
    }
}

async fn blocked_by_moderation(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    reference: &BlobRef,
) -> PersistenceResult<bool> {
    #[derive(QueryableByName)]
    struct CoveredModeration {
        #[diesel(sql_type = Text)]
        event_id: String,
        #[diesel(sql_type = Nullable<Jsonb>)]
        value: Option<Value>,
    }

    // An absent decision is authoritative only if no committed assertion
    // for this target is missing from the materialized state.
    let rows = sql_query(
        "WITH latest AS (SELECT DISTINCT ON (target_ref) \
         e.envelope->'payload'->>'target_ref' AS target_ref,e.envelope->>'event_id' AS event_id, \
         c.commit_id,c.stream_position FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id \
         WHERE e.realm_id=$1 AND e.state='committed' \
         AND e.kind IN ('ak.moderation.decision','ak.moderation.decision.lift','ak.moderation.review.resolve') \
         AND e.envelope->'payload'->>'target_ref' IN ($1,$2) \
         AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',e.realm_id) \
         ORDER BY target_ref,c.stream_position DESC) \
         SELECT latest.event_id,m.value FROM latest LEFT JOIN moderation_state_current_states m \
         ON m.realm_id=$1 AND m.target_ref=latest.target_ref \
         AND m.current_commit_id=latest.commit_id AND m.current_stream_position=latest.stream_position",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(reference.as_str())
    .load::<CoveredModeration>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let now = arkret_canonical::Timestamp::now();
    for row in rows {
        let stale = || {
            PersistenceError::Conflict(
                "Blob moderation current does not cover its accepted head".into(),
            )
        };
        let state: ModerationStateValue = serde_json::from_value(row.value.ok_or_else(stale)?)
            .map_err(PersistenceError::database)?;
        if !state.assertions.iter().any(|entry| {
            entry.tag_id.event_id().as_str() == row.event_id && entry.tag_id.write_index() == 0
        }) {
            return Err(stale());
        }
        if state.assertions.iter().any(|entry| {
            let action = match &entry.value {
                ModerationAssertionValue::Decision(d) => d.action.as_deref(),
                ModerationAssertionValue::Resolve(d) => d.action.as_deref(),
                ModerationAssertionValue::Lift(_) => return false,
            };
            matches!(
                state.active_decision_at(entry.tag_id.event_id(), now),
                Some("hard_deny" | "quarantine")
            ) && action.is_none_or(|action| action == "quarantine_message")
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn completed_erasure(
    conn: &mut AsyncPgConnection,
    station: &DidCoreId,
    realm: Option<&RealmId>,
    reference: &BlobRef,
) -> PersistenceResult<bool> {
    // A peer acknowledgement is only evidence of receipt, not proof that
    // this Station's copy has been erased. Use exact local issuer facts.
    let actor = serde_json::to_value(ActorId::service(station.clone()))
        .map_err(PersistenceError::database)?;
    let rows = sql_query(
        "SELECT e.envelope->'payload' AS value FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id \
         WHERE e.state='committed' AND e.kind='ak.audit.erasure_receipt' \
         AND e.envelope->'actor_id'=$1 \
         AND e.envelope->'payload'->>'issuer_id'=$2 \
         AND (e.envelope#>>'{payload,subject,subject_ref}'=$3 OR \
              e.envelope#>'{payload,scope,target_refs}' ? $3) \
         UNION ALL \
         SELECT response_body#>'{package}' AS value FROM idempotency_keys \
         WHERE operation_id=$4 AND authenticated_actor=$1 \
         AND idempotency_key LIKE 'erasure-receipt:lookup:%' \
         AND response_body#>>'{acceptance,status}' IN ('accepted','duplicate') \
         AND response_body#>>'{package,issuer_id}'=$2 \
         AND (response_body#>>'{package,subject,subject_ref}'=$3 OR \
              response_body#>'{package,scope,target_refs}' ? $3)",
    )
    .bind::<Jsonb, _>(actor)
    .bind::<Text, _>(station.as_str())
    .bind::<Text, _>(reference.as_str())
    .bind::<Text, _>(coland_storage::INTERNAL_IDEMPOTENCY_OPERATION)
    .load::<JsonValue>(conn)
    .await
    .map_err(PersistenceError::database)?;
    for row in rows {
        let receipt: ErasureReceipt =
            serde_json::from_value(row.value).map_err(PersistenceError::database)?;
        if receipt.outcome == ErasureAttemptOutcome::Completed
            && receipt.scope.storage_boundary == ErasureStorageBoundary::BlobStore
            && receipt.scope.realm_id.as_ref() == realm
            && receipt.erased_classes.contains(&ErasedClass::BlobBytes)
            && (receipt.subject.kind == ErasureSubjectKind::Blob
                && receipt.subject.subject_ref == reference.as_str()
                || receipt
                    .scope
                    .target_refs
                    .iter()
                    .flatten()
                    .any(|target| target == reference.as_str()))
        {
            receipt
                .validate_minimal()
                .map_err(PersistenceError::database)?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn store(
    pool: &PgPool,
    digest: &[u8; 32],
    grant: &coland_storage::BlobPresignGrant,
    purge_after: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let mut conn = pg_conn(pool).await?;
    sql_query("WITH expired AS (DELETE FROM blob_presign_grants WHERE purge_after < now())
        INSERT INTO blob_presign_grants(token_digest, authorization_record, purge_after) VALUES ($1, $2, $3)")
        .bind::<diesel::sql_types::Binary, _>(digest.as_slice())
        .bind::<Jsonb, _>(serde_json::to_value(grant).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Timestamptz, _>(purge_after)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(())
}

pub(super) async fn lookup(
    pool: &PgPool,
    digest: &[u8; 32],
) -> PersistenceResult<Option<coland_storage::BlobPresignGrant>> {
    let mut conn = pg_conn(pool).await?;
    sql_query("SELECT authorization_record AS value FROM blob_presign_grants WHERE token_digest=$1")
        .bind::<diesel::sql_types::Binary, _>(digest.as_slice())
        .get_result::<JsonValue>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| serde_json::from_value(row.value).map_err(PersistenceError::database))
        .transpose()
}
