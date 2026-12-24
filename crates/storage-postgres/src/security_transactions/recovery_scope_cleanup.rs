//! Reserve the stable origin intent before routing or signing an outer source.
pub(super) mod governor;
mod history;
mod proof;
pub(crate) use proof::verify_original_retirement;
mod receipt;
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupAuthorization, ContentRecoveryScopeCleanupRequestBody,
};
use arkret_wire::ServiceOperationId;
use coland_storage::{
    AccountContentDeliveryGuard as _, PersistenceError, PersistenceResult,
    RecoveryScopeCleanupAdmission as Admission, RecoveryScopeCleanupReader as Reader,
    RecoveryScopeCleanupReservation,
};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Binary, Jsonb, Nullable, Text, Timestamptz};
pub(super) use governor::require_sendable;
use horme::{OptionalExtension as _, RunQueryDsl as _};
pub(super) use receipt::verify_retained;
use serde_json::json;

use super::{agent_recovery_episode, content_recovery_preparation as episodes, recovery_inventory};

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: recovery cleanup {detail}"))
}

pub(super) async fn reserve(
    pool: &crate::PgPool,
    reader: Reader<'_>,
    request: &ContentRecoveryScopeCleanupRequestBody,
    issuer: Option<&coland_storage::RecoveryScopeCleanupIssuer<'_>>,
    delivery: Option<&coland_storage::RecoveryScopeCleanupDelivery<'_>>,
) -> PersistenceResult<Admission> {
    request
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let authorization = &request.authorization_event_ref;
    let (read, scope) = match reader {
        Reader::Human(reader) => (episodes::qualify(pool, reader, authorization).await?, None),
        Reader::Agent(input) => {
            let Some((episode, scope)) = agent_recovery_episode::qualify(
                pool,
                input,
                authorization,
                ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
            )
            .await?
            else {
                return Ok(Admission::NotFound);
            };
            (episode, Some(scope))
        }
    };
    let mut episode = match read {
        episodes::EpisodeRead::NotApplicable => return Ok(Admission::NotFound),
        episodes::EpisodeRead::CurrentStatusRequired => {
            return Ok(Admission::CurrentStatusRequired);
        }
        episodes::EpisodeRead::Qualified(episode) => episode,
    };
    let value = &episode.value;
    let Some(reference) = &value.inventory_blob_ref else {
        return Err(PersistenceError::Conflict(
            "failed_precondition: recovery inventory not prepared".into(),
        ));
    };
    let conn = episode.held.connection();
    let (inventory, _) = recovery_inventory::prepared_document(conn, value, reference)
        .await?
        .ok_or_else(|| unavailable("prepared inventory original is unavailable"))?;
    let digest = arkret_crypto::content_history::recovery_inventory_digest(&inventory)
        .map_err(unavailable)?;
    let entry = inventory.entries.iter().find(|entry| {
        entry.effective_scope == request.effective_scope
            && entry.genesis_event_ref == request.genesis_event_ref
    });
    let Some(entry) = entry
        .filter(|_| digest == request.inventory_digest)
        .cloned()
    else {
        episode.held.finish().await?;
        return Ok(Admission::NotFound);
    };
    let replacement = &value.replacement;
    let intent_digest = ContentRecoveryScopeCleanupAuthorization::intent_digest_for(
        replacement,
        &digest,
        &entry,
        &request.nonce_base64url,
    )
    .map_err(unavailable)?;
    let retained = sql_query(
        "SELECT to_jsonb(predecessor_authorization_event_refs) AS payload
        FROM content_recovery_cleanup_intents WHERE custodian='origin' AND actor_id=$1
        AND authorization_event_ref=$2 AND nonce_base64url=$3 FOR UPDATE",
    )
    .bind::<Jsonb, _>(json!(replacement.actor_id))
    .bind::<Text, _>(authorization.as_str())
    .bind::<Text, _>(&request.nonce_base64url)
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let was_reserved = retained.is_some();
    let predecessors = if let Some(row) = retained {
        serde_json::from_value(row.payload).map_err(unavailable)?
    } else {
        recovery_inventory::predecessors(conn, value, &entry).await?
    };
    let superseded_endpoints =
        recovery_inventory::frozen_endpoints(conn, replacement, &entry).await?;
    let refs = predecessors
        .iter()
        .map(|id| id.as_str())
        .collect::<Vec<_>>();
    let intent = sql_query("SELECT to_jsonb(reserve_content_recovery_cleanup_intent('origin',$1,$2,$3,$4,$5,$6,$7)) AS payload")
        .bind::<Jsonb, _>(json!(replacement))
        .bind::<Text, _>(digest.as_str())
        .bind::<Jsonb, _>(json!(entry))
        .bind::<Text, _>(&request.nonce_base64url)
        .bind::<Text, _>(intent_digest.as_str())
        .bind::<Array<Text>, _>(refs)
        .bind::<Jsonb, _>(json!(superseded_endpoints))
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .map_err(|err| match &err {
            horme::Error::Query(diesel::result::Error::DatabaseError(_, info))
                if info.message().starts_with("duplicate_conflict:") =>
            {
                PersistenceError::Conflict(info.message().to_owned())
            }
            _ => PersistenceError::database(err),
        })?;
    let intent_id = intent
        .payload
        .as_i64()
        .ok_or_else(|| unavailable("invalid intent id"))?;
    let progress=sql_query("SELECT jsonb_build_array(staged_generation,staged_pages,staged_until>clock_timestamp(),
        EXISTS(SELECT 1 FROM content_recovery_cleanup_challenges c WHERE c.intent_id=i.id AND c.observed_state IS NOT NULL),
        staged_until-interval '900 seconds')
        AS payload FROM content_recovery_cleanup_intents i WHERE id=$1")
        .bind::<BigInt,_>(intent_id).get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?.payload;
    let last_stage: Option<arkret_canonical::Timestamp> =
        serde_json::from_value(progress[4].clone()).map_err(unavailable)?;
    let reservation = RecoveryScopeCleanupReservation {
        previously_accepted: progress[3] == true,
        staged_prefix: progress[0].as_u64().map(|generation| {
            (
                generation,
                if progress[2] == true {
                    progress[1].as_u64().unwrap_or(0) as usize
                } else {
                    // Probe the durable receipt before resending an expired prefix.
                    0
                },
            )
        }),
        replacement: replacement.clone(),
        inventory_entry: entry,
        predecessor_authorization_event_refs: predecessors,
        superseded_endpoints,
        request_digest: intent_digest,
    };
    let existing = if let Some(delivery) = delivery {
        // Accept the exact source that was sent, even if a later observation
        // of the same intent has already begun on another connection.
        let hash = arkret_canonical::canonical_sha256(&delivery.source.attestation)
            .map_err(unavailable)?;
        sql_query(
            "SELECT c.challenge_base64url,c.source_bytes,c.observed_state,r.accepted_at
            FROM content_recovery_cleanup_challenges c LEFT JOIN content_recovery_cleanup_receipts r
            ON r.intent_id=c.intent_id AND r.challenge=c.challenge_base64url
            WHERE c.intent_id=$1 AND c.authorization_digest=$2 FOR UPDATE OF c",
        )
        .bind::<BigInt, _>(intent_id)
        .bind::<Text, _>(hash)
        .get_result::<SourceBytes>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
    } else {
        sql_query(
            "SELECT c.challenge_base64url,c.source_bytes,c.observed_state,r.accepted_at
            FROM content_recovery_cleanup_challenges c LEFT JOIN content_recovery_cleanup_receipts r
            ON r.intent_id=c.intent_id AND r.challenge=c.challenge_base64url
            WHERE c.intent_id=$1 ORDER BY
            (convert_from(c.source_bytes,'UTF8')::jsonb#>>'{attestation,attested_at}') DESC,
            c.challenge_base64url DESC LIMIT 1 FOR UPDATE OF c",
        )
        .bind::<BigInt, _>(intent_id)
        .get_result::<SourceBytes>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
    };
    let retained_source = existing
        .as_ref()
        .map(|original| {
            let source: coland_storage::RecoveryScopeCleanupSource =
                serde_json::from_slice(&original.source_bytes).map_err(unavailable)?;
            if source.superseded_endpoints != reservation.superseded_endpoints
                || source.predecessor_authorization_event_refs
                    != reservation.predecessor_authorization_event_refs
            {
                return Err(unavailable(
                    "held source differs from the frozen associations",
                ));
            }
            Ok(source)
        })
        .transpose()?;
    let result = if let Some(delivery) = delivery {
        let original = existing
            .as_ref()
            .ok_or_else(|| unavailable("sent source is not retained"))?;
        let source = retained_source
            .as_ref()
            .ok_or_else(|| unavailable("sent source missing"))?;
        if source != delivery.source {
            return Err(unavailable("delivery source differs from frozen request"));
        }
        if let Some((generation, count)) = delivery.staged_prefix {
            sql_query("UPDATE content_recovery_cleanup_intents SET staged_generation=$2,staged_pages=$3,
                staged_until=clock_timestamp()+interval '900 seconds' WHERE id=$1 AND custodian='origin'
                AND (staged_generation IS NULL OR staged_generation<=$2)")
                .bind::<BigInt,_>(intent_id).bind::<BigInt,_>(i64::try_from(generation).map_err(unavailable)?)
                .bind::<BigInt,_>(i64::try_from(count).map_err(unavailable)?)
                .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            Admission::Reserved(Box::new(reservation))
        } else {
            receipt::accept(
                conn,
                intent_id,
                &original.challenge_base64url,
                request,
                &inventory,
                source,
                delivery,
            )
            .await?
        }
    } else if existing.as_ref().is_some_and(|original| {
        original.observed_state.as_deref() == Some("failed_precondition")
            && original.accepted_at.is_some_and(|at| {
                arkret_canonical::Timestamp::now() < at + jiff::SignedDuration::from_hours(24)
            })
    }) {
        // An exact Self deterministic refusal remains stable during the
        // registered minimum idempotency window. The intent survives expiry.
        Admission::FailedPrecondition
    } else if let Some(issue) = issuer.filter(|_| was_reserved) {
        let candidate = issue(&reservation)?;
        let reusable =
            existing
                .as_ref()
                .zip(retained_source.as_ref())
                .filter(|(original, source)| {
                    original.observed_state.is_none()
                        && last_stage.is_none_or(|at| source.attestation.attested_at >= at)
                        && source.attestation.destination_service_id
                            == candidate.attestation.destination_service_id
                        && source.attestation.expires_at > arkret_canonical::Timestamp::now()
                });
        if let Some((_, source)) = reusable {
            Admission::Issued(Box::new(source.clone()))
        } else {
            let source = candidate;
            let attestation = &source.attestation;
            let station = reservation
                .replacement
                .actor_id
                .as_account_id()
                .ok_or_else(|| unavailable("missing Station"))?;
            arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
                &source,
                &station.station_id,
                &attestation.destination_service_id,
                arkret_canonical::Timestamp::now(),
            )
            .map_err(unavailable)?;
            if attestation.replacement != reservation.replacement
                || attestation.inventory_digest != digest
                || attestation.inventory_entry != reservation.inventory_entry
                || source.predecessor_authorization_event_refs
                    != reservation.predecessor_authorization_event_refs
                || source.superseded_endpoints != reservation.superseded_endpoints
                || attestation.nonce_base64url != request.nonce_base64url
            {
                return Err(unavailable(
                    "source differs from reserved intent or observation",
                ));
            }
            let bytes = arkret_canonical::canonical_json_bytes(&source).map_err(unavailable)?;
            let hash = arkret_canonical::canonical_sha256(attestation).map_err(unavailable)?;
            sql_query("SELECT bind_content_recovery_cleanup_challenge($1,$2,$3,$4)")
                .bind::<BigInt, _>(intent_id)
                .bind::<Text, _>(&attestation.delivery_challenge_base64url)
                .bind::<Text, _>(hash)
                .bind::<Binary, _>(bytes)
                .execute(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
            Admission::Issued(Box::new(source))
        }
    } else {
        Admission::Reserved(Box::new(reservation))
    };
    let now = arkret_canonical::Timestamp::now();
    if episode.expires_at <= now || scope.is_some_and(|s| !s.permits(now)) {
        episode.held.finish().await?;
        return Ok(Admission::NotFound);
    }
    episode.held.commit().await?;
    Ok(result)
}

#[derive(diesel::QueryableByName)]
struct SourceBytes {
    #[diesel(sql_type=Text)]
    challenge_base64url: String,
    #[diesel(sql_type=Binary)]
    source_bytes: Vec<u8>,
    #[diesel(sql_type=Nullable<Text>)]
    observed_state: Option<String>,
    #[diesel(sql_type=Nullable<Timestamptz>)]
    accepted_at: Option<arkret_canonical::Timestamp>,
}
