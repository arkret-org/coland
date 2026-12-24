//! Queue reads, acknowledgements and writes retain the recipient's original
//! authorization. No artifact can be relabelled by a later same-device login.
use arkret_models_kernel::device_messages::{DeviceMessageEnvelope, RecipientDelivery};
use arkret_wire::{EndpointId, MlsWelcomeDelivery};

use super::*;
#[cfg(test)]
mod pg_tests;
mod visibility;

#[derive(QueryableByName)]
struct ExistingWelcomeRow {
    #[diesel(sql_type = Jsonb)]
    delivery_json: Value,
}

#[derive(QueryableByName)]
struct AgentWelcomeAuthorizationRow {
    #[diesel(sql_type = Text)]
    authorized_event_ref: String,
}

#[derive(QueryableByName)]
struct QueueDeliveryRow {
    #[diesel(sql_type = BigInt)]
    position: i64,
    #[diesel(sql_type = Text)]
    delivery_kind: String,
    #[diesel(sql_type = Jsonb)]
    delivery_json: Value,
}

#[derive(QueryableByName)]
struct OutstandingCountRow {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(QueryableByName)]
struct AgentAckTokenRow {
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Text)]
    verification_method: String,
    #[diesel(sql_type = Text)]
    authorization_event_ref: String,
    #[diesel(sql_type = sql_types::Array<BigInt>)]
    delivered_positions: Vec<i64>,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
}

/// The sequence alone does not order commit visibility: a later sequence
/// value can commit first and make an earlier value invisible past a cursor.
/// Serialize both queue writers until their surrounding transactions commit.
pub(crate) async fn lock_delivery_order_in_transaction(
    conn: &mut AsyncPgConnection,
) -> Result<(), PgTransactionError> {
    sql_query("LOCK TABLE device_messages, mls_welcome_deliveries IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The existing claim ledger is the reservation ledger. Conversion to a
/// queued Welcome excludes its own reservation and never counts one claim twice.
async fn welcome_capacity_used(
    conn: &mut AsyncPgConnection,
    actor: &arkret_wire::ActorId,
    endpoint: &EndpointId,
    authorization: &str,
    excluding_claim: Option<&str>,
    target_realm: Option<&str>,
) -> PersistenceResult<(i64, i64)> {
    #[derive(QueryableByName)]
    struct Usage {
        #[diesel(sql_type=BigInt)]
        total: i64,
        #[diesel(sql_type=BigInt)]
        scoped: i64,
    }
    let count = sql_query("WITH outstanding AS (
        SELECT w.realm_id AS realm_id FROM mls_welcome_deliveries w
         WHERE w.delivery_json->'recipient_actor_id'=$1 AND w.delivery_json->'recipient_endpoint'=$2
           AND w.recipient_authorization_event_ref=$3 AND w.state IN ('queued','deferred')
        UNION ALL SELECT c->'claim_attestation'->'intended_scope'->>'realm_id' FROM peer_keypackage_claims l
           CROSS JOIN LATERAL jsonb_array_elements(l.outcome->'claims') c
           WHERE l.state IN ('claimed','last_resort_claimed')
             AND c->'claim_attestation'->'actor_id'=$1 AND c->'claim_attestation'->'endpoint'=$2
             AND c->'claim_attestation'->>'authorization_event_id'=$3
             AND ($4 IS NULL OR c->>'claim_id'<>$4)
             AND ((c->'claim_attestation'->>'expires_at')::timestamptz>$5
               OR EXISTS(SELECT 1 FROM mls_recipient_claim_winners r WHERE r.claim_id=c->>'claim_id'))
             AND NOT EXISTS(SELECT 1 FROM mls_welcome_deliveries w WHERE w.keypackage_claim_ref=c->>'claim_id')
        ) SELECT count(*) AS total, count(*) FILTER (WHERE realm_id IS NOT DISTINCT FROM $6) AS scoped FROM outstanding")
        .bind::<Jsonb,_>(serde_json::to_value(actor).map_err(PersistenceError::database)?)
        .bind::<Jsonb,_>(serde_json::to_value(endpoint).map_err(PersistenceError::database)?)
        .bind::<Text,_>(authorization).bind::<Nullable<Text>,_>(excluding_claim)
        .bind::<Timestamptz,_>(arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()))
        .bind::<Nullable<Text>,_>(target_realm)
        .get_result::<Usage>(conn).await.map_err(PersistenceError::database)?;
    Ok((count.total, count.scoped))
}

pub(crate) async fn reserve_welcome_for_claim_in_connection(
    conn: &mut AsyncPgConnection,
    ledger: &coland_storage::PeerKeyPackageClaimLedgerRecord,
    capacity: usize,
) -> Result<(), PgTransactionError> {
    if capacity == 0 {
        return Err(PersistenceError::SchemaViolation(
            "claim omitted Welcome queue capacity".into(),
        )
        .into());
    }
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(ledger.outcome.clone().ok_or_else(|| {
            PersistenceError::SchemaViolation("claim omitted its exact outcome".into())
        })?)
        .map_err(PersistenceError::database)?;
    let [claim] = outcome.claims.as_slice() else {
        return Err(PersistenceError::SchemaViolation(
            "one selected claim required for Welcome reservation".into(),
        )
        .into());
    };
    lock_delivery_order_in_transaction(conn).await?;
    let proof = &claim.claim_attestation;
    let (used, scoped) = welcome_capacity_used(
        conn,
        &proof.actor_id,
        &proof.endpoint,
        proof.authorization_event_ref.as_str(),
        None,
        proof.intended_scope.realm_id().map(|id| id.as_str()),
    )
    .await?;
    let limit = i64::try_from(capacity).unwrap_or(i64::MAX);
    if used >= limit || scoped >= limit - 1 {
        return Err(PersistenceError::Conflict(format!(
            "{}: Welcome queue and concurrent claims are at capacity",
            coland_storage::ConflictCode::RecipientQueueAtCapacity
        ))
        .into());
    }
    // The caller inserts this claim before releasing the shared queue lock.
    Ok(())
}

/// Enqueue the original signed Welcome on the caller's accepted MLS Commit
/// transaction. The outbox row is also the recipient queue row: it gets the
/// same durable position sequence used by ordinary device messages.
/// Queue one Welcome for its exact recipient endpoint.
///
/// `recipient_queue_capacity` is the endpoint bound of a first admission; a
/// Welcome replicated with its accepted Commit passes `None`: it counts
/// toward the bound but is never refused by it (client-sync.md §10.1).
pub(crate) async fn enqueue_mls_welcome_in_connection(
    conn: &mut AsyncPgConnection,
    welcome: &MlsWelcomeDelivery,
    commit_event_pk: i64,
    queued_at: arkret_canonical::Timestamp,
    recipient_queue_capacity: Option<usize>,
) -> Result<(), PgTransactionError> {
    welcome.validate_shape().map_err(|error| {
        PersistenceError::SchemaViolation(format!("invalid MLS Welcome: {error}"))
    })?;
    // A replicated accepted Commit is retained even when its recipient has
    // become terminal. Its private delivery copy must not be recreated.
    if let Some(account) = welcome.recipient_actor_id.as_account_id()
        && matches!(
            welcome.recipient_endpoint,
            arkret_wire::EndpointId::Device { .. }
        )
        && !crate::pcr_private_authority::is_active_human_account(conn, account).await?
    {
        return Ok(());
    }
    if welcome.recipient_actor_id.as_account_id().is_some()
        && let Some(realm) = welcome.effective_scope.realm_id()
    {
        let actor = serde_json::json!(welcome.recipient_actor_id);
        crate::authority_commit::replica::own_terminal::lock_recipient(
            conn,
            realm,
            &welcome.recipient_actor_id,
        )
        .await?;
        let closed = sql_query("SELECT to_jsonb(own_terminal_covers_commit($1,$2)) AS payload")
            .bind::<BigInt, _>(commit_event_pk)
            .bind::<Jsonb, _>(actor)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await?;
        if closed.payload == true {
            return Ok(());
        }
    }
    let delivery_json = serde_json::to_value(welcome).map_err(PersistenceError::database)?;
    let existing = sql_query(
        "SELECT delivery_json FROM mls_welcome_deliveries WHERE welcome_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .get_result::<ExistingWelcomeRow>(&mut *conn)
    .await
    .optional()?;
    if let Some(existing) = existing {
        if existing.delivery_json == delivery_json {
            return Ok(());
        }
        return Err(PersistenceError::Conflict(
            "welcome_id already binds different signed bytes".into(),
        )
        .into());
    }

    let (endpoint_kind, device_id, verification_method, authorization_event_ref, device_gate) =
        match &welcome.recipient_endpoint {
            EndpointId::Device { device_id }
                if welcome.recipient_actor_id.as_realm_actor_id().is_some() =>
            {
                let authority = crate::realm_actor_device_authority::current_in_connection(
                    conn,
                    &welcome.recipient_actor_id,
                    device_id,
                    arkret_canonical::Timestamp::now(),
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "Realm Welcome recipient has no current Device authorization".into(),
                    )
                })?;
                if !authority.scopes.contains_scope(&welcome.effective_scope) {
                    return Err(PersistenceError::Conflict(
                        "Realm Welcome scope is not authorized".into(),
                    )
                    .into());
                }
                (
                    "device",
                    Some(device_id.to_string()),
                    None,
                    authority.authorization_ref.event_id.to_string(),
                    Some(realm_device_binding(&authority)?),
                )
            }
            EndpointId::Device { device_id } => {
                let account = welcome.recipient_actor_id.as_account_id().ok_or_else(|| {
                    PersistenceError::SchemaViolation(
                        "a device Welcome recipient is an Account actor".into(),
                    )
                })?;
                let Some(binding) = crate::device_revocations::local_device_binding_in_transaction(
                    conn,
                    account.principal_id.as_str(),
                    device_id.as_str(),
                )
                .await?
                .filter(|binding| binding.station_id == account.station_id) else {
                    return Err(PersistenceError::Conflict(
                        "Welcome recipient device has no accepted authorization".into(),
                    )
                    .into());
                };
                crate::device_revocations::lock_artifact_devices_in_transaction(conn, &[&binding])
                    .await?;
                crate::ensure_gate_allowed_in_transaction(conn, &binding).await?;
                let authorization_event_ref = binding.authorization_ref.event_id.to_string();
                let gate = serde_json::to_value(binding).map_err(PersistenceError::database)?;
                (
                    "device",
                    Some(device_id.as_str().to_owned()),
                    None,
                    authorization_event_ref,
                    Some(gate),
                )
            }
            EndpointId::AgentRuntime {
                verification_method,
            } => {
                let row = sql_query(
                    "SELECT authorized_event_ref FROM agent_principals \
                     WHERE id=$1 AND state='active' AND authorized_verification_method=$2 \
                       AND authorized_event_ref IS NOT NULL AND authorized_key_event IS NOT NULL \
                     FOR SHARE",
                )
                .bind::<Text, _>(
                    welcome
                        .recipient_actor_id
                        .require_signing_principal_id()?
                        .to_string(),
                )
                .bind::<Text, _>(verification_method.as_str())
                .get_result::<AgentWelcomeAuthorizationRow>(&mut *conn)
                .await
                .optional()?;
                let Some(row) = row else {
                    return Err(PersistenceError::Conflict(
                        "Welcome Agent endpoint has no accepted key authorization".into(),
                    )
                    .into());
                };
                (
                    "agent_runtime",
                    None,
                    Some(verification_method.as_str().to_owned()),
                    row.authorized_event_ref,
                    None,
                )
            }
        };
    lock_delivery_order_in_transaction(conn).await?;
    // The first lookup is an exact-retry fast path. Another Commit may have
    // inserted the same Welcome while this transaction waited for the queue
    // lock; recheck under that lock before attempting the unique insert.
    let concurrent = sql_query(
        "SELECT delivery_json FROM mls_welcome_deliveries WHERE welcome_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .get_result::<ExistingWelcomeRow>(&mut *conn)
    .await
    .optional()?;
    if let Some(concurrent) = concurrent {
        if concurrent.delivery_json == delivery_json {
            return Ok(());
        }
        return Err(PersistenceError::Conflict(
            "welcome_id already binds different signed bytes".into(),
        )
        .into());
    }
    // encryption-and-audit.md §2.6: a claim serves exactly one accepted
    // Commit; another Welcome naming it is a reuse, never a second delivery.
    if sql_query(
        "SELECT EXISTS(SELECT 1 FROM mls_welcome_deliveries WHERE keypackage_claim_ref=$1) \
         AS present",
    )
    .bind::<Text, _>(welcome.keypackage_claim_ref.as_str())
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await?
    .present
    {
        return Err(PersistenceError::Conflict(format!(
            "{}: the KeyPackage claim already serves another accepted Welcome",
            coland_storage::ConflictCode::DuplicateConflict
        ))
        .into());
    }
    let Some(recipient_queue_capacity) = recipient_queue_capacity else {
        return insert_mls_welcome(
            conn,
            welcome,
            commit_event_pk,
            queued_at,
            endpoint_kind,
            device_id,
            verification_method,
            authorization_event_ref,
            device_gate,
            delivery_json,
        )
        .await;
    };
    if recipient_queue_capacity == 0 {
        return Err(PersistenceError::SchemaViolation(
            "MLS Welcome transaction omitted recipient queue capacity".into(),
        )
        .into());
    }
    let (outstanding, scoped) = welcome_capacity_used(
        conn,
        &welcome.recipient_actor_id,
        &welcome.recipient_endpoint,
        &authorization_event_ref,
        Some(welcome.keypackage_claim_ref.as_str()),
        welcome.effective_scope.realm_id().map(|id| id.as_str()),
    )
    .await?;
    let limit = i64::try_from(recipient_queue_capacity).unwrap_or(i64::MAX);
    if outstanding >= limit || scoped >= limit - 1 {
        return Err(PersistenceError::Conflict(format!(
            "{}: recipient queue is at capacity",
            coland_storage::ConflictCode::RecipientQueueAtCapacity
        ))
        .into());
    }
    insert_mls_welcome(
        conn,
        welcome,
        commit_event_pk,
        queued_at,
        endpoint_kind,
        device_id,
        verification_method,
        authorization_event_ref,
        device_gate,
        delivery_json,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn insert_mls_welcome(
    conn: &mut AsyncPgConnection,
    welcome: &MlsWelcomeDelivery,
    commit_event_pk: i64,
    queued_at: arkret_canonical::Timestamp,
    endpoint_kind: &str,
    device_id: Option<String>,
    verification_method: Option<String>,
    authorization_event_ref: String,
    device_gate: Option<Value>,
    delivery_json: Value,
) -> Result<(), PgTransactionError> {
    sql_query(
        "INSERT INTO mls_welcome_deliveries \
         (welcome_id, realm_id, commit_event_pk, recipient, recipient_endpoint_kind, \
          recipient_device_id, recipient_verification_method, recipient_authorization_event_ref, \
          recipient_device_authorization, keypackage_claim_ref, delivery_json, state, queued_at, position) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'queued',$12, GREATEST(nextval('public.recipient_delivery_position_seq'), COALESCE((SELECT MAX(position)+1 FROM mls_welcome_deliveries WHERE recipient=$4),1)))",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .bind::<diesel::sql_types::Nullable<Text>, _>(welcome.effective_scope.realm_id().map(|id|id.as_str()))
    .bind::<BigInt, _>(commit_event_pk)
    .bind::<Text, _>(queue_subject(&welcome.recipient_actor_id)?)
    .bind::<Text, _>(endpoint_kind)
    .bind::<Nullable<Text>, _>(device_id)
    .bind::<Nullable<Text>, _>(verification_method)
    .bind::<Text, _>(authorization_event_ref)
    .bind::<Nullable<Jsonb>, _>(device_gate)
    .bind::<Text, _>(welcome.keypackage_claim_ref.as_str())
    .bind::<Jsonb, _>(delivery_json)
    .bind::<Timestamptz, _>(queued_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub(super) fn validate_recipient(message: &DeviceMessageRecord) -> PersistenceResult<()> {
    message
        .validate_binding()
        .map_err(|error| PersistenceError::SchemaViolation(error.into()))
}

/// The DeviceMessage budget is independent of reserved Welcome capacity.
/// Caller holds the shared queue writer lock.
pub(super) async fn human_queue_has_capacity_in_transaction(
    conn: &mut AsyncPgConnection,
    message: &DeviceMessageRecord,
    capacity: usize,
) -> PersistenceResult<bool> {
    if capacity == 0 {
        return Ok(true);
    }
    let binding = serde_json::to_value(&message.recipient_device_authorization)
        .map_err(PersistenceError::database)?;
    Ok(
        queued_messages(conn, &message.recipient, &message.device_id, &binding).await?
            < i64::try_from(capacity).unwrap_or(i64::MAX),
    )
}

pub(super) async fn queued_messages(
    conn: &mut AsyncPgConnection,
    recipient: &str,
    device_id: &str,
    binding: &Value,
) -> PersistenceResult<i64> {
    let row = sql_query(
        "SELECT COUNT(*) AS count FROM device_messages \
             WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3",
    )
    .bind::<Text, _>(recipient)
    .bind::<Text, _>(device_id)
    .bind::<Jsonb, _>(binding)
    .get_result::<OutstandingCountRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(row.count)
}

pub(super) async fn current_binding(
    conn: &mut diesel_async::AsyncPgConnection,
    recipient: &str,
    device_id: &str,
) -> PersistenceResult<Option<Value>> {
    let Some(binding) =
        crate::device_revocations::local_device_binding_in_transaction(conn, recipient, device_id)
            .await?
    else {
        return Ok(None);
    };
    if !visible_recipient(conn, &binding).await? {
        return Ok(None);
    }
    serde_json::to_value(binding)
        .map(Some)
        .map_err(PersistenceError::database)
}

pub(super) async fn visible_recipient(
    conn: &mut AsyncPgConnection,
    binding: &DeviceRevocationGateSelector,
) -> PersistenceResult<bool> {
    let account =
        arkret_wire::AccountId::new(binding.principal_id.clone(), binding.station_id.clone());
    Ok(
        crate::pcr_private_authority::is_active_human_account(conn, &account).await?
            && crate::gate_status_in_transaction(conn, binding).await?
                == DeviceRevocationGateStatus::Active,
    )
}

/// Both queue writers allocate immutable identities from the same sequence.
/// A recovered Welcome can move, but its original position never changes.
#[derive(QueryableByName)]
struct FrozenPage {
    #[diesel(sql_type = sql_types::Array<BigInt>)]
    delivered_positions: Vec<i64>,
}

pub(super) fn selected_positions(page: &[i64], indices: &[u8]) -> Option<Vec<i64>> {
    if indices.is_empty()
        || indices.len() > 100
        || indices.windows(2).any(|pair| pair[0] >= pair[1])
        || page.len() > 100
    {
        return None;
    }
    indices
        .iter()
        .map(|i| page.get(usize::from(*i)).copied())
        .collect()
}

pub(super) async fn require_terminal_positions(
    conn: &mut AsyncPgConnection,
    selected: &[i64],
    endpoint: Value,
    include_messages: bool,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Total {
        #[diesel(sql_type=BigInt)]
        n: i64,
    }
    // Positions are immutable within the endpoint. Another governor may have
    // allocated the same number for a different endpoint before handover.
    let total=sql_query("SELECT count(DISTINCT position) AS n FROM (
        SELECT w.position FROM mls_welcome_deliveries w WHERE position=ANY($1)
        AND state IN ('delivered','invalidated') AND to_jsonb(w) @> $2
        UNION ALL SELECT position FROM device_message_delivery_terminals
        WHERE $3 AND position=ANY($1) AND expires_at>NOW() AND recipient_device_authorization=$2->'recipient_device_authorization'
    ) terminal")
        .bind::<sql_types::Array<BigInt>,_>(selected).bind::<Jsonb,_>(endpoint).bind::<sql_types::Bool,_>(include_messages)
        .get_result::<Total>(conn).await.map_err(PersistenceError::database)?;
    if total.n != selected.len() as i64 {
        return Err(PersistenceError::Internal(
            "recipient delivery terminal proof unavailable".into(),
        ));
    }
    Ok(())
}

fn page_end(positions: &[i64]) -> Option<i64> {
    if positions.len() > 100
        || positions.first().is_none_or(|p| *p <= 0)
        || positions.windows(2).any(|p| p[0] >= p[1])
    {
        return None;
    }
    positions.last().copied()
}

pub(super) async fn issue_ack_token(
    pool: &PgPool,
    recipient: &str,
    device_id: &str,
    positions: &[i64],
) -> PersistenceResult<Option<String>> {
    let Some(queue_position) = page_end(positions) else {
        return Ok(None);
    };
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let Some(binding) = current_binding(conn, recipient, device_id).await? else { return Ok(None); };
        let page=sql_query("WITH live AS (
            SELECT position AS id, position AS visible FROM device_messages
            WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3
            UNION ALL
            SELECT position, CASE WHEN state='queued' THEN COALESCE(visible_position,position) END
            FROM mls_welcome_deliveries WHERE recipient=$1 AND recipient_endpoint_kind='device'
            AND recipient_device_id=$2 AND recipient_device_authorization=$3 AND state IN ('queued','deferred')
        ) SELECT array_agg(id ORDER BY visible) AS delivered_positions FROM live WHERE visible=ANY($4) HAVING count(*)=cardinality($4) AND count(DISTINCT visible)=cardinality($4)")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<Jsonb,_>(&binding)
            .bind::<sql_types::Array<BigInt>,_>(positions)
            .get_result::<FrozenPage>(conn).await.optional()?;
        let Some(page)=page else {return Ok(None);};
        let token = fresh_device_message_ack_token();
        sql_query("INSERT INTO device_message_ack_tokens(acknowledgement_token,recipient,device_id,recipient_device_authorization,queue_position,issued_at,expires_at,delivered_positions) VALUES($1,$2,$3,$4,$5,$6::timestamptz-interval '24 hours',$6,$7)")
            .bind::<Text,_>(&token).bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<Jsonb,_>(&binding)
            .bind::<BigInt,_>(queue_position).bind::<Timestamptz,_>(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_hours(24)).bind::<sql_types::Array<BigInt>,_>(page.delivered_positions).execute(conn).await?;
        Ok(Some(token))
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(super) async fn ack_with_token(
    pool: &PgPool,
    recipient: &str,
    device_id: &str,
    acknowledgement_token: &str,
    acknowledged_indices: &[u8],
) -> PersistenceResult<Option<usize>> {
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let Some(binding) = current_binding(conn, recipient, device_id).await? else { return Ok(None); };
        let token = sql_query("SELECT recipient,device_id,recipient_device_authorization,delivered_positions,expires_at FROM device_message_ack_tokens WHERE acknowledgement_token=$1 AND effective_scope IS NULL FOR UPDATE")
            .bind::<Text,_>(acknowledgement_token).get_result::<DeviceMessageAckTokenRow>(conn).await.optional()?;
        let Some(token) = token else { return Ok(None); };
        if token.recipient != recipient || token.device_id != device_id || token.recipient_device_authorization != binding || token.expires_at <= arkret_canonical::Timestamp::now() { return Ok(None); }
        let Some(selected)=selected_positions(&token.delivered_positions, acknowledged_indices) else {return Ok(None);};
        let count = sql_query("WITH removed AS (DELETE FROM device_messages WHERE recipient=$1 AND device_id=$2 AND position=ANY($3) AND recipient_device_authorization=$4 RETURNING position) INSERT INTO device_message_delivery_terminals(position,recipient_device_authorization,expires_at) SELECT position,$4,clock_timestamp()+interval '24 hours' FROM removed")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<sql_types::Array<BigInt>,_>(&selected).bind::<Jsonb,_>(&binding).execute(conn).await?;
        let welcome_count = sql_query("UPDATE mls_welcome_deliveries SET state='delivered', delivered_at=NOW() \
            WHERE recipient=$1 AND recipient_endpoint_kind='device' AND recipient_device_id=$2 \
              AND position=ANY($3) AND recipient_device_authorization=$4 AND state IN ('queued','deferred')")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<sql_types::Array<BigInt>,_>(&selected)
            .bind::<Jsonb,_>(&binding)
            .execute(conn).await?;
        require_terminal_positions(conn,&selected,serde_json::json!({"recipient":recipient,"recipient_device_id":device_id,"recipient_device_authorization":binding}),true).await?;
        Ok(Some(count + welcome_count))
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(super) async fn list_after(
    pool: &PgPool,
    recipient: &str,
    device_id: &str,
    position: i64,
    limit: usize,
) -> PersistenceResult<Vec<DeviceMessageRecord>> {
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let Some(binding) = read_cursor_updates::binding_for_read(conn, recipient, device_id, limit).await? else { return Ok(Vec::new()); };
        let rows = sql_query("SELECT idempotency_key,sender,recipient,device_id,recipient_device_authorization,position,content,created_at FROM device_messages WHERE recipient=$1 AND device_id=$2 AND position>$3 AND recipient_device_authorization=$4 ORDER BY position ASC LIMIT $5")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<BigInt,_>(position).bind::<Jsonb,_>(binding).bind::<BigInt,_>(limit.min(1001) as i64)
            .load::<DeviceMessageRow>(conn).await?;
        rows.into_iter().map(DeviceMessageRecord::try_from).collect::<PersistenceResult<Vec<_>>>().map_err(Into::into)
    }).await.map_err(PgTransactionError::into_persistence)
}

async fn current_agent_authorization(
    conn: &mut AsyncPgConnection,
    agent_id: &str,
    verification_method: &str,
) -> PersistenceResult<Option<String>> {
    sql_query(
        "SELECT authorized_event_ref FROM agent_principals \
         WHERE id=$1 AND state='active' AND authorized_verification_method=$2 \
           AND authorized_event_ref IS NOT NULL AND authorized_key_event IS NOT NULL \
         FOR SHARE",
    )
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(verification_method)
    .get_result::<AgentWelcomeAuthorizationRow>(&mut *conn)
    .await
    .optional()
    .map(|row| row.map(|row| row.authorized_event_ref))
    .map_err(PersistenceError::database)
}

fn decode_delivery(
    row: QueueDeliveryRow,
    selector: &RecipientQueueSelector,
) -> PersistenceResult<RecipientDeliveryRecord> {
    let delivery = match row.delivery_kind.as_str() {
        "device_message" => {
            let RecipientQueueSelector::HumanDevice {
                recipient,
                device_id,
            } = selector
            else {
                return Err(PersistenceError::SchemaViolation(
                    "Agent queue contained a human DeviceMessage".into(),
                ));
            };
            let message: DeviceMessageEnvelope =
                serde_json::from_value(row.delivery_json).map_err(PersistenceError::database)?;
            if message.recipient_account_id.principal_id.as_str() != recipient
                || message.recipient_device_id.as_str() != device_id
            {
                return Err(PersistenceError::SchemaViolation(
                    "DeviceMessage queue row differs from its signed recipient".into(),
                ));
            }
            RecipientDelivery::DeviceMessage {
                device_message: message,
            }
        }
        "mls_welcome" => {
            let welcome: MlsWelcomeDelivery =
                serde_json::from_value(row.delivery_json).map_err(PersistenceError::database)?;
            welcome.validate_shape().map_err(|error| {
                PersistenceError::SchemaViolation(format!("invalid queued Welcome: {error}"))
            })?;
            let bound = match (selector, &welcome.recipient_endpoint) {
                (
                    RecipientQueueSelector::HumanDevice {
                        recipient,
                        device_id,
                    },
                    EndpointId::Device {
                        device_id: welcome_device,
                    },
                ) => {
                    welcome
                        .recipient_actor_id
                        .require_signing_principal_id()?
                        .to_string()
                        == *recipient
                        && welcome_device.as_str() == device_id
                }
                (
                    RecipientQueueSelector::AgentRuntime {
                        agent_id,
                        verification_method,
                        ..
                    },
                    EndpointId::AgentRuntime {
                        verification_method: welcome_method,
                    },
                ) => {
                    welcome
                        .recipient_actor_id
                        .require_signing_principal_id()?
                        .to_string()
                        == *agent_id
                        && welcome_method.as_str() == verification_method
                }
                _ => false,
            };
            if !bound {
                return Err(PersistenceError::SchemaViolation(
                    "Welcome queue row differs from its recipient endpoint".into(),
                ));
            }
            RecipientDelivery::MlsWelcome {
                mls_welcome: welcome,
            }
        }
        _ => {
            return Err(PersistenceError::SchemaViolation(
                "unknown recipient delivery kind".into(),
            ));
        }
    };
    Ok(RecipientDeliveryRecord {
        position: row.position,
        delivery,
    })
}

pub(super) async fn list_recipient_deliveries(
    pool: &PgPool,
    selector: &RecipientQueueSelector,
    position: i64,
    limit: usize,
) -> PersistenceResult<Vec<RecipientDeliveryRecord>> {
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let rows = match selector {
            RecipientQueueSelector::HumanDevice { recipient, device_id } => {
                let Some(binding) = read_cursor_updates::binding_for_read(conn, recipient, device_id, limit).await? else { return Ok(Vec::new()); };
                Box::pin(visibility::refresh(conn,selector,Some(&binding))).await?;
                sql_query(
                    "SELECT position, 'device_message'::text AS delivery_kind, content AS delivery_json \
                       FROM device_messages WHERE recipient=$1 AND device_id=$2 \
                        AND recipient_device_authorization=$3 AND position>$4 \
                     UNION ALL \
                     SELECT COALESCE(visible_position,position) AS position, 'mls_welcome'::text AS delivery_kind, delivery_json \
                       FROM mls_welcome_deliveries WHERE recipient=$1 \
                        AND recipient_endpoint_kind='device' AND recipient_device_id=$2 \
                        AND recipient_device_authorization=$3 AND state='queued' AND COALESCE(visible_position,position)>$4 \
                     ORDER BY position ASC LIMIT $5",
                )
                .bind::<Text, _>(recipient)
                .bind::<Text, _>(device_id)
                .bind::<Jsonb, _>(binding)
                .bind::<BigInt, _>(position)
                .bind::<BigInt, _>(limit.min(1001) as i64)
                .load::<QueueDeliveryRow>(conn)
                .await?
            }
            RecipientQueueSelector::AgentRuntime {
                agent_id,
                verification_method,
                authorization_event_ref,
            } => {
                if current_agent_authorization(conn, agent_id, verification_method).await?
                    .as_deref()
                    != Some(authorization_event_ref.as_str())
                {
                    return Ok(Vec::new());
                }
                Box::pin(visibility::refresh(conn,selector,None)).await?;
                sql_query(
                    "SELECT COALESCE(visible_position,position) AS position, 'mls_welcome'::text AS delivery_kind, delivery_json \
                       FROM mls_welcome_deliveries WHERE recipient=$1 \
                        AND recipient_endpoint_kind='agent_runtime' \
                        AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 \
                        AND state='queued' AND COALESCE(visible_position,position)>$4 ORDER BY position ASC LIMIT $5",
                )
                .bind::<Text, _>(agent_id)
                .bind::<Text, _>(verification_method)
                .bind::<Text, _>(authorization_event_ref)
                .bind::<BigInt, _>(position)
                .bind::<BigInt, _>(limit.min(1001) as i64)
                .load::<QueueDeliveryRow>(conn)
                .await?
            }
        };
        rows.into_iter()
            .map(|row| decode_delivery(row, selector).map_err(Into::into))
            .collect()
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(super) async fn issue_recipient_ack_token(
    pool: &PgPool,
    selector: &RecipientQueueSelector,
    positions: &[i64],
) -> PersistenceResult<Option<String>> {
    let Some(queue_position) = page_end(positions) else {
        return Ok(None);
    };
    match selector {
        RecipientQueueSelector::HumanDevice {
            recipient,
            device_id,
        } => issue_ack_token(pool, recipient, device_id, positions).await,
        RecipientQueueSelector::AgentRuntime {
            agent_id,
            verification_method,
            authorization_event_ref,
        } => {
            let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                if current_agent_authorization(conn, agent_id, verification_method).await?
                    .as_deref()
                    != Some(authorization_event_ref.as_str())
                {
                    return Ok(None);
                }
                let page = sql_query("WITH live AS (
                    SELECT position AS id, CASE WHEN state='queued' THEN COALESCE(visible_position,position) END AS visible
                    FROM mls_welcome_deliveries WHERE recipient=$1 AND recipient_endpoint_kind='agent_runtime'
                    AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3
                    AND state IN ('queued','deferred')
                ) SELECT array_agg(id ORDER BY visible) AS delivered_positions FROM live WHERE visible=ANY($4) HAVING count(*)=cardinality($4) AND count(DISTINCT visible)=cardinality($4)")
                .bind::<Text,_>(agent_id).bind::<Text,_>(verification_method).bind::<Text,_>(authorization_event_ref)
                .bind::<sql_types::Array<BigInt>,_>(positions)
                .get_result::<FrozenPage>(conn).await.optional()?;
                let Some(page)=page else {return Ok(None);};
                let token = fresh_device_message_ack_token();
                sql_query(
                    "INSERT INTO agent_recipient_delivery_ack_tokens \
                     (acknowledgement_token, agent_id, verification_method, authorization_event_ref, \
                      queue_position, issued_at, expires_at, delivered_positions) \
                     VALUES ($1,$2,$3,$4,$5,$6::timestamptz-interval '24 hours',$6,$7)",
                )
                .bind::<Text, _>(&token)
                .bind::<Text, _>(agent_id)
                .bind::<Text, _>(verification_method)
                .bind::<Text, _>(authorization_event_ref)
                .bind::<BigInt, _>(queue_position)
                .bind::<Timestamptz, _>(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(24))
                .bind::<sql_types::Array<BigInt>,_>(page.delivered_positions)
                .execute(conn)
                .await?;
                Ok(Some(token))
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        }
    }
}

pub(super) async fn ack_recipient_with_token(
    pool: &PgPool,
    selector: &RecipientQueueSelector,
    acknowledgement_token: &str,
    acknowledged_indices: &[u8],
) -> PersistenceResult<Option<usize>> {
    match selector {
        RecipientQueueSelector::HumanDevice {
            recipient,
            device_id,
        } => {
            ack_with_token(
                pool,
                recipient,
                device_id,
                acknowledgement_token,
                acknowledged_indices,
            )
            .await
        }
        RecipientQueueSelector::AgentRuntime {
            agent_id,
            verification_method,
            authorization_event_ref,
        } => {
            let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                if current_agent_authorization(conn, agent_id, verification_method).await?
                    .as_deref()
                    != Some(authorization_event_ref.as_str())
                {
                    return Ok(None);
                }
                let token = sql_query(
                    "SELECT agent_id, verification_method, authorization_event_ref, \
                            delivered_positions, expires_at \
                     FROM agent_recipient_delivery_ack_tokens WHERE acknowledgement_token=$1 FOR UPDATE",
                )
                .bind::<Text, _>(acknowledgement_token)
                .get_result::<AgentAckTokenRow>(conn)
                .await
                .optional()?;
                let Some(token) = token else {
                    return Ok(None);
                };
                if token.agent_id != *agent_id
                    || token.verification_method != *verification_method
                    || token.authorization_event_ref != *authorization_event_ref
                    || token.expires_at <= arkret_canonical::Timestamp::now()
                {
                    return Ok(None);
                }
                let Some(selected)=selected_positions(&token.delivered_positions, acknowledged_indices) else {return Ok(None);};
                let count = sql_query(
                    "UPDATE mls_welcome_deliveries SET state='delivered', delivered_at=NOW() \
                     WHERE recipient=$1 AND recipient_endpoint_kind='agent_runtime' \
                       AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 \
                       AND position=ANY($4) AND state IN ('queued','deferred')",
                )
                .bind::<Text, _>(agent_id)
                .bind::<Text, _>(verification_method)
                .bind::<Text, _>(authorization_event_ref)
                .bind::<sql_types::Array<BigInt>, _>(&selected)
                .execute(conn)
                .await?;
                require_terminal_positions(conn,&selected,serde_json::json!({"recipient":agent_id,"recipient_verification_method":verification_method,"recipient_authorization_event_ref":authorization_event_ref}),false).await?;
                Ok(Some(count))
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        }
    }
}

/// Realm queue identity never depends on its current governing Station.
pub(super) fn queue_subject(actor: &arkret_wire::ActorId) -> PersistenceResult<String> {
    if actor.as_realm_actor_id().is_some() {
        String::from_utf8(
            arkret_canonical::canonical_json_bytes(actor).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)
    } else {
        Ok(actor.require_signing_principal_id()?.to_string())
    }
}

/// Original recipient authorization; rotating governance does not relabel it.
pub(super) fn realm_device_binding(
    authority: &coland_storage::AppletManagedDeviceAuthority,
) -> PersistenceResult<Value> {
    Ok(serde_json::json!({
        "actor_id": authority.actor_id,
        "device_id": authority.device_id,
        "authorization_ref": authority.authorization_ref,
        "device_generation": authority.current_device_generation,
    }))
}

/// The caller already owns the established device artifact locks. Acquire all
/// complete Account barriers before taking a shared queue table lock.
pub(super) async fn require_active_accounts_in_transaction(
    conn: &mut AsyncPgConnection,
    selectors: &[&DeviceRevocationGateSelector],
) -> PersistenceResult<()> {
    let accounts = selectors
        .iter()
        .map(|selector| {
            let account = arkret_wire::AccountId::new(
                selector.principal_id.clone(),
                selector.station_id.clone(),
            );
            (account.to_string(), account)
        })
        .collect::<BTreeMap<_, _>>();
    for account in accounts.values() {
        crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
    }
    Ok(())
}

/// Client batches distinguish the authenticated sender's terminal refusal
/// from an unavailable recipient. The returned set suppresses only new queue
/// rows; existing exact idempotency outcomes keep their original meaning.
pub(super) async fn inactive_batch_recipient_accounts(
    conn: &mut AsyncPgConnection,
    sender: Option<&arkret_wire::AccountId>,
    selectors: &[&DeviceRevocationGateSelector],
) -> PersistenceResult<BTreeSet<String>> {
    let mut accounts = selectors
        .iter()
        .map(|selector| {
            let account = arkret_wire::AccountId::new(
                selector.principal_id.clone(),
                selector.station_id.clone(),
            );
            (account.to_string(), account)
        })
        .collect::<BTreeMap<_, _>>();
    if let Some(sender) = sender {
        accounts.insert(sender.to_string(), sender.clone());
    }
    let mut inactive = BTreeSet::new();
    for account in accounts.values() {
        if sender == Some(account) {
            crate::pcr_private_authority::require_active_account_owner(conn, account).await?;
        } else if !crate::pcr_private_authority::is_active_human_account(conn, account).await? {
            inactive.insert(account.to_string());
        }
    }
    Ok(inactive)
}

#[cfg(test)]
#[path = "queue_authority/reservation_tests.rs"]
mod reservation_tests;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn welcome_row(endpoint: Value) -> QueueDeliveryRow {
        QueueDeliveryRow {
            position: 7,
            delivery_kind: "mls_welcome".to_owned(),
            delivery_json: json!({
                "welcome_id": "ak:mls_welcome_delivery:0199aaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa",
                "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
                "effective_scope": {"kind":"realm", "realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
                "commit_event_id": "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD",
                "recipient_actor_id": {"kind":"service", "service_id":"ak:did_core:webvh:z6mkfixturestationb"},
                "recipient_endpoint": endpoint,
                "keypackage_claim_id": "ak:keypackage_claim:0199cccc-cccc-7ccc-8ccc-cccccccccccc",
                "ciphertext_base64url": "AQIDBA",
                "producer_proof": {
                    "context": "ak.mls_welcome_delivery_signature.v1",
                    "signature_algorithm": "Ed25519",
                    "verification_method": "did:webvh:z6mkfixturealice:alice.example#device-fixture",
                    "signed_digest": "sha256:f51a607977aa5ba077764b06209d77c0231822b23a59be07cdb44f11f6582a29",
                    "created_at": "2026-09-20T00:00:00.000Z",
                    "signature": "R_RF4nAmz0yEIvqPt7BLemCd4npd36B5p5wyhSB8gXy2AL2AHTZHypwUsIsbqL5mZ3uesmfoOdcO8vbShWzNDw"
                }
            }),
        }
    }

    #[test]
    fn human_queue_rejects_welcome_for_another_device() {
        let row = welcome_row(
            json!({"kind":"device", "device_id":"ak:device:0199bbbb-bbbb-7bbb-8bbb-bbbbbbbbbbbb"}),
        );
        let selector = RecipientQueueSelector::HumanDevice {
            recipient: "ak:did_core:webvh:z6mkfixturestationb".to_owned(),
            device_id: "ak:device:0199dddd-dddd-7ddd-8ddd-dddddddddddd".to_owned(),
        };
        assert!(decode_delivery(row, &selector).is_err());
    }

    #[test]
    fn agent_queue_rejects_welcome_for_another_method() {
        let row = welcome_row(
            json!({"kind":"agent_runtime", "verification_method":"did:webvh:z6mkfixturealice:alice.example#device-fixture"}),
        );
        let selector = RecipientQueueSelector::AgentRuntime {
            agent_id: "ak:did_core:webvh:z6mkfixturestationb".to_owned(),
            verification_method: "did:webvh:z6mkfixturealice:alice.example#different".to_owned(),
            authorization_event_ref: "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD"
                .to_owned(),
        };
        assert!(decode_delivery(row, &selector).is_err());
    }
}
