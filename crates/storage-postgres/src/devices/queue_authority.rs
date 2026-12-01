//! Queue reads, acknowledgements and writes retain the recipient's original
//! authorization. No artifact can be relabelled by a later same-device login.
use arkret_models_collaboration::device_messages::{DeviceMessageEnvelope, RecipientDelivery};
use arkret_wire::{MlsWelcomeDelivery, MlsWelcomeRecipientEndpoint};

use super::*;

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
    #[diesel(sql_type = BigInt)]
    original_position: i64,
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
    #[diesel(sql_type = diesel::sql_types::Array<BigInt>)]
    delivered_positions: Vec<i64>,
    #[diesel(sql_type = Timestamptz)]
    expires_at: chrono::DateTime<Utc>,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    consumed_at: Option<chrono::DateTime<Utc>>,
}

/// The sequence alone does not order commit visibility: a later sequence
/// value can commit first and make an earlier value invisible past a cursor.
/// Serialize both queue writers until their surrounding transactions commit.
pub(super) async fn lock_delivery_order_in_transaction(
    conn: &mut AsyncPgConnection,
) -> Result<(), PgTransactionError> {
    sql_query("LOCK TABLE device_messages, mls_welcome_deliveries IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Retain the exact historical identity after verified, permanent loss of
/// delivery rights. No current Device binding may replace the old one.
pub(crate) async fn record_invalidated_replica(
    conn: &mut AsyncPgConnection,
    verified: &coland_storage::VerifiedMlsWelcome,
    event_pk: i64,
    at: chrono::DateTime<Utc>,
) -> Result<(), PgTransactionError> {
    let delivery = &verified.delivery;
    delivery
        .validate_shape()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let proof = &verified
        .claim_source
        .as_ref()
        .ok_or_else(|| {
            PersistenceError::SchemaViolation("missing historical Welcome claim".into())
        })?
        .claim_attestation;
    let (kind, device, method) = match &delivery.recipient_endpoint {
        MlsWelcomeRecipientEndpoint::Device { device_id } => {
            ("device", Some(device_id.as_str()), None)
        }
        MlsWelcomeRecipientEndpoint::AgentRuntime {
            verification_method,
        } => ("agent_runtime", None, Some(verification_method.as_str())),
    };
    lock_delivery_order_in_transaction(conn).await?;
    // The claim binding is checked under the H ledger lock before reaching
    // this first insert. A colliding Welcome ID or claim aborts its savepoint.
    sql_query("INSERT INTO mls_welcome_deliveries (welcome_id, realm_id, commit_event_pk, recipient,
          recipient_endpoint_kind, recipient_device_id, recipient_verification_method, recipient_authorization_event_ref,
          keypackage_claim_ref, target_membership_commit_id, delivery_json, state, queued_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'invalidated',$12)")
        .bind::<Text,_>(delivery.welcome_id.as_str()).bind::<Text,_>(delivery.realm_id.as_str())
        .bind::<BigInt,_>(event_pk).bind::<Text,_>(queue_subject(&delivery.recipient_actor_id)?)
        .bind::<Text,_>(kind).bind::<Nullable<Text>,_>(device).bind::<Nullable<Text>,_>(method)
        .bind::<Text,_>(proof.authorization_event_ref.as_str()).bind::<Text,_>(proof.claim_id.as_str())
        .bind::<Nullable<Text>,_>(proof.target_membership_commit_id.as_ref().map(|id| id.as_str()))
        .bind::<Jsonb,_>(serde_json::json!(delivery)).bind::<Timestamptz,_>(at)
        .execute(conn).await?;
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
    verified: &coland_storage::VerifiedMlsWelcome,
    commit_event_pk: i64,
    queued_at: chrono::DateTime<Utc>,
    recipient_queue_capacity: Option<usize>,
) -> Result<(), PgTransactionError> {
    let welcome = &verified.delivery;
    welcome.validate_shape().map_err(|error| {
        PersistenceError::SchemaViolation(format!("invalid MLS Welcome: {error}"))
    })?;
    // A replicated accepted Commit is retained even when its recipient has
    // become terminal. Its private delivery copy must not be recreated.
    if matches!(
        welcome.recipient_endpoint,
        MlsWelcomeRecipientEndpoint::Device { .. }
    ) && let Some(account) = welcome.recipient_actor_id.as_account_id()
        && !crate::pcr_private_authority::is_active_human_account(conn, account).await?
    {
        return Ok(());
    }
    if welcome.recipient_actor_id.as_account_id().is_some() {
        crate::authority_commit::replica::own_terminal::lock_recipient(
            conn,
            &welcome.realm_id,
            &welcome.recipient_actor_id,
        )
        .await?;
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
            MlsWelcomeRecipientEndpoint::Device { device_id }
                if welcome.recipient_actor_id.as_realm_actor_id().is_some() =>
            {
                let authority = crate::realm_actor_device_authority::current_in_connection(
                    conn,
                    &welcome.recipient_actor_id,
                    device_id,
                    Utc::now(),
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
            MlsWelcomeRecipientEndpoint::Device { device_id } => {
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
            MlsWelcomeRecipientEndpoint::AgentRuntime {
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
                        .signing_principal_id()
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
    if let Some(source) = &verified.claim_source
        && source.claim_attestation.authorization_event_ref.as_str() != authorization_event_ref
    {
        return Err(PersistenceError::Conflict(
            "Welcome claim belongs to a different endpoint authorization".into(),
        )
        .into());
    }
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
    let target_membership_commit_id = verified
        .claim_source
        .as_ref()
        .and_then(|source| {
            source
                .claim_attestation
                .target_membership_commit_id
                .as_ref()
        })
        .map(|id| id.as_str());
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
            target_membership_commit_id,
        )
        .await;
    };
    if recipient_queue_capacity == 0 {
        return Err(PersistenceError::SchemaViolation(
            "MLS Welcome transaction omitted recipient queue capacity".into(),
        )
        .into());
    }
    let outstanding = match endpoint_kind {
        "device" => {
            sql_query(
                "SELECT ((SELECT COUNT(*) FROM device_messages \
               WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$4) + \
               (SELECT COUNT(*) FROM mls_welcome_deliveries \
               WHERE recipient=$1 AND recipient_endpoint_kind='device' \
                 AND recipient_device_id=$2 AND recipient_authorization_event_ref=$3 \
                 AND recipient_device_authorization=$4 AND state IN ('queued','deferred'))) AS count",
            )
            .bind::<Text, _>(queue_subject(&welcome.recipient_actor_id)?)
            .bind::<Text, _>(device_id.as_deref().unwrap_or_default())
            .bind::<Text, _>(&authorization_event_ref)
            .bind::<Jsonb, _>(device_gate.as_ref().expect("device branch has gate"))
            .get_result::<OutstandingCountRow>(&mut *conn)
            .await?
        }
        "agent_runtime" => {
            sql_query(
                "SELECT COUNT(*) AS count FROM mls_welcome_deliveries \
             WHERE recipient=$1 AND recipient_endpoint_kind='agent_runtime' \
               AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 \
               AND state IN ('queued','deferred')",
            )
            .bind::<Text, _>(queue_subject(&welcome.recipient_actor_id)?)
            .bind::<Text, _>(verification_method.as_deref().unwrap_or_default())
            .bind::<Text, _>(&authorization_event_ref)
            .get_result::<OutstandingCountRow>(&mut *conn)
            .await?
        }
        _ => unreachable!("validated Welcome endpoint kind"),
    };
    if outstanding.count >= i64::try_from(recipient_queue_capacity).unwrap_or(i64::MAX) {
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
        target_membership_commit_id,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn insert_mls_welcome(
    conn: &mut AsyncPgConnection,
    welcome: &MlsWelcomeDelivery,
    commit_event_pk: i64,
    queued_at: chrono::DateTime<Utc>,
    endpoint_kind: &str,
    device_id: Option<String>,
    verification_method: Option<String>,
    authorization_event_ref: String,
    device_gate: Option<Value>,
    delivery_json: Value,
    target_membership_commit_id: Option<&str>,
) -> Result<(), PgTransactionError> {
    sql_query(
        "INSERT INTO mls_welcome_deliveries \
         (welcome_id, realm_id, commit_event_pk, recipient, recipient_endpoint_kind, \
          recipient_device_id, recipient_verification_method, recipient_authorization_event_ref, \
          recipient_device_authorization, keypackage_claim_ref, delivery_json, state, queued_at, target_membership_commit_id, position) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,CASE WHEN own_terminal_covers_commit($3,$11::jsonb->'recipient_actor_id') OR EXISTS (
            SELECT 1 FROM realm_commits original JOIN member_state_current_states m
              ON m.realm_id=original.realm_id AND m.member_id=$13 AND m.current_stream_position>original.stream_position
              AND m.membership IN ('leave','ban','join')
            JOIN realm_commits later ON later.commit_id=m.current_commit_id AND later.stream_ref=original.stream_ref
            WHERE original.event_pk=$3
         ) THEN 'invalidated' ELSE 'queued' END,$12,$14, GREATEST(nextval('public.recipient_delivery_position_seq'), COALESCE((SELECT MAX(position)+1 FROM mls_welcome_deliveries WHERE recipient=$4),1)))",
    )
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .bind::<Text, _>(welcome.realm_id.as_str())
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
    .bind::<Text, _>(welcome.recipient_actor_id.to_string())
    .bind::<Nullable<Text>, _>(target_membership_commit_id)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub(super) fn validate_recipient(message: &DeviceMessageRecord) -> PersistenceResult<()> {
    message
        .validate_binding()
        .map_err(|error| PersistenceError::SchemaViolation(error.into()))
}

/// Caller holds the shared queue writer lock. Count both delivery branches
/// for the exact current human endpoint before inserting a DeviceMessage.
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
    let row = sql_query(
        "SELECT ((SELECT COUNT(*) FROM device_messages \
             WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3) + \
             (SELECT COUNT(*) FROM mls_welcome_deliveries \
             WHERE recipient=$1 AND recipient_endpoint_kind='device' \
               AND recipient_device_id=$2 AND recipient_device_authorization=$3 \
               AND state IN ('queued','deferred'))) AS count",
    )
    .bind::<Text, _>(&message.recipient)
    .bind::<Text, _>(&message.device_id)
    .bind::<Jsonb, _>(binding)
    .get_result::<OutstandingCountRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(row.count < i64::try_from(capacity).unwrap_or(i64::MAX))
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
    let account =
        arkret_wire::AccountId::new(binding.principal_id.clone(), binding.station_id.clone());
    if !crate::pcr_private_authority::is_active_human_account(conn, &account).await? {
        return Ok(None);
    }
    if crate::gate_status_in_transaction(conn, &binding).await?
        != DeviceRevocationGateStatus::Active
    {
        return Ok(None);
    }
    serde_json::to_value(binding)
        .map(Some)
        .map_err(PersistenceError::database)
}

/// Installing a later membership generation makes earlier, same-stream Welcome
/// originals terminal. Keep signed delivery and claim rows for exact replay.
pub(crate) async fn invalidate_previous_membership_welcomes(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::CommitStreamRef,
    actor: &arkret_wire::ActorId,
    membership: &str,
    position: i64,
) -> PersistenceResult<()> {
    if !matches!(membership, "join" | "leave" | "ban") || actor.as_account_id().is_none() {
        return Ok(());
    }
    crate::authority_commit::replica::own_terminal::lock_recipient(conn, stream.realm_id(), actor)
        .await?;
    sql_query(
        "UPDATE mls_welcome_deliveries w SET state='invalidated' FROM realm_commits c
        WHERE w.realm_id=$1 AND w.delivery_json->'recipient_actor_id'=$2 AND w.state IN ('queued','deferred')
          AND c.event_pk=w.commit_event_pk AND c.stream_ref=$3 AND c.stream_position<$4",
    )
    .bind::<Text, _>(stream.realm_id().as_str())
    .bind::<Jsonb, _>(serde_json::json!(actor))
    .bind::<Jsonb, _>(serde_json::json!(stream))
    .bind::<BigInt, _>(position)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if let Some(controller) = actor.as_account_id() {
        // The local registration binds the Agent to its controller's exact account.
        // Directs and private sidecars use their own membership contract.
        sql_query("UPDATE mls_welcome_deliveries w SET state='invalidated'
            FROM realm_commits c, agent_principals a, accounts owner, realm_bootstrap_current_states g
            WHERE w.realm_id=$1 AND c.event_pk=w.commit_event_pk AND c.stream_ref=$2 AND c.stream_position<$3
              AND w.state IN ('queued','deferred') AND w.recipient_endpoint_kind='agent_runtime'
              AND g.realm_id=w.realm_id AND g.state_family='realm_genesis' AND g.value->>'purpose'='collaboration'
              AND a.id=w.recipient AND owner.pk=a.controller_account_pk AND owner.principal_id=a.controller_principal_id
              AND owner.principal_id=$4 AND owner.station_id=$5")
            .bind::<Text,_>(stream.realm_id().as_str()).bind::<Jsonb,_>(serde_json::json!(stream))
            .bind::<BigInt,_>(position).bind::<Text,_>(controller.principal_id.as_str()).bind::<Text,_>(controller.station_id.as_str())
            .execute(conn).await.map_err(PersistenceError::database)?;
    }
    Ok(())
}

pub(super) async fn issue_ack_token(
    pool: &PgPool,
    recipient: &str,
    device_id: &str,
    queue_position: i64,
) -> PersistenceResult<Option<String>> {
    issue_recipient_ack_token(
        pool,
        &RecipientQueueSelector::HumanDevice {
            recipient: recipient.to_owned(),
            device_id: device_id.to_owned(),
        },
        &[queue_position],
        None,
    )
    .await
}

pub(super) async fn ack_with_token(
    pool: &PgPool,
    recipient: &str,
    device_id: &str,
    acknowledgement_token: &str,
) -> PersistenceResult<Option<usize>> {
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        let Some(binding) = current_binding(conn, recipient, device_id).await? else { return Ok(None); };
        let token = sql_query("SELECT recipient,device_id,recipient_device_authorization,delivered_positions,expires_at,consumed_at FROM device_message_ack_tokens WHERE acknowledgement_token=$1 AND effective_scope IS NULL FOR UPDATE")
            .bind::<Text,_>(acknowledgement_token).get_result::<DeviceMessageAckTokenRow>(conn).await.optional()?;
        let Some(token) = token else { return Ok(None); };
        if token.recipient != recipient || token.device_id != device_id || token.recipient_device_authorization != binding || token.expires_at <= Utc::now() { return Ok(None); }
        if token.consumed_at.is_some() { return Ok(Some(0)); }
        let count = sql_query("DELETE FROM device_messages WHERE recipient=$1 AND device_id=$2 AND position=ANY($3) AND recipient_device_authorization=$4")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<diesel::sql_types::Array<BigInt>,_>(&token.delivered_positions).bind::<Jsonb,_>(&binding).execute(conn).await?;
        let welcome_count = sql_query("UPDATE mls_welcome_deliveries SET state='delivered', delivered_at=NOW() \
            WHERE recipient=$1 AND recipient_endpoint_kind='device' AND recipient_device_id=$2 \
              AND position=ANY($3) AND recipient_device_authorization=$4 AND state IN ('queued','deferred')")
            .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<diesel::sql_types::Array<BigInt>,_>(&token.delivered_positions)
            .bind::<Jsonb,_>(&binding)
            .execute(conn).await?;
        sql_query("UPDATE device_message_ack_tokens SET consumed_at=NOW() WHERE acknowledgement_token=$1 AND consumed_at IS NULL").bind::<Text,_>(acknowledgement_token).execute(conn).await?;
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
        let Some(binding) = current_binding(conn, recipient, device_id).await? else { return Ok(vec![]); };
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
                    MlsWelcomeRecipientEndpoint::Device {
                        device_id: welcome_device,
                    },
                ) => {
                    welcome
                        .recipient_actor_id
                        .signing_principal_id()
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
                    MlsWelcomeRecipientEndpoint::AgentRuntime {
                        verification_method: welcome_method,
                    },
                ) => {
                    welcome
                        .recipient_actor_id
                        .signing_principal_id()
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
        original_position: row.original_position,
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
                let Some(binding) = current_binding(conn, recipient, device_id).await? else {
                    return Ok(Vec::new());
                };
                super::welcome_visibility::refresh(conn, selector, Some(&binding)).await?;
                sql_query(
                    "SELECT position, position AS original_position, 'device_message'::text AS delivery_kind, content AS delivery_json \
                       FROM device_messages WHERE recipient=$1 AND device_id=$2 \
                        AND recipient_device_authorization=$3 AND position>$4 \
                     UNION ALL \
                     SELECT COALESCE(redelivery_position,position) AS position, position AS original_position, 'mls_welcome'::text AS delivery_kind, delivery_json \
                       FROM mls_welcome_deliveries WHERE recipient=$1 \
                        AND recipient_endpoint_kind='device' AND recipient_device_id=$2 \
                        AND recipient_device_authorization=$3 AND state='queued' AND COALESCE(redelivery_position,position)>$4 \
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
                super::welcome_visibility::refresh(conn, selector, None).await?;
                sql_query(
                    "SELECT COALESCE(redelivery_position,position) AS position, position AS original_position, 'mls_welcome'::text AS delivery_kind, delivery_json \
                       FROM mls_welcome_deliveries WHERE recipient=$1 \
                        AND recipient_endpoint_kind='agent_runtime' \
                        AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 \
                        AND state='queued' AND COALESCE(redelivery_position,position)>$4 ORDER BY position ASC LIMIT $5",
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

/// Freeze only actual page identities and the outstanding subset of the
/// predecessor cursor's frozen set. Queue positions identify the original
/// rows across independent readers, late ACKs and Welcome rescheduling.
pub(super) async fn issue_recipient_ack_token(
    pool: &PgPool,
    selector: &RecipientQueueSelector,
    page_positions: &[i64],
    previous_token: Option<&str>,
) -> PersistenceResult<Option<String>> {
    use diesel::sql_types::{Array, Nullable};
    if page_positions.is_empty()
        || page_positions.iter().any(|p| *p <= 0)
        || page_positions.iter().collect::<BTreeSet<_>>().len() != page_positions.len()
    {
        return Ok(None);
    }
    let mut conn = pg_conn(pool).await.map_err(PersistenceError::database)?;
    conn.transaction::<_, PgTransactionError,_>(async move |conn| {
        let token = fresh_device_message_ack_token();
        let expires = Utc::now()+chrono::Duration::hours(24);
        let frontier = *page_positions.iter().max().expect("nonempty page");
        let inserted = match selector {
            RecipientQueueSelector::HumanDevice {recipient, device_id} => {
                let Some(binding) = current_binding(conn,recipient,device_id).await? else {return Ok(None)};
                sql_query("WITH prior AS (
                    SELECT delivered_positions FROM device_message_ack_tokens WHERE acknowledgement_token=$5
                      AND recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3 AND effective_scope IS NULL
                ), candidates AS (
                    SELECT unnest($4::bigint[] || COALESCE((SELECT delivered_positions FROM prior), ARRAY[]::bigint[])) AS position
                ), outstanding AS (
                    SELECT position FROM device_messages WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3
                      AND position IN (SELECT position FROM candidates)
                    UNION ALL SELECT position FROM mls_welcome_deliveries WHERE recipient=$1 AND recipient_endpoint_kind='device'
                      AND recipient_device_id=$2 AND recipient_device_authorization=$3 AND (state='queued' OR (state='deferred' AND NOT position=ANY($4))) AND position IN (SELECT position FROM candidates)
                )
                INSERT INTO device_message_ack_tokens (acknowledgement_token,recipient,device_id,recipient_device_authorization,delivered_positions,queue_position,expires_at)
                SELECT $6,$1,$2,$3,array_agg(position ORDER BY position),$7,$8 FROM outstanding
                HAVING ($5::text IS NULL OR EXISTS(SELECT 1 FROM prior)) AND $4::bigint[] <@ array_agg(position)")
                .bind::<Text,_>(recipient).bind::<Text,_>(device_id).bind::<Jsonb,_>(binding)
                .bind::<Array<BigInt>,_>(page_positions).bind::<Nullable<Text>,_>(previous_token).bind::<Text,_>(&token)
                .bind::<BigInt,_>(frontier).bind::<Timestamptz,_>(expires).execute(conn).await?
            }
            RecipientQueueSelector::AgentRuntime {agent_id,verification_method,authorization_event_ref} => {
                if current_agent_authorization(conn,agent_id,verification_method).await?.as_deref() != Some(authorization_event_ref.as_str()) {
                    return Ok(None);
                }
                sql_query("WITH prior AS (
                    SELECT delivered_positions FROM agent_recipient_delivery_ack_tokens WHERE acknowledgement_token=$5 AND agent_id=$1
                      AND verification_method=$2 AND authorization_event_ref=$3
                ), outstanding AS (
                    SELECT position FROM mls_welcome_deliveries WHERE recipient=$1 AND recipient_endpoint_kind='agent_runtime'
                      AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 AND (state='queued' OR (state='deferred' AND NOT position=ANY($4)))
                      AND position=ANY($4::bigint[] || COALESCE((SELECT delivered_positions FROM prior), ARRAY[]::bigint[]))
                )
                INSERT INTO agent_recipient_delivery_ack_tokens(acknowledgement_token,agent_id,verification_method,authorization_event_ref,delivered_positions,queue_position,expires_at)
                SELECT $6,$1,$2,$3,array_agg(position ORDER BY position),$7,$8 FROM outstanding
                HAVING ($5::text IS NULL OR EXISTS(SELECT 1 FROM prior)) AND $4::bigint[] <@ array_agg(position)")
                .bind::<Text,_>(agent_id).bind::<Text,_>(verification_method).bind::<Text,_>(authorization_event_ref)
                .bind::<Array<BigInt>,_>(page_positions).bind::<Nullable<Text>,_>(previous_token).bind::<Text,_>(&token)
                .bind::<BigInt,_>(frontier).bind::<Timestamptz,_>(expires).execute(conn).await?
            }
        };
        Ok((inserted==1).then_some(token))
    }).await.map_err(PgTransactionError::into_persistence)
}

pub(super) async fn ack_recipient_with_token(
    pool: &PgPool,
    selector: &RecipientQueueSelector,
    acknowledgement_token: &str,
) -> PersistenceResult<Option<usize>> {
    match selector {
        RecipientQueueSelector::HumanDevice {
            recipient,
            device_id,
        } => ack_with_token(pool, recipient, device_id, acknowledgement_token).await,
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
                            delivered_positions, expires_at, consumed_at \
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
                    || token.expires_at <= Utc::now()
                {
                    return Ok(None);
                }
                if token.consumed_at.is_some() {
                    return Ok(Some(0));
                }
                let count = sql_query(
                    "UPDATE mls_welcome_deliveries SET state='delivered', delivered_at=NOW() \
                     WHERE recipient=$1 AND recipient_endpoint_kind='agent_runtime' \
                       AND recipient_verification_method=$2 AND recipient_authorization_event_ref=$3 \
                       AND position=ANY($4) AND state IN ('queued','deferred')",
                )
                .bind::<Text, _>(agent_id)
                .bind::<Text, _>(verification_method)
                .bind::<Text, _>(authorization_event_ref)
                .bind::<diesel::sql_types::Array<BigInt>, _>(&token.delivered_positions)
                .execute(conn)
                .await?;
                sql_query(
                    "UPDATE agent_recipient_delivery_ack_tokens SET consumed_at=NOW() \
                     WHERE acknowledgement_token=$1 AND consumed_at IS NULL",
                )
                .bind::<Text, _>(acknowledgement_token)
                .execute(conn)
                .await?;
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
        Ok(actor.signing_principal_id().to_string())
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
        "device_generation": authority.current_device_generation_ref,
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
mod tests {
    use serde_json::json;

    use super::*;

    fn welcome_row(endpoint: Value) -> QueueDeliveryRow {
        QueueDeliveryRow {
            position: 7,
            original_position: 7,
            delivery_kind: "mls_welcome".to_owned(),
            delivery_json: json!({
                "welcome_id": "ak:mls_welcome_delivery:0199aaaa-aaaa-7aaa-8aaa-aaaaaaaaaaaa",
                "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
                "effective_scope": {"kind":"realm", "realm_id":"ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"},
                "commit_event_ref": "ak:event:AQJmSg1s9QyzppFeJL40dN92YVHZeLdBBt3UWHa9XNOD",
                "recipient_actor_id": {"kind":"service", "service_id":"ak:did_core:webvh:z6mkfixturestationb"},
                "recipient_endpoint": endpoint,
                "keypackage_claim_ref": "ak:keypackage_claim:0199cccc-cccc-7ccc-8ccc-cccccccccccc",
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
