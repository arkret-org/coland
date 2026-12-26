//! A read cursor is a monotone projection (read-receipts §6.5–6.6).
//! Coalesce only updates that have not acquired a durable queue position.
//! The immutable first acceptance outcome remains the sole payload source.
use arkret_models_kernel::device_messages::{DeviceMessageEnvelope, DeviceMessageSender};
use arkret_wire::{AccountId, DeviceId, ReadCursorMarker};

use super::*;
use crate::device_revocations::{
    current_device_binding_in_transaction, lock_artifact_devices_in_transaction,
};

#[derive(QueryableByName)]
struct Target {
    #[diesel(sql_type = Text)]
    device_id: String,
}

async fn admitted(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    selector: &DeviceRevocationGateSelector,
) -> Result<bool, PgTransactionError> {
    let device = DeviceId::new(selector.device_id.clone()).map_err(PersistenceError::database)?;
    let status = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        conn,
        account,
        &device,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    Ok(status.is_some_and(|s| {
        s.admission() == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    }))
}

/// Called only for a new winner, under its existing scope lock. A database
/// failure aborts acceptance; an absent or ineligible sibling is not a target.
pub(crate) async fn stage_read_cursor_updates(
    conn: &mut AsyncPgConnection,
    advance: &coland_storage::ReadCursorAdvance,
    previous: Option<&str>,
) -> Result<(), PgTransactionError> {
    let arkret_wire::EndpointId::Device { device_id } = &advance.cursor.endpoint else {
        return Ok(());
    };
    let account = &advance.owner;
    let principal = account.principal_id.as_str();
    let targets = sql_query(
        "SELECT device_id FROM devices \
         WHERE actor_id=$1 AND station_id=$2 AND device_id<>$3 \
           AND revoked_at IS NULL AND verification_state='verified' \
         ORDER BY device_id",
    )
    .bind::<Text, _>(principal)
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Text, _>(device_id.as_str())
    .load::<Target>(&mut *conn)
    .await?;
    let mut bindings = Vec::with_capacity(targets.len());
    for target in targets {
        if let Some(binding) = current_device_binding_in_transaction(
            conn,
            &account.principal_id,
            &account.station_id,
            &target.device_id,
        )
        .await?
        {
            bindings.push(binding);
        }
    }
    let mut locks: Vec<_> = bindings.iter().collect();
    let origin = advance
        .producer_guard
        .as_ref()
        .and_then(|g| g.human_device_selector());
    locks.extend(origin);
    if !crate::device_revocations::try_lock_artifact_devices_in_transaction(conn, &locks).await? {
        return Err(PersistenceError::Conflict(format!(
            "{}: read cursor device admission is busy",
            coland_storage::ConflictCode::TemporarilyUnavailable
        ))
        .into());
    }
    if let Some(sender) = origin {
        crate::ensure_gate_allowed_in_transaction(conn, sender).await?;
    }
    if let Some(event_id) = previous {
        sql_query("DELETE FROM read_cursor_device_updates WHERE winning_event_id=$1")
            .bind::<Text, _>(event_id)
            .execute(&mut *conn)
            .await?;
    }
    for binding in bindings {
        if crate::gate_status_in_transaction(conn, &binding).await?
            != DeviceRevocationGateStatus::Active
            || !admitted(conn, account, &binding).await?
        {
            continue;
        }
        sql_query(
            "INSERT INTO read_cursor_device_updates \
             (winning_event_id, recipient, device_id, recipient_device_authorization, queue_capacity) \
             SELECT $1, actor_id, device_id, $4, $5 FROM devices \
             WHERE actor_id=$2 AND device_id=$3 AND station_id=$6 \
               AND revoked_at IS NULL AND verification_state='verified'",
        )
        .bind::<Text, _>(advance.event.event_id.as_str())
        .bind::<Text, _>(principal)
        .bind::<Text, _>(&binding.device_id)
        .bind::<Jsonb, _>(serde_json::to_value(&binding).map_err(PersistenceError::database)?)
        .bind::<BigInt, _>(i64::try_from(advance.per_device_queue_capacity).unwrap_or(i64::MAX))
        .bind::<Text, _>(account.station_id.as_str())
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Pending {
    #[diesel(sql_type = Text)]
    winning_event_id: String,
    #[diesel(sql_type = Jsonb)]
    outcome: Value,
    #[diesel(sql_type = BigInt)]
    queue_capacity: i64,
}

impl Pending {
    fn message(
        self,
        account: &AccountId,
        binding: &DeviceRevocationGateSelector,
    ) -> PersistenceResult<DeviceMessageRecord> {
        let marker: ReadCursorMarker =
            serde_json::from_value(self.outcome.clone()).map_err(PersistenceError::database)?;
        if !matches!(&marker.endpoint, arkret_wire::EndpointId::Device {device_id} if device_id.as_str() != binding.device_id)
        {
            return Err(PersistenceError::SchemaViolation(
                "unbound read cursor update".into(),
            ));
        }
        let mut content: BTreeMap<String, Value> =
            serde_json::from_value(self.outcome).map_err(PersistenceError::database)?;
        content.insert(
            "schema".into(),
            Value::String(arkret_wire::SchemaId::READ_CURSOR_UPDATE_V1.into()),
        );
        content.insert(
            "actor_id".into(),
            serde_json::to_value(arkret_wire::ActorId::account(account.clone()))
                .map_err(PersistenceError::database)?,
        );
        let sent_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let envelope = DeviceMessageEnvelope {
            device_message_id: arkret_identifiers::DeviceMessageId::new(
                arkret_identifiers::new_prefixed_uuid7("ak:device_message:"),
            )
            .map_err(PersistenceError::database)?,
            kind: arkret_wire::wire_strings::ProtocolKind::new(
                arkret_wire::ActorPrivateUpdateKind::READ_CURSOR_UPDATE,
            )
            .map_err(PersistenceError::database)?,
            sender: DeviceMessageSender::Station {
                sender_station_id: account.station_id.clone(),
            },
            recipient_account_id: account.clone(),
            recipient_device_id: DeviceId::new(binding.device_id.clone())
                .map_err(PersistenceError::database)?,
            sent_at,
            expires_at: sent_at + jiff::SignedDuration::from_hours(1),
            content,
            unsigned: None,
        };
        Ok(DeviceMessageRecord {
            idempotency_key: format!("{}:{}", self.winning_event_id, binding.device_id),
            sender: account.station_id.to_string(),
            recipient: account.principal_id.to_string(),
            device_id: binding.device_id.clone(),
            recipient_device_authorization: binding.clone(),
            position: 0,
            envelope,
        })
    }
}

/// Both human queue readers use this transaction. A full queue preserves
/// pending work until a later poll. A failed read rolls the transfer back.
pub(super) async fn binding_for_read(
    conn: &mut AsyncPgConnection,
    recipient: &str,
    device_id: &str,
    limit: usize,
) -> Result<Option<Value>, PgTransactionError> {
    let Some(selector) =
        crate::device_revocations::local_device_binding_in_transaction(conn, recipient, device_id)
            .await?
    else {
        return Ok(None);
    };
    let binding = serde_json::to_value(&selector).map_err(PersistenceError::database)?;
    // The same lock order as enqueue: device, Account, then queue. Empty
    // polls remain read-only and do not acquire the device writer lock.
    let pending = sql_query(
        "SELECT device_id FROM read_cursor_device_updates \
         WHERE recipient=$1 AND device_id=$2 AND recipient_device_authorization=$3 LIMIT 1",
    )
    .bind::<Text, _>(recipient)
    .bind::<Text, _>(device_id)
    .bind::<Jsonb, _>(&binding)
    .get_result::<Target>(&mut *conn)
    .await
    .optional()?
    .is_some();
    if pending {
        lock_artifact_devices_in_transaction(conn, &[&selector]).await?;
    }
    if !queue_authority::visible_recipient(conn, &selector).await? {
        return Ok(None);
    }
    if !pending {
        return Ok(Some(binding));
    }
    let account = AccountId::new(selector.principal_id.clone(), selector.station_id.clone());
    if !admitted(conn, &account, &selector).await? {
        return Ok(None);
    }
    let pending = sql_query(
        "SELECT p.winning_event_id, e.outcome, p.queue_capacity \
         FROM read_cursor_device_updates p \
         JOIN actor_private_events e ON e.event_id=p.winning_event_id AND e.actor_id=$6 AND e.kind='ak.read_cursor.advance' \
         JOIN devices d ON d.actor_id=p.recipient AND d.device_id=p.device_id \
         WHERE p.recipient=$1 AND p.device_id=$2 AND p.recipient_device_authorization=$3 \
           AND d.station_id=$5 AND d.revoked_at IS NULL AND d.verification_state='verified' \
         ORDER BY p.pending_order LIMIT $4 FOR UPDATE OF p FOR SHARE OF d",
    )
    .bind::<Text, _>(recipient)
    .bind::<Text, _>(device_id)
    .bind::<Jsonb, _>(&binding)
    .bind::<BigInt, _>(limit.min(1001) as i64)
    .bind::<Text, _>(account.station_id.as_str())
 .bind::<Text,_>(arkret_wire::ActorId::account(account.clone()).to_string())
    .load::<Pending>(&mut *conn)
    .await?;
    if pending.is_empty() {
        return Ok(Some(binding));
    }
    queue_authority::lock_delivery_order_in_transaction(conn).await?;
    let count = queue_authority::queued_messages(conn, recipient, device_id, &binding).await?;
    for (i, row) in pending.into_iter().enumerate() {
        if row.queue_capacity > 0 && count + (i as i64) >= row.queue_capacity {
            break;
        }
        let event_id = row.winning_event_id.clone();
        let message = row.message(&account, &selector)?;
        queue_authority::validate_recipient(&message)?;
        insert_message(conn, &message).await?;
        sql_query(
            "DELETE FROM read_cursor_device_updates WHERE winning_event_id=$1 AND device_id=$2",
        )
        .bind::<Text, _>(&event_id)
        .bind::<Text, _>(device_id)
        .execute(&mut *conn)
        .await?;
    }
    Ok(Some(binding))
}
