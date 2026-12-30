use arkret_push::{
    PushRegistrationHandoffRequestBody, PushRegistrationId, PushRegistrationInstallationReceipt,
    PushRegistrationRecord,
};
use arkret_wire::{AccountId, DeviceId, DidCoreId, Hash};

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Binary, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, PushHardLogoutJournalRecord,
    PushRegistrationHandoffExpiryCursor, PushRegistrationHandoffExpiryPage,
    PushRegistrationHandoffIntentRecord, PushRegistrationHandoffIntentStatus,
    PushRegistrationHandoffIntentWrite, PushRegistrationHandoffReceiptWrite,
    PushRegistrationHandoffRetryCursor, PushRegistrationHandoffRouteLocator,
    PushRegistrationHandoffStore, QueryableByName, RunQueryDsl, Text, Timestamptz, Value,
    apply_push_registration_desired_intent, apply_verified_push_registration_receipt, async_trait,
    pg_conn, sql_query,
};
use crate::push::{
    PushDeviceRouteWriteMode, push_device_lock_key, write_push_device_route_in_transaction,
};

pub struct PgPushRegistrationHandoffStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct CurrentPushRouteRow {
    #[diesel(sql_type = Jsonb)]
    payload: Value,
    #[diesel(sql_type = Jsonb)]
    device_authorization: Value,
    #[diesel(sql_type = super::Bool)]
    public_handoff: bool,
}

#[derive(QueryableByName)]
struct HandoffIntentRow {
    #[diesel(sql_type = Text)]
    source_station_id: DidCoreId,
    #[diesel(sql_type = Jsonb)]
    local_account_id: Value,
    #[diesel(sql_type = Text)]
    local_device_id: String,
    #[diesel(sql_type = Text)]
    local_push_route: String,
    #[diesel(sql_type = Jsonb)]
    device_authorization: Value,
    #[diesel(sql_type = Text)]
    push_registration_handle: String,
    #[diesel(sql_type = Text)]
    destination_gateway_id: DidCoreId,
    #[diesel(sql_type = Text)]
    desired_state: String,
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Text)]
    client_input_digest: String,
    #[diesel(sql_type = Binary)]
    canonical_request: Vec<u8>,
    #[diesel(sql_type = Nullable<Binary>)]
    pending_active_request: Option<Vec<u8>>,
    #[diesel(sql_type = Text)]
    status: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    receipt: Option<Value>,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    updated_at: arkret_canonical::Timestamp,
}

impl TryFrom<HandoffIntentRow> for PushRegistrationHandoffIntentRecord {
    type Error = PersistenceError;

    fn try_from(row: HandoffIntentRow) -> Result<Self, Self::Error> {
        let canonical_request =
            crate::push_secrets::thaw(&row.push_registration_handle, &row.canonical_request)?;
        let pending_active_request = row
            .pending_active_request
            .as_deref()
            .map(|data| crate::push_secrets::thaw(&row.push_registration_handle, data))
            .transpose()?;
        let local_route = PushRegistrationHandoffRouteLocator {
            account_id: serde_json::from_value(row.local_account_id).map_err(|error| {
                PersistenceError::Internal(format!(
                    "stored push registration handoff local account is invalid: {error}"
                ))
            })?,
            device_id: arkret_wire::DeviceId::new(row.local_device_id)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            push_route: row.local_push_route,
            destination_gateway_id: row.destination_gateway_id.clone(),
        };
        let record = Self {
            source_station_id: row.source_station_id,
            local_route,
            device_authorization: serde_json::from_value(row.device_authorization).map_err(
                |error| {
                    PersistenceError::Internal(format!(
                        "stored push handoff device authorization is invalid: {error}"
                    ))
                },
            )?,
            client_input_digest: Hash::new(row.client_input_digest)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            destination_gateway_id: row.destination_gateway_id,
            push_registration_handle: PushRegistrationId::new(row.push_registration_handle)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            desired_state: serde_json::from_value(Value::String(row.desired_state)).map_err(
                |error| {
                    PersistenceError::Internal(format!(
                        "stored push registration handoff desired state is invalid: {error}"
                    ))
                },
            )?,
            request_digest: Hash::new(row.request_digest)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            canonical_request,
            pending_active_request,
            status: match row.status.as_str() {
                "awaiting_receipt" => PushRegistrationHandoffIntentStatus::AwaitingReceipt,
                "receipt_verified" => PushRegistrationHandoffIntentStatus::ReceiptVerified,
                _ => {
                    return Err(PersistenceError::Internal(format!(
                        "stored push registration handoff status is invalid: {}",
                        row.status
                    )));
                }
            },
            receipt: row
                .receipt
                .map(serde_json::from_value)
                .transpose()
                .map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored push registration handoff receipt is invalid: {error}"
                    ))
                })?,
            created_at: row.created_at,
            updated_at: row.updated_at,
        };
        record.validate()?;
        Ok(record)
    }
}

const HANDOFF_COLUMNS: &str = "source_station_id, local_account_id, local_device_id, \
    local_push_route, device_authorization, push_registration_handle, destination_gateway_id, \
    desired_state, request_digest, client_input_digest, canonical_request, pending_active_request, status, receipt, \
    created_at, updated_at";

#[derive(QueryableByName)]
struct AccountLifecycleStateRow {
    #[diesel(sql_type = Text)]
    state: String,
}

#[derive(QueryableByName)]
struct PublicHandoffDeviceRow {
    #[diesel(sql_type = Text)]
    device_id: String,
}

#[derive(QueryableByName)]
struct HardLogoutJournalRow {
    #[diesel(sql_type = Text)]
    grant_token_digest: String,
    #[diesel(sql_type = Text)]
    revocation_ref: String,
    #[diesel(sql_type = Jsonb)]
    account_id: Value,
    #[diesel(sql_type = Text)]
    device_id: String,
    #[diesel(sql_type = Text)]
    cnf_jkt: String,
    #[diesel(sql_type = super::Bool)]
    auth_side_confirmed: bool,
    #[diesel(sql_type = Nullable<Timestamptz>)]
    completed_at: Option<arkret_canonical::Timestamp>,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
}

impl TryFrom<HardLogoutJournalRow> for PushHardLogoutJournalRecord {
    type Error = PersistenceError;

    fn try_from(row: HardLogoutJournalRow) -> Result<Self, Self::Error> {
        Ok(Self {
            grant_token_digest: row.grant_token_digest,
            revocation_ref: row.revocation_ref,
            account_id: serde_json::from_value(row.account_id)
                .map_err(PersistenceError::database)?,
            device_id: DeviceId::new(row.device_id)
                .map_err(|error| PersistenceError::Internal(error.to_string()))?,
            cnf_jkt: row.cnf_jkt,
            auth_side_confirmed: row.auth_side_confirmed,
            completed_at: row.completed_at,
            created_at: row.created_at,
        })
    }
}

const HARD_LOGOUT_COLUMNS: &str = "grant_token_digest, revocation_ref, account_id, \
    device_id, cnf_jkt, auth_side_confirmed, completed_at, created_at";

fn logout_family_lock_key(revocation_ref: &str) -> String {
    format!("push-hard-logout:{revocation_ref}")
}

async fn lock_logout_family(
    conn: &mut AsyncPgConnection,
    revocation_ref: &str,
) -> PersistenceResult<()> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(logout_family_lock_key(revocation_ref))
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

async fn ensure_logout_family_not_fenced(
    conn: &mut AsyncPgConnection,
    revocation_ref: &str,
) -> PersistenceResult<()> {
    lock_logout_family(conn, revocation_ref).await?;
    #[derive(QueryableByName)]
    struct FenceRow {
        #[diesel(sql_type = super::Bool)]
        fenced: bool,
    }
    let row = sql_query(
        "SELECT EXISTS (SELECT 1 FROM push_hard_logout_journal \
         WHERE revocation_ref = $1) AS fenced",
    )
    .bind::<Text, _>(revocation_ref)
    .get_result::<FenceRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    if row.fenced {
        return Err(PersistenceError::Conflict(
            "cas_conflict: public push handoff grant family has logged out".to_owned(),
        ));
    }
    Ok(())
}

/// Serialize active public handoff writes with account lifecycle changes.
/// The lifecycle writer locks the same account row before changing its state.
pub(crate) async fn ensure_active_account_in_transaction(
    conn: &mut AsyncPgConnection,
    account_id: &AccountId,
) -> PersistenceResult<()> {
    crate::pcr_private_authority::require_active_account_owner(conn, account_id).await?;
    // This separate statement must run after the account row lock is acquired,
    // so READ COMMITTED observes a lifecycle update that just released it.
    let lifecycle = sql_query(
        "SELECT l.state FROM account_lifecycle l JOIN accounts a ON a.pk = l.account_pk \
         WHERE a.principal_id = $1 AND a.station_id = $2",
    )
    .bind::<Text, _>(&account_id.principal_id)
    .bind::<Text, _>(&account_id.station_id)
    .get_result::<AccountLifecycleStateRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if lifecycle.is_some_and(|lifecycle| lifecycle.state != "active") {
        return Err(PersistenceError::Conflict(
            "cas_conflict: public push handoff requires an active account".to_owned(),
        ));
    }
    Ok(())
}

async fn load_intent(
    conn: &mut AsyncPgConnection,
    source_station_id: &DidCoreId,
    push_registration_handle: &PushRegistrationId,
    for_update: bool,
) -> PersistenceResult<Option<PushRegistrationHandoffIntentRecord>> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    let query = format!(
        "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
         WHERE source_station_id = $1 AND push_registration_handle = $2{suffix}"
    );
    sql_query(query)
        .bind::<Text, _>(source_station_id)
        .bind::<Text, _>(push_registration_handle.as_str())
        .get_result::<HandoffIntentRow>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(TryInto::try_into)
        .transpose()
}

async fn load_local_route_intent(
    conn: &mut AsyncPgConnection,
    source_station_id: &DidCoreId,
    local_route: &PushRegistrationHandoffRouteLocator,
    for_update: bool,
) -> PersistenceResult<Option<PushRegistrationHandoffIntentRecord>> {
    let suffix = if for_update { " FOR UPDATE" } else { "" };
    let account_id =
        serde_json::to_value(&local_route.account_id).map_err(PersistenceError::database)?;
    let query = format!(
        "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
         WHERE source_station_id = $1 AND local_account_id = $2 \
           AND local_device_id = $3 AND local_push_route = $4 \
           AND destination_gateway_id = $5 \
         ORDER BY (status = 'awaiting_receipt') DESC, (pending_active_request IS NOT NULL OR desired_state = 'active') DESC, updated_at DESC, push_registration_handle DESC \
         LIMIT 1{suffix}"
    );
    sql_query(query)
        .bind::<Text, _>(source_station_id)
        .bind::<Jsonb, _>(&account_id)
        .bind::<Text, _>(local_route.device_id.as_str())
        .bind::<Text, _>(&local_route.push_route)
        .bind::<Text, _>(&local_route.destination_gateway_id)
        .get_result::<HandoffIntentRow>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(TryInto::try_into)
        .transpose()
}

fn local_route_lock_key(
    source_station_id: &DidCoreId,
    local_route: &PushRegistrationHandoffRouteLocator,
) -> PersistenceResult<String> {
    let canonical = arkret_canonical::canonical::canonical_json_bytes(&serde_json::json!({
        "source_station_id": source_station_id,
        "local_route": local_route,
    }))
    .map_err(PersistenceError::database)?;
    Ok(format!(
        "push-registration-handoff:{}",
        arkret_canonical::sha256_hex(canonical)
    ))
}

// Only a verified successor can retire its exact predecessor. Move the
// predecessor out of the live handoff set atomically with receipt storage.
async fn retire_superseded_installation(
    conn: &mut AsyncPgConnection,
    record: &PushRegistrationHandoffIntentRecord,
    receipt: &PushRegistrationInstallationReceipt,
) -> PersistenceResult<()> {
    let original = record.pending_active()?;
    let request = original.as_ref().unwrap_or(record).request()?;
    let PushRegistrationHandoffRequestBody::Active {
        supersedes_push_registration_handle: Some(id),
        ..
    } = request
    else {
        return Ok(());
    };
    let digest = arkret_canonical::canonical_sha256(receipt).map_err(PersistenceError::database)?;
    let moved = sql_query(
        "WITH old AS (
            DELETE FROM push_registration_handoff_intents
            WHERE source_station_id = $1 AND push_registration_handle = $2 AND local_account_id = $3
              AND local_device_id = $4 AND local_push_route = $5 AND destination_gateway_id = $6
            RETURNING source_station_id, push_registration_handle, client_input_digest
        ) INSERT INTO push_superseded_installations
          (source_station_id, push_registration_handle, client_input_digest, receipt_digest)
          SELECT source_station_id, push_registration_handle, client_input_digest, $7 FROM old",
    )
    .bind::<Text, _>(&record.source_station_id)
    .bind::<Text, _>(id.as_str())
    .bind::<Jsonb, _>(
        serde_json::to_value(&record.local_route.account_id).map_err(PersistenceError::database)?,
    )
    .bind::<Text, _>(record.local_route.device_id.as_str())
    .bind::<Text, _>(&record.local_route.push_route)
    .bind::<Text, _>(&record.destination_gateway_id)
    .bind::<Text, _>(digest)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if moved != 1 {
        return Err(PersistenceError::Conflict(
            "superseded registration no longer matches the original route".to_owned(),
        ));
    }
    Ok(())
}

async fn store_receipt_transition(
    conn: &mut AsyncPgConnection,
    source_station_id: &DidCoreId,
    push_registration_handle: &PushRegistrationId,
    expected_request_digest: &Hash,
    outcome: &PushRegistrationHandoffReceiptWrite,
) -> PersistenceResult<()> {
    let PushRegistrationHandoffReceiptWrite::Stored(committed) = outcome else {
        return Ok(());
    };
    let receipt_json = serde_json::to_value(
        committed
            .receipt
            .as_ref()
            .expect("stored receipt transition carries a receipt"),
    )
    .map_err(PersistenceError::database)?;
    let updated = sql_query(
        "UPDATE push_registration_handoff_intents \
         SET status = $4, receipt = $5, updated_at = $6, pending_active_request = NULL \
         WHERE source_station_id = $1 AND push_registration_handle = $2 \
           AND request_digest = $3 AND status = 'awaiting_receipt' AND receipt IS NULL",
    )
    .bind::<Text, _>(source_station_id)
    .bind::<Text, _>(push_registration_handle.as_str())
    .bind::<Text, _>(expected_request_digest.as_str())
    .bind::<Text, _>(committed.status.as_str())
    .bind::<Jsonb, _>(&receipt_json)
    .bind::<Timestamptz, _>(committed.updated_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(PersistenceError::Conflict(
            "cas_conflict: push registration handoff receipt state changed".to_owned(),
        ));
    }
    // Keep only the public outcome. The digest covers the entire signed request,
    // including its event id and expected revision. Never copy the delivery token.
    if let PushRegistrationHandoffRequestBody::Active {
        push_target_id,
        expires_at,
        ..
    } = committed.request()?
    {
        sql_query("INSERT INTO push_registration_outcomes (source_station_id, push_registration_handle, client_input_digest, push_target_id, expires_at) VALUES ($1,$2,$3,$4,$5)")
            .bind::<Text,_>(source_station_id)
            .bind::<Text,_>(push_registration_handle.as_str())
            .bind::<Text,_>(committed.client_input_digest.as_str())
            .bind::<Text,_>(push_target_id.as_str())
            .bind::<Nullable<Timestamptz>,_>(expires_at)
            .execute(conn).await.map_err(PersistenceError::database)?;
    }
    Ok(())
}

async fn accept_route_event(
    conn: &mut AsyncPgConnection,
    submission: &coland_storage::ActorPrivateEventSubmission,
    route: &PushRegistrationHandoffRouteLocator,
    revoking: bool,
) -> Result<(), PgTransactionError> {
    use arkret_models_identity::device_push_route::DevicePushRoutePayload;
    use coland_storage::{ActorPrivateEventEffect, ActorPrivateEventSubmitResult};
    let ActorPrivateEventEffect::DevicePushRoute(payload) = &submission.effect else {
        return Err(PersistenceError::SchemaViolation("push event required".into()).into());
    };
    let scope = payload.scope();
    if scope.account_id != route.account_id
        || scope.device_id != route.device_id
        || scope.push_route != route.push_route
        || match payload {
            DevicePushRoutePayload::Active(p) => {
                revoking || p.push_gateway_id != route.destination_gateway_id
            }
            DevicePushRoutePayload::Revoked(_) => !revoking,
        }
    {
        return Err(PersistenceError::Conflict(
            "push installation differs from signed route".into(),
        )
        .into());
    }
    match crate::actor_private_events::submit_in_connection(conn, submission).await? {
        ActorPrivateEventSubmitResult::Accepted(_) => Ok(()),
        ActorPrivateEventSubmitResult::Replayed(_) => Err(PersistenceError::Conflict(
            "push event already accepted for another intent".into(),
        )
        .into()),
        ActorPrivateEventSubmitResult::Refused(
            coland_storage::ActorPrivateEventRefusal::PushRevisionConflict(revision),
        ) => Err(coland_storage::push_revision_conflict(revision).into()),
        ActorPrivateEventSubmitResult::Refused(reason) => {
            Err(PersistenceError::Conflict(format!("push event refused: {reason:?}")).into())
        }
    }
}
fn public_unregistration_input_digest(
    account_id: &AccountId,
    device_id: &DeviceId,
    installation: Option<&str>,
    cutoff: Option<arkret_canonical::Timestamp>,
) -> PersistenceResult<Hash> {
    let digest = arkret_canonical::canonical_sha256(&serde_json::json!({
        "account_id": account_id, "device_id": device_id, "push_registration_handle": installation, "cutoff": cutoff,
    })).map_err(PersistenceError::database)?;
    Hash::new(digest).map_err(PersistenceError::database)
}

async fn advance_active_intent_to_revoked(
    conn: &mut AsyncPgConnection,
    stored: &PushRegistrationHandoffIntentRecord,
    client_input_digest: &Hash,
    now: arkret_canonical::Timestamp,
) -> PersistenceResult<PushRegistrationHandoffIntentRecord> {
    let active = stored.request()?;
    let PushRegistrationHandoffRequestBody::Active { push_target_id, .. } = active else {
        return Err(PersistenceError::Conflict(
            "cas_conflict: public push handoff is not active".to_owned(),
        ));
    };
    let revoke_request = PushRegistrationHandoffRequestBody::Revoked {
        push_registration_handle: stored.push_registration_handle.clone(),
        push_target_id,
    };
    let candidate = PushRegistrationHandoffIntentRecord::prepare(
        stored.source_station_id.clone(),
        stored.local_route.clone(),
        stored.device_authorization.clone(),
        client_input_digest.clone(),
        &revoke_request,
        now,
    )?;
    let outcome = apply_push_registration_desired_intent(stored, &candidate)?;
    let PushRegistrationHandoffIntentWrite::AdvancedToRevoked(revoked) = outcome else {
        return Err(PersistenceError::Conflict(
            "cas_conflict: public push handoff did not advance to revoked".to_owned(),
        ));
    };
    let updated = sql_query(
        "UPDATE push_registration_handoff_intents \
         SET desired_state = $5, request_digest = $6, client_input_digest = $7, \
             pending_active_request = CASE WHEN status = 'awaiting_receipt' THEN canonical_request END, canonical_request = $8, status = $9, receipt = NULL, updated_at = $10 \
         WHERE source_station_id = $1 AND push_registration_handle = $2 \
           AND destination_gateway_id = $3 AND request_digest = $4 \
           AND desired_state = 'active'",
    )
    .bind::<Text, _>(&stored.source_station_id)
    .bind::<Text, _>(stored.push_registration_handle.as_str())
    .bind::<Text, _>(&stored.destination_gateway_id)
    .bind::<Text, _>(stored.request_digest.as_str())
    .bind::<Text, _>(revoked.desired_state.as_str())
    .bind::<Text, _>(revoked.request_digest.as_str())
    .bind::<Text, _>(revoked.client_input_digest.as_str())
    .bind::<Binary, _>(crate::push_secrets::freeze(revoked.push_registration_handle.as_str(), &revoked.canonical_request)?)
    .bind::<Text, _>(revoked.status.as_str())
    .bind::<Timestamptz, _>(revoked.updated_at)
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if updated != 1 {
        return Err(PersistenceError::Conflict(
            "cas_conflict: public push handoff changed during unregistration".to_owned(),
        ));
    }
    Ok(revoked)
}

fn device_revocation_input_digest(
    transition: &coland_storage::DeviceRevocationTransition,
) -> PersistenceResult<Hash> {
    let input = serde_json::json!({
        "operation": "org.arkret.coland.push.device_revocation.v1",
        "selector": transition.selector,
        "revoke_ref": transition.revoke_ref,
    });
    Hash::new(arkret_canonical::canonical_sha256(&input).map_err(PersistenceError::database)?)
        .map_err(|error| PersistenceError::Internal(error.to_string()))
}

fn expiry_input_digest(
    stored: &PushRegistrationHandoffIntentRecord,
    expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<Hash> {
    let input = serde_json::json!({
        "operation": "org.arkret.coland.push.registration_expiry.v1",
        "source_station_id": stored.source_station_id,
        "push_registration_handle": stored.push_registration_handle,
        "expires_at": arkret_canonical::format_timestamp_canonical(expires_at),
    });
    Hash::new(arkret_canonical::canonical_sha256(&input).map_err(PersistenceError::database)?)
        .map_err(|error| PersistenceError::Internal(error.to_string()))
}

async fn terminalize_public_push_registration(
    pool: &PgPool,
    source_station_id: &DidCoreId,
    snapshot: &PushRegistrationHandoffIntentRecord,
    now: arkret_canonical::Timestamp,
    require_expired: bool,
) -> PersistenceResult<Option<PushRegistrationHandoffIntentRecord>> {
    let source_station_id = source_station_id.clone();
    let snapshot = snapshot.clone();
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        crate::device_revocations::lock_artifact_devices_in_transaction(
            conn,
            &[&snapshot.device_authorization],
        )
        .await?;
        let account_lock_key = push_device_lock_key(
            &snapshot.local_route.account_id,
            snapshot.local_route.device_id.as_str(),
        );
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(&account_lock_key)
            .execute(&mut *conn)
            .await?;
        let route_lock_key = local_route_lock_key(&source_station_id, &snapshot.local_route)?;
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(&route_lock_key)
            .execute(&mut *conn)
            .await?;

        let stored = load_intent(
            conn,
            &source_station_id,
            &snapshot.push_registration_handle,
            true,
        )
        .await?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "cas_conflict: expiring public push handoff disappeared".to_owned(),
            )
        })?;
        if stored.device_authorization != snapshot.device_authorization
            || stored.local_route != snapshot.local_route
        {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push handoff changed during expiry".to_owned(),
            )
            .into());
        }
        if stored.desired_state == arkret_push::PushRegistrationHandoffState::Revoked {
            return Ok(if require_expired { None } else { Some(stored) });
        }
        if stored.request_digest != snapshot.request_digest {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push installation changed before retirement".to_owned(),
            )
            .into());
        }
        let request = stored.request()?;
        let digest = if require_expired {
            let PushRegistrationHandoffRequestBody::Active {
                expires_at: Some(expires_at),
                ..
            } = request
            else {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: selected public push handoff has no expiry".to_owned(),
                )
                .into());
            };
            if expires_at > now {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: public push handoff is not expired".to_owned(),
                )
                .into());
            }
            expiry_input_digest(&stored, expires_at)?
        } else {
            let input = serde_json::json!({
                "operation": "push_target_rotation",
                "local_route": stored.local_route,
                "push_registration_handle": stored.push_registration_handle,
                "request_digest": stored.request_digest,
            });
            Hash::new(
                arkret_canonical::canonical_sha256(&input).map_err(PersistenceError::database)?,
            )
            .map_err(|error| PersistenceError::Internal(error.to_string()))?
        };

        let route = sql_query(
            "SELECT payload,device_authorization,public_handoff FROM push_devices \
             WHERE id=$1 FOR UPDATE",
        )
        .bind::<Text, _>(stored.push_registration_handle.as_str())
        .get_result::<CurrentPushRouteRow>(&mut *conn)
        .await
        .optional()?;
        if let Some(route) = route {
            if !route.public_handoff {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: expiring handoff collides with a local-only route".to_owned(),
                )
                .into());
            }
            let route_authorization: coland_storage::DeviceRevocationGateSelector =
                serde_json::from_value(route.device_authorization.clone()).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored public push route authorization is invalid during expiry: {error}"
                    ))
                })?;
            if route_authorization != stored.device_authorization {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: public push route authorization changed during expiry"
                        .to_owned(),
                )
                .into());
            }
            let registration: PushRegistrationRecord = serde_json::from_value(
                crate::push_secrets::reveal(route.payload, route.public_handoff)?,
            )
            .map_err(|error| {
                PersistenceError::Internal(format!(
                    "stored push route is invalid during expiry: {error}"
                ))
            })?;
            let mut installation = registration.clone();
            installation.retained_push_targets.clear();
            stored
                .validate_active_local_registration(&stored.device_authorization, &installation)?;
            let removed = sql_query(
                "DELETE FROM push_devices WHERE id=$1 AND public_handoff=TRUE \
                   AND device_authorization=$2",
            )
            .bind::<Text, _>(stored.push_registration_handle.as_str())
            .bind::<Jsonb, _>(&route.device_authorization)
            .execute(&mut *conn)
            .await?;
            if removed != 1 {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: public push route changed during expiry".to_owned(),
                )
                .into());
            }
        }
        Ok(Some(
            advance_active_intent_to_revoked(conn, &stored, &digest, now).await?,
        ))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Turn every public Gateway route owned by one exact device generation into
/// a durable revoke before removing its locally deliverable route.
///
/// The caller holds the exact device-generation advisory lock and owns the
/// surrounding transaction. That makes this operation atomic with the
/// accepted `ak.device.revoke` Event and excludes a concurrent active intent
/// or receipt commit from appearing between the scan and the tombstone write.
pub(crate) async fn revoke_public_push_routes_for_device_in_connection(
    conn: &mut AsyncPgConnection,
    transition: &coland_storage::DeviceRevocationTransition,
) -> PersistenceResult<usize> {
    let selector_json =
        serde_json::to_value(&transition.selector).map_err(PersistenceError::database)?;
    let account_id = AccountId::new(
        transition.selector.principal_id.clone(),
        transition.selector.station_id.clone(),
    );
    let account_json = serde_json::to_value(&account_id).map_err(PersistenceError::database)?;
    let query = format!(
        "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
         WHERE device_authorization = $1 \
         ORDER BY source_station_id, local_push_route, destination_gateway_id, push_registration_handle"
    );
    let snapshots = sql_query(query)
        .bind::<Jsonb, _>(&selector_json)
        .load::<HandoffIntentRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(TryInto::try_into)
        .collect::<PersistenceResult<Vec<PushRegistrationHandoffIntentRecord>>>()?;

    for snapshot in &snapshots {
        if snapshot.source_station_id != transition.selector.station_id
            || snapshot.local_route.account_id != account_id
            || snapshot.local_route.device_id.as_str() != transition.selector.device_id
        {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push handoff differs from revoked device generation"
                    .to_owned(),
            ));
        }
    }

    let account_lock_key = push_device_lock_key(&account_id, &transition.selector.device_id);
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(&account_lock_key)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let mut route_lock_keys = snapshots
        .iter()
        .map(|snapshot| local_route_lock_key(&snapshot.source_station_id, &snapshot.local_route))
        .collect::<PersistenceResult<Vec<_>>>()?;
    route_lock_keys.sort();
    route_lock_keys.dedup();
    for route_lock_key in route_lock_keys {
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text, _>(&route_lock_key)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
    }

    let mut handoffs = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let stored = load_intent(
            conn,
            &snapshot.source_station_id,
            &snapshot.push_registration_handle,
            true,
        )
        .await?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "cas_conflict: public push handoff disappeared during device revocation".to_owned(),
            )
        })?;
        if stored.device_authorization != transition.selector
            || stored.request_digest != snapshot.request_digest
        {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push handoff changed during device revocation".to_owned(),
            ));
        }
        handoffs.push(stored);
    }

    let routes = sql_query(
        "SELECT payload, device_authorization, public_handoff FROM push_devices \
         WHERE device_authorization = $1 ORDER BY payload->>'push_route', id FOR UPDATE",
    )
    .bind::<Jsonb, _>(&selector_json)
    .load::<CurrentPushRouteRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut public_routes = Vec::new();
    for route in routes {
        let registration: PushRegistrationRecord = serde_json::from_value(
            crate::push_secrets::reveal(route.payload.clone(), route.public_handoff)?,
        )
        .map_err(|error| {
            PersistenceError::Internal(format!(
                "stored push route is invalid during device revocation: {error}"
            ))
        })?;
        if !route.public_handoff {
            continue;
        }
        let stored = handoffs
            .iter()
            .find(|record| {
                record.push_registration_handle.as_str()
                    == registration.push_registration_handle.as_str()
            })
            .ok_or_else(|| {
                PersistenceError::Conflict(
                    "cas_conflict: public push route has no durable handoff".to_owned(),
                )
            })?;
        if stored.desired_state != arkret_push::PushRegistrationHandoffState::Active
            || stored.status != PushRegistrationHandoffIntentStatus::ReceiptVerified
        {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push route has no verified handoff receipt".to_owned(),
            ));
        }
        // Retained predecessors are Station-local delivery state and are not
        // part of the Gateway installation binding. Validate every wire-bound
        // field against a normalized view while deleting the exact stored row.
        let mut installation = registration.clone();
        installation.retained_push_targets.clear();
        stored.validate_active_local_registration(&transition.selector, &installation)?;
        public_routes.push((registration, route.device_authorization));
    }

    let revoke_input_digest = device_revocation_input_digest(transition)?;
    for stored in handoffs
        .iter()
        .filter(|record| record.desired_state == arkret_push::PushRegistrationHandoffState::Active)
    {
        advance_active_intent_to_revoked(
            conn,
            stored,
            &revoke_input_digest,
            transition.committed_at,
        )
        .await?;
    }
    for (registration, authorization) in &public_routes {
        let removed = sql_query(
            "DELETE FROM push_devices WHERE payload->'account_id' = $1 \
               AND device_id = $2 AND payload->>'push_route' = $3 \
               AND id = $4 AND device_authorization = $5",
        )
        .bind::<Jsonb, _>(&account_json)
        .bind::<Text, _>(&transition.selector.device_id)
        .bind::<Text, _>(&registration.push_route)
        .bind::<Text, _>(registration.push_registration_handle.as_str())
        .bind::<Jsonb, _>(authorization)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if removed != 1 {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push route changed during device revocation".to_owned(),
            ));
        }
    }
    Ok(public_routes.len())
}

#[async_trait]
impl PushRegistrationHandoffStore for PgPushRegistrationHandoffStore {
    async fn frozen_registration(
        &self,
        source: &DidCoreId,
        id: &PushRegistrationId,
        digest: &Hash,
    ) -> PersistenceResult<
        Option<(
            arkret_identifiers::PushTargetId,
            Option<arkret_canonical::Timestamp>,
        )>,
    > {
        #[derive(QueryableByName)]
        struct Frozen {
            #[diesel(sql_type = Text)]
            client_input_digest: String,
            #[diesel(sql_type = Text)]
            push_target_id: String,
            #[diesel(sql_type = Nullable<Timestamptz>)]
            expires_at: Option<arkret_canonical::Timestamp>,
        }
        let mut conn = pg_conn(&self.pool).await?;
        let row=sql_query("SELECT client_input_digest, push_target_id, expires_at FROM push_registration_outcomes WHERE source_station_id=$1 AND push_registration_handle=$2")
            .bind::<Text,_>(source).bind::<Text,_>(id.as_str()).get_result::<Frozen>(&mut conn).await.optional().map_err(PersistenceError::database)?;
        let Some(row) = row else { return Ok(None) };
        if row.client_input_digest != digest.as_str() {
            return Err(PersistenceError::Conflict(
                "registration intent changed".into(),
            ));
        }
        Ok(Some((
            arkret_identifiers::PushTargetId::new(row.push_target_id)
                .map_err(PersistenceError::database)?,
            row.expires_at,
        )))
    }

    async fn reserve_hard_logout_journal(
        &self,
        record: &PushHardLogoutJournalRecord,
    ) -> PersistenceResult<PushHardLogoutJournalRecord> {
        record
            .account_id
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if !record
            .revocation_ref
            .starts_with("org.arkret.coauth.browser_session:")
            || record.revocation_ref == "org.arkret.coauth.browser_session:"
            || record.grant_token_digest.is_empty()
            || record.cnf_jkt.is_empty()
            || record.auth_side_confirmed
            || record.completed_at.is_some()
        {
            return Err(PersistenceError::SchemaViolation(
                "invalid standard human hard logout journal reservation".to_owned(),
            ));
        }
        let mut record = record.clone();
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            lock_logout_family(conn, &record.revocation_ref).await?;
            let query = format!(
                "SELECT {HARD_LOGOUT_COLUMNS} FROM push_hard_logout_journal \
                 WHERE grant_token_digest = $1 FOR UPDATE"
            );
            let existing = sql_query(query)
                .bind::<Text, _>(&record.grant_token_digest)
                .get_result::<HardLogoutJournalRow>(conn)
                .await
                .optional()?;
            if let Some(existing) = existing {
                let existing: PushHardLogoutJournalRecord = existing.try_into()?;
                if existing.revocation_ref != record.revocation_ref
                    || existing.account_id != record.account_id
                    || existing.device_id != record.device_id
                    || existing.cnf_jkt != record.cnf_jkt
                {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: hard logout journal binding changed".to_owned(),
                    )
                    .into());
                }
                return Ok(existing);
            }
            let account_json =
                serde_json::to_value(&record.account_id).map_err(PersistenceError::database)?;
            let family = sql_query(format!(
                "SELECT {HARD_LOGOUT_COLUMNS} FROM push_hard_logout_journal WHERE revocation_ref = $1 ORDER BY created_at, grant_token_digest LIMIT 1 FOR UPDATE"
            )).bind::<Text, _>(&record.revocation_ref)
                .get_result::<HardLogoutJournalRow>(conn).await.optional()?;
            if let Some(family) = family {
                if family.account_id != account_json || family.device_id != record.device_id.as_str() {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: hard logout family account or device changed".to_owned(),
                    ).into());
                }
                // Each grant retains its own proof binding. Rotation never moves
                // the family's delivery cutoff or starts another logout.
                record.created_at = family.created_at;
                record.auth_side_confirmed = family.auth_side_confirmed;
                record.completed_at = family.completed_at;
            }
            sql_query(
                "INSERT INTO push_hard_logout_journal \
                 (grant_token_digest, revocation_ref, account_id, device_id, cnf_jkt, created_at, auth_side_confirmed, completed_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind::<Text, _>(&record.grant_token_digest)
            .bind::<Text, _>(&record.revocation_ref)
            .bind::<Jsonb, _>(account_json)
            .bind::<Text, _>(record.device_id.as_str())
            .bind::<Text, _>(&record.cnf_jkt)
            .bind::<Timestamptz, _>(record.created_at)
            .bind::<super::Bool, _>(record.auth_side_confirmed)
            .bind::<Nullable<Timestamptz>, _>(record.completed_at)
            .execute(conn)
            .await?;
            Ok(record)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn hard_logout_journal(
        &self,
        grant_token_digest: &str,
    ) -> PersistenceResult<Option<PushHardLogoutJournalRecord>> {
        let mut conn = pg_conn(&self.pool).await?;
        let query = format!(
            "SELECT {HARD_LOGOUT_COLUMNS} FROM push_hard_logout_journal \
             WHERE grant_token_digest = $1"
        );
        sql_query(query)
            .bind::<Text, _>(grant_token_digest)
            .get_result::<HardLogoutJournalRow>(&mut conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(TryInto::try_into)
            .transpose()
    }

    async fn pending_confirmed_hard_logouts(
        &self,
        after_digest: Option<&str>,
        limit: usize,
    ) -> PersistenceResult<Vec<PushHardLogoutJournalRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut conn = pg_conn(&self.pool).await?;
        let limit = i64::try_from(limit.min(1_000)).map_err(PersistenceError::database)?;
        let query = format!(
            "SELECT {HARD_LOGOUT_COLUMNS} FROM push_hard_logout_journal \
             WHERE auth_side_confirmed = TRUE AND completed_at IS NULL \
               AND grant_token_digest > $1 \
             ORDER BY grant_token_digest LIMIT $2"
        );
        let rows = sql_query(query)
            .bind::<Text, _>(after_digest.unwrap_or(""))
            .bind::<BigInt, _>(limit)
            .load::<HardLogoutJournalRow>(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn mark_hard_logout_auth_confirmed(
        &self,
        grant_token_digest: &str,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        let changed = sql_query(
            "UPDATE push_hard_logout_journal SET auth_side_confirmed = TRUE \
             WHERE revocation_ref = (SELECT revocation_ref FROM push_hard_logout_journal WHERE grant_token_digest = $1)",
        )
        .bind::<Text, _>(grant_token_digest)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        if changed == 0 {
            return Err(PersistenceError::NotFound("hard logout journal".to_owned()));
        }
        Ok(())
    }

    async fn mark_hard_logout_completed(
        &self,
        grant_token_digest: &str,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        let changed = sql_query(
            "UPDATE push_hard_logout_journal SET completed_at = COALESCE(completed_at, $2) \
             WHERE revocation_ref = (SELECT revocation_ref FROM push_hard_logout_journal WHERE grant_token_digest = $1) AND auth_side_confirmed = TRUE",
        )
        .bind::<Text, _>(grant_token_digest)
        .bind::<Timestamptz, _>(now)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        if changed == 0 {
            return Err(PersistenceError::Conflict(
                "cas_conflict: hard logout Auth-side completion is unconfirmed".to_owned(),
            ));
        }
        Ok(())
    }

    async fn ensure_bound_intent(
        &self,
        submission: Option<&coland_storage::ActorPrivateEventSubmission>,
        source_station_id: &DidCoreId,
        local_route: &PushRegistrationHandoffRouteLocator,
        device_authorization: &coland_storage::DeviceRevocationGateSelector,
        client_input_digest: &Hash,
        request: &PushRegistrationHandoffRequestBody,
        session_revocation_ref: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<PushRegistrationHandoffIntentWrite> {
        let candidate = PushRegistrationHandoffIntentRecord::prepare(
            source_station_id.clone(),
            local_route.clone(),
            device_authorization.clone(),
            client_input_digest.clone(),
            request,
            now,
        )?;
        let account_lock_key = push_device_lock_key(
            &candidate.local_route.account_id,
            candidate.local_route.device_id.as_str(),
        );
        let route_lock_key = local_route_lock_key(source_station_id, local_route)?;
        let session_revocation_ref = session_revocation_ref.map(str::to_owned);
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let requires_original = if candidate.desired_state
                == arkret_push::PushRegistrationHandoffState::Active
            {
                ensure_active_account_in_transaction(conn, &candidate.local_route.account_id).await?;
                false
            } else {
                // A first revoke also stores private route and device metadata.
                // Fence even an absent Account before taking device/route locks.
                // The owner predicate requires a fresh snapshot after any wait.
                let owner = &candidate.local_route.account_id;
                crate::pcr_private_authority::lock_optional_account_private_tuple(conn, owner).await?;
                !crate::pcr_private_authority::is_active_human_account(conn, owner).await?
                    && sql_query("SELECT EXISTS(SELECT 1 FROM accounts a JOIN account_lifecycle l ON l.account_pk=a.pk
                        WHERE a.principal_id=$1 AND a.station_id=$2 AND l.state='erasure_pending') AS present")
                        .bind::<Text, _>(&owner.principal_id)
                        .bind::<Text, _>(&owner.station_id)
                        .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
                        .await?.present
            };
            crate::device_revocations::lock_artifact_devices_in_transaction(
                conn,
                &[&candidate.device_authorization],
            )
            .await?;
            crate::device_revocations::ensure_gate_not_revoked_in_transaction(
                conn,
                &candidate.device_authorization,
            )
            .await?;
            if let Some(revocation_ref) = &session_revocation_ref {
                ensure_logout_family_not_fenced(conn, revocation_ref).await?;
            }
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&account_lock_key)
                .execute(conn)
                .await?;
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&route_lock_key)
                .execute(conn)
                .await?;

            if let Some(stored) = load_intent(
                conn,
                &candidate.source_station_id,
                &candidate.push_registration_handle,
                true,
            )
            .await?
            {
                let outcome = apply_push_registration_desired_intent(&stored, &candidate)?;
                let PushRegistrationHandoffIntentWrite::AdvancedToRevoked(revoked) = &outcome
                else {
                    return Ok(outcome);
                };
                let updated = sql_query(
                    "UPDATE push_registration_handoff_intents \
                     SET desired_state = $5, request_digest = $6, client_input_digest = $7, \
                         pending_active_request = CASE WHEN status = 'awaiting_receipt' THEN canonical_request END, canonical_request = $8, status = $9, receipt = NULL, updated_at = $10 \
                     WHERE source_station_id = $1 AND push_registration_handle = $2 \
                       AND destination_gateway_id = $3 AND request_digest = $4 \
                       AND desired_state = 'active'",
                )
                .bind::<Text, _>(&stored.source_station_id)
                .bind::<Text, _>(stored.push_registration_handle.as_str())
                .bind::<Text, _>(&stored.destination_gateway_id)
                .bind::<Text, _>(stored.request_digest.as_str())
                .bind::<Text, _>(revoked.desired_state.as_str())
                .bind::<Text, _>(revoked.request_digest.as_str())
                .bind::<Text, _>(revoked.client_input_digest.as_str())
                .bind::<Binary, _>(crate::push_secrets::freeze(revoked.push_registration_handle.as_str(), &revoked.canonical_request)?)
                .bind::<Text, _>(revoked.status.as_str())
                .bind::<Timestamptz, _>(revoked.updated_at)
                .execute(conn)
                .await?;
                if updated != 1 {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: push registration handoff desired state changed".to_owned(),
                    )
                    .into());
                }
                return Ok(outcome);
            }

            // The exact installation above may still advance to its terminal
            // tombstone or replay it. A different handle cannot stand in for it.
            if requires_original {
                return Err(PersistenceError::Conflict(
                    "account_erased: a new push revocation requires an existing installation".to_owned(),
                ).into());
            }

            if let Some(stored) = load_local_route_intent(
                conn,
                &candidate.source_station_id,
                &candidate.local_route,
                true,
            )
            .await?
                && stored.status == PushRegistrationHandoffIntentStatus::AwaitingReceipt
            {
                if stored.client_input_digest == candidate.client_input_digest
                    && stored.desired_state == candidate.desired_state
                {
                    return Ok(PushRegistrationHandoffIntentWrite::ExactReplay(stored));
                }
                return Err(PersistenceError::Conflict(
                    "cas_conflict: push handoff local route already has another awaiting client intent"
                        .to_owned(),
                )
                .into());
            }

            // Check the selected predecessor under the same lock as insertion.
            // A planner snapshot cannot authorize a later route generation.
            if let PushRegistrationHandoffRequestBody::Active {
                supersedes_push_registration_handle: Some(predecessor), ..
            } = candidate.request()? {
                let current = load_local_route_intent(conn, &candidate.source_station_id, &candidate.local_route, true).await?;
                if !current.is_some_and(|item| item.push_registration_handle == predecessor
                    && item.status == PushRegistrationHandoffIntentStatus::ReceiptVerified
                    && item.desired_state == arkret_push::PushRegistrationHandoffState::Active)
                {
                    return Err(PersistenceError::Conflict("push predecessor is no longer current".to_owned()).into());
                }
            }
            #[derive(QueryableByName)]
            struct SupersededRow {
                #[diesel(sql_type = super::Bool)]
                retired: bool,
            }
            if sql_query("SELECT EXISTS (SELECT 1 FROM push_superseded_installations WHERE source_station_id = $1 AND push_registration_handle = $2) AS retired")
                .bind::<Text, _>(&candidate.source_station_id)
                .bind::<Text, _>(candidate.push_registration_handle.as_str())
                .get_result::<SupersededRow>(conn).await?.retired {
                return Err(PersistenceError::Conflict("push registration was superseded".to_owned()).into());
            }
            let inserted = sql_query(
                "INSERT INTO push_registration_handoff_intents \
                 (source_station_id, local_account_id, local_device_id, local_push_route, \
                  device_authorization, push_registration_handle, destination_gateway_id, desired_state, \
                  request_digest, client_input_digest, canonical_request, status, receipt, \
                  created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL, $13, $13) \
                 ON CONFLICT (source_station_id, push_registration_handle) DO NOTHING",
            )
            .bind::<Text, _>(&candidate.source_station_id)
            .bind::<Jsonb, _>(
                serde_json::to_value(&candidate.local_route.account_id)
                    .map_err(PersistenceError::database)?,
            )
            .bind::<Text, _>(candidate.local_route.device_id.as_str())
            .bind::<Text, _>(&candidate.local_route.push_route)
            .bind::<Jsonb, _>(
                serde_json::to_value(&candidate.device_authorization)
                    .map_err(PersistenceError::database)?,
            )
            .bind::<Text, _>(candidate.push_registration_handle.as_str())
            .bind::<Text, _>(&candidate.destination_gateway_id)
            .bind::<Text, _>(candidate.desired_state.as_str())
            .bind::<Text, _>(candidate.request_digest.as_str())
            .bind::<Text, _>(candidate.client_input_digest.as_str())
            .bind::<Binary, _>(crate::push_secrets::freeze(candidate.push_registration_handle.as_str(), &candidate.canonical_request)?)
            .bind::<Text, _>(candidate.status.as_str())
            .bind::<Timestamptz, _>(candidate.created_at)
            .execute(conn)
            .await?;
            if inserted == 1 {
                if let Some(submission)=submission{
                    accept_route_event(conn,submission,&candidate.local_route,false).await?;
                }
                return Ok(PushRegistrationHandoffIntentWrite::Created(candidate));
            }
            let stored = load_intent(
                conn,
                &candidate.source_station_id,
                &candidate.push_registration_handle,
                true,
            )
            .await?
            .ok_or_else(|| {
                PersistenceError::Internal(
                    "push registration handoff conflict row disappeared".to_owned(),
                )
            })?;
            apply_push_registration_desired_intent(&stored, &candidate).map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn get_intent(
        &self,
        source_station_id: &DidCoreId,
        push_registration_handle: &PushRegistrationId,
    ) -> PersistenceResult<Option<PushRegistrationHandoffIntentRecord>> {
        let mut conn = pg_conn(&self.pool).await?;
        load_intent(
            &mut conn,
            source_station_id,
            push_registration_handle,
            false,
        )
        .await
    }

    async fn lookup_local_route_intent(
        &self,
        source_station_id: &DidCoreId,
        local_route: &PushRegistrationHandoffRouteLocator,
    ) -> PersistenceResult<Option<PushRegistrationHandoffIntentRecord>> {
        let mut conn = pg_conn(&self.pool).await?;
        load_local_route_intent(&mut conn, source_station_id, local_route, false).await
    }

    async fn commit_verified_receipt(
        &self,
        source_station_id: &DidCoreId,
        push_registration_handle: &PushRegistrationId,
        expected_request_digest: &Hash,
        receipt: &PushRegistrationInstallationReceipt,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<PushRegistrationHandoffReceiptWrite> {
        let source_station_id = source_station_id.clone();
        let push_registration_handle = push_registration_handle.clone();
        let expected_request_digest = expected_request_digest.clone();
        let receipt = receipt.clone();
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let record = load_intent(conn, &source_station_id, &push_registration_handle, true)
                .await?
                .ok_or_else(|| {
                    PersistenceError::NotFound(
                        "push registration handoff desired intent".to_owned(),
                    )
                })?;
            let outcome = apply_verified_push_registration_receipt(
                &record,
                &expected_request_digest,
                &receipt,
                now,
            )?;
            if matches!(&outcome, PushRegistrationHandoffReceiptWrite::Stored(_)) {
                retire_superseded_installation(conn, &record, &receipt).await?;
            }
            store_receipt_transition(
                conn,
                &source_station_id,
                &push_registration_handle,
                &expected_request_digest,
                &outcome,
            )
            .await?;
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn begin_bound_unregistration(
        &self,
        submission: Option<&coland_storage::ActorPrivateEventSubmission>,
        account_id: &AccountId,
        device_id: &DeviceId,
        installation: Option<&str>,
        cutoff: Option<arkret_canonical::Timestamp>,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<Vec<PushRegistrationHandoffIntentRecord>> {
        account_id
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let revoke_input_digest = if let Some(s) = submission {
            Hash::new(
                arkret_canonical::canonical_sha256(&s.event).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
        } else {
            public_unregistration_input_digest(account_id, device_id, installation, cutoff)?
        };
        let account_id = account_id.clone();
        let device_id = device_id.clone();
        let installation = installation.map(str::to_owned);
        let account_json = serde_json::to_value(&account_id).map_err(PersistenceError::database)?;
        let account_lock_key = push_device_lock_key(&account_id, device_id.as_str());
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // The active-receipt UOW takes the same account/device lock before
            // handoff route and intent locks, so replacement and revoke cannot
            // deadlock or make a deleted route deliverable again.
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&account_lock_key)
                .execute(&mut *conn)
                .await?;
            if let Some(submission)=submission{
                let installation=PushRegistrationId::new(installation.clone().ok_or_else(||PersistenceError::SchemaViolation("missing installation".into()))?).map_err(PersistenceError::database)?;
                let Some(stored) = load_intent(conn,&account_id.station_id,&installation,true).await? else {
                    // An absent public installation has no route revision or Gateway receipt to advance.
                    // Never fall through to device-wide cleanup on this branch.
                    return Ok(Vec::new());
                };
                if stored.local_route.account_id!=account_id || stored.local_route.device_id!=device_id{
                    return Ok(Vec::new());
                }
                if stored.desired_state == arkret_push::PushRegistrationHandoffState::Revoked {
                    // A signed terminal receipt ends this installation, even if a different
                    // cleanup path obtained it. Never inspect the successor in this case.
                    if stored.status == PushRegistrationHandoffIntentStatus::ReceiptVerified {
                        return Ok(Vec::new());
                    }
                    if stored.client_input_digest != revoke_input_digest {
                        return Err(PersistenceError::Conflict("different push revocation already accepted".into()).into());
                    }
                    return Ok(vec![stored]);
                }
                let current=load_local_route_intent(conn,&account_id.station_id,&stored.local_route,true).await?;
                if current.is_none_or(|item|item.push_registration_handle!=installation || item.status!=PushRegistrationHandoffIntentStatus::ReceiptVerified){
                    return Err(PersistenceError::Conflict("push installation is no longer current or is pending".into()).into());
                }
                accept_route_event(conn,submission,&stored.local_route,true).await?;
            }
            // Private deployment routes have no public receipt. The same device lock
            // binds cleanup to the original installation or logout boundary.
            sql_query("DELETE FROM push_devices WHERE payload->'account_id' = $1 AND device_id = $2 AND NOT public_handoff AND ($3 IS NULL OR id = $3) AND ($4 IS NULL OR updated_at <= $4)")
                .bind::<Jsonb, _>(&account_json)
                .bind::<Text, _>(device_id.as_str())
                .bind::<Nullable<Text>, _>(installation.as_deref())
                .bind::<Nullable<Timestamptz>, _>(cutoff)
                .execute(&mut *conn).await?;
            let routes = sql_query(
                "SELECT payload, device_authorization, public_handoff FROM push_devices \
                 WHERE payload->'account_id' = $1 AND device_id = $2 \
                   AND ($3 IS NULL OR id = $3) \
                   AND ($4 IS NULL OR EXISTS (SELECT 1 FROM push_registration_handoff_intents h WHERE h.push_registration_handle = push_devices.id AND h.source_station_id = $5 AND h.created_at <= $4)) \
                 ORDER BY payload->>'push_route', id",
            )
            .bind::<Jsonb, _>(&account_json)
            .bind::<Text, _>(device_id.as_str())
            .bind::<Nullable<Text>, _>(installation.as_deref())
            .bind::<Nullable<Timestamptz>, _>(cutoff)
            .bind::<Text, _>(&account_id.station_id)
            .load::<CurrentPushRouteRow>(&mut *conn)
            .await?;
            let awaiting_query = format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id = $1 AND local_account_id = $2 \
                   AND local_device_id = $3 AND desired_state = 'active' \
                   AND status = 'awaiting_receipt' \
                 ORDER BY local_push_route, destination_gateway_id, push_registration_handle"
            );
            let awaiting = sql_query(awaiting_query)
                .bind::<Text, _>(&account_id.station_id)
                .bind::<Jsonb, _>(&account_json)
                .bind::<Text, _>(device_id.as_str())
                .load::<HandoffIntentRow>(&mut *conn)
                .await?;
            let replay_query = format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id = $1 AND local_account_id = $2 \
                   AND local_device_id = $3 AND desired_state = 'revoked' \
                   AND status = 'awaiting_receipt' AND ($4 IS NULL OR push_registration_handle = $4) AND ($5 IS NULL OR created_at <= $5) \
                 ORDER BY local_push_route, destination_gateway_id, push_registration_handle"
            );
            let mut revoked = sql_query(replay_query)
                .bind::<Text, _>(&account_id.station_id)
                .bind::<Jsonb, _>(&account_json)
                .bind::<Text, _>(device_id.as_str())
                .bind::<Nullable<Text>, _>(installation.as_deref())
                .bind::<Nullable<Timestamptz>, _>(cutoff)
                .load::<HandoffIntentRow>(&mut *conn)
                .await?
                .into_iter()
                .map(TryInto::try_into)
                .collect::<PersistenceResult<Vec<_>>>()?;
            for snapshot in awaiting {
                let snapshot: PushRegistrationHandoffIntentRecord = snapshot.try_into()?;
                if installation.as_deref().is_some_and(|id| id != snapshot.push_registration_handle.as_str())
                    || cutoff.is_some_and(|at| snapshot.created_at > at)
                {
                    continue;
                }
                let route_lock_key =
                    local_route_lock_key(&account_id.station_id, &snapshot.local_route)?;
                sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind::<Text, _>(&route_lock_key)
                    .execute(&mut *conn)
                    .await?;
                let stored = load_intent(
                    conn,
                    &account_id.station_id,
                    &snapshot.push_registration_handle,
                    true,
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "cas_conflict: pending public push handoff disappeared during unregistration"
                            .to_owned(),
                    )
                })?;
                if stored.local_route != snapshot.local_route
                    || stored.local_route.account_id != account_id
                    || stored.local_route.device_id != device_id
                    || stored.desired_state
                        != arkret_push::PushRegistrationHandoffState::Active
                {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: pending public push handoff changed during unregistration"
                            .to_owned(),
                    )
                    .into());
                }
                revoked.push(
                    advance_active_intent_to_revoked(
                        conn,
                        &stored,
                        &revoke_input_digest,
                        now,
                    )
                    .await?,
                );
            }
            for route_row in routes {
                if !route_row.public_handoff {
                    continue;
                }
                let registration: PushRegistrationRecord =
                    serde_json::from_value(crate::push_secrets::reveal(route_row.payload.clone(),route_row.public_handoff)?).map_err(|error| {
                        PersistenceError::Internal(format!(
                            "stored push route is invalid during public unregistration: {error}"
                        ))
                    })?;
                let push_registration_handle =
                    PushRegistrationId::new(registration.push_registration_handle.as_str().to_owned())
                        .map_err(|error| {
                            PersistenceError::Internal(format!(
                                "stored public push route has invalid registration identity: {error}"
                            ))
                        })?;
                let snapshot = load_intent(
                    conn,
                    &account_id.station_id,
                    &push_registration_handle,
                    false,
                )
                .await?
                .ok_or_else(|| {
                    PersistenceError::Conflict(
                        "cas_conflict: public push route has no durable handoff".to_owned(),
                    )
                })?;
                let route_lock_key =
                    local_route_lock_key(&account_id.station_id, &snapshot.local_route)?;
                sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                    .bind::<Text, _>(&route_lock_key)
                    .execute(&mut *conn)
                    .await?;
                let stored = load_intent(conn, &account_id.station_id, &push_registration_handle, true)
                    .await?
                    .ok_or_else(|| {
                        PersistenceError::Conflict(
                            "cas_conflict: public push handoff disappeared during unregistration"
                                .to_owned(),
                        )
                    })?;
                let route_authorization: coland_storage::DeviceRevocationGateSelector =
                    serde_json::from_value(route_row.device_authorization.clone()).map_err(
                        |error| {
                            PersistenceError::Internal(format!(
                                "stored push route authorization is invalid: {error}"
                            ))
                        },
                    )?;
                if stored.status != PushRegistrationHandoffIntentStatus::ReceiptVerified
                    || stored.desired_state
                        != arkret_push::PushRegistrationHandoffState::Active
                    || stored.device_authorization != route_authorization
                    || stored.local_route.account_id != account_id
                    || stored.local_route.device_id != device_id
                    || stored.local_route.push_route != registration.push_route
                    || stored.push_registration_handle != push_registration_handle
                {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: current public push route differs from its handoff intent"
                            .to_owned(),
                    )
                    .into());
                }
                let active = stored.request()?;
                let PushRegistrationHandoffRequestBody::Active {
                    push_target_id,
                    push_key: request_push_key,
                    platform,
                    app_id: request_app_id,
                    visible_notification_opt_in,
                    expires_at,
                    ..
                } = active
                else {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: current public push route has no active handoff".to_owned(),
                    )
                    .into());
                };
                if registration.push_target_id != push_target_id
                    || registration.device_id != stored.local_route.device_id
                    || registration.push_key != request_push_key
                    || registration.platform != platform
                    || registration.app_id != request_app_id
                    || registration.visible_notification_opt_in != visible_notification_opt_in
                    || registration.expires_at != expires_at
                {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: current public push route payload differs from its handoff"
                            .to_owned(),
                    )
                    .into());
                }
                let revoked_record = advance_active_intent_to_revoked(
                    conn,
                    &stored,
                    &revoke_input_digest,
                    now,
                )
                .await?;
                let removed = sql_query(
                    "DELETE FROM push_devices WHERE payload->'account_id' = $1 \
                       AND device_id = $2 AND payload->>'push_route' = $3 \
                       AND id = $4 AND device_authorization = $5",
                )
                .bind::<Jsonb, _>(&account_json)
                .bind::<Text, _>(device_id.as_str())
                .bind::<Text, _>(&registration.push_route)
                .bind::<Text, _>(registration.push_registration_handle.as_str())
                .bind::<Jsonb, _>(&route_row.device_authorization)
                .execute(&mut *conn)
                .await?;
                if removed != 1 {
                    return Err(PersistenceError::Conflict(
                        "cas_conflict: public push route changed during unregistration".to_owned(),
                    )
                    .into());
                }
                revoked.push(revoked_record);
            }
            if submission.is_some() && (revoked.len()!=1 || revoked[0].client_input_digest!=revoke_input_digest){
                return Err(PersistenceError::Conflict("signed unregistration did not retire exactly its installation".into()).into());
            }
            Ok(revoked)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn retire_public_push_registration(
        &self,
        snapshot: &PushRegistrationHandoffIntentRecord,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<PushRegistrationHandoffIntentRecord> {
        terminalize_public_push_registration(
            &self.pool,
            &snapshot.source_station_id,
            snapshot,
            now,
            false,
        )
        .await?
        .ok_or_else(|| {
            PersistenceError::Internal("push retirement lost its terminal intent".to_owned())
        })
    }

    async fn begin_public_push_account_deactivation(
        &self,
        account_id: &AccountId,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<usize> {
        account_id
            .validate()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        let account_json = serde_json::to_value(account_id).map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        let lifecycle = sql_query(
            "SELECT l.state FROM account_lifecycle l JOIN accounts a ON a.pk = l.account_pk \
             WHERE a.principal_id = $1 AND a.station_id = $2",
        )
        .bind::<Text, _>(&account_id.principal_id)
        .bind::<Text, _>(&account_id.station_id)
        .get_result::<AccountLifecycleStateRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        if !lifecycle.is_some_and(|lifecycle| {
            matches!(lifecycle.state.as_str(), "deactivated" | "erasure_pending")
        }) {
            return Err(PersistenceError::Conflict(
                "cas_conflict: public push account deactivation requires a terminal account"
                    .to_owned(),
            ));
        }
        // Include pending intents even when a device inventory row is gone,
        // and include public routes with missing intents so the normal UOW
        // detects the inconsistency instead of silently leaving them live.
        let devices = sql_query(
            "SELECT DISTINCT local_device_id AS device_id \
             FROM push_registration_handoff_intents \
             WHERE source_station_id = $1 AND local_account_id = $2 \
               AND desired_state = 'active' \
             UNION \
             SELECT DISTINCT device_id FROM push_devices \
             WHERE payload->'account_id' = $2 AND public_handoff = TRUE \
             ORDER BY device_id",
        )
        .bind::<Text, _>(&account_id.station_id)
        .bind::<Jsonb, _>(&account_json)
        .load::<PublicHandoffDeviceRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        drop(conn);
        let mut revoked = 0usize;
        let mut first_error = None;
        for device in devices {
            let result = match DeviceId::new(device.device_id) {
                Ok(device_id) => {
                    self.begin_public_push_unregistration(account_id, &device_id, None, None, now)
                        .await
                }
                Err(error) => Err(PersistenceError::Internal(error.to_string())),
            };
            match result {
                Ok(intents) => revoked = revoked.saturating_add(intents.len()),
                Err(error) if first_error.is_none() => first_error = Some(error),
                Err(_) => {}
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(revoked)
    }

    async fn expire_public_push_registrations(
        &self,
        source_station_id: &DidCoreId,
        now: arkret_canonical::Timestamp,
        after: Option<&PushRegistrationHandoffExpiryCursor>,
        limit: usize,
    ) -> PersistenceResult<PushRegistrationHandoffExpiryPage> {
        if limit == 0 {
            return Ok(PushRegistrationHandoffExpiryPage::default());
        }
        let page_limit = limit.min(1_000);
        let limit = i64::try_from(page_limit).map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        let created_through = after.map_or(now, |cursor| cursor.created_through);
        let query = if after.is_some() {
            format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id=$1 AND desired_state='active' \
                   AND (created_at, push_registration_handle) > ($2, $3) AND created_at <= $4 \
                 ORDER BY created_at, push_registration_handle LIMIT $5"
            )
        } else {
            format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id=$1 AND desired_state='active' \
                   AND created_at <= $2 ORDER BY created_at, push_registration_handle LIMIT $3"
            )
        };
        let rows = if let Some(after) = after {
            sql_query(query)
                .bind::<Text, _>(source_station_id)
                .bind::<Timestamptz, _>(after.created_at)
                .bind::<Text, _>(&after.push_registration_handle)
                .bind::<Timestamptz, _>(created_through)
                .bind::<BigInt, _>(limit)
                .load::<HandoffIntentRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?
        } else {
            sql_query(query)
                .bind::<Text, _>(source_station_id)
                .bind::<Timestamptz, _>(created_through)
                .bind::<BigInt, _>(limit)
                .load::<HandoffIntentRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?
        };
        drop(conn);

        let next_cursor = if rows.len() == page_limit {
            rows.last().map(|row| PushRegistrationHandoffExpiryCursor {
                created_through,
                created_at: row.created_at,
                push_registration_handle: row.push_registration_handle.clone(),
            })
        } else {
            None
        };
        let mut page = PushRegistrationHandoffExpiryPage {
            scanned: rows.len(),
            next_cursor,
            ..PushRegistrationHandoffExpiryPage::default()
        };
        for row in rows {
            let snapshot: PushRegistrationHandoffIntentRecord = match row.try_into() {
                Ok(snapshot) => snapshot,
                Err(_) => {
                    page.failed += 1;
                    continue;
                }
            };
            let request = match snapshot.request() {
                Ok(request) => request,
                Err(_) => {
                    page.failed += 1;
                    continue;
                }
            };
            let PushRegistrationHandoffRequestBody::Active {
                expires_at: Some(expires_at),
                ..
            } = request
            else {
                continue;
            };
            if expires_at > now {
                continue;
            }
            match terminalize_public_push_registration(
                &self.pool,
                source_station_id,
                &snapshot,
                now,
                true,
            )
            .await
            {
                Ok(Some(expired)) => page.expired.push(expired),
                Ok(None) => {}
                Err(_) => page.failed += 1,
            }
        }
        Ok(page)
    }

    async fn reserve_revocation_retry(
        &self,
        intent: &PushRegistrationHandoffIntentRecord,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        let claimed=sql_query("UPDATE push_registration_handoff_intents
           SET retry_not_before = clock_timestamp() + interval '30 seconds' * (1 << retry_exponent::integer),
               retry_exponent = LEAST(retry_exponent + 1, 6)
           WHERE source_station_id = $1 AND push_registration_handle = $2 AND request_digest = $3
             AND desired_state = 'revoked' AND status = 'awaiting_receipt'
             AND (retry_not_before IS NULL OR retry_not_before <= clock_timestamp())")
            .bind::<Text,_>(intent.source_station_id.as_str())
            .bind::<Text,_>(intent.push_registration_handle.as_str())
            .bind::<Text,_>(intent.request_digest.as_str())
            .execute(&mut conn).await.map_err(PersistenceError::database)?;
        Ok(claimed == 1)
    }

    async fn list_awaiting_revoked_intents(
        &self,
        source_station_id: &DidCoreId,
        after: Option<&PushRegistrationHandoffRetryCursor>,
        limit: usize,
    ) -> PersistenceResult<Vec<PushRegistrationHandoffIntentRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = i64::try_from(limit.min(1_000)).map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        let rows = if let Some(after) = after {
            let query = format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id = $1 AND desired_state = 'revoked' \
                   AND status = 'awaiting_receipt' \
                   AND (updated_at > $2 OR (updated_at = $2 AND push_registration_handle > $3)) \
                 ORDER BY updated_at, push_registration_handle LIMIT $4"
            );
            sql_query(query)
                .bind::<Text, _>(source_station_id)
                .bind::<Timestamptz, _>(after.updated_at)
                .bind::<Text, _>(after.push_registration_handle.as_str())
                .bind::<BigInt, _>(limit)
                .load::<HandoffIntentRow>(&mut conn)
                .await
                .map_err(PersistenceError::database)?
        } else {
            let query = format!(
                "SELECT {HANDOFF_COLUMNS} FROM push_registration_handoff_intents \
                 WHERE source_station_id = $1 AND desired_state = 'revoked' \
                   AND status = 'awaiting_receipt' \
                 ORDER BY updated_at, push_registration_handle LIMIT $2"
            );
            sql_query(query)
                .bind::<Text, _>(source_station_id)
                .bind::<BigInt, _>(limit)
                .load::<HandoffIntentRow>(&mut conn)
                .await
                .map_err(PersistenceError::database)?
        };
        rows.into_iter().map(TryInto::try_into).collect()
    }

    async fn commit_verified_active_receipt_and_push_route(
        &self,
        source_station_id: &DidCoreId,
        local_route: &PushRegistrationHandoffRouteLocator,
        push_registration_handle: &PushRegistrationId,
        expected_request_digest: &Hash,
        receipt: &PushRegistrationInstallationReceipt,
        authorization: &coland_storage::DeviceRevocationGateSelector,
        registration: &PushRegistrationRecord,
        session_revocation_ref: Option<&str>,
        now: arkret_canonical::Timestamp,
    ) -> PersistenceResult<PushRegistrationHandoffReceiptWrite> {
        let source_station_id = source_station_id.clone();
        let local_route = local_route.clone();
        let push_registration_handle = push_registration_handle.clone();
        let expected_request_digest = expected_request_digest.clone();
        let receipt = receipt.clone();
        let authorization = authorization.clone();
        let registration = registration.clone();
        let session_revocation_ref = session_revocation_ref.map(str::to_owned);
        let account_lock_key =
            push_device_lock_key(&registration.account_id, registration.device_id.as_str());
        let route_lock_key = local_route_lock_key(&source_station_id, &local_route)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            // Account owner precedes every Device or private-route lock.
            // The remaining order is Device gate, account/device, route, intent.
            ensure_active_account_in_transaction(conn, &registration.account_id).await?;
            crate::device_revocations::lock_artifact_devices_in_transaction(
                conn,
                &[&authorization],
            )
            .await?;
            crate::ensure_gate_allowed_in_transaction(conn, &authorization).await?;
            if let Some(revocation_ref) = &session_revocation_ref {
                ensure_logout_family_not_fenced(conn, revocation_ref).await?;
            }
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&account_lock_key)
                .execute(conn)
                .await?;
            sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind::<Text, _>(&route_lock_key)
                .execute(conn)
                .await?;
            let record = load_intent(conn, &source_station_id, &push_registration_handle, true)
                .await?
                .ok_or_else(|| {
                    PersistenceError::NotFound(
                        "push registration handoff desired intent".to_owned(),
                    )
                })?;
            if record.local_route != local_route {
                return Err(PersistenceError::Conflict(
                    "cas_conflict: push handoff intent belongs to another local route".to_owned(),
                )
                .into());
            }
            record.validate_active_local_registration(&authorization, &registration)?;
            let outcome = apply_verified_push_registration_receipt(
                &record,
                &expected_request_digest,
                &receipt,
                now,
            )?;
            let mode = match &outcome {
                PushRegistrationHandoffReceiptWrite::Stored(_) => {
                    PushDeviceRouteWriteMode::AllowReplace
                }
                PushRegistrationHandoffReceiptWrite::ExactReplay(_) => {
                    PushDeviceRouteWriteMode::RequireExact
                }
            };
            write_push_device_route_in_transaction(
                conn,
                &authorization,
                registration,
                now,
                mode,
                true,
            )
            .await?;
            if matches!(&outcome, PushRegistrationHandoffReceiptWrite::Stored(_)) {
                retire_superseded_installation(conn, &record, &receipt).await?;
            }
            store_receipt_transition(
                conn,
                &source_station_id,
                &push_registration_handle,
                &expected_request_digest,
                &outcome,
            )
            .await?;
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arkret_push::PushRegistrationHandoffState;
    use arkret_wire::{AccountId, Audience, DeviceId, DidUrl, PayloadProof};
    use coland_storage::{DeviceRevocationStore, PushDeviceStore};
    use serde_json::json;
    use tokio::sync::Barrier;

    use super::*;
    use crate::device_authorization_history::did_web_station;
    use crate::pcr_genesis::PcrGenesisFixture;
    use crate::{PgDeviceRevocationStore, PgPersistenceStore, PgPushDeviceStore};

    fn active_request() -> PushRegistrationHandoffRequestBody {
        active_request_with_id("registration_0123456789abcdef", None)
    }

    fn active_request_with_id(
        push_registration_handle: &str,
        supersedes_push_registration_handle: Option<&PushRegistrationId>,
    ) -> PushRegistrationHandoffRequestBody {
        serde_json::from_value(json!({
            "push_registration_handle": push_registration_handle,
            "push_target_id": "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "state": "active",
            "push_key": "provider-secret",
            "platform": "apns",
            "app_id": "com.example.app",
            "visible_notification_opted_in": false,
            "supersedes_push_registration_handle": supersedes_push_registration_handle
        }))
        .unwrap()
    }

    fn local_route_for_account(
        account_id: AccountId,
        device_id: DeviceId,
        destination: &DidCoreId,
    ) -> PushRegistrationHandoffRouteLocator {
        PushRegistrationHandoffRouteLocator {
            account_id,
            device_id,
            push_route: "com.example.app".to_owned(),
            destination_gateway_id: destination.clone(),
        }
    }

    async fn seed_account(pool: &PgPool, account: &AccountId) {
        let mut conn = pg_conn(pool).await.unwrap();
        sql_query(
            "INSERT INTO accounts (principal_id, station_id) VALUES ($1, $2) \
             ON CONFLICT (station_id, principal_id) DO NOTHING",
        )
        .bind::<Text, _>(&account.principal_id)
        .bind::<Text, _>(&account.station_id)
        .execute(&mut conn)
        .await
        .unwrap();
    }

    /// Admit a genuinely signed PCR genesis at `source` and return the local
    /// route of its founding device with the selector the Station accepted.
    async fn accepted_local_route(
        pool: &PgPool,
        source: &DidCoreId,
        destination: &DidCoreId,
    ) -> (
        PushRegistrationHandoffRouteLocator,
        coland_storage::DeviceRevocationGateSelector,
    ) {
        {
            let mut conn = pool.get().await.unwrap();
            sql_query(
                "INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1) \
                 ON CONFLICT(singleton) DO NOTHING",
            )
            .bind::<Text, _>(source.as_str())
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        let fixture = PcrGenesisFixture::new(did_web_station(source));
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let route = local_route_for_account(
            fixture.history.account.clone(),
            fixture.history.founding_device_id.clone(),
            destination,
        );
        seed_account(pool, &route.account_id).await;
        (route, authorization)
    }

    fn client_input_digest(byte: char) -> Hash {
        Hash::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn active_request_for_device(
        registration_id: &str,
        device_id: &DeviceId,
        push_target_id: &str,
        push_key: &str,
    ) -> PushRegistrationHandoffRequestBody {
        active_request_for_route(
            registration_id,
            device_id,
            push_target_id,
            push_key,
            "com.example.app",
        )
    }

    fn active_request_for_route(
        registration_id: &str,
        device_id: &DeviceId,
        push_target_id: &str,
        push_key: &str,
        app_id: &str,
    ) -> PushRegistrationHandoffRequestBody {
        active_request_for_route_superseding(
            registration_id,
            device_id,
            push_target_id,
            push_key,
            app_id,
            None,
        )
    }

    fn active_request_expiring_at(
        registration_id: &str,
        device_id: &DeviceId,
        push_target_id: &str,
        push_key: &str,
        expires_at: arkret_canonical::Timestamp,
    ) -> PushRegistrationHandoffRequestBody {
        let mut value = serde_json::to_value(active_request_for_device(
            registration_id,
            device_id,
            push_target_id,
            push_key,
        ))
        .unwrap();
        value["expires_at"] =
            Value::String(arkret_canonical::format_timestamp_canonical(expires_at));
        serde_json::from_value(value).unwrap()
    }

    fn active_request_for_route_superseding(
        push_registration_handle: &str,
        _device_id: &DeviceId,
        push_target_id: &str,
        push_key: &str,
        app_id: &str,
        supersedes_push_registration_handle: Option<&PushRegistrationId>,
    ) -> PushRegistrationHandoffRequestBody {
        serde_json::from_value(json!({
            "push_registration_handle": push_registration_handle,
            "push_target_id": push_target_id,
            "state": "active",
            "push_key": push_key,
            "platform": "apns",
            "app_id": app_id,
            "visible_notification_opted_in": false,
            "supersedes_push_registration_handle": supersedes_push_registration_handle
        }))
        .unwrap()
    }

    fn local_registration(
        account_id: &AccountId,
        device_id: &DeviceId,
        request: &PushRegistrationHandoffRequestBody,
    ) -> PushRegistrationRecord {
        let PushRegistrationHandoffRequestBody::Active {
            push_registration_handle,
            push_target_id,
            push_key,
            platform,
            app_id,
            visible_notification_opt_in,
            expires_at,
            ..
        } = request
        else {
            panic!("test registration request must be active")
        };
        PushRegistrationRecord {
            push_registration_handle: arkret_wire::OpaqueLocalId::new(
                push_registration_handle.as_str(),
            )
            .unwrap(),
            account_id: account_id.clone(),
            device_id: device_id.clone(),
            push_gateway: "https://push.example/".to_owned(),
            push_key: push_key.clone(),
            platform: platform.clone(),
            app_id: app_id.clone(),
            visible_notification_opt_in: *visible_notification_opt_in,
            push_route: "com.example.app".to_owned(),
            push_target_id: push_target_id.clone(),
            salt_epoch_id: "ak.push.salt_epoch.42".to_owned(),
            expires_at: *expires_at,
            retained_push_targets: Vec::new(),
        }
    }

    #[derive(QueryableByName)]
    struct StoredPushRoute {
        #[diesel(sql_type = Jsonb)]
        payload: Value,
        #[diesel(sql_type = Timestamptz)]
        updated_at: arkret_canonical::Timestamp,
    }

    async fn stored_push_route(
        pool: &PgPool,
        route: &PushRegistrationHandoffRouteLocator,
    ) -> Option<StoredPushRoute> {
        let account = serde_json::to_value(&route.account_id).unwrap();
        let mut conn = pool.get().await.unwrap();
        sql_query(
            "SELECT payload, updated_at FROM push_devices \
             WHERE payload->'account_id'=$1 AND device_id=$2 \
               AND payload->>'push_route'=$3",
        )
        .bind::<Jsonb, _>(&account)
        .bind::<Text, _>(route.device_id.as_str())
        .bind::<Text, _>(&route.push_route)
        .get_result::<StoredPushRoute>(&mut *conn)
        .await
        .optional()
        .unwrap()
    }

    async fn install_public_route(
        store: &PgPushRegistrationHandoffStore,
        station_id: &DidCoreId,
        route: &PushRegistrationHandoffRouteLocator,
        authorization: &coland_storage::DeviceRevocationGateSelector,
        request: &PushRegistrationHandoffRequestBody,
        client_digest: &Hash,
        at: arkret_canonical::Timestamp,
    ) {
        store
            .ensure_desired_intent(
                station_id,
                route,
                authorization,
                client_digest,
                request,
                None,
                at,
            )
            .await
            .unwrap();
        let receipt = receipt_for(
            request,
            station_id,
            &route.destination_gateway_id,
            at + jiff::SignedDuration::from_millis(1),
        );
        let mut registration = local_registration(&route.account_id, &route.device_id, request);
        registration.push_route = route.push_route.clone();
        store
            .commit_verified_active_receipt_and_push_route(
                station_id,
                route,
                request.push_registration_handle(),
                &request.request_digest().unwrap(),
                &receipt,
                authorization,
                &registration,
                None,
                at + jiff::SignedDuration::from_millis(2),
            )
            .await
            .unwrap();
    }

    fn receipt_for(
        request: &PushRegistrationHandoffRequestBody,
        source: &DidCoreId,
        destination: &DidCoreId,
        stored_at: arkret_canonical::Timestamp,
    ) -> PushRegistrationInstallationReceipt {
        let mut receipt = PushRegistrationInstallationReceipt {
            push_registration_handle: request.push_registration_handle().clone(),
            push_target_id: request.push_target_id().clone(),
            state: request.state(),
            request_digest: request.request_digest().unwrap(),
            source_station_id: source.clone(),
            destination_gateway_id: destination.clone(),
            stored_at,
            proof: PayloadProof {
                verification_method: DidUrl::new(format!(
                    "did:{}#push-receipt-key",
                    destination
                        .as_str()
                        .strip_prefix("ak:did_core:")
                        .expect("test destination is a projected DID")
                ))
                .unwrap(),
                payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).unwrap()),
                created_at: stored_at,
                domain: None,
                audience: Some(Audience::Single(source.as_str().to_owned())),
                proof_purpose: None,
                signature: Some(
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        [7_u8; 64],
                    ))
                    .unwrap()
                    .into_string(),
                ),
            },
        };
        receipt.proof.payload_digest = Some(receipt.expected_payload_digest().unwrap());
        receipt
    }

    #[tokio::test]
    async fn target_rotation_retires_only_exact_route_and_recovers_terminal_receipt() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .unwrap();
        let gateway = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let mut route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &gateway,
        );
        route.push_route = "gateway:channel-one".to_owned();
        let mut other_route = route.clone();
        other_route.destination_gateway_id =
            DidCoreId::new("ak:did_core:web:gateway-two.example").unwrap();
        other_route.push_route = "gateway:channel-two".to_owned();
        let at = "2026-12-03T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let request = active_request_for_device(
            "registration_1111111111111111",
            &route.device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "active-provider-token",
        );
        let other = active_request_for_device(
            "registration_2222222222222222",
            &route.device_id,
            "ak:pseudonym:push:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "other-provider-token",
        );
        install_public_route(
            &store,
            &station,
            &route,
            &authorization,
            &request,
            &client_input_digest('a'),
            at,
        )
        .await;
        install_public_route(
            &store,
            &station,
            &other_route,
            &authorization,
            &other,
            &client_input_digest('b'),
            at,
        )
        .await;
        let snapshot = store
            .get_intent(&station, request.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        let mut wrong = snapshot.clone();
        wrong.local_route = other_route.clone();
        assert!(
            store
                .retire_public_push_registration(&wrong, at)
                .await
                .is_err()
        );
        assert!(stored_push_route(&pool, &route).await.is_some());
        let retired = store
            .retire_public_push_registration(&snapshot, at)
            .await
            .unwrap();
        assert!(stored_push_route(&pool, &route).await.is_none());
        assert!(stored_push_route(&pool, &other_route).await.is_some());
        assert_eq!(
            retired.desired_state,
            arkret_push::PushRegistrationHandoffState::Revoked
        );
        assert!(
            !String::from_utf8(retired.canonical_request.clone())
                .unwrap()
                .contains("active-provider-token")
        );
        drop(store);
        let cold = PgPushRegistrationHandoffStore { pool: pool.clone() };
        assert_eq!(
            cold.retire_public_push_registration(
                &snapshot,
                at + jiff::SignedDuration::from_secs(1)
            )
            .await
            .unwrap(),
            retired
        );
        let revoke = retired.request().unwrap();
        let receipt = receipt_for(&revoke, &station, &gateway, at);
        cold.commit_verified_receipt(
            &station,
            &retired.push_registration_handle,
            &retired.request_digest,
            &receipt,
            at,
        )
        .await
        .unwrap();
        let verified = cold
            .retire_public_push_registration(&snapshot, at + jiff::SignedDuration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(verified.receipt, Some(receipt));
        assert_eq!(verified.canonical_request, retired.canonical_request);
        assert!(
            cold.ensure_desired_intent(
                &station,
                &route,
                &authorization,
                &client_input_digest('a'),
                &request,
                None,
                at
            )
            .await
            .is_err(),
            "late active replay cannot revive the retired installation"
        );
        let next = active_request_for_device(
            "registration_3333333333333333",
            &route.device_id,
            "ak:pseudonym:push:lg8aqJ2eJjms1GQpkzloxGn8F802f8RfmfmfsC85eRo",
            "active-provider-token",
        );
        install_public_route(
            &cold,
            &station,
            &route,
            &authorization,
            &next,
            &client_input_digest('c'),
            at + jiff::SignedDuration::from_secs(3),
        )
        .await;
        let delayed = cold
            .begin_public_push_unregistration(
                &route.account_id,
                &route.device_id,
                Some(retired.push_registration_handle.as_str()),
                None,
                at + jiff::SignedDuration::from_secs(4),
            )
            .await
            .unwrap();
        assert!(delayed.is_empty());
        cold.begin_public_push_unregistration(
            &route.account_id,
            &route.device_id,
            None,
            Some(at + jiff::SignedDuration::from_secs(2)),
            at + jiff::SignedDuration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(stored_push_route(&pool, &route).await.is_some());
        let delivery = PgPushDeviceStore { pool }.snapshot_all().await.unwrap();
        assert_eq!(delivery.len(), 1);
        assert!(
            delivery
                .iter()
                .any(|row| row["push_target_id"] == next.push_target_id().as_str())
        );
        assert!(
            !delivery
                .iter()
                .any(|row| row["push_target_id"] == other.push_target_id().as_str())
        );
    }

    #[tokio::test]
    async fn hard_logout_family_fence_survives_retry_and_restart_scan() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &destination).await;
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let active = active_request();
        let at = arkret_canonical::Timestamp::now();
        store
            .ensure_desired_intent(
                &source,
                &route,
                &authorization,
                &client_input_digest('1'),
                &active,
                Some("org.arkret.coauth.browser_session:fixture"),
                at,
            )
            .await
            .unwrap();
        let record = PushHardLogoutJournalRecord {
            grant_token_digest: "grant-digest-one".to_owned(),
            revocation_ref: "org.arkret.coauth.browser_session:fixture".to_owned(),
            account_id: route.account_id.clone(),
            device_id: route.device_id.clone(),
            cnf_jkt: "fixture-jkt".to_owned(),
            auth_side_confirmed: false,
            completed_at: None,
            created_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
        };
        assert_eq!(
            store.reserve_hard_logout_journal(&record).await.unwrap(),
            record
        );
        assert_eq!(
            store.reserve_hard_logout_journal(&record).await.unwrap(),
            record
        );
        let mut changed = record.clone();
        changed.grant_token_digest = "grant-digest-two".to_owned();
        changed.device_id =
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000002").unwrap();
        assert!(matches!(
            store.reserve_hard_logout_journal(&changed).await,
            Err(PersistenceError::Conflict(_))
        ));
        changed.device_id = record.device_id.clone();
        changed.account_id.principal_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        assert!(matches!(
            store.reserve_hard_logout_journal(&changed).await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &client_input_digest('1'),
                    &active_request(),
                    Some(&record.revocation_ref),
                    arkret_canonical::Timestamp::now(),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let receipt = receipt_for(&active, &source, &destination, at);
        let registration = local_registration(&route.account_id, &route.device_id, &active);
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &source,
                    &route,
                    active.push_registration_handle(),
                    &active.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    Some(&record.revocation_ref),
                    at,
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        store
            .mark_hard_logout_auth_confirmed(&record.grant_token_digest)
            .await
            .unwrap();
        let restarted_store = PgPushRegistrationHandoffStore { pool };
        let pending = restarted_store
            .pending_confirmed_hard_logouts(None, 64)
            .await
            .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].grant_token_digest, record.grant_token_digest);
        restarted_store
            .mark_hard_logout_completed(
                &record.grant_token_digest,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .unwrap();
        assert!(
            restarted_store
                .pending_confirmed_hard_logouts(None, 64)
                .await
                .unwrap()
                .is_empty()
        );
        let mut rotated = record.clone();
        rotated.grant_token_digest.push_str("-rotated");
        rotated.created_at += jiff::SignedDuration::from_hours(1);
        let replay = restarted_store
            .reserve_hard_logout_journal(&rotated)
            .await
            .unwrap();
        assert_eq!(replay.created_at, record.created_at);
        assert!(replay.auth_side_confirmed && replay.completed_at.is_some());
    }

    #[tokio::test]
    async fn erasure_blocks_new_push_revocations_but_preserves_installed_route_cleanup() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let gateway = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &gateway).await;
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let active = active_request();
        let at = arkret_canonical::Timestamp::now();
        install_public_route(
            &store,
            &source,
            &route,
            &authorization,
            &active,
            &client_input_digest('1'),
            at,
        )
        .await;

        // A terminal projection for the same principal at another Station
        // cannot suppress the local Station's first intent.
        let mut other = route.account_id.clone();
        other.station_id = DidCoreId::new("ak:did_core:web:other.example").unwrap();
        seed_account(&pool, &other).await;
        let mut conn = pg_conn(&pool).await.unwrap();
        let terminal = "INSERT INTO account_lifecycle(account_pk,state,changed_at)
            SELECT pk,'erasure_pending',NOW() FROM accounts WHERE principal_id=$1 AND station_id=$2";
        assert_eq!(
            sql_query(terminal)
                .bind::<Text, _>(&other.principal_id)
                .bind::<Text, _>(&other.station_id)
                .execute(&mut *conn)
                .await
                .unwrap(),
            1
        );
        let mut separate = route.clone();
        separate.push_route = "com.example.other".into();
        let revoke = |handle: &str| PushRegistrationHandoffRequestBody::Revoked {
            push_registration_handle: PushRegistrationId::new(handle).unwrap(),
            push_target_id: active.push_target_id().clone(),
        };
        let allowed = revoke("registration_bbbbbbbbbbbbbbbb");
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &separate,
                    &authorization,
                    &client_input_digest('2'),
                    &allowed,
                    None,
                    at
                )
                .await
                .unwrap(),
            PushRegistrationHandoffIntentWrite::Created(_)
        ));

        assert_eq!(
            sql_query(terminal)
                .bind::<Text, _>(&route.account_id.principal_id)
                .bind::<Text, _>(&source)
                .execute(&mut *conn)
                .await
                .unwrap(),
            1
        );
        drop(conn);
        let late = revoke("registration_cccccccccccccccc");
        // The same route and digest with a different handle must not take
        // the pending route's replay path after the Account terminal.
        let denied = store
            .ensure_desired_intent(
                &source,
                &separate,
                &authorization,
                &client_input_digest('2'),
                &late,
                None,
                at,
            )
            .await
            .unwrap_err();
        assert_eq!(
            denied.conflict_code(),
            Some(coland_storage::ConflictCode::AccountErased)
        );
        assert!(
            store
                .get_intent(&source, late.push_registration_handle())
                .await
                .unwrap()
                .is_none()
        );

        let now = at + jiff::SignedDuration::from_secs(1);
        store
            .begin_public_push_account_deactivation(&route.account_id, now)
            .await
            .unwrap();
        assert!(stored_push_route(&pool, &route).await.is_none());
        let original = store
            .get_intent(&source, active.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            original.desired_state,
            PushRegistrationHandoffState::Revoked
        );
        let replay = store
            .ensure_desired_intent(
                &source,
                &route,
                &authorization,
                &original.client_input_digest,
                &original.request().unwrap(),
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            replay,
            PushRegistrationHandoffIntentWrite::ExactReplay(original)
        );
    }

    #[tokio::test]
    async fn first_push_revocation_waits_for_the_exact_account_erasure_fence() {
        use crate::account_content_delivery::DeliveryGuard;
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let gateway = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &gateway).await;
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let active = active_request();
        let revoke = PushRegistrationHandoffRequestBody::Revoked {
            push_registration_handle: active.push_registration_handle().clone(),
            push_target_id: active.push_target_id().clone(),
        };
        let mut terminal = DeliveryGuard::begin(&pool).await.unwrap();
        crate::pcr_private_authority::lock_account_private_tuple_for_erasure(
            terminal.connection(),
            &route.account_id,
        )
        .await
        .unwrap();
        // Do not lock the Account row until the competing writer really
        // waits on the tuple fence. Its next statement must see our commit.
        let commit = async {
            let waiting = async {
                loop {
                    let blocked = sql_query(
                        "SELECT EXISTS(SELECT 1 FROM pg_locks
                        WHERE locktype='advisory' AND NOT granted
                        AND pg_backend_pid()=ANY(pg_blocking_pids(pid))) AS present",
                    )
                    .get_result::<crate::query_rows::ExistsRow>(terminal.connection())
                    .await
                    .unwrap();
                    if blocked.present {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), waiting)
                .await
                .expect("first revoke must serialize with account erasure");
            assert_eq!(sql_query("INSERT INTO account_lifecycle(account_pk,state,changed_at)
                    SELECT pk,'erasure_pending',NOW() FROM accounts WHERE principal_id=$1 AND station_id=$2")
                .bind::<Text,_>(&route.account_id.principal_id)
                .bind::<Text,_>(&source)
                .execute(terminal.connection()).await.unwrap(), 1);
            terminal.commit().await.unwrap();
        };
        let digest = client_input_digest('3');
        let write = store.ensure_desired_intent(
            &source,
            &route,
            &authorization,
            &digest,
            &revoke,
            None,
            arkret_canonical::Timestamp::now(),
        );
        let (attempt, ()) = tokio::join!(write, commit);
        assert_eq!(
            attempt.unwrap_err().conflict_code(),
            Some(coland_storage::ConflictCode::AccountErased)
        );
        assert!(
            store
                .get_intent(&source, revoke.push_registration_handle())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn inactive_account_cannot_create_or_install_a_public_handoff() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &destination).await;
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let active = active_request();
        let at = arkret_canonical::Timestamp::now();
        store
            .ensure_desired_intent(
                &source,
                &route,
                &authorization,
                &client_input_digest('1'),
                &active,
                None,
                at,
            )
            .await
            .unwrap();
        let mut conn = pg_conn(&pool).await.unwrap();
        sql_query(
            "INSERT INTO account_lifecycle (account_pk, state, changed_at) \
             SELECT pk, 'deactivated', $3 FROM accounts \
             WHERE principal_id = $1 AND station_id = $2",
        )
        .bind::<Text, _>(&route.account_id.principal_id)
        .bind::<Text, _>(&route.account_id.station_id)
        .bind::<Timestamptz, _>(at)
        .execute(&mut conn)
        .await
        .unwrap();
        let new_active = active_request_with_id(
            "registration_bbbbbbbbbbbbbbbb",
            Some(active.push_registration_handle()),
        );
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &client_input_digest('2'),
                    &new_active,
                    None,
                    at,
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let receipt = receipt_for(&active, &source, &destination, at);
        let registration = local_registration(&route.account_id, &route.device_id, &active);
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &source,
                    &route,
                    active.push_registration_handle(),
                    &active.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    at,
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert_eq!(
            store
                .begin_public_push_account_deactivation(&route.account_id, at)
                .await
                .unwrap(),
            1
        );
        let tombstone = store
            .get_intent(&source, active.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tombstone.desired_state,
            PushRegistrationHandoffState::Revoked
        );
        assert_eq!(
            tombstone.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
    }

    #[tokio::test]
    async fn deactivated_account_stops_public_delivery_before_revoke_fanout() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let request = active_request_for_device(
            "registration_9999999999999999",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
        );
        let at = arkret_canonical::Timestamp::now();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        install_public_route(
            &store,
            &station_id,
            &route,
            &authorization,
            &request,
            &client_input_digest('e'),
            at,
        )
        .await;
        let push = PgPushDeviceStore { pool: pool.clone() };
        assert_eq!(push.snapshot_all().await.unwrap().len(), 1);
        let mut conn = pg_conn(&pool).await.unwrap();
        sql_query(
            "INSERT INTO account_lifecycle (account_pk, state, changed_at) \
             SELECT pk, 'deactivated', $3 FROM accounts \
             WHERE principal_id = $1 AND station_id = $2",
        )
        .bind::<Text, _>(&source.account.principal_id)
        .bind::<Text, _>(&source.account.station_id)
        .bind::<Timestamptz, _>(at)
        .execute(&mut conn)
        .await
        .unwrap();
        drop(conn);
        assert!(stored_push_route(&pool, &route).await.is_some());
        assert!(
            push.snapshot_all().await.unwrap().is_empty(),
            "the durable account lifecycle gate must stop delivery before fanout"
        );
        assert_eq!(
            store
                .begin_public_push_account_deactivation(&source.account, at)
                .await
                .unwrap(),
            1
        );
        assert!(stored_push_route(&pool, &route).await.is_none());
        let tombstone = store
            .get_intent(&station_id, request.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            tombstone.desired_state,
            PushRegistrationHandoffState::Revoked
        );
        assert_eq!(
            tombstone.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
    }

    #[tokio::test]
    async fn concurrent_revoke_wins_over_active_receipt_and_late_receipt_fails_cas() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &destination).await;
        let active_client_digest = client_input_digest('1');
        let active = active_request();
        let active_digest = active.request_digest().unwrap();
        let started_at = arkret_canonical::Timestamp::now();
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &active_client_digest,
                    &active,
                    None,
                    started_at,
                )
                .await
                .unwrap(),
            PushRegistrationHandoffIntentWrite::Created(_)
        ));
        let revoked: PushRegistrationHandoffRequestBody = serde_json::from_value(json!({
            "push_registration_handle": active.push_registration_handle(),
            "push_target_id": active.push_target_id(),
            "state": "revoked"
        }))
        .unwrap();
        let receipt = receipt_for(
            &active,
            &source,
            &destination,
            started_at + jiff::SignedDuration::from_secs(1),
        );
        let barrier = Arc::new(Barrier::new(3));

        let revoke_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let source = source.clone();
            let route = route.clone();
            let authorization = authorization.clone();
            let revoked = revoked.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .ensure_desired_intent(
                        &source,
                        &route,
                        &authorization,
                        &client_input_digest('2'),
                        &revoked,
                        None,
                        started_at + jiff::SignedDuration::from_secs(2),
                    )
                    .await
            })
        };
        let receipt_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let source = source.clone();
            let registration_id = active.push_registration_handle().clone();
            let active_digest = active_digest.clone();
            let receipt = receipt.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .commit_verified_receipt(
                        &source,
                        &registration_id,
                        &active_digest,
                        &receipt,
                        started_at + jiff::SignedDuration::from_secs(2),
                    )
                    .await
            })
        };
        barrier.wait().await;
        assert!(matches!(
            revoke_task.await.unwrap().unwrap(),
            PushRegistrationHandoffIntentWrite::AdvancedToRevoked(_)
        ));
        let concurrent_receipt = receipt_task.await.unwrap();
        assert!(
            concurrent_receipt.is_ok()
                || matches!(concurrent_receipt, Err(PersistenceError::Conflict(_)))
        );

        let stored = store
            .get_intent(&source, active.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.desired_state, PushRegistrationHandoffState::Revoked);
        assert_eq!(
            stored.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
        assert!(stored.receipt.is_none());
        assert!(matches!(
            store
                .commit_verified_receipt(
                    &source,
                    active.push_registration_handle(),
                    &active_digest,
                    &receipt,
                    started_at + jiff::SignedDuration::from_secs(3),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &client_input_digest('2'),
                    &revoked,
                    None,
                    started_at + jiff::SignedDuration::from_secs(4),
                )
                .await
                .unwrap(),
            PushRegistrationHandoffIntentWrite::ExactReplay(_)
        ));
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &active_client_digest,
                    &active,
                    None,
                    started_at + jiff::SignedDuration::from_secs(5),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn concurrent_local_route_retry_reuses_pending_body_and_preserves_predecessor() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let source = DidCoreId::new("ak:did_core:web:source.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &source, &destination).await;
        let same_client_input = client_input_digest('3');
        let first = active_request_with_id("registration_aaaaaaaaaaaaaaaa", None);
        let retry = active_request_with_id("registration_bbbbbbbbbbbbbbbb", None);
        let started_at = arkret_canonical::Timestamp::now();
        let barrier = Arc::new(Barrier::new(3));

        let first_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let source = source.clone();
            let route = route.clone();
            let authorization = authorization.clone();
            let digest = same_client_input.clone();
            let request = first.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .ensure_desired_intent(
                        &source,
                        &route,
                        &authorization,
                        &digest,
                        &request,
                        None,
                        started_at,
                    )
                    .await
            })
        };
        let retry_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let source = source.clone();
            let route = route.clone();
            let authorization = authorization.clone();
            let digest = same_client_input.clone();
            let request = retry;
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .ensure_desired_intent(
                        &source,
                        &route,
                        &authorization,
                        &digest,
                        &request,
                        None,
                        started_at,
                    )
                    .await
            })
        };
        barrier.wait().await;
        let outcomes = [
            first_task.await.unwrap().unwrap(),
            retry_task.await.unwrap().unwrap(),
        ];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, PushRegistrationHandoffIntentWrite::Created(_)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(
                    outcome,
                    PushRegistrationHandoffIntentWrite::ExactReplay(_)
                ))
                .count(),
            1
        );
        let records = outcomes.map(|outcome| match outcome {
            PushRegistrationHandoffIntentWrite::Created(record)
            | PushRegistrationHandoffIntentWrite::ExactReplay(record) => record,
            PushRegistrationHandoffIntentWrite::AdvancedToRevoked(_) => {
                panic!("active retry advanced to revoked")
            }
        });
        assert_eq!(
            records[0].push_registration_handle,
            records[1].push_registration_handle
        );
        assert_eq!(records[0].canonical_request, records[1].canonical_request);
        assert_eq!(records[0].client_input_digest, same_client_input);

        let pending = store
            .lookup_local_route_intent(&source, &route)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pending.push_registration_handle,
            records[0].push_registration_handle
        );
        assert_eq!(
            pending.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );

        let successor_input = client_input_digest('4');
        let successor = active_request_with_id(
            "registration_cccccccccccccccc",
            Some(&pending.push_registration_handle),
        );
        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &successor_input,
                    &successor,
                    None,
                    started_at + jiff::SignedDuration::from_secs(1),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));

        let pending_request = pending.request().unwrap();
        let receipt = receipt_for(
            &pending_request,
            &source,
            &destination,
            started_at + jiff::SignedDuration::from_secs(2),
        );
        store
            .commit_verified_receipt(
                &source,
                &pending.push_registration_handle,
                &pending.request_digest,
                &receipt,
                started_at + jiff::SignedDuration::from_secs(2),
            )
            .await
            .unwrap();
        let predecessor = store
            .lookup_local_route_intent(&source, &route)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            predecessor.push_registration_handle,
            pending.push_registration_handle
        );
        assert_eq!(
            predecessor.status,
            PushRegistrationHandoffIntentStatus::ReceiptVerified
        );

        assert!(matches!(
            store
                .ensure_desired_intent(
                    &source,
                    &route,
                    &authorization,
                    &successor_input,
                    &successor,
                    None,
                    started_at + jiff::SignedDuration::from_secs(3),
                )
                .await
                .unwrap(),
            PushRegistrationHandoffIntentWrite::Created(_)
        ));
        let current = store
            .lookup_local_route_intent(&source, &route)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            &current.push_registration_handle,
            successor.push_registration_handle()
        );
        assert_eq!(
            current.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
        let retained = store
            .get_intent(&source, &predecessor.push_registration_handle)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            retained.status,
            PushRegistrationHandoffIntentStatus::ReceiptVerified
        );
    }

    #[tokio::test]
    async fn verified_receipt_and_local_route_replace_are_one_uow() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let request = active_request_for_device(
            "registration_dddddddddddddddd",
            &source.founding_device_id,
            "ak:pseudonym:push:lg8aqJ2eJjms1GQpkzloxGn8F802f8RfmfmfsC85eRo",
            "provider-token",
        );
        let registration =
            local_registration(&source.account, &source.founding_device_id, &request);
        let push_store = PgPushDeviceStore { pool: pool.clone() };
        let mut predecessor = registration.clone();
        predecessor.push_registration_handle =
            arkret_wire::OpaqueLocalId::new("push_registration:predecessor").unwrap();
        predecessor.push_target_id =
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8"
                .parse()
                .unwrap();
        predecessor.salt_epoch_id = "ak.push.salt_epoch.41".to_owned();
        push_store
            .register(&authorization, serde_json::to_value(&predecessor).unwrap())
            .await
            .unwrap();
        let before = stored_push_route(&pool, &route).await.unwrap();

        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let client_digest = client_input_digest('5');
        let started_at = "2026-09-22T12:00:00.123Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        store
            .ensure_desired_intent(
                &station_id,
                &route,
                &authorization,
                &client_digest,
                &request,
                None,
                started_at,
            )
            .await
            .unwrap();
        let receipt = receipt_for(
            &request,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_secs(1),
        );

        let stale_digest = client_input_digest('f');
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &stale_digest,
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(2),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let after_stale = stored_push_route(&pool, &route).await.unwrap();
        assert_eq!(after_stale.payload, before.payload);
        assert_eq!(after_stale.updated_at, before.updated_at);

        let mut wrong_receipt = receipt.clone();
        wrong_receipt.destination_gateway_id =
            DidCoreId::new("ak:did_core:web:wrong-gateway.example").unwrap();
        assert!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &wrong_receipt,
                    &authorization,
                    &registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(2),
                )
                .await
                .is_err()
        );
        let after_wrong_receipt = stored_push_route(&pool, &route).await.unwrap();
        assert_eq!(after_wrong_receipt.payload, before.payload);
        assert_eq!(after_wrong_receipt.updated_at, before.updated_at);
        let mut wrong_local_route = registration.clone();
        wrong_local_route.push_route = "other.app".to_owned();
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &wrong_local_route,
                    None,
                    started_at + jiff::SignedDuration::from_secs(2),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let after_wrong_route = stored_push_route(&pool, &route).await.unwrap();
        assert_eq!(after_wrong_route.payload, before.payload);
        assert_eq!(after_wrong_route.updated_at, before.updated_at);
        assert_eq!(
            store
                .get_intent(&station_id, request.push_registration_handle())
                .await
                .unwrap()
                .unwrap()
                .status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );

        assert_eq!(
            store
                .frozen_registration(
                    &station_id,
                    request.push_registration_handle(),
                    &client_digest
                )
                .await
                .unwrap(),
            None
        );

        let stored = store
            .commit_verified_active_receipt_and_push_route(
                &station_id,
                &route,
                request.push_registration_handle(),
                &request.request_digest().unwrap(),
                &receipt,
                &authorization,
                &registration,
                None,
                started_at + jiff::SignedDuration::from_secs(3),
            )
            .await
            .unwrap();
        assert!(matches!(
            stored,
            PushRegistrationHandoffReceiptWrite::Stored(_)
        ));
        let frozen = store
            .frozen_registration(
                &station_id,
                request.push_registration_handle(),
                &client_digest,
            )
            .await
            .unwrap();
        assert_eq!(
            frozen,
            Some((registration.push_target_id.clone(), registration.expires_at))
        );
        assert!(matches!(
            store
                .frozen_registration(
                    &station_id,
                    request.push_registration_handle(),
                    &stale_digest
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let installed = stored_push_route(&pool, &route).await.unwrap();
        let installed_registration: PushRegistrationRecord = serde_json::from_value(
            crate::push_secrets::reveal(installed.payload.clone(), true).unwrap(),
        )
        .unwrap();
        assert_eq!(
            installed_registration.push_registration_handle.as_str(),
            request.push_registration_handle().as_str()
        );
        assert_eq!(installed_registration.retained_push_targets.len(), 1);
        assert_eq!(
            installed_registration.retained_push_targets[0].push_target_id,
            predecessor.push_target_id
        );
        assert_eq!(
            store
                .get_intent(&station_id, request.push_registration_handle())
                .await
                .unwrap()
                .unwrap()
                .status,
            PushRegistrationHandoffIntentStatus::ReceiptVerified
        );

        let replay = store
            .commit_verified_active_receipt_and_push_route(
                &station_id,
                &route,
                request.push_registration_handle(),
                &request.request_digest().unwrap(),
                &receipt,
                &authorization,
                &registration,
                None,
                started_at + jiff::SignedDuration::from_secs(4),
            )
            .await
            .unwrap();
        assert!(matches!(
            replay,
            PushRegistrationHandoffReceiptWrite::ExactReplay(_)
        ));
        let after_replay = stored_push_route(&pool, &route).await.unwrap();
        assert_eq!(after_replay.payload, installed.payload);
        assert_eq!(after_replay.updated_at, installed.updated_at);

        let successor = active_request_for_device(
            "registration_eeeeeeeeeeeeeeee",
            &source.founding_device_id,
            "ak:pseudonym:push:7EMHE3J_lA1FENBqXW-mmf4Ku3gfVeCu5N73ThBrOEg",
            "replacement-token",
        );
        let successor_registration =
            local_registration(&source.account, &source.founding_device_id, &successor);
        store
            .ensure_desired_intent(
                &station_id,
                &route,
                &authorization,
                &client_input_digest('6'),
                &successor,
                None,
                started_at + jiff::SignedDuration::from_secs(5),
            )
            .await
            .unwrap();
        PgDeviceRevocationStore { pool: pool.clone() }
            .commit_revocation(&coland_storage::DeviceRevocationTransition {
                selector: authorization.clone(),
                revoke_ref: authorization.authorization_ref.clone(),
                committed_at: started_at + jiff::SignedDuration::from_secs(6),
            })
            .await
            .unwrap();
        assert_eq!(
            store
                .frozen_registration(
                    &station_id,
                    request.push_registration_handle(),
                    &client_digest
                )
                .await
                .unwrap(),
            frozen
        );
        let successor_receipt = receipt_for(
            &successor,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_secs(7),
        );
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    successor.push_registration_handle(),
                    &successor.request_digest().unwrap(),
                    &successor_receipt,
                    &authorization,
                    &successor_registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(8),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(stored_push_route(&pool, &route).await.is_none());
        let successor_after_revoke = store
            .get_intent(&station_id, successor.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            successor_after_revoke.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
        assert_eq!(
            successor_after_revoke.desired_state,
            PushRegistrationHandoffState::Revoked
        );
    }

    #[tokio::test]
    async fn public_unregistration_filters_routes_and_retains_exact_revoke_outbox() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route_a = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let mut route_b = route_a.clone();
        route_b.push_route = "com.example.voip".to_owned();
        let request_a = active_request_for_route(
            "registration_1111111111111111",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token-a",
            "com.example.app",
        );
        let request_b = active_request_for_route(
            "registration_2222222222222222",
            &source.founding_device_id,
            "ak:pseudonym:push:7EMHE3J_lA1FENBqXW-mmf4Ku3gfVeCu5N73ThBrOEg",
            "provider-token-b",
            "com.example.voip",
        );
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let started_at = "2026-09-23T00:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        install_public_route(
            &store,
            &station_id,
            &route_a,
            &authorization,
            &request_a,
            &client_input_digest('a'),
            started_at,
        )
        .await;
        install_public_route(
            &store,
            &station_id,
            &route_b,
            &authorization,
            &request_b,
            &client_input_digest('b'),
            started_at + jiff::SignedDuration::from_secs(1),
        )
        .await;

        let successor = active_request_for_route_superseding(
            "registration_aaaaaaaaaaaaaaaa",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token-a",
            "com.example.app",
            Some(request_a.push_registration_handle()),
        );
        store
            .ensure_desired_intent(
                &station_id,
                &route_a,
                &authorization,
                &client_input_digest('d'),
                &successor,
                None,
                started_at + jiff::SignedDuration::from_secs(2),
            )
            .await
            .unwrap();
        let other_destination = DidCoreId::new("ak:did_core:web:gateway-two.example").unwrap();
        let mut other_gateway_route = route_a.clone();
        other_gateway_route.destination_gateway_id = other_destination;
        let other_gateway_pending = active_request_for_route(
            "registration_bbbbbbbbbbbbbbbb",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token-a",
            "com.example.app",
        );
        store
            .ensure_desired_intent(
                &station_id,
                &other_gateway_route,
                &authorization,
                &client_input_digest('e'),
                &other_gateway_pending,
                None,
                started_at + jiff::SignedDuration::from_secs(3),
            )
            .await
            .unwrap();

        let mut revoked = Vec::new();
        for installation in [&request_a, &successor, &other_gateway_pending] {
            revoked.extend(
                store
                    .begin_public_push_unregistration(
                        &source.account,
                        &source.founding_device_id,
                        Some(installation.push_registration_handle().as_str()),
                        None,
                        started_at + jiff::SignedDuration::from_secs(4),
                    )
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(revoked.len(), 3);
        assert!(revoked.iter().all(|record| {
            record.desired_state == PushRegistrationHandoffState::Revoked
                && record.device_authorization == authorization
        }));
        assert!(stored_push_route(&pool, &route_a).await.is_none());
        assert!(stored_push_route(&pool, &route_b).await.is_some());

        let due = store
            .list_awaiting_revoked_intents(&station_id, None, 10)
            .await
            .unwrap();
        let first_page = store
            .list_awaiting_revoked_intents(&station_id, None, 1)
            .await
            .unwrap();
        assert_eq!(first_page.len(), 1);
        let cursor = PushRegistrationHandoffRetryCursor::after(&first_page[0]);
        let next_page = store
            .list_awaiting_revoked_intents(&station_id, Some(&cursor), 10)
            .await
            .unwrap();
        assert_eq!(next_page.len(), due.len() - 1);
        assert!(next_page.iter().all(|record| {
            record.updated_at > cursor.updated_at
                || (record.updated_at == cursor.updated_at
                    && record.push_registration_handle > cursor.push_registration_handle)
        }));
        let mut due_ids = due
            .iter()
            .map(|record| record.push_registration_handle.as_str())
            .collect::<Vec<_>>();
        due_ids.sort_unstable();
        assert_eq!(
            due_ids,
            vec![
                request_a.push_registration_handle().as_str(),
                successor.push_registration_handle().as_str(),
                other_gateway_pending.push_registration_handle().as_str(),
            ]
        );
        let mut retry = Vec::new();
        for installation in [&request_a, &successor, &other_gateway_pending] {
            retry.extend(
                store
                    .begin_public_push_unregistration(
                        &source.account,
                        &source.founding_device_id,
                        Some(installation.push_registration_handle().as_str()),
                        None,
                        started_at + jiff::SignedDuration::from_secs(5),
                    )
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(retry.len(), revoked.len());
        assert!(retry.iter().all(|replayed| {
            revoked.iter().any(|first| {
                first.push_registration_handle == replayed.push_registration_handle
                    && first.canonical_request == replayed.canonical_request
            })
        }));
        let active_receipt = receipt_for(
            &request_a,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_secs(6),
        );
        assert!(matches!(
            store
                .commit_verified_receipt(
                    &station_id,
                    request_a.push_registration_handle(),
                    &request_a.request_digest().unwrap(),
                    &active_receipt,
                    started_at + jiff::SignedDuration::from_secs(7),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let successor_receipt = receipt_for(
            &successor,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_secs(6),
        );
        let successor_registration =
            local_registration(&source.account, &source.founding_device_id, &successor);
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route_a,
                    successor.push_registration_handle(),
                    &successor.request_digest().unwrap(),
                    &successor_receipt,
                    &authorization,
                    &successor_registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(7),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        let other_gateway_receipt = receipt_for(
            &other_gateway_pending,
            &station_id,
            &other_gateway_route.destination_gateway_id,
            started_at + jiff::SignedDuration::from_secs(6),
        );
        let other_gateway_registration = local_registration(
            &source.account,
            &source.founding_device_id,
            &other_gateway_pending,
        );
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &other_gateway_route,
                    other_gateway_pending.push_registration_handle(),
                    &other_gateway_pending.request_digest().unwrap(),
                    &other_gateway_receipt,
                    &authorization,
                    &other_gateway_registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(7),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(stored_push_route(&pool, &route_a).await.is_none());
        assert!(
            stored_push_route(&pool, &other_gateway_route)
                .await
                .is_none()
        );

        let predecessor_revoke = retry
            .iter()
            .find(|record| record.push_registration_handle == *request_a.push_registration_handle())
            .unwrap();
        let predecessor_revoke_request = predecessor_revoke.request().unwrap();
        let predecessor_revoke_receipt = receipt_for(
            &predecessor_revoke_request,
            &station_id,
            &predecessor_revoke.destination_gateway_id,
            started_at + jiff::SignedDuration::from_secs(8),
        );
        store
            .commit_verified_receipt(
                &station_id,
                &predecessor_revoke.push_registration_handle,
                &predecessor_revoke.request_digest,
                &predecessor_revoke_receipt,
                started_at + jiff::SignedDuration::from_secs(8),
            )
            .await
            .unwrap();
        let mut remaining = Vec::new();
        for installation in [&request_a, &successor, &other_gateway_pending] {
            remaining.extend(
                store
                    .begin_public_push_unregistration(
                        &source.account,
                        &source.founding_device_id,
                        Some(installation.push_registration_handle().as_str()),
                        None,
                        started_at + jiff::SignedDuration::from_secs(9),
                    )
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            remaining.len(),
            2,
            "confirmed revokes leave only retryable peers"
        );
        for record in remaining {
            let request = record.request().unwrap();
            let receipt = receipt_for(
                &request,
                &station_id,
                &record.destination_gateway_id,
                started_at + jiff::SignedDuration::from_secs(10),
            );
            store
                .commit_verified_receipt(
                    &station_id,
                    &record.push_registration_handle,
                    &record.request_digest,
                    &receipt,
                    started_at + jiff::SignedDuration::from_secs(10),
                )
                .await
                .unwrap();
        }
        assert!(
            store
                .begin_public_push_unregistration(
                    &source.account,
                    &source.founding_device_id,
                    Some(request_a.push_registration_handle().as_str()),
                    None,
                    started_at + jiff::SignedDuration::from_secs(11),
                )
                .await
                .unwrap()
                .is_empty(),
            "a fully confirmed exact retry has zero remaining public work"
        );

        let mut wrong_generation = authorization.clone();
        wrong_generation.authorization_ref.stream_position += 1;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("UPDATE push_devices SET device_authorization=$2 WHERE id=$1")
                .bind::<Text, _>(request_b.push_registration_handle().as_str())
                .bind::<Jsonb, _>(serde_json::to_value(&wrong_generation).unwrap())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        assert!(matches!(
            store
                .begin_public_push_unregistration(
                    &source.account,
                    &source.founding_device_id,
                    Some(request_b.push_registration_handle().as_str()),
                    None,
                    started_at + jiff::SignedDuration::from_secs(12),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(stored_push_route(&pool, &route_b).await.is_some());
        assert_eq!(
            store
                .get_intent(&station_id, request_b.push_registration_handle())
                .await
                .unwrap()
                .unwrap()
                .desired_state,
            PushRegistrationHandoffState::Active
        );
    }

    #[tokio::test]
    async fn concurrent_public_unregistration_advances_once_and_replays_exact_revoke() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let request = active_request_for_device(
            "registration_3333333333333333",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
        );
        let started_at = "2026-09-23T00:10:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        install_public_route(
            &store,
            &station_id,
            &route,
            &authorization,
            &request,
            &client_input_digest('c'),
            started_at,
        )
        .await;
        let barrier = Arc::new(Barrier::new(3));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let account = source.account.clone();
            let device_id = source.founding_device_id.clone();
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                store
                    .begin_public_push_unregistration(
                        &account,
                        &device_id,
                        None,
                        None,
                        started_at + jiff::SignedDuration::from_secs(1),
                    )
                    .await
            }));
        }
        barrier.wait().await;
        let first = tasks.remove(0).await.unwrap().unwrap();
        let second = tasks.remove(0).await.unwrap().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(
            first[0].push_registration_handle,
            second[0].push_registration_handle
        );
        assert_eq!(first[0].canonical_request, second[0].canonical_request);
        assert!(stored_push_route(&pool, &route).await.is_none());
        let due = store
            .list_awaiting_revoked_intents(&station_id, None, 10)
            .await
            .unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(
            due[0].push_registration_handle,
            *request.push_registration_handle()
        );
        assert_eq!(
            due[0].request().unwrap().state(),
            PushRegistrationHandoffState::Revoked
        );
    }

    #[tokio::test]
    async fn concurrent_pending_create_linearizes_before_or_after_unregistration() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let (route, authorization) = accepted_local_route(&pool, &station_id, &destination).await;
        let existing = active_request_with_id("registration_cccccccccccccccc", None);
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let started_at = "2026-09-23T00:15:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        store
            .ensure_desired_intent(
                &station_id,
                &route,
                &authorization,
                &client_input_digest('f'),
                &existing,
                None,
                started_at,
            )
            .await
            .unwrap();

        let second_destination = DidCoreId::new("ak:did_core:web:gateway-two.example").unwrap();
        let mut raced_route = route.clone();
        raced_route.destination_gateway_id = second_destination;
        let raced = active_request_with_id("registration_dddddddddddddddd", None);
        let barrier = Arc::new(Barrier::new(3));
        let unregister_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let account_id = route.account_id.clone();
            let device_id = route.device_id.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .begin_public_push_unregistration(
                        &account_id,
                        &device_id,
                        None,
                        None,
                        started_at + jiff::SignedDuration::from_secs(1),
                    )
                    .await
            })
        };
        let create_task = {
            let barrier = barrier.clone();
            let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
            let station_id = station_id.clone();
            let authorization = authorization.clone();
            let raced_route = raced_route.clone();
            let raced = raced.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                store
                    .ensure_desired_intent(
                        &station_id,
                        &raced_route,
                        &authorization,
                        &client_input_digest('9'),
                        &raced,
                        None,
                        started_at + jiff::SignedDuration::from_secs(1),
                    )
                    .await
            })
        };
        barrier.wait().await;
        let revoked = unregister_task.await.unwrap().unwrap();
        assert!(matches!(
            create_task.await.unwrap().unwrap(),
            PushRegistrationHandoffIntentWrite::Created(_)
        ));

        let existing_after = store
            .get_intent(&station_id, existing.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            existing_after.desired_state,
            PushRegistrationHandoffState::Revoked,
            "an intent durable before the account/device lock is always terminated"
        );
        let raced_after = store
            .get_intent(&station_id, raced.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        let raced_was_revoked = revoked
            .iter()
            .any(|record| record.push_registration_handle == *raced.push_registration_handle());
        assert_eq!(
            raced_after.desired_state == PushRegistrationHandoffState::Revoked,
            raced_was_revoked,
            "the raced create is either included before the linearization point or remains a later explicit registration"
        );
    }

    #[tokio::test]
    async fn verified_replay_requires_the_exact_live_gate_and_local_route() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let request = active_request_for_device(
            "registration_4444444444444444",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
        );
        let started_at = "2026-09-23T00:20:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        install_public_route(
            &store,
            &station_id,
            &route,
            &authorization,
            &request,
            &client_input_digest('d'),
            started_at,
        )
        .await;
        let receipt = receipt_for(
            &request,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_millis(1),
        );
        let registration =
            local_registration(&source.account, &source.founding_device_id, &request);
        // The route class is authenticated with the protected payload. Restore
        // the original row so a local route cannot masquerade as a public one.
        #[derive(QueryableByName)]
        struct SavedRoute {
            #[diesel(sql_type = Jsonb)]
            original_row: Value,
        }
        let saved = {
            let mut conn = pool.get().await.unwrap();
            sql_query("DELETE FROM push_devices WHERE id=$1 RETURNING to_jsonb(push_devices) AS original_row")
                .bind::<Text, _>(request.push_registration_handle().as_str())
                .get_result::<SavedRoute>(&mut *conn)
                .await
                .unwrap()
        };
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(1),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));

        {
            let mut conn = pool.get().await.unwrap();
            let restored = sql_query(
                "INSERT INTO push_devices SELECT * FROM jsonb_populate_record(NULL::push_devices, $1)",
            )
            .bind::<Jsonb, _>(&saved.original_row)
            .execute(&mut *conn)
            .await
            .unwrap();
            assert_eq!(restored, 1);
        }
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(2),
                )
                .await
                .unwrap(),
            PushRegistrationHandoffReceiptWrite::ExactReplay(_)
        ));
        let mut local_only = registration.clone();
        local_only.push_registration_handle =
            arkret_wire::OpaqueLocalId::new("registration_6666666666666666").unwrap();
        local_only.push_route = "local-only-route".to_owned();
        local_only.push_key = arkret_push::PushKey::new("local-provider-token").unwrap();
        local_only.push_target_id = arkret_identifiers::PushTargetId::new(
            "ak:pseudonym:push:7EMHE3J_lA1FENBqXW-mmf4Ku3gfVeCu5N73ThBrOEg",
        )
        .unwrap();
        let mut local_only_locator = route.clone();
        local_only_locator.push_route = local_only.push_route.clone();
        PgPushDeviceStore { pool: pool.clone() }
            .register(&authorization, serde_json::to_value(&local_only).unwrap())
            .await
            .unwrap();
        PgDeviceRevocationStore { pool: pool.clone() }
            .commit_revocation(&coland_storage::DeviceRevocationTransition {
                selector: authorization.clone(),
                revoke_ref: authorization.authorization_ref.clone(),
                committed_at: started_at + jiff::SignedDuration::from_secs(3),
            })
            .await
            .unwrap();
        assert!(stored_push_route(&pool, &route).await.is_none());
        assert!(
            stored_push_route(&pool, &local_only_locator)
                .await
                .is_some(),
            "a local-only route is not public merely because its id has public-looking syntax"
        );
        let revoked = store
            .get_intent(&station_id, request.push_registration_handle())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(revoked.desired_state, PushRegistrationHandoffState::Revoked);
        assert_eq!(
            revoked.status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
        assert!(matches!(
            revoked.request().unwrap(),
            PushRegistrationHandoffRequestBody::Revoked {
                push_registration_handle,
                push_target_id,
            } if push_registration_handle == *request.push_registration_handle()
                && push_target_id == registration.push_target_id

        ));
        let durable_revoke = revoked.canonical_request.clone();
        assert_eq!(
            PgDeviceRevocationStore { pool: pool.clone() }
                .commit_revocation(&coland_storage::DeviceRevocationTransition {
                    selector: authorization.clone(),
                    revoke_ref: authorization.authorization_ref.clone(),
                    committed_at: started_at + jiff::SignedDuration::from_secs(3),
                })
                .await
                .unwrap(),
            coland_storage::DeviceRevocationTransitionDecision::Duplicate
        );
        assert_eq!(
            store
                .get_intent(&station_id, request.push_registration_handle())
                .await
                .unwrap()
                .unwrap()
                .canonical_request,
            durable_revoke,
            "an exact revocation replay keeps the original Gateway tombstone bytes"
        );
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    started_at + jiff::SignedDuration::from_secs(4),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(stored_push_route(&pool, &route).await.is_none());
    }

    #[tokio::test]
    async fn public_handoff_expiry_is_inclusive_and_keeps_local_only_routes() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let expiry = "2026-09-23T01:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let request = active_request_expiring_at(
            "registration_7777777777777777",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
            expiry,
        );
        let started_at = expiry - jiff::SignedDuration::from_mins(10);
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        install_public_route(
            &store,
            &station_id,
            &route,
            &authorization,
            &request,
            &client_input_digest('f'),
            started_at,
        )
        .await;
        let receipt = receipt_for(
            &request,
            &station_id,
            &destination,
            started_at + jiff::SignedDuration::from_millis(1),
        );
        let registration =
            local_registration(&source.account, &source.founding_device_id, &request);

        let mut local_only = registration.clone();
        local_only.push_registration_handle =
            arkret_wire::OpaqueLocalId::new("registration_8888888888888888").unwrap();
        local_only.push_route = "local-expiring-route".to_owned();
        local_only.push_key = arkret_push::PushKey::new("local-provider-token").unwrap();
        let mut local_only_locator = route.clone();
        local_only_locator.push_route = local_only.push_route.clone();
        PgPushDeviceStore { pool: pool.clone() }
            .register(&authorization, serde_json::to_value(&local_only).unwrap())
            .await
            .unwrap();

        assert!(
            store
                .expire_public_push_registrations(
                    &station_id,
                    expiry - jiff::SignedDuration::from_millis(1),
                    None,
                    64,
                )
                .await
                .unwrap()
                .expired
                .is_empty()
        );
        assert!(stored_push_route(&pool, &route).await.is_some());
        let expired = store
            .expire_public_push_registrations(&station_id, expiry, None, 64)
            .await
            .unwrap();
        assert_eq!(expired.expired.len(), 1);
        assert_eq!(
            expired.expired[0].desired_state,
            PushRegistrationHandoffState::Revoked
        );
        assert_eq!(
            expired.expired[0].status,
            PushRegistrationHandoffIntentStatus::AwaitingReceipt
        );
        assert!(stored_push_route(&pool, &route).await.is_none());
        assert!(
            stored_push_route(&pool, &local_only_locator)
                .await
                .is_some()
        );
        assert!(matches!(
            store
                .commit_verified_active_receipt_and_push_route(
                    &station_id,
                    &route,
                    request.push_registration_handle(),
                    &request.request_digest().unwrap(),
                    &receipt,
                    &authorization,
                    &registration,
                    None,
                    expiry + jiff::SignedDuration::from_millis(1),
                )
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(stored_push_route(&pool, &route).await.is_none());
        assert!(
            store
                .expire_public_push_registrations(&station_id, expiry, None, 64)
                .await
                .unwrap()
                .expired
                .is_empty(),
            "an exact expiry replay reuses the already durable tombstone"
        );
    }

    #[tokio::test]
    async fn expiry_cursor_advances_past_a_conflicting_first_row_to_the_sixty_fifth() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let expiry = "2026-09-23T02:00:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        let mut requests = Vec::new();
        for index in 0..65 {
            let registration_id = format!("registration_{index:016x}");
            let request = active_request_expiring_at(
                &registration_id,
                &source.founding_device_id,
                "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
                "provider-token",
                expiry,
            );
            let mut route = local_route_for_account(
                source.account.clone(),
                source.founding_device_id.clone(),
                &destination,
            );
            route.push_route = format!("expiry-route-{index:02}");
            store
                .ensure_desired_intent(
                    &station_id,
                    &route,
                    &authorization,
                    &client_input_digest('e'),
                    &request,
                    None,
                    expiry - jiff::SignedDuration::from_mins(1),
                )
                .await
                .unwrap();
            requests.push((request, route));
        }

        // A local-only route with the same registration id makes the first
        // expiry candidate fail closed without corrupting its durable intent.
        let mut collision =
            local_registration(&source.account, &source.founding_device_id, &requests[0].0);
        collision.push_route = requests[0].1.push_route.clone();
        PgPushDeviceStore { pool: pool.clone() }
            .register(&authorization, serde_json::to_value(collision).unwrap())
            .await
            .unwrap();

        let first = store
            .expire_public_push_registrations(&station_id, expiry, None, 64)
            .await
            .unwrap();
        assert_eq!(first.scanned, 64);
        assert_eq!(first.failed, 1);
        assert_eq!(first.expired.len(), 63);
        let cursor = first.next_cursor.expect("a full page advances its cursor");

        assert_eq!(cursor.created_through, expiry);

        // Admit another active row between pages. The next pass should pick
        // it up, but this sweep must wrap even under continuous insertions.
        let later = expiry + jiff::SignedDuration::from_secs(1);
        let new_request = active_request_expiring_at(
            "registration_0000000000000041",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
            later + jiff::SignedDuration::from_secs(1),
        );
        let mut new_route = requests[0].1.clone();
        new_route.push_route = "expiry-route-new".to_owned();
        store
            .ensure_desired_intent(
                &station_id,
                &new_route,
                &authorization,
                &client_input_digest('e'),
                &new_request,
                None,
                later,
            )
            .await
            .unwrap();
        let next_now = later + jiff::SignedDuration::from_secs(2);
        let second = store
            .expire_public_push_registrations(&station_id, next_now, Some(&cursor), 64)
            .await
            .unwrap();
        assert_eq!(second.scanned, 1);
        assert_eq!(second.failed, 0);
        assert_eq!(second.expired.len(), 1);
        assert_eq!(
            second.expired[0].push_registration_handle,
            requests[64].0.push_registration_handle().clone()
        );
        assert!(second.next_cursor.is_none());
        let wrapped = store
            .expire_public_push_registrations(&station_id, next_now, None, 64)
            .await
            .unwrap();
        assert_eq!(
            (wrapped.scanned, wrapped.failed, wrapped.expired.len()),
            (2, 1, 1)
        );
        assert_eq!(
            &wrapped.expired[0].push_registration_handle,
            new_request.push_registration_handle()
        );
        assert_eq!(
            store
                .get_intent(&station_id, requests[0].0.push_registration_handle())
                .await
                .unwrap()
                .unwrap()
                .desired_state,
            PushRegistrationHandoffState::Active,
            "the conflicting row remains fail-closed for a later operator-visible retry"
        );
    }

    #[tokio::test]
    async fn device_revocation_rolls_back_when_a_public_route_lost_its_handoff() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let station_id = DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let fixture = PcrGenesisFixture::new(did_web_station(&station_id));
        let source = &fixture.history;
        seed_account(&pool, &source.account).await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
                .bind::<Text, _>(station_id.as_str())
                .execute(&mut *conn)
                .await
                .unwrap();
        }
        let authorization = fixture
            .admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .expect("accepted PCR genesis");
        let destination = DidCoreId::new("ak:did_core:web:gateway.example").unwrap();
        let route = local_route_for_account(
            source.account.clone(),
            source.founding_device_id.clone(),
            &destination,
        );
        let request = active_request_for_device(
            "registration_5555555555555555",
            &source.founding_device_id,
            "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8",
            "provider-token",
        );
        let started_at = "2026-09-23T00:30:00Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let store = PgPushRegistrationHandoffStore { pool: pool.clone() };
        install_public_route(
            &store,
            &station_id,
            &route,
            &authorization,
            &request,
            &client_input_digest('e'),
            started_at,
        )
        .await;
        {
            let mut conn = pool.get().await.unwrap();
            sql_query(
                "DELETE FROM push_registration_handoff_intents \
                 WHERE source_station_id=$1 AND push_registration_handle=$2",
            )
            .bind::<Text, _>(&station_id)
            .bind::<Text, _>(request.push_registration_handle().as_str())
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        // The revocation is refused before its reference is recorded, so any
        // committed reference of this PCR serves as the attempted revoke.
        let transition = coland_storage::DeviceRevocationTransition {
            revoke_ref: authorization.authorization_ref.clone(),
            selector: authorization,
            committed_at: started_at + jiff::SignedDuration::from_secs(1),
        };
        assert!(matches!(
            PgDeviceRevocationStore { pool: pool.clone() }
                .commit_revocation(&transition)
                .await,
            Err(PersistenceError::Conflict(_))
        ));
        assert!(
            PgDeviceRevocationStore { pool: pool.clone() }
                .target_for_event(&transition.revoke_ref.event_id)
                .await
                .unwrap()
                .is_none(),
            "the accepted revocation target must roll back with the missing tombstone"
        );
        assert!(stored_push_route(&pool, &route).await.is_some());
    }
}
