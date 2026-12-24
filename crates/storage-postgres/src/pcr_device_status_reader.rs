//! One repeatable-read PCR cut for the device lifecycle inputs. No caller may
//! infer `active` from an absent transaction result.

use arkret_wire::{AccountId, DeviceId};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use crate::pcr_device_revocations::{
    ConfirmedPcrDeviceCut, confirmed_pcr_device_cut_in_connection,
};
use crate::pcr_device_status_fold::{PcrDeviceLifecycle, fold_confirmed_device_status};
use crate::{
    AsyncPgConnection, PersistenceError, PersistenceResult, PgPool, PgTransactionError, pg_conn,
};

pub(crate) struct ConfirmedPcrDeviceStatusCut {
    pub authority: ConfirmedPcrDeviceCut,
    pub lifecycle: PcrDeviceLifecycle,
}

impl ConfirmedPcrDeviceStatusCut {
    /// Fold this cut into the current-device admission decision shared by
    /// every human-device producer gate; an instant outside the accepted
    /// authorization window has no complete current authorization.
    pub(crate) fn admission(&self) -> arkret_wire::AccountDeviceRevocationAdmissionDecision {
        use arkret_wire::AccountDeviceRevocationAdmissionDecision as Decision;
        match self.lifecycle {
            PcrDeviceLifecycle::Active => Decision::Allow,
            PcrDeviceLifecycle::Revoked => Decision::Revoked,
            PcrDeviceLifecycle::GenerationFenced => Decision::GenerationMismatch,
            PcrDeviceLifecycle::Expired | PcrDeviceLifecycle::NotYetEffective => {
                Decision::AuthorityMismatch
            }
        }
    }
}

fn incomplete(message: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(message.into())
}

/// Read all inputs under a single PostgreSQL REPEATABLE READ snapshot. The
/// transaction-local isolation setting is the first statement after BEGIN.
pub(crate) async fn confirmed_pcr_device_status_cut(
    pool: &PgPool,
    account: &AccountId,
    device_id: &DeviceId,
    now: arkret_canonical::Timestamp,
) -> PersistenceResult<Option<ConfirmedPcrDeviceStatusCut>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<Option<ConfirmedPcrDeviceStatusCut>, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *conn)
            .await?;
        confirmed_pcr_device_status_cut_in_connection(conn, account, device_id, now).await
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Use only while the caller owns one PCR authority transaction. Reads every
/// device input from that same connection; the caller must serialize writers
/// before using this result for admission.
pub(crate) async fn confirmed_pcr_device_status_cut_in_connection(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    device_id: &DeviceId,
    now: arkret_canonical::Timestamp,
) -> Result<Option<ConfirmedPcrDeviceStatusCut>, PgTransactionError> {
    let Some(authority) = confirmed_pcr_device_cut_in_connection(conn, account, device_id).await?
    else {
        return Ok(None);
    };
    confirmed_pcr_device_status_from_authority(conn, account, device_id, authority, now)
        .await
        .map(Some)
}

/// Read mutable device inputs at the consumption point while reusing the
/// exact origin already verified on this authority transaction connection.
pub(crate) async fn confirmed_pcr_device_status_at_private_authority(
    conn: &mut AsyncPgConnection,
    cut: &crate::pcr_private_authority::PrivateAuthorityCut,
    device_id: &DeviceId,
    now: arkret_canonical::Timestamp,
) -> Result<Option<ConfirmedPcrDeviceStatusCut>, PgTransactionError> {
    let Some(authority) =
        crate::pcr_device_revocations::confirmed_pcr_device_cut_at_private_authority(
            conn, cut, device_id,
        )
        .await?
    else {
        return Ok(None);
    };
    confirmed_pcr_device_status_from_authority(conn, cut.holder(), device_id, authority, now)
        .await
        .map(Some)
}

/// Fold a cut already read on this connection, without querying a second
/// authorization. The caller must preserve the same snapshot or writer lock.
pub(crate) async fn confirmed_pcr_device_status_from_authority(
    _conn: &mut AsyncPgConnection,
    _account: &AccountId,
    _device_id: &DeviceId,
    authority: ConfirmedPcrDeviceCut,
    now: arkret_canonical::Timestamp,
) -> Result<ConfirmedPcrDeviceStatusCut, PgTransactionError> {
    let authorization = authority
        .authorization
        .as_ref()
        .ok_or_else(|| incomplete("PCR device has no current authorization"))?;
    let generation = authority
        .current_generation
        .ok_or_else(|| incomplete("PCR device has no current generation"))?;
    let lifecycle = fold_confirmed_device_status(
        &authorization.payload,
        generation,
        !authority.revocations.is_empty(),
        now,
    );
    Ok(ConfirmedPcrDeviceStatusCut {
        authority,
        lifecycle,
    })
}

#[derive(QueryableByName)]
struct GenerationCutRow {
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    generation_commit_id: Option<String>,
    #[diesel(sql_type = diesel::sql_types::Nullable<BigInt>)]
    generation_stream_position: Option<i64>,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    generation_value: Option<Value>,
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    latest_generation_commit_id: Option<String>,
    #[diesel(sql_type = diesel::sql_types::Nullable<BigInt>)]
    latest_generation_stream_position: Option<i64>,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    expected_generation_value: Option<Value>,
}

/// The PCR `device_generation` typed current from one REPEATABLE READ
/// snapshot of an accepted PCR head. The projection must equal what its latest
/// accepted writer (a registration anchor or reanchor) derives, or the
/// read fails closed.
pub(crate) async fn confirmed_pcr_generation(
    pool: &PgPool,
    account: &AccountId,
) -> PersistenceResult<Option<coland_storage::PcrDeviceGeneration>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *conn)
            .await?;
        let row = sql_query(
            "SELECT \
               g.current_commit_id AS generation_commit_id, \
               g.current_stream_position AS generation_stream_position, g.value AS generation_value, \
               (SELECT c.commit_id FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk \
                WHERE c.realm_id=p.realm_id AND \
                  (e.kind='ak.device.reanchor' OR \
                   (e.kind='ak.device.authorize' AND \
                    e.envelope->'payload'->>'authorization_binding_kind'='registration_anchor')) \
                ORDER BY c.stream_position DESC LIMIT 1) AS latest_generation_commit_id, \
               (SELECT c.stream_position FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk \
                WHERE c.realm_id=p.realm_id AND \
                  (e.kind='ak.device.reanchor' OR \
                   (e.kind='ak.device.authorize' AND \
                    e.envelope->'payload'->>'authorization_binding_kind'='registration_anchor')) \
                ORDER BY c.stream_position DESC LIMIT 1) AS latest_generation_stream_position, \
               (SELECT jsonb_build_object('current_device_generation', \
                        CASE WHEN e.kind='ak.device.reanchor' \
                          THEN e.envelope->'payload'->'new_device_generation' \
                          ELSE e.envelope->'payload'->'authorized_device_generation' END) \
                FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk \
                WHERE c.realm_id=p.realm_id AND \
                  (e.kind='ak.device.reanchor' OR \
                   (e.kind='ak.device.authorize' AND \
                    e.envelope->'payload'->>'authorization_binding_kind'='registration_anchor')) \
                ORDER BY c.stream_position DESC LIMIT 1) AS expected_generation_value \
             FROM pcr_genesis_units p \
             JOIN LATERAL (SELECT commit_id FROM stream_commits \
                           WHERE realm_id=p.realm_id \
                             AND stream_ref=jsonb_build_object('kind','realm','realm_id',p.realm_id) \
                           ORDER BY stream_position DESC LIMIT 1) h ON TRUE \
             LEFT JOIN pcr_device_generation_current_states g ON g.realm_id=p.realm_id \
             WHERE p.principal_id=$1 AND p.station_id=$2 AND p.result_json<>'{}'::jsonb",
        )
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .get_result::<GenerationCutRow>(&mut *conn)
        .await
        .optional()?;
        let Some(row) = row else { return Ok(None) };
        if row.generation_commit_id.is_none()
            || row.generation_commit_id != row.latest_generation_commit_id
            || row.generation_stream_position != row.latest_generation_stream_position
            || row.generation_value != row.expected_generation_value
        {
            return Err(incomplete("PCR device generation projection is behind accepted Commit").into());
        }
        let value = row.generation_value.expect("checked above");
        let object = value
            .as_object()
            .filter(|object| object.len() == 1)
            .ok_or_else(|| incomplete("PCR generation value is not closed"))?;
        let current = object["current_device_generation"]
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or_else(|| incomplete("PCR generation value is invalid"))?;
        Ok(Some(coland_storage::PcrDeviceGeneration {
            current_device_generation: current,
        }))
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}
