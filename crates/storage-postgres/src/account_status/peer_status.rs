//! A frozen erasure roster is an authorization boundary, not a routing hint.
use arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody;
use arkret_models_kernel::governance::erasure::AccountErasureHomeSeal;
use coland_storage::PeerAccountStatusPage as Page;

use super::*;

#[derive(QueryableByName)]
struct Barrier {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    erasing: bool,
}

#[derive(QueryableByName)]
struct Seal {
    #[diesel(sql_type = Text)]
    account_status_record_id: String,
    #[diesel(sql_type = Jsonb)]
    home_seal: serde_json::Value,
    #[diesel(sql_type = diesel::sql_types::Bool)]
    retained: bool,
}

fn authorised_seal(
    mut rows: Vec<Seal>,
    request: &AccountStatusResolveRequestBody,
    caller: &str,
) -> Option<AccountErasureHomeSeal> {
    if rows.len() != 1 {
        return None;
    }
    let row = rows.pop()?;
    let seal: AccountErasureHomeSeal = serde_json::from_value(row.home_seal).ok()?;
    let manifest = &seal.manifest;
    if !row.retained
        || manifest.account_id != request.account_id
        || manifest.account_authority_id != request.account_authority_id
        || manifest.account_status_record_id.as_str() != row.account_status_record_id
        || seal.validate().is_err()
        || !seal
            .peers
            .iter()
            .any(|peer| peer.service_id.as_str() == caller)
    {
        return None;
    }
    Some(seal)
}

pub(super) async fn read(
    pool: &PgPool,
    request: &AccountStatusResolveRequestBody,
    caller: &str,
    authority_refreshed: bool,
) -> PersistenceResult<Page> {
    request
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        let authority = request.account_authority_id.as_str();
        let account = &request.account_id;
        // Match append's lock, including the no-row case. A pre-refresh ordinary
        // authorization cannot cross a newly installed erasure barrier.
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind::<Text,_>(format!("account-status:{authority}:{account}"))
            .execute(&mut *conn).await?;
        let barrier = sql_query("SELECT EXISTS(SELECT 1 FROM accounts a JOIN account_lifecycle l ON l.account_pk=a.pk WHERE a.principal_id=$1 AND a.station_id=$2 AND l.state='erasure_pending') AS erasing")
            .bind::<Text,_>(account.principal_id.as_str())
            .bind::<Text,_>(account.station_id.as_str())
            .get_result::<Barrier>(&mut *conn).await?;
        let rows = sql_query("SELECT account_status_record_id, home_seal, COALESCE(clock_timestamp() < retention_expires_at, FALSE) AS retained FROM erasure_home_seals WHERE account_authority_id=$1 AND principal_id=$2 AND station_id=$3 LIMIT 2 FOR SHARE")
            .bind::<Text,_>(authority)
            .bind::<Text,_>(account.principal_id.as_str())
            .bind::<Text,_>(account.station_id.as_str())
            .load::<Seal>(&mut *conn).await?;
        let seal = if barrier.erasing || !rows.is_empty() {
            let Some(seal) = authorised_seal(rows, request, caller) else {
                return Ok(Page::Hidden);
            };
            Some(seal)
        } else {
            // The caller may govern the joined Realm without hosting any of
            // its members. Use authenticated current rows, never an in-flight
            // delivery target, a historical observation or a routing hint.
            if caller != authority && caller != account.station_id.as_str() {
                let actor = arkret_wire::ActorId::account(account.clone());
                let related = sql_query(
                    "SELECT EXISTS (
                        SELECT 1 FROM account_status_joined_members m
                        JOIN realm_authorities a ON a.realm_id=m.realm_id
                        WHERE m.member_id=$1 AND (a.service_id=$2 OR EXISTS (
                            SELECT 1 FROM account_status_joined_members peer
                            WHERE peer.realm_id=m.realm_id
                              AND peer.actor->>'kind'='account'
                              AND peer.actor#>>'{account_id,station_id}'=$2
                            FOR SHARE OF peer
                        ))
                        FOR SHARE OF m,a
                    ) AS present"
                )
                .bind::<Text,_>(actor.to_string())
                .bind::<Text,_>(caller)
                .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await?;
                if !related.present {
                    return Ok(Page::Hidden);
                }
            }
            if !authority_refreshed {
                return Ok(Page::RequiresRefresh);
            }
            None
        };
        // Only after eligibility: bind the frozen manifest to the actual
        // signed terminal head, then read no later than that sequence.
        let Some(head_row) = sql_query("SELECT record,receipt FROM account_status_replica_records WHERE account_authority_id=$1 AND account_id=$2 ORDER BY status_sequence DESC LIMIT 1")
            .bind::<Text,_>(authority)
            .bind::<Jsonb,_>(encode_account_id(account)?)
            .get_result::<RecordRow>(&mut *conn).await.optional()? else {
                return Ok(Page::Hidden);
            };
        let head = decode_record(&head_row)?;
        if let Some(seal) = &seal {
            let Ok(receipt) = decode_receipt(&head_row) else {
                return Ok(Page::Hidden);
            };
            if receipt.receiver_id != account.station_id
                || receipt.validate_for_record(&head).is_err()
                || seal.manifest.validate_for_record(&head, receipt.accepted_at).is_err()
            {
                return Ok(Page::Hidden);
            }
        } else if head.status == arkret_models_kernel::objects::account_status::AccountStatus::ErasurePending {
            return Ok(Page::Hidden);
        }
        let rows = sql_query("SELECT record,receipt FROM account_status_replica_records WHERE account_authority_id=$1 AND account_id=$2 AND status_sequence BETWEEN $3 AND $4 ORDER BY status_sequence ASC LIMIT $5")
            .bind::<Text,_>(authority)
            .bind::<Jsonb,_>(encode_account_id(account)?)
            .bind::<BigInt,_>(i64::try_from(request.from_status_sequence).unwrap_or(i64::MAX))
            .bind::<BigInt,_>(i64::try_from(head.status_sequence).map_err(PersistenceError::database)?)
            .bind::<BigInt,_>(i64::from(request.limit)+1)
            .load::<RecordRow>(&mut *conn).await?;
        let records = rows.iter().map(decode_record).collect::<PersistenceResult<Vec<_>>>()?;
        let expected = head.status_sequence.saturating_sub(request.from_status_sequence - 1)
            .min(u64::from(request.limit)+1);
        if records.len() as u64 != expected {
            return Err(PersistenceError::Conflict("revision_unavailable: incomplete account-status chain".into()).into());
        }
        Ok(Page::Records(records))
    }).await.map_err(PgTransactionError::into_persistence)
}
