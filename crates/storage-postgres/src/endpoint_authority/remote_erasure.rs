//! A remote certificate can arrive before a local Account row exists.
//! Serialize that absence with the reject-only projection. The endpoint
//! history lock alone is not shared with the eraser.
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_wire::StreamCommit;
use coland_storage::ConflictCode;
use diesel::sql_types::{Bool, Integer, Nullable};

use super::*;

#[derive(diesel::QueryableByName)]
struct Flag {
    #[diesel(sql_type = Bool)]
    value: bool,
}

pub(super) fn erased() -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: endpoint material is sealed for erasure",
        ConflictCode::AccountErased.as_str()
    ))
}

async fn account_sealed(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    locks: Option<&crate::issued_realm_snapshots::SnapshotEndpointLocks>,
) -> Result<bool, crate::PgTransactionError> {
    // Replica and forwarding transactions can already hold Realm and
    // endpoint locks. Never wait here for an eraser holding the inverse set.
    let locked = sql_query(
        "SELECT (COALESCE(pg_backend_pid()=$3, false) OR current_setting('transaction_isolation') IN ('read committed','read uncommitted'))
            AND pg_try_advisory_xact_lock_shared(account_private_tuple_key($1,$2)) AS value",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .bind::<Nullable<Integer>, _>(locks.and_then(|held| held.backend_for(account)))
    .get_result::<Flag>(&mut *conn)
    .await?;
    if !locked.value {
        return Err(PersistenceError::Conflict(format!(
            "{}: endpoint erasure cut is not available",
            ConflictCode::RevisionUnavailable.as_str()
        ))
        .into());
    }
    // READ COMMITTED takes a fresh snapshot here. A fixed snapshot must
    // already have been protected by the same full tuple before BEGIN.
    let row = sql_query(
        "SELECT EXISTS(SELECT 1 FROM accounts a
            JOIN account_lifecycle l ON l.account_pk=a.pk
            WHERE a.principal_id=$1 AND a.station_id=$2 AND l.state='erasure_pending') AS value",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<Flag>(conn)
    .await?;
    Ok(row.value)
}

pub(super) async fn sealed(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    subject: &EndpointSubject,
    locks: Option<&crate::issued_realm_snapshots::SnapshotEndpointLocks>,
) -> Result<bool, crate::PgTransactionError> {
    if account_sealed(conn, account, locks).await? {
        return Ok(true);
    }
    // An Agent certificate is issued under the controller's Account, but
    // both full Accounts are implicated in retaining its original.
    if let EndpointSubject::OwnedAgentRuntime { agent_id, .. } = subject {
        let agent = AccountId::new(agent_id.clone(), account.station_id.clone());
        return account_sealed(conn, &agent, locks).await;
    }
    Ok(false)
}

/// The historical signatures have already been verified. Only an exact
/// held Full may pass the duplicate verifier across the cut. A matching
/// bundle alone cannot turn a new Commit or a withheld upgrade into replay.
/// Never backfill missing evidence or touch observed_at on this path.
pub(super) async fn verify_retained(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    fact: &HistoricalProducerSignerFact,
    entry: &EndpointAuthBundleEntry,
    authorization: &EventId,
) -> Result<(), crate::PgTransactionError> {
    let held = sql_query(
        "SELECT EXISTS(SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
             WHERE c.commit_id=$1 AND c.commit_json=$2 AND e.state='committed' AND e.envelope=$3)
         AND (EXISTS(SELECT 1 FROM endpoint_remote_bundles
                    WHERE endpoint_bundle_ref=$4 AND original=$5 AND account_key=$6 AND authorization_ref=$7)
              OR EXISTS(SELECT 1 FROM endpoint_authority_bundles
                    WHERE endpoint_bundle_ref=$4 AND original=$5)) AS value",
    )
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(commit).map_err(invalid)?)
    .bind::<Jsonb, _>(serde_json::to_value(event).map_err(invalid)?)
    .bind::<Text, _>(entry.endpoint_bundle_ref.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(entry).map_err(invalid)?)
    .bind::<Text, _>(arkret_canonical::canonical_json_string(&entry.bundle.account_id).map_err(invalid)?)
    .bind::<Text, _>(authorization.as_str())
    .get_result::<Flag>(&mut *conn)
    .await?;
    if !held.value {
        return Err(erased().into());
    }
    let retained =
        crate::producer_signer_keys::producer_source_for_commit_in_connection(conn, event, commit)
            .await?;
    if retained.as_ref() != Some(fact) {
        return Err(erased().into());
    }
    Ok(())
}
