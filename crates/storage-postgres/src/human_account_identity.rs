//! Evidence for accepted human account identity and current account status.
use std::collections::BTreeMap;

use arkret_wire::{CommitStreamHead, CommittedEventFullView, DidCoreId, RealmId, StreamRef};
use coland_storage::{CommitStreamProjection, PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Nullable, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: account identity: {detail}"))
}

#[derive(QueryableByName)]
struct HeldHeadRow {
    #[diesel(sql_type = Jsonb)]
    stream_ref: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    stream_position: i64,
    #[diesel(sql_type = Text)]
    commit_id: String,
}
#[derive(QueryableByName)]
struct CurrentSourceRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Nullable<Jsonb>)]
    source_stream_ref: Option<serde_json::Value>,
}
async fn require_complete_held_sources(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    streams: &CommitStreamProjection,
    originals: &BTreeMap<arkret_wire::EventId, CommittedEventFullView>,
) -> PersistenceResult<()> {
    let rows = sql_query(crate::authority_commit::REALM_STREAM_HEADS_SQL)
        .bind::<Text, _>(realm.as_str())
        .load::<HeldHeadRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let mut held = BTreeMap::new();
    for row in rows {
        let head = CommitStreamHead {
            stream_ref: serde_json::from_value(row.stream_ref).map_err(unavailable)?,
            stream_position: u64::try_from(row.stream_position).map_err(unavailable)?,
            commit_id: row.commit_id.parse().map_err(unavailable)?,
        };
        if head
            .stream_ref
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != realm
            || held.insert(head.stream_ref.clone(), head).is_some()
        {
            return Err(unavailable("governing head set is malformed"));
        }
    }
    if &held != streams.stream_heads() {
        return Err(unavailable(
            "reconstructed streams do not cover the held governing head set",
        ));
    }
    let query = format!(
        "SELECT current_commit_id,current_stream_position,source_stream_ref FROM ({}) native_current",
        crate::authority_commit::SNAPSHOT_CURRENT_SQL
    );
    let current = sql_query(query)
        .bind::<Text, _>(realm.as_str())
        .load::<CurrentSourceRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let commits = originals
        .values()
        .map(|full| (&full.commit.commit_id, &full.commit))
        .collect::<BTreeMap<_, _>>();
    for row in current {
        let id: arkret_wire::StreamCommitId = row.current_commit_id.parse().map_err(unavailable)?;
        let commit = commits.get(&id).ok_or_else(|| {
            unavailable("registered current source is outside the complete accepted cut")
        })?;
        let stream: StreamRef = serde_json::from_value(
            row.source_stream_ref
                .ok_or_else(|| unavailable("registered current source has no covering Commit"))?,
        )
        .map_err(unavailable)?;
        if commit.stream_ref != stream
            || commit.stream_position
                != u64::try_from(row.current_stream_position).map_err(unavailable)?
        {
            return Err(unavailable(
                "registered current source coordinates differ from its accepted Commit",
            ));
        }
    }
    // Accepted bodies and retained Commits are atomic immutable sources. A
    // missing final Commit must not make a body disappear from reconstruction.
    let orphan = sql_query("SELECT EXISTS(SELECT 1 FROM committed_events e WHERE e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM stream_commits c WHERE c.event_pk=e.pk AND c.realm_id=e.realm_id)) AS present")
        .bind::<Text, _>(realm.as_str()).get_result::<PresentRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if orphan.present {
        return Err(unavailable(
            "accepted Realm original has no retained covering Commit",
        ));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct Governor {
    #[diesel(sql_type = Text)]
    service_id: String,
}

#[derive(QueryableByName)]
struct PresentRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}

#[derive(QueryableByName)]
struct HumanGenesisRow {
    #[diesel(sql_type = Text)]
    registration_evidence_digest: String,
    #[diesel(sql_type = diesel::sql_types::Binary)]
    exact_request_body: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    result_json: serde_json::Value,
    #[diesel(sql_type = Text)]
    pcr_realm_id: String,
    #[diesel(sql_type = Text)]
    genesis_event_id: String,
    #[diesel(sql_type = Text)]
    current_event_id: String,
    #[diesel(sql_type = Jsonb)]
    projection: serde_json::Value,
}
#[derive(QueryableByName)]
struct PcrCommitRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
}
#[derive(QueryableByName)]
struct HumanRealmRow {
    #[diesel(sql_type = Text)]
    pcr_realm_id: String,
}
pub(crate) async fn human_realm_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<RealmId> {
    let row = sql_query("SELECT r.pcr_realm_id FROM principal_resolution_current_states r JOIN pcr_genesis_units g ON g.realm_id=r.pcr_realm_id AND g.principal_id=r.principal_id AND g.station_id=r.station_id WHERE r.principal_id=$1 AND r.station_id=$2")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<HumanRealmRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("account has no accepted human registration anchor"))?;
    row.pcr_realm_id.parse().map_err(unavailable)
}
pub(crate) async fn require_accepted_human_identity(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    held_pcr: &RealmId,
    station: &DidCoreId,
    observation: Option<&coland_storage::AccountStatusCurrentObservation>,
) -> PersistenceResult<()> {
    require_accepted_human_pcr_in_connection(conn, account, held_pcr).await?;
    require_current_human_account(conn, account, held_pcr, station, observation).await
}

/// Verifies the complete accepted PCR identity independently of AA lifecycle status.
pub(crate) async fn require_accepted_human_pcr_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    held_pcr: &RealmId,
) -> PersistenceResult<()> {
    use arkret_models_kernel::principal_operations::{
        PcrGenesisAdmissionInput, PcrGenesisAdmissionResponseBody,
    };
    // Positive closed human registration evidence, not an absent Agent row or
    // a non-authoritative Actor Profile classification.
    let row = sql_query("SELECT g.exact_request_body,g.registration_evidence_digest,g.result_json,r.pcr_realm_id,r.genesis_event_id,r.value->>'resolution_event_ref' AS current_event_id,r.value AS projection FROM pcr_genesis_units g \
        JOIN principal_resolution_current_states r ON r.principal_id=g.principal_id AND r.station_id=g.station_id AND r.pcr_realm_id=g.realm_id \
        WHERE g.principal_id=$1 AND g.station_id=$2 FOR SHARE OF g,r")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<HumanGenesisRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||unavailable("account has no accepted human registration anchor"))?;
    let exact_request_body = row.exact_request_body;
    let result_json = row.result_json;
    // Decode and validate the original closed registration off the I/O poll
    // stack. The complete typed material returns to this same locked cut.
    let (request, result) = tokio::task::spawn_blocking(move || -> PersistenceResult<_> {
        let request: Box<PcrGenesisAdmissionInput> =
            serde_json::from_slice(&exact_request_body).map_err(unavailable)?;
        let result: Box<PcrGenesisAdmissionResponseBody> =
            serde_json::from_value(result_json).map_err(unavailable)?;
        result.validate_against(&request).map_err(unavailable)?;
        if row.registration_evidence_digest
            != arkret_canonical::canonical_sha256(&request.registration_did_evidence)
                .map_err(unavailable)?
        {
            return Err(unavailable("PCR registration evidence digest mismatch"));
        }
        Ok((request, result))
    })
    .await
    .map_err(|error| {
        unavailable(format!(
            "accepted human registration verification task failed: {error}"
        ))
    })??;
    if request.principal_id != account.principal_id
        || request.account_authority_id != account.station_id
        || request.pcr_realm_id != *held_pcr
        || row.pcr_realm_id != held_pcr.as_str()
    {
        return Err(unavailable(
            "human registration binds a different complete Account",
        ));
    }
    for (event, commit) in request.genesis_unit.events.iter().zip(&result.commits) {
        let accepted =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, &event.event_id)
                .await?
                .ok_or_else(|| unavailable("human registration unit is not committed"))?;
        if accepted.event != *event || accepted.commit != *commit {
            return Err(unavailable(
                "human registration differs from its accepted unit",
            ));
        }
    }
    let genesis_id = row.genesis_event_id.parse().map_err(unavailable)?;
    let current_id = row.current_event_id.parse().map_err(unavailable)?;
    let genesis = crate::committed_disclosure::accepted_full_event_in_connection(conn, &genesis_id)
        .await?
        .ok_or_else(|| unavailable("human current genesis source is unavailable"))?;
    let current = crate::committed_disclosure::accepted_full_event_in_connection(conn, &current_id)
        .await?
        .ok_or_else(|| unavailable("human current resolution source is unavailable"))?;
    coland_storage::validate_principal_resolution_record(
        &coland_storage::PrincipalResolutionRecord {
            account_id: account.clone(),
            pcr_realm_id: held_pcr.clone(),
            genesis_event: genesis.event,
            current_event: current.event,
            projection: serde_json::from_value(row.projection).map_err(unavailable)?,
        },
    )?;
    let authority = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(held_pcr.as_str())
        .get_result::<Governor>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    if authority.service_id != account.station_id.as_str() {
        return Err(unavailable(
            "human PCR governing identity differs from its Account binding",
        ));
    }
    let rows = sql_query("SELECT commit_json FROM stream_commits WHERE realm_id=$1 ORDER BY stream_key COLLATE \"C\",stream_position")
        .bind::<Text,_>(held_pcr.as_str()).load::<PcrCommitRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut streams = CommitStreamProjection::new();
    let mut originals = BTreeMap::new();
    for row in rows {
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(unavailable)?;
        if *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *held_pcr
        {
            return Err(unavailable(
                "human PCR Commit Realm differs from current binding",
            ));
        }
        let full =
            crate::committed_disclosure::accepted_full_event_in_connection(conn, &commit.event_ref)
                .await?
                .ok_or_else(|| unavailable("human PCR current original is unavailable"))?;
        if full.commit != commit {
            return Err(unavailable(
                "human PCR current Commit differs from its accepted pair",
            ));
        }
        streams.apply_committed(full.clone()).map_err(unavailable)?;
        if originals
            .insert(full.event.event_id.clone(), full)
            .is_some()
        {
            return Err(unavailable("human PCR accepted source is not unique"));
        }
    }
    require_complete_held_sources(conn, held_pcr, &streams, &originals).await?;
    let terminal = sql_query("SELECT EXISTS(SELECT 1 FROM committed_events e JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id WHERE e.realm_id=$1 AND e.kind='ak.realm.tombstone') AS present")
        .bind::<Text,_>(held_pcr.as_str()).get_result::<PresentRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if terminal.present {
        return Err(unavailable("human PCR current is terminal"));
    }
    Ok(())
}

#[derive(QueryableByName)]
struct AccountGateRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}
#[derive(QueryableByName)]
struct LifecycleRow {
    #[diesel(sql_type = Text)]
    state: String,
}
#[derive(QueryableByName)]
struct StatusHeadRow {
    #[diesel(sql_type = Jsonb)]
    record: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    receipt: serde_json::Value,
}
pub(crate) async fn require_observed_account_status_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    pcr: &RealmId,
    station: &DidCoreId,
    observation: Option<&coland_storage::AccountStatusCurrentObservation>,
) -> PersistenceResult<()> {
    use arkret_models_kernel::objects::account_status::AccountStatus;
    if require_observed_account_status_binding_in_connection(
        conn,
        account,
        pcr,
        station,
        observation,
    )
    .await?
        != AccountStatus::Active
    {
        return Err(unavailable(
            "human current Account status is not active or bound",
        ));
    }
    Ok(())
}

/// Returns a lifecycle status only after its complete current observation is bound.
pub(crate) async fn require_observed_account_status_binding_in_connection(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    pcr: &RealmId,
    station: &DidCoreId,
    observation: Option<&coland_storage::AccountStatusCurrentObservation>,
) -> PersistenceResult<arkret_models_kernel::objects::account_status::AccountStatus> {
    use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
    // Reuse the original replica writer's exact complete-Account lock, including
    // the first successor. PCR genesis establishes only the initial binding.
    let lock = format!("account-status:{}:{account}", account.station_id);
    sql_query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))")
        .bind::<Text, _>(lock)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    let status = sql_query("SELECT record,receipt FROM account_status_replica_records WHERE account_authority_id=$1 AND account_id=$2 ORDER BY status_sequence DESC LIMIT 1")
        .bind::<Text,_>(account.station_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(account).map_err(unavailable)?)
        .get_result::<StatusHeadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let status = status
        .ok_or_else(|| unavailable("human Account Authority lifecycle head is unavailable"))?;
    {
        let record: AccountStatusRecord =
            serde_json::from_value(status.record).map_err(unavailable)?;
        let receipt: AccountStatusReceipt =
            serde_json::from_value(status.receipt).map_err(unavailable)?;
        receipt.validate_for_record(&record).map_err(unavailable)?;
        let observation = observation.ok_or_else(|| {
            unavailable("human Account Authority current observation is unavailable")
        })?;
        if !observation.is_completed() || observation.record() != &record {
            return Err(unavailable(
                "human Account Authority head changed after current resolve",
            ));
        }
        if record.account_id != *account
            || record.account_authority_id != account.station_id
            || record.principal_control_realm_id != *pcr
            || receipt.receiver_id != *station
        {
            return Err(unavailable("human current Account status is not bound"));
        }
        Ok(record.status)
    }
}

pub(crate) async fn require_current_human_account(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
    pcr: &RealmId,
    station: &DidCoreId,
    observation: Option<&coland_storage::AccountStatusCurrentObservation>,
) -> PersistenceResult<()> {
    require_observed_account_status_in_connection(conn, account, pcr, station, observation).await?;
    // Optional product projections cannot create identity or replace the native
    // binding. If present, lock both their original lifecycle-writer sources.
    let product = sql_query("SELECT disabled_at IS NULL AS present FROM accounts WHERE principal_id=$1 AND station_id=$2 FOR SHARE")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<AccountGateRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if product.is_some_and(|row| !row.present) {
        return Err(unavailable("human product Account is disabled"));
    }
    let lifecycle = sql_query("SELECT l.state FROM account_lifecycle l JOIN accounts a ON a.pk=l.account_pk WHERE a.principal_id=$1 AND a.station_id=$2 FOR SHARE OF l")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .get_result::<LifecycleRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if lifecycle.is_some_and(|row| row.state != "active") {
        return Err(unavailable("human current Account lifecycle is not active"));
    }
    Ok(())
}
