//! Remote current authority records and the Realm streams a non-governance
//! member Station holds as replicas (`federation.md` §3, §4.1.1).
//!
//! A replica never re-admits, re-signs or fans out: it stores the source Event
//! and the source StreamCommit exactly, only as the direct successor of the
//! stream this Station already holds. The one way to open a held stream is a
//! hosted member's own verified join (its `ak.member.state{join}` or its
//! `ak.invite.accept`) while no hosted member is joined -- on a stream this
//! Station does not hold yet or, after its last hosted member left, on the
//! stream it still holds, where continuity then restarts at the join; the
//! stream then stays pending anchor until the
//! governing Station's bootstrap snapshot is installed as its typed current.
//! Commits at or below that snapshot head are held for continuity only; each
//! later replica is re-verified against the hosted-member basis and the
//! Event's visibility at the local typed current, which it then advances in
//! the same transaction together with the hosted Accounts' summaries. A
//! Commit whose Event no hosted member may hold in full is kept as a
//! continuity-only chain node without Event bytes.

pub(crate) mod own_terminal;
mod snapshot_erasure;

use arkret_models_crypto::MlsCommitPayload;
use coland_storage::{
    CommittedChainNode, CommittedReplica, CommittedReplicaOutcome, CommittedReplicaRole,
    ConflictCode, ReplicaAnchorInstall, ReplicaStreamAnchor,
};

use super::{
    AsyncConnection, AsyncPgConnection, BigInt, Bool, CommitRow, CurrentRealmAuthority, Jsonb,
    Nullable, OptionalExtension, PersistenceError, PgTransactionError, QueryableByName,
    RunQueryDsl, Text, Timestamptz, Value, decode_json, invalid, locked_authority, same_authority,
    sql_query, stream_key, to_i64,
};

pub(crate) async fn is_stream_quarantined_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
) -> Result<bool, PgTransactionError> {
    let key = stream_key(stream)?;
    let row = sql_query(
        "SELECT EXISTS(SELECT 1 FROM stream_equivocation_quarantine WHERE stream_key = $1) AS present",
    )
    .bind::<Text, _>(&key)
    .get_result::<own_terminal::Flag>(&mut *conn)
    .await?;
    Ok(row.present)
}

// Admission holds a shared lock through commit. The quarantine writer takes
// the exclusive counterpart before publishing the freeze. Read the flag in a
// separate statement so READ COMMITTED observes a writer we waited for.
async fn lock_quarantine_boundary(
    conn: &mut AsyncPgConnection,
    key: &str,
    exclusive: bool,
) -> Result<(), PgTransactionError> {
    let query = if exclusive {
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 7731))"
    } else {
        "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 7731))"
    };
    sql_query(query)
        .bind::<Text, _>(key)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub(crate) async fn require_stream_not_quarantined_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
) -> Result<(), PgTransactionError> {
    lock_quarantine_boundary(conn, &stream_key(stream)?, false).await?;
    if is_stream_quarantined_in_connection(conn, stream).await? {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "stream is frozen due to persisted federation equivocation evidence",
        ));
    }
    Ok(())
}

pub(crate) async fn equivocating_commit_at_coordinate_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    governance_generation: u64,
    stream_position: u64,
    candidate_commit_id: &arkret_wire::StreamCommitId,
) -> Result<Option<arkret_wire::StreamCommit>, PgTransactionError> {
    let key = stream_key(stream)?;
    let row = sql_query(
        "SELECT commit_json AS value FROM stream_commits \
         WHERE stream_key = $1 AND governance_generation = $2 AND stream_position = $3 \
         AND commit_id <> $4
         UNION ALL SELECT commit_json AS value FROM own_membership_terminal_originals
         WHERE stream_key=$1 AND (commit_json->>'governance_generation')::bigint=$2 AND stream_position=$3
         AND commit_id<>$4 LIMIT 1",
    )
    .bind::<Text, _>(&key)
    .bind::<BigInt, _>(to_i64(governance_generation, "governance generation")?)
    .bind::<BigInt, _>(to_i64(stream_position, "stream position")?)
    .bind::<Text, _>(candidate_commit_id.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()?;
    Ok(row
        .map(|row| decode_json(row.value, "stored StreamCommit"))
        .transpose()?)
}

pub(crate) async fn record_equivocation_quarantine_independent(
    pool: &crate::PgPool,
    first: &arkret_wire::StreamCommit,
    conflicting: &arkret_wire::StreamCommit,
) -> coland_storage::PersistenceResult<()> {
    if first.commit_id == conflicting.commit_id {
        return Ok(());
    }
    let key = stream_key(&conflicting.stream_ref)?;
    let realm_id = conflicting
        .require_realm_id()
        .ok()
        .map(|id| id.as_str().to_owned());
    let stream_ref_json =
        serde_json::to_value(&conflicting.stream_ref).map_err(PersistenceError::database)?;
    let first_json = serde_json::to_value(first).map_err(PersistenceError::database)?;
    let conflicting_json = serde_json::to_value(conflicting).map_err(PersistenceError::database)?;
    let governance_generation = i64::try_from(conflicting.governance_generation)
        .map_err(|_| PersistenceError::SchemaViolation("governance generation overflow".into()))?;
    let stream_position = i64::try_from(conflicting.stream_position)
        .map_err(|_| PersistenceError::SchemaViolation("stream position overflow".into()))?;
    let mut conn = super::pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        lock_quarantine_boundary(conn, &key, true).await?;
        sql_query(
            "INSERT INTO stream_equivocation_quarantine \
         (stream_key, realm_id, stream_ref, governance_generation, stream_position, \
          first_commit_id, first_commit_json, conflicting_commit_id, conflicting_commit_json) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (stream_key) DO NOTHING",
        )
        .bind::<Text, _>(&key)
        .bind::<Nullable<Text>, _>(realm_id)
        .bind::<Jsonb, _>(&stream_ref_json)
        .bind::<BigInt, _>(governance_generation)
        .bind::<BigInt, _>(stream_position)
        .bind::<Text, _>(first.commit_id.as_str())
        .bind::<Jsonb, _>(&first_json)
        .bind::<Text, _>(conflicting.commit_id.as_str())
        .bind::<Jsonb, _>(&conflicting_json)
        .execute(&mut *conn)
        .await?;
        Ok(())
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Resolve governance eligibility from accepted originals or verified since-join
/// genesis. This purpose-only gate also applies to historical receipts; it does
/// not re-run membership, lifecycle or producer admission.
pub(super) async fn require_replica_governance_eligibility(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> Result<(), PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind == arkret_wire::EventKind::RealmGovernanceStationChange {
        if locked_authority(conn, &event_realm_id).await?.is_none() {
            return Err(crate::pcr_private_authority::refused(
                "governance change has no accepted inception authority",
            )
            .into());
        }
        crate::pcr_private_authority::validate_installed_governance(conn, &event_realm_id)
            .await?
            .require_transferable()
            .map_err(crate::pcr_private_authority::refused)?;
    }
    Ok(())
}

#[derive(QueryableByName)]
struct HeldRow {
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
    #[diesel(sql_type = Nullable<Jsonb>)]
    envelope: Option<Value>,
}

#[derive(QueryableByName)]
struct EventPkOnlyRow {
    #[diesel(sql_type = BigInt)]
    pk: i64,
}

#[derive(QueryableByName)]
struct MemberIdRow {
    #[diesel(sql_type = Text)]
    member_id: String,
}

#[derive(QueryableByName)]
struct AnchorRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    join_commit_json: Value,
    #[diesel(sql_type = Jsonb)]
    member_account_id: Value,
    #[diesel(sql_type = Nullable<Text>)]
    anchor_commit_id: Option<String>,
    #[diesel(sql_type = Nullable<BigInt>)]
    anchor_stream_position: Option<i64>,
}

#[derive(QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct MlsGenesisProvenanceRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    mls_group_id: String,
    #[diesel(sql_type = Text)]
    genesis_event_ref: String,
}

/// Freeze the governance-signed Genesis selector at the exact held Commit
/// cut. A held Full Genesis binds its own Event ID. A later MLS Commit needs
/// the separately signed replica carrier; its target never implies Genesis.
pub(super) async fn bind_mls_replica_genesis_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    genesis_event_ref: Option<&arkret_wire::EventId>,
    has_welcomes: bool,
    at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if !matches!(
        event.kind,
        arkret_wire::EventKind::MlsGenesis | arkret_wire::EventKind::MlsCommit
    ) {
        if genesis_event_ref.is_some() {
            return Err(invalid("non-MLS replica carries a Genesis selector").into());
        }
        return Ok(());
    }
    let mls_group_id = event.scope_ref.canonical_mls_group_id().map_err(invalid)?;
    let genesis_event_ref = match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            if genesis_event_ref.is_some() || has_welcomes {
                return Err(invalid("Genesis replica carries an extra selector or Welcome").into());
            }
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(
                    serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
                )
                .map_err(invalid)?;
            payload.validate().map_err(invalid)?;
            if payload.effective_scope() != &event.scope_ref
                || payload.mls_group_id().map_err(invalid)? != mls_group_id
            {
                return Err(
                    invalid("Genesis replica differs from its exact accepted scope").into(),
                );
            }
            &event.event_id
        }
        arkret_wire::EventKind::MlsCommit => {
            let Some(reference) = genesis_event_ref else {
                if has_welcomes {
                    return Err(invalid("MLS Welcome has no signed Genesis selector").into());
                }
                return Ok(());
            };
            let payload: MlsCommitPayload = serde_json::from_value(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(invalid)?;
            if payload.mls_group_id().map_err(invalid)? != mls_group_id
                || reference == &event.event_id
            {
                return Err(
                    invalid("MLS replica Genesis selector differs from its Commit group").into(),
                );
            }
            reference
        }
        _ => {
            if genesis_event_ref.is_some() {
                return Err(invalid("non-MLS replica carries a Genesis selector").into());
            }
            return Ok(());
        }
    };
    if commit.event_ref != event.event_id
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
        || commit.stream_ref != event.stream_ref().map_err(invalid)?
        || held_duplicate(conn, commit, Some(event)).await?
            != Some(CommittedReplicaOutcome::Duplicate)
    {
        return Err(invalid("MLS Genesis provenance has no exact held source Full").into());
    }
    let scope_key = String::from_utf8(
        arkret_canonical::canonical_json_bytes(&event.scope_ref)
            .map_err(PersistenceError::database)?,
    )
    .map_err(invalid)?;
    sql_query(
        "INSERT INTO mls_replica_genesis_provenance \
         (realm_id,scope_key,mls_group_id,genesis_event_ref,first_carried_commit_event_ref,created_at) \
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (scope_key) DO NOTHING",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(&scope_key)
    .bind::<Text, _>(mls_group_id.as_str())
    .bind::<Text, _>(genesis_event_ref.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Timestamptz, _>(at)
    .execute(&mut *conn)
    .await?;
    let frozen = sql_query(
        "SELECT realm_id,mls_group_id,genesis_event_ref \
         FROM mls_replica_genesis_provenance WHERE scope_key=$1 FOR UPDATE",
    )
    .bind::<Text, _>(&scope_key)
    .get_result::<MlsGenesisProvenanceRow>(&mut *conn)
    .await?;
    if frozen.realm_id != event_realm_id.as_str()
        || frozen.mls_group_id != mls_group_id.as_str()
        || frozen.genesis_event_ref != genesis_event_ref.as_str()
    {
        return Err(conflict(
            ConflictCode::DuplicateConflict,
            "MLS replica changed its immutable Genesis selector",
        ));
    }
    crate::content_endpoint_history::record_genesis(conn, event).await?;
    Ok(())
}

fn conflict(code: ConflictCode, detail: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("{code}: {detail}")).into()
}

fn validate_authority_shape(authority: &CurrentRealmAuthority) -> Result<(), PgTransactionError> {
    let consistent = match (&authority.authority_ref, &authority.last_handoff_ref) {
        (arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(_), None) => {
            authority.generation == 0
        }
        (arkret_wire::StreamCommitAuthorityRef::Handoff(handoff), Some(last)) => {
            authority.generation > 0 && handoff == last
        }
        _ => false,
    };
    if !consistent {
        return Err(invalid("remote authority generation and references disagree").into());
    }
    Ok(())
}

async fn require_current_replica_authority(
    conn: &mut AsyncPgConnection,
    authority: &CurrentRealmAuthority,
    commit: &arkret_wire::StreamCommit,
    historical: Option<&arkret_identity::VerifiedHistoricalStreamCommit>,
) -> Result<(), PgTransactionError> {
    let current = locked_authority(conn, &authority.realm_id)
        .await?
        .ok_or_else(|| PersistenceError::Internal("remote authority row disappeared".into()))?;
    let current_tenure = commit.governance_generation == current.generation
        && commit.authority_ref == current.authority_ref;
    let verified_history = historical.is_some_and(|proof| {
        proof.binds(
            &current.realm_id,
            current.generation,
            &current.service_id,
            &current.authority_ref,
            commit,
        )
    });
    if !same_authority(&current, authority) || (!current_tenure && !verified_history) {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "replica Commit is outside the current governance tenure",
        ));
    }
    Ok(())
}

/// Upsert one verified remote authority under the Realm authority row lock.
pub(crate) async fn record_remote_authority_in_connection(
    conn: &mut AsyncPgConnection,
    authority: &CurrentRealmAuthority,
    local_service_id: &arkret_wire::DidCoreId,
) -> Result<(), PgTransactionError> {
    validate_authority_shape(authority)?;
    if &authority.service_id == local_service_id {
        return Err(invalid("a remote authority record names this Station").into());
    }
    let authority_ref =
        serde_json::to_value(&authority.authority_ref).map_err(PersistenceError::database)?;
    let generation = to_i64(authority.generation, "remote authority generation")?;
    let last_handoff_ref = authority.last_handoff_ref.as_ref().map(|id| id.as_str());
    sql_query(
        "INSERT INTO realm_authorities \
         (realm_id, generation, service_id, authority_ref, last_handoff_ref) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (realm_id) DO NOTHING",
    )
    .bind::<Text, _>(authority.realm_id.as_str())
    .bind::<BigInt, _>(generation)
    .bind::<Text, _>(authority.service_id.as_str())
    .bind::<Jsonb, _>(&authority_ref)
    .bind::<Nullable<Text>, _>(last_handoff_ref)
    .execute(&mut *conn)
    .await?;
    let current = locked_authority(conn, &authority.realm_id)
        .await?
        .ok_or_else(|| PersistenceError::Internal("remote authority row disappeared".into()))?;
    if &current.service_id == local_service_id {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "this Station holds the Realm's current authority",
        ));
    }
    if current.generation > authority.generation {
        return Ok(());
    }
    if current.generation == authority.generation {
        if same_authority(&current, authority) {
            return Ok(());
        }
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "two different verified authorities share one generation",
        ));
    }
    sql_query(
        "UPDATE realm_authorities SET generation = $2, service_id = $3, authority_ref = $4, \
         last_handoff_ref = $5, updated_at = now() WHERE realm_id = $1",
    )
    .bind::<Text, _>(authority.realm_id.as_str())
    .bind::<BigInt, _>(generation)
    .bind::<Text, _>(authority.service_id.as_str())
    .bind::<Jsonb, _>(&authority_ref)
    .bind::<Nullable<Text>, _>(last_handoff_ref)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// The founding exception opens an already complete, anchored peer stream.
/// The caller has verified every source proof and its local founding
/// authority; all writes stay in the caller's transaction.
pub(crate) async fn materialize_founding_in_connection(
    conn: &mut AsyncPgConnection,
    unit: &coland_storage::DirectConversationFoundingCommitUnit,
    local_service_id: &arkret_wire::DidCoreId,
    received_at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    let authority = &unit.transactions[0].expected_authority;
    record_remote_authority_in_connection(conn, authority, local_service_id).await?;
    let key = stream_key(&unit.transactions[0].commit.stream_ref)?;
    if locked_head(conn, &key).await?.is_some() {
        return Err(conflict(
            ConflictCode::DirectConversationSlotAlreadyCommitted,
            "the founding Realm stream already exists",
        ));
    }
    for transaction in &unit.transactions {
        let event = &transaction.event;
        let commit = &transaction.commit;
        crate::producer_signer_keys::validate_producer_fact_binding(
            event,
            commit,
            transaction.producer_signer_fact.as_ref(),
        )?;
        store_replica_rows(conn, event, commit, &key, received_at).await?;
        if let Some(fact) = transaction.producer_signer_fact.as_ref() {
            crate::producer_signer_keys::retain_prepared_producer_in_connection(
                conn, event, commit, fact,
            )
            .await?;
        }
        crate::capability_grant_current_states::commit_realm_authority_root_current_state_in_connection(
            conn, event, commit,
        )
        .await?;
        crate::realm_bootstrap_current_states::commit_ordinary_bootstrap_singleton_current_state_in_connection(
            conn, event, commit,
        )
        .await?;
        crate::unit_of_work::commit_parent_membership_current_states(conn, event, commit).await?;
        // The replayed main Strand belongs to the validated five-Event
        // founding unit, exactly as at the source Station: it carries no
        // earlier capability basis for the per-Event authority path.
        if event.kind == arkret_wire::EventKind::MlsGenesis {
            bind_mls_replica_genesis_in_connection(conn, event, commit, None, false, received_at)
                .await?;
        }
        if event.kind == arkret_wire::EventKind::StrandCreate {
            crate::strand_current_states::commit_direct_conversation_founding_strand_in_connection(
                conn, event, commit, None,
            )
            .await?;
        }
    }
    let facts = unit.facts().map_err(invalid)?;
    let (join, member_account_id) = [(1, &facts.founder_id), (2, &facts.peer_id)]
        .into_iter()
        .find_map(|(join, actor)| {
            actor
                .as_account_id()
                .filter(|account| &account.station_id == local_service_id)
                .map(|account| (join, account))
        })
        .ok_or_else(|| {
            invalid("a peer founding member must be an Account hosted by this Station")
        })?;
    let member = serde_json::to_value(member_account_id).map_err(PersistenceError::database)?;
    sql_query(
        "INSERT INTO replica_stream_anchors \
         (stream_key,realm_id,join_commit_id,member_account_id,anchor_commit_id,anchor_stream_position,anchored_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(facts.realm_id.as_str())
    .bind::<Text, _>(unit.transactions[join].commit.commit_id.as_str())
    .bind::<Jsonb, _>(&member)
    .bind::<Text, _>(unit.transactions[4].commit.commit_id.as_str())
    .bind::<BigInt, _>(i64::try_from(unit.transactions[4].commit.stream_position).map_err(invalid)?)
    .bind::<Timestamptz, _>(received_at)
    .execute(&mut *conn)
    .await?;
    // The registered unit has been verified and all five source-committed
    // reducers have run in this transaction. Retain their exact current rows
    // and head as the complete founding authorization cut, without a snapshot.
    let material = super::realm_state_snapshot_material_in_connection(conn, &facts.realm_id)
        .await?
        .ok_or_else(|| invalid("accepted founding unit has no reducer current"))?;
    let last = &unit.transactions[4].commit;
    let source_head = arkret_wire::CommitStreamHead {
        stream_ref: last.stream_ref.clone(),
        commit_id: last.commit_id.clone(),
        stream_position: last.stream_position,
    };
    if material.governance_generation != authority.generation
        || material.visible_stream_heads.as_slice() != std::slice::from_ref(&source_head)
        || material.current_state_entries.is_empty()
    {
        return Err(invalid("founding reducer cut differs from the accepted unit").into());
    }
    crate::replica_authorization::install_verified_head(conn, &source_head, received_at).await?;
    // A foreign replica holds source evidence only. Writing a governing
    // group or clock here would shadow every subsequent replicated Add.
    let genesis = &unit.transactions[4].event;
    let group = crate::mls_group_current_states::genesis_group_value(
        genesis,
        serde_json::to_value(&genesis.payload).map_err(PersistenceError::database)?,
    )?;
    let group_entry = arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::MlsGroup {
            scope_ref: genesis.scope_ref.clone(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: last.commit_id.clone(),
            stream_position: last.stream_position,
        },
        value: serde_json::to_value(group).map_err(PersistenceError::database)?,
    };
    crate::replica_authorization::save_row(conn, &facts.realm_id, &group_entry, received_at)
        .await?;
    for entry in &material.current_state_entries {
        let arkret_wire::CurrentState::Value { revision, .. } = entry;
        if !unit.transactions.iter().any(|transaction| {
            revision.commit_id == transaction.commit.commit_id
                && revision.stream_position == transaction.commit.stream_position
        }) {
            return Err(invalid("founding current row has no exact accepted source").into());
        }
        crate::replica_authorization::save_row(conn, &facts.realm_id, entry, received_at).await?;
    }
    crate::account_summary::publish_realm_account_summary_in_connection(conn, &facts.realm_id)
        .await?;
    Ok(())
}

pub(super) async fn hosts_joined_member(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    local_service_id: &arkret_wire::DidCoreId,
) -> Result<bool, PgTransactionError> {
    hosted_member_basis(conn, stream, local_service_id, true, None, i64::MAX).await
}

/// Repeatable-read callers already own a consistent snapshot. Row locks here
/// would turn concurrent snapshot installation into a serialization failure.
pub(super) async fn hosts_joined_member_in_snapshot(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    local_service_id: &arkret_wire::DidCoreId,
) -> Result<bool, PgTransactionError> {
    hosted_member_basis(conn, stream, local_service_id, false, None, i64::MAX).await
}

async fn hosted_member_basis(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    local_service_id: &arkret_wire::DidCoreId,
    lock_rows: bool,
    except: Option<&arkret_wire::ActorId>,
    through: i64,
) -> Result<bool, PgTransactionError> {
    let lock = if lock_rows { " FOR SHARE" } else { "" };
    let rows = match stream {
        arkret_wire::StreamRef::Realm { realm_id } => {
            if crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref())
                .await?
                .is_some()
            {
                return Ok(false);
            }
            sql_query(format!("SELECT member_id FROM member_state_current_states WHERE realm_id=$1 AND membership='join' AND current_stream_position<=$2{lock}"))
                .bind::<Text, _>(realm_id.as_str()).bind::<BigInt,_>(through).load::<MemberIdRow>(&mut *conn).await?
        }
        _ => return Ok(false),
    };
    for row in rows {
        let member: arkret_wire::ActorId =
            serde_json::from_str(&row.member_id).map_err(|error| {
                PersistenceError::Internal(format!("replica member identity is malformed: {error}"))
            })?;
        if except != Some(&member) && member.fixed_route_service_id() == Some(local_service_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Choose only exact accepted current joins. This read grants no authority:
/// the governing bootstrap must still prove complete disclosure and its cut.
pub(super) async fn bootstrap_readers_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
    local_service: &arkret_wire::DidCoreId,
    lock_rows: bool,
) -> Result<Vec<(arkret_wire::AccountId, arkret_wire::StreamCommit)>, PgTransactionError> {
    #[derive(QueryableByName)]
    struct ReaderRow {
        #[diesel(sql_type = Text)]
        member_id: String,
        #[diesel(sql_type = Jsonb)]
        commit_json: Value,
        #[diesel(sql_type = Jsonb)]
        envelope: Value,
    }
    let scope = serde_json::to_value(stream).map_err(PersistenceError::database)?;
    let lock = if lock_rows { " FOR SHARE OF m" } else { "" };
    let rows =
        match stream {
            arkret_wire::StreamRef::Realm { realm_id } => sql_query(format!(
                "SELECT m.member_id,c.commit_json,e.envelope FROM member_state_current_states m \
             JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id \
                AND c.stream_position=m.current_stream_position AND c.stream_ref=$2 \
             JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
             WHERE m.realm_id=$1 AND m.membership='join' ORDER BY m.member_id{lock}"
            ))
            .bind::<Text, _>(realm_id.as_str())
            .bind::<Jsonb, _>(&scope)
            .load::<ReaderRow>(&mut *conn)
            .await?,
            _ => return Ok(Vec::new()),
        };

    let mut readers = Vec::new();
    for row in rows {
        let actor: arkret_wire::ActorId = serde_json::from_str(&row.member_id).map_err(invalid)?;
        let Some(account) = actor
            .as_account_id()
            .filter(|account| &account.station_id == local_service)
        else {
            continue;
        };
        let event: arkret_wire::Event = serde_json::from_value(row.envelope).map_err(invalid)?;
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.commit_json).map_err(invalid)?;
        if commit.event_ref != event.event_id
            || &commit.stream_ref != stream
            || commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != stream
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != *commit
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || event.stream_ref().map_err(invalid)? != *stream
        {
            return Err(invalid("bootstrap reader has no exact accepted own join").into());
        }
        let own_join = match event.kind {
            arkret_wire::EventKind::InviteAccept
            | arkret_wire::EventKind::RealmInviteLinkAccept => {
                event.actor_id == actor && matches!(stream, arkret_wire::StreamRef::Realm { .. })
            }
            arkret_wire::EventKind::MemberState => {
                let payload =
                    serde_json::from_value::<
                        arkret_models_kernel::governance::membership_invite::MembershipPayload,
                    >(serde_json::to_value(&event.payload).map_err(invalid)?)
                    .map_err(invalid)?;
                let member_join = payload.member_id == actor
                    && payload.membership
                        == arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join;
                if !member_join {
                    false
                } else if event.actor_id == actor
                        // Direct founders accept both member joins atomically.
                        // Only the complete registered unit can establish a
                        // current join signed by the other founding member.
                        || crate::account_stream_scan::registered_atomic_join_in_connection(
                            conn,
                            commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?,
                            stream,
                            commit.commit_id.as_str(),
                            i64::try_from(commit.stream_position).map_err(invalid)?,
                        )
                        .await?
                {
                    true
                } else if matches!(stream, arkret_wire::StreamRef::Realm { .. })
                    && payload.agent_controller_binding.is_some()
                {
                    // A controller's accepted Agent join is not self-authored.
                    // Reuse the original ownership, producer and current join
                    // generation checks rather than treating its payload as proof.
                    let controller = crate::agent_interaction_current_states::controller_for_accepted_join_in_connection(
                        conn, account, &event, &commit, arkret_canonical::Timestamp::now(), lock_rows,
                    ).await?;
                    controller.is_some_and(|controller| {
                        event.actor_id.as_account_id() == Some(&controller)
                    })
                } else {
                    false
                }
            }
            _ => false,
        };
        if !own_join {
            return Err(invalid("bootstrap reader has no exact accepted own join").into());
        }

        if !readers.iter().any(
            |(existing, join): &(arkret_wire::AccountId, arkret_wire::StreamCommit)| {
                existing == account && join.commit_id == commit.commit_id
            },
        ) {
            readers.push((account.clone(), commit));
        }
    }
    Ok(readers)
}

#[cfg(test)]
mod hosted_basis_tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_basis_survives_concurrent_membership_update_without_row_locks() {
        let database = crate::TestDatabase::lease().await;
        let pool = database.pool();
        let mut reader = pool.get().await.unwrap();
        let mut writer = pool.get().await.unwrap();
        let realm: arkret_wire::RealmId = "ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7"
            .parse()
            .unwrap();
        let station: arkret_wire::DidCoreId = "ak:did_core:web:holder.example".parse().unwrap();
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            "ak:did_core:web:member.example".parse().unwrap(),
            station.clone(),
        ));
        let stream = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        sql_query("INSERT INTO member_state_current_states(realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,'join','snapshot-read-fixture',0,'{\"membership\":\"join\"}',now())")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(actor.to_string())
            .execute(&mut *writer).await.unwrap();
        sql_query("BEGIN ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *reader)
            .await
            .unwrap();
        assert!(
            hosts_joined_member_in_snapshot(&mut reader, &stream, &station)
                .await
                .map_err(PgTransactionError::into_persistence)
                .unwrap()
        );
        sql_query("UPDATE member_state_current_states SET membership='leave',value='{\"membership\":\"leave\"}' WHERE realm_id=$1")
            .bind::<Text,_>(realm.as_str()).execute(&mut *writer).await.unwrap();
        assert!(
            hosts_joined_member_in_snapshot(&mut reader, &stream, &station)
                .await
                .map_err(PgTransactionError::into_persistence)
                .unwrap()
        );
        // The installing path retains its row-lock contract. Using that path
        // in this old snapshot reproduces the exact observed SQLSTATE 40001.
        assert!(matches!(
            hosts_joined_member(&mut reader, &stream, &station).await,
            Err(PgTransactionError::Diesel(
                diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::SerializationFailure,
                    _
                )
            ))
        ));
        sql_query("ROLLBACK").execute(&mut *reader).await.unwrap();
        assert!(
            !hosts_joined_member_in_snapshot(&mut reader, &stream, &station)
                .await
                .map_err(PgTransactionError::into_persistence)
                .unwrap()
        );
    }
}

/// The Commit held at the head of `key`, locked for this transaction.
async fn locked_head(
    conn: &mut AsyncPgConnection,
    key: &str,
) -> Result<Option<arkret_wire::StreamCommit>, PgTransactionError> {
    sql_query(
        "SELECT commit_json FROM stream_commits \
         WHERE stream_key = $1 ORDER BY stream_position DESC LIMIT 1 FOR UPDATE",
    )
    .bind::<Text, _>(key)
    .get_result::<CommitRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| decode_json(row.commit_json, "held head").map_err(Into::into))
    .transpose()
}

const ANCHOR_SELECT: &str = "SELECT a.realm_id, c.commit_json AS join_commit_json, \
     a.member_account_id, a.anchor_commit_id, a.anchor_stream_position \
     FROM replica_stream_anchors a JOIN stream_commits c ON c.commit_id = a.join_commit_id";

async fn locked_anchor(
    conn: &mut AsyncPgConnection,
    key: &str,
) -> Result<Option<AnchorRow>, PgTransactionError> {
    Ok(sql_query(format!(
        "{ANCHOR_SELECT} WHERE a.stream_key = $1 FOR UPDATE OF a"
    ))
    .bind::<Text, _>(key)
    .get_result::<AnchorRow>(&mut *conn)
    .await
    .optional()?)
}

fn anchor_from_row(row: AnchorRow) -> Result<ReplicaStreamAnchor, PgTransactionError> {
    let join_commit: arkret_wire::StreamCommit =
        decode_json(row.join_commit_json, "replica join Commit")?;
    let anchored_head = match (row.anchor_commit_id, row.anchor_stream_position) {
        (Some(commit_id), Some(position)) => Some(arkret_wire::CommitStreamHead {
            stream_ref: join_commit.stream_ref.clone(),
            stream_position: u64::try_from(position).map_err(|_| {
                PersistenceError::Internal("stored anchor position is negative".to_owned())
            })?,
            commit_id: decode_json(Value::String(commit_id), "replica anchor Commit id")?,
        }),
        (None, None) => None,
        _ => {
            return Err(PersistenceError::Internal("replica anchor row is torn".to_owned()).into());
        }
    };
    Ok(ReplicaStreamAnchor {
        realm_id: decode_json(Value::String(row.realm_id), "replica anchor Realm id")?,
        join_commit,
        member_account_id: decode_json(row.member_account_id, "replica anchor member Account")?,
        anchored_head,
    })
}

/// The anchored head of a held stream, or the refusal of a stream that is
/// not held or not anchored yet.
fn anchored_head(
    anchor: Option<AnchorRow>,
) -> Result<arkret_wire::CommitStreamHead, PgTransactionError> {
    let Some(anchor) = anchor else {
        return Err(conflict(
            ConflictCode::DependencyMissing,
            "this Station holds no anchored replica of the Commit's stream",
        ));
    };
    anchor_from_row(anchor)?.anchored_head.ok_or_else(|| {
        conflict(
            ConflictCode::DependencyMissing,
            "the held stream is pending its bootstrap anchor",
        )
    })
}

/// The held head must be the Commit's direct predecessor.
fn require_direct_successor(
    head: Option<&arkret_wire::StreamCommit>,
    commit: &arkret_wire::StreamCommit,
) -> Result<(), PgTransactionError> {
    let Some(head) = head else {
        return Err(conflict(
            ConflictCode::DependencyMissing,
            "this Station holds no predecessor on the Commit's stream",
        ));
    };
    if commit.stream_position <= head.stream_position {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "a different Commit is held at or after this stream position",
        ));
    }
    if commit.stream_position > head.stream_position.saturating_add(1) {
        return Err(conflict(
            ConflictCode::DependencyMissing,
            "the Commits between the held head and this one are not held",
        ));
    }
    commit
        .validate_successor_of(head)
        .map_err(|error| conflict(ConflictCode::ForkQuarantine, &error.to_string()))
}

/// The same held Commit, or the refusal of a Commit id held with other
/// content. A chain node answers an exact replay of its Commit as held.
async fn held_duplicate(
    conn: &mut AsyncPgConnection,
    commit: &arkret_wire::StreamCommit,
    event: Option<&arkret_wire::Event>,
) -> Result<Option<CommittedReplicaOutcome>, PgTransactionError> {
    let Some(existing) = sql_query(
        "SELECT c.commit_json, e.envelope FROM stream_commits c \
         LEFT JOIN canonical_events e ON e.pk = c.event_pk WHERE c.commit_id = $1",
    )
    .bind::<Text, _>(commit.commit_id.as_str())
    .get_result::<HeldRow>(&mut *conn)
    .await
    .optional()?
    else {
        return Ok(None);
    };
    let commit_json = serde_json::to_value(commit).map_err(PersistenceError::database)?;
    let same_event = match (&existing.envelope, event) {
        (Some(envelope), Some(event)) => {
            *envelope == serde_json::to_value(event).map_err(PersistenceError::database)?
        }
        _ => true,
    };
    if existing.commit_json == commit_json && same_event {
        // A previously withheld row has no Event or original Human fact yet.
        // Its first permitted Full import is an atomic upgrade, not a replay.
        if existing.envelope.is_none() && event.is_some() {
            return Ok(None);
        }
        return Ok(Some(CommittedReplicaOutcome::Duplicate));
    }
    Err(conflict(
        ConflictCode::DuplicateConflict,
        "the Commit id is held with different content",
    ))
}

/// Recipient visibility re-verification against the local typed current
/// (`federation.md` §4.1.1): this Station must be allowed to hold the
/// Event's complete canonical bytes.
async fn require_visible(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    local_service_id: &arkret_wire::DidCoreId,
    commit_at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    if event.is_sidecar_genesis()
        || crate::sidecar_authority_cut::private_id(conn, &event.scope_ref)
            .await?
            .is_some()
    {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "personal Sidecar material is accepted only through the local Account interface",
        ));
    }
    if crate::realm_fanout::plaintext_message(event) {
        let services = sql_query(
            "SELECT value->'plaintext_visible_services' AS value FROM realm_bootstrap_current_states \
             WHERE realm_id=$1 AND state_family='realm_settings'",
        )
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .get_result::<ValueRow>(&mut *conn)
        .await
        .optional()?
        .map(|row| crate::realm_fanout::plaintext_message_service_ids(&row.value, commit_at))
        .unwrap_or_default();
        if !services
            .iter()
            .any(|service| service == local_service_id.as_str())
        {
            return Err(conflict(
                ConflictCode::CapabilityDenied,
                "the Realm does not list this Station as a plaintext message service",
            ));
        }
    }
    Ok(())
}

/// Write the exact Event and its Commit as committed in the caller's
/// transaction.
pub(crate) async fn store_replica_rows(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    key: &str,
    received_at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    super::queue_event_in_connection(conn, event, received_at).await?;
    let token = super::ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| invalid("Event id is not a canonical Event token"))?;
    let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id = $1 FOR UPDATE")
        .bind::<super::Binary, _>(token.to_vec())
        .get_result::<EventPkOnlyRow>(&mut *conn)
        .await?
        .pk;
    insert_commit_row(conn, commit, key, Some(event_pk)).await?;
    let settled = sql_query(
        "UPDATE canonical_events SET state = 'committed', committed_at = $2, \
         rejection_reason = NULL WHERE pk = $1 AND state = 'queued'",
    )
    .bind::<BigInt, _>(event_pk)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await?;
    if settled != 1 {
        return Err(PersistenceError::Conflict(
            "replica acceptance conflicts with the Event terminal state".into(),
        )
        .into());
    }
    Ok(())
}

async fn insert_commit_row(
    conn: &mut AsyncPgConnection,
    commit: &arkret_wire::StreamCommit,
    key: &str,
    event_pk: Option<i64>,
) -> Result<(), PgTransactionError> {
    sql_query(
        "INSERT INTO stream_commits \
         (commit_id, realm_id, stream_key, stream_ref, stream_position, previous_commit_ref, \
          event_pk, governance_generation, commit_json, committed_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<Text, _>(
        commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(key)
    .bind::<Jsonb, _>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
    .bind::<BigInt, _>(to_i64(commit.stream_position, "stream position")?)
    .bind::<Nullable<Text>, _>(commit.previous_commit_ref.as_ref().map(|id| id.as_str()))
    .bind::<Nullable<BigInt>, _>(event_pk)
    .bind::<BigInt, _>(to_i64(
        commit.governance_generation,
        "governance generation",
    )?)
    .bind::<Jsonb, _>(serde_json::to_value(commit).map_err(PersistenceError::database)?)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

fn require_realm_stream(commit: &arkret_wire::StreamCommit) -> Result<(), PgTransactionError> {
    if !matches!(&commit.stream_ref, arkret_wire::StreamRef::Realm { realm_id } if realm_id == &*commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?)
    {
        return Err(invalid("replica stream has no supported scope membership basis").into());
    }
    Ok(())
}

/// Store one verified replica in the caller's transaction.
/// Store one replica and, in the same transaction, queue the re-verified
/// Welcomes it carried (encryption-and-audit.md §2.2 cross-station recipient): a
/// Welcome that fails its own checks is not queued and never blocks the
/// replica, and a replay of an already held Commit still queues the Welcomes
/// that are not queued yet.
pub(super) async fn install_committed_replica_in_connection(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    let outcome = install_registered_replica_in_connection(conn, replica).await?;
    if let Some(digest) = &replica.join_grant {
        digest
            .verify_member_event(&replica.event)
            .map_err(PersistenceError::wire_validation)?;
        if !matches!(&replica.role, CommittedReplicaRole::OpeningJoin { member_account_id } if member_account_id.station_id == replica.local_service_id)
        {
            return Err(invalid("winning grant requires a hosted joining member").into());
        }
        crate::realm_fanout::retain_winning_grant(
            conn,
            &replica.commit,
            &replica.local_service_id,
            digest,
        )
        .await?;
    }
    Ok(outcome)
}

async fn retain_replica_source(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<(), PgTransactionError> {
    let mut accounts = Vec::new();
    for actor in [&replica.event.actor_id, replica.event.actual_signer()] {
        if let Some(account) = actor.as_account_id()
            && account.station_id == replica.local_service_id
        {
            accounts.push(account.clone());
        }
    }
    match &replica.role {
        CommittedReplicaRole::OpeningJoin {
            member_account_id: target,
        }
        | CommittedReplicaRole::GovernanceTermination { target, .. }
            if target.station_id == replica.local_service_id =>
        {
            accounts.push(target.clone())
        }
        _ => {}
    }
    for welcome in &replica.welcomes {
        if let Some(recipient) = welcome.delivery.recipient_actor_id.as_account_id()
            && recipient.station_id == replica.local_service_id
        {
            accounts.push(recipient.clone());
        }
    }
    crate::account_status::home_seal::register(conn, &accounts, &replica.authority.service_id).await
}

pub(super) async fn install_registered_replica_in_connection(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    crate::producer_signer_keys::validate_producer_fact_binding(
        &replica.event,
        &replica.commit,
        replica.producer_signer_fact.as_ref(),
    )?;
    let outcome = install_replica_commit_in_connection(conn, replica).await?;
    match outcome {
        CommittedReplicaOutcome::Stored => {
            if let Some(fact) = replica.producer_signer_fact.as_ref() {
                crate::producer_signer_keys::retain_prepared_producer_in_connection(
                    conn,
                    &replica.event,
                    &replica.commit,
                    fact,
                )
                .await?;
            }
        }
        CommittedReplicaOutcome::Duplicate => {
            let original = crate::producer_signer_keys::producer_source_for_commit_in_connection(
                conn,
                &replica.event,
                &replica.commit,
            )
            .await?;
            if original != replica.producer_signer_fact {
                return Err(PersistenceError::Conflict(
                    "replicated producer source differs from frozen original".into(),
                )
                .into());
            }
        }
    }
    bind_mls_replica_genesis_in_connection(
        conn,
        &replica.event,
        &replica.commit,
        replica.genesis_event_ref.as_ref(),
        !replica.welcomes.is_empty(),
        replica.received_at,
    )
    .await?;
    crate::mls_group_current_states::queue_replicated_welcomes_in_connection(
        conn,
        &replica.event,
        &replica.commit,
        &replica.welcomes,
        replica.received_at,
    )
    .await?;
    Ok(outcome)
}

#[derive(QueryableByName)]
struct PeerReceiptRow {
    #[diesel(sql_type = Text)]
    request_hash: String,
    #[diesel(sql_type = Jsonb)]
    response_body: Value,
}

/// Full current recipient authorization precedes every durable receipt read.
/// The receipt and a newly accepted replica share one transaction.
pub(super) async fn install_committed_peer_replica_in_connection(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
    receipt: Option<&coland_storage::IdempotencyRecord>,
) -> Result<(CommittedReplicaOutcome, bool), PgTransactionError> {
    if receipt.is_none()
        && !matches!(
            replica.role,
            CommittedReplicaRole::OwnLeave | CommittedReplicaRole::GovernanceTermination { .. }
        )
    {
        let outcome = install_committed_replica_in_connection(conn, replica).await?;
        return Ok((outcome, outcome == CommittedReplicaOutcome::Stored));
    }
    require_replica_governance_eligibility(conn, &replica.event).await?;
    record_remote_authority_in_connection(conn, &replica.authority, &replica.local_service_id)
        .await?;
    require_current_replica_authority(
        conn,
        &replica.authority,
        &replica.commit,
        replica.historical_commit.as_ref(),
    )
    .await?;
    if matches!(
        replica.role,
        CommittedReplicaRole::GovernanceTermination { .. }
    ) {
        require_visible(
            conn,
            &replica.event,
            &replica.local_service_id,
            replica.commit.committed_at,
        )
        .await?;
    }
    retain_replica_source(conn, replica).await?;
    let custody = own_terminal::receive(conn, replica).await?;
    if matches!(
        replica.role,
        CommittedReplicaRole::GovernanceTermination {
            seal_only: true,
            ..
        }
    ) {
        return Ok((custody.unwrap_or(CommittedReplicaOutcome::Duplicate), false));
    }
    let Some(receipt) = receipt else {
        if let Some(outcome) = custody {
            return Ok((outcome, false));
        }
        let outcome = install_committed_replica_in_connection(conn, replica).await?;
        return Ok((outcome, outcome == CommittedReplicaOutcome::Stored));
    };
    let actor_key = receipt
        .authenticated_actor
        .canonical_key()
        .map_err(invalid)?;
    for field in ["signing_method_digest", "key_state_digest"] {
        let value = receipt
            .response_body
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("authenticated peer receipt binding is absent"))?;
        arkret_wire::Hash::new(value.to_owned()).map_err(invalid)?;
    }
    if receipt.authenticated_actor
        != arkret_wire::ActorId::service(replica.authority.service_id.clone())
    {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "peer receipt belongs to another current origin",
        ));
    }
    let opening = matches!(&replica.role, CommittedReplicaRole::OpeningJoin { member_account_id }
        if member_account_id.station_id == replica.local_service_id);
    if custody.is_none()
        && !opening
        && !hosts_joined_member(conn, &replica.commit.stream_ref, &replica.local_service_id).await?
        && !crate::account_stream_scan::peer_replication_right_at_in_connection(
            conn,
            &replica.commit.stream_ref,
            &replica.local_service_id,
            replica.commit.stream_position,
        )
        .await?
    {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "current peer recipient has no replication interval",
        ));
    }
    require_visible(
        conn,
        &replica.event,
        &replica.local_service_id,
        replica.commit.committed_at,
    )
    .await?;
    // Serialize one request item without consulting or changing its receipt.
    // The authority/member/visibility checks above cannot be bypassed by a hit.
    let lock = format!(
        "peer-receipt:{actor_key}:{}:{}",
        receipt.operation, receipt.idempotency_key
    );
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(&lock)
        .execute(&mut *conn)
        .await?;
    sql_query("DELETE FROM idempotency_keys WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 AND expires_at<=$4")
        .bind::<Text,_>(&actor_key).bind::<Text,_>(&receipt.operation).bind::<Text,_>(&receipt.idempotency_key)
        .bind::<Timestamptz,_>(receipt.created_at).execute(&mut *conn).await?;
    let cached = sql_query("SELECT request_hash,response_body FROM idempotency_keys WHERE actor_key=$1 AND operation=$2 AND idempotency_key=$3 AND expires_at>$4 FOR UPDATE")
        .bind::<Text,_>(&actor_key).bind::<Text,_>(&receipt.operation).bind::<Text,_>(&receipt.idempotency_key)
        .bind::<Timestamptz,_>(receipt.created_at).get_result::<PeerReceiptRow>(&mut *conn).await.optional()?;
    if let Some(cached) = &cached {
        if cached.request_hash != receipt.request_hash {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "replication item has different canonical bytes",
            ));
        }
        let private = cached.response_body["storage_mode"] == "private_termination_seal";
        if private && custody.is_none() {
            // Independent continuous coverage must still install the predecessor.
            install_committed_replica_in_connection(conn, replica).await?;
        }
        {
            let original: arkret_models_kernel::authority_commit::CommittedEventReplicationOutcome =
                serde_json::from_value(
                    cached
                        .response_body
                        .get("outcome")
                        .cloned()
                        .ok_or_else(|| invalid("peer receipt has no outcome"))?,
                )
                .map_err(|error| invalid(error.to_string()))?;
            let outcome = match original {
                arkret_models_kernel::authority_commit::CommittedEventReplicationOutcome::Stored {} => CommittedReplicaOutcome::Stored,
                arkret_models_kernel::authority_commit::CommittedEventReplicationOutcome::Duplicate {} => CommittedReplicaOutcome::Duplicate,
                _ => return Err(invalid("peer accepted receipt contains a rejection").into()),
            };
            return Ok((outcome, false));
        }
    }
    let outcome = match custody {
        Some(value) => value,
        None => install_committed_replica_in_connection(conn, replica).await?,
    };
    if cached.is_none() {
        let mut original = receipt.clone();
        let wire = match outcome {
            CommittedReplicaOutcome::Stored => arkret_models_kernel::authority_commit::CommittedEventReplicationOutcome::Stored {},
            CommittedReplicaOutcome::Duplicate => arkret_models_kernel::authority_commit::CommittedEventReplicationOutcome::Duplicate {},
        };
        original.response_body["storage_mode"] = Value::String(
            if custody.is_some() {
                "private_termination_seal"
            } else {
                "continuous_stream"
            }
            .to_owned(),
        );
        original.response_body["outcome"] =
            serde_json::to_value(wire).map_err(PersistenceError::database)?;
        original.response_body["realm_id"] = serde_json::json!(
            replica
                .event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        );
        crate::idempotency::record_idempotency_in_connection(conn, &original).await?;
    }
    Ok((
        outcome,
        custody.is_none() && outcome == CommittedReplicaOutcome::Stored,
    ))
}

/// Queue the re-verified Welcomes of a Commit this Station already holds as
/// the exact replica, and answer `duplicate`.
pub(super) async fn queue_welcomes_of_held_replica_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    genesis_event_ref: Option<&arkret_wire::EventId>,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
    at: arkret_canonical::Timestamp,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    require_replica_governance_eligibility(conn, event).await?;
    if held_duplicate(conn, commit, Some(event)).await? != Some(CommittedReplicaOutcome::Duplicate)
    {
        return Err(conflict(
            ConflictCode::DependencyMissing,
            "the replicated Commit is not held",
        ));
    }
    bind_mls_replica_genesis_in_connection(
        conn,
        event,
        commit,
        genesis_event_ref,
        !welcomes.is_empty(),
        at,
    )
    .await?;
    crate::mls_group_current_states::queue_replicated_welcomes_in_connection(
        conn, event, commit, welcomes, at,
    )
    .await?;
    Ok(CommittedReplicaOutcome::Duplicate)
}

/// Materialize the body of a held withheld Commit only after a verified
/// snapshot covers its effect and the existing current disclosure gate allows
/// Full. Preserve the exact signed Commit, current projection and stream head.
async fn upgrade_held_full_in_connection(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<Option<CommittedReplicaOutcome>, PgTransactionError> {
    let commit = &replica.commit;
    let existing = sql_query("SELECT c.commit_json,e.envelope FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk WHERE c.commit_id=$1")
        .bind::<Text,_>(commit.commit_id.as_str()).get_result::<HeldRow>(&mut *conn).await.optional()?;
    let Some(existing) = existing else {
        return Ok(None);
    };
    if existing.envelope.is_some() {
        return Ok(None);
    }
    if existing.commit_json != serde_json::to_value(commit).map_err(PersistenceError::database)? {
        return Err(conflict(
            ConflictCode::DuplicateConflict,
            "held withheld Commit differs from Full source",
        ));
    }
    let key = stream_key(&commit.stream_ref)?;
    let head = locked_head(conn, &key).await?.ok_or_else(|| {
        conflict(
            ConflictCode::DependencyMissing,
            "held Full upgrade lacks stream head",
        )
    })?;
    let anchor = anchored_head(locked_anchor(conn, &key).await?)?;
    if commit.stream_position > anchor.stream_position
        || commit.stream_position > head.stream_position
    {
        return Err(conflict(
            ConflictCode::DependencyMissing,
            "Full upgrade requires a verified snapshot covering the held Commit effect",
        ));
    }
    if !hosts_joined_member(conn, &commit.stream_ref, &replica.local_service_id).await? {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "Full upgrade has no hosted exact-scope reader",
        ));
    }
    require_visible(
        conn,
        &replica.event,
        &replica.local_service_id,
        replica.commit.committed_at,
    )
    .await?;
    if replica.event.actor_id.as_realm_ghost_id().is_some()
        || (replica.event.applet_id.is_some()
            && replica.event.actual_signer().as_realm_actor_id().is_some())
    {
        crate::boxed_future(|| {
            crate::realm_authorization_cut::RealmAuthorizationCut::verify_managed_replica(
                conn,
                &replica.event,
                commit,
                replica.producer_signer_fact.as_ref(),
                true,
            )
        })
        .await?;
    }
    super::queue_event_in_connection(conn, &replica.event, replica.received_at).await?;
    let token = super::ids::parse_event_id(replica.event.event_id.as_str())
        .ok_or_else(|| invalid("Full upgrade Event token is invalid"))?;
    let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1 FOR UPDATE")
        .bind::<super::Binary, _>(token.to_vec())
        .get_result::<EventPkOnlyRow>(&mut *conn)
        .await?
        .pk;
    let written = sql_query("UPDATE stream_commits SET event_pk=$2 WHERE commit_id=$1 AND event_pk IS NULL AND commit_json=$3")
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(event_pk)
        .bind::<Jsonb,_>(serde_json::to_value(commit).map_err(PersistenceError::database)?)
        .execute(&mut *conn).await?;
    if written != 1 {
        return Err(conflict(
            ConflictCode::DuplicateConflict,
            "Full upgrade source changed",
        ));
    }
    sql_query("UPDATE canonical_events SET state='committed',committed_at=$2,rejection_reason=NULL WHERE pk=$1 AND state='queued'")
        .bind::<BigInt,_>(event_pk).bind::<Timestamptz,_>(commit.committed_at).execute(&mut *conn).await?;
    Ok(Some(CommittedReplicaOutcome::Stored))
}

async fn install_replica_commit_in_connection(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    let event = &replica.event;
    let commit = &replica.commit;
    if event.is_sidecar_genesis()
        || crate::sidecar_authority_cut::private_id(conn, &event.scope_ref)
            .await?
            .is_some()
    {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "private Sidecar Event cannot be replicated",
        ));
    }
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != replica.authority.realm_id
        || commit.event_ref != event.event_id
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
    {
        return Err(invalid("replica Commit does not bind its Event and Realm").into());
    }
    if arkret_wire::StreamRef::from_scope(&event.scope_ref, None).map_err(invalid)?
        != commit.stream_ref
    {
        return Err(
            invalid("replica Event source scope differs from its covering Commit stream").into(),
        );
    }
    require_realm_stream(commit)?;
    require_stream_not_quarantined_in_connection(conn, &commit.stream_ref).await?;
    require_replica_governance_eligibility(conn, event).await?;
    record_remote_authority_in_connection(conn, &replica.authority, &replica.local_service_id)
        .await?;
    // Peer delivery and scan installation already hold the Realm authority.
    // Opening a join from the forwarding response must take it before the
    // account erasure origin too, including duplicate and upgrade paths.
    retain_replica_source(conn, replica).await?;
    // The accepting path takes the Realm row before retaining endpoint
    // history. Replica admission must use that same order to avoid a cycle
    // between the Realm row and the account endpoint advisory lock.
    crate::endpoint_authority::verify_replica(conn, replica).await?;
    if let Some(outcome) = held_duplicate(conn, commit, Some(event)).await? {
        return Ok(outcome);
    }
    if let Some(upgraded) = upgrade_held_full_in_connection(conn, replica).await? {
        return Ok(upgraded);
    }
    require_current_replica_authority(
        conn,
        &replica.authority,
        commit,
        replica.historical_commit.as_ref(),
    )
    .await?;
    let key = stream_key(&commit.stream_ref)?;
    let head = locked_head(conn, &key).await?;
    let anchor = locked_anchor(conn, &key).await?;
    // A new signed join closes an earlier tenure of the same account.
    // Never skip a gap that another hosted member is entitled to receive.
    let opening = match &replica.role {
        CommittedReplicaRole::OpeningJoin { member_account_id }
            if head.is_none()
                || !hosts_joined_member(conn, &commit.stream_ref, &replica.local_service_id)
                    .await?
                || (anchor.as_ref().is_some_and(|a| {
                    a.member_account_id == serde_json::json!(member_account_id)
                }) && head
                    .as_ref()
                    .is_some_and(|h| h.stream_position < commit.stream_position)
                    && !hosted_member_basis(
                        conn,
                        &commit.stream_ref,
                        &replica.local_service_id,
                        true,
                        Some(&arkret_wire::ActorId::account(member_account_id.clone())),
                        i64::MAX,
                    )
                    .await?) =>
        {
            Some(member_account_id)
        }
        _ => None,
    };
    let Some(member_account_id) = opening else {
        return store_held_successor(conn, replica, &key, head.as_ref(), anchor).await;
    };
    let recipient = arkret_wire::ActorId::account(member_account_id.clone());
    let member = recipient.to_string();
    let fence = sql_query("SELECT EXISTS (SELECT 1 FROM own_membership_terminal_originals WHERE stream_key=$1 AND member_id=$2 AND stream_position >= $3) AS present")
        .bind::<Text,_>(&key).bind::<Text,_>(&member).bind::<BigInt,_>(to_i64(commit.stream_position,"opening position")?)
        .get_result::<own_terminal::Flag>(conn).await?;
    if fence.present {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "opening superseded by a verified own departure",
        ));
    }
    let retired_head = if anchor.is_none()
        && let Some(held) = head.as_ref()
    {
        sql_query("SELECT EXISTS(SELECT 1 FROM own_membership_terminal_originals WHERE stream_key=$1 AND retired_join_commit_id=$2) AS present")
            .bind::<Text,_>(&key).bind::<Text,_>(held.commit_id.as_str()).get_result::<own_terminal::Flag>(conn).await?.present
            && commit.stream_position > held.stream_position
    } else {
        false
    };
    let member_account_id =
        serde_json::to_value(member_account_id).map_err(PersistenceError::database)?;
    match (&head, anchor) {
        (_, None) if head.is_none() || retired_head => {
            store_replica_rows(conn, event, commit, &key, replica.received_at).await?;
            sql_query(
                "INSERT INTO replica_stream_anchors \
                 (stream_key, realm_id, join_commit_id, member_account_id) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind::<Text, _>(&key)
            .bind::<Text, _>(
                commit
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str(),
            )
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<Jsonb, _>(&member_account_id)
            .execute(&mut *conn)
            .await?;
        }
        // The rows held so far stay canonical only; continuity restarts at
        // this join and the positions before it are not pulled.
        (Some(head), Some(_)) => {
            if commit.stream_position <= head.stream_position {
                return Err(conflict(
                    ConflictCode::ForkQuarantine,
                    "a different Commit is held at or after this stream position",
                ));
            }
            store_replica_rows(conn, event, commit, &key, replica.received_at).await?;
            sql_query(
                "UPDATE replica_stream_anchors SET join_commit_id = $2, member_account_id = $3, \
                 pin_snapshot_disclosure = NULL, pin_refresh_pending = FALSE, anchor_commit_id = NULL, anchor_stream_position = NULL, anchored_at = NULL \
                 WHERE stream_key = $1",
            )
            .bind::<Text, _>(&key)
            .bind::<Text, _>(commit.commit_id.as_str())
            .bind::<Jsonb, _>(&member_account_id)
            .execute(&mut *conn)
            .await?;
        }
        _ => {
            return Err(PersistenceError::Internal(
                "the held stream and its replica anchor disagree".to_owned(),
            )
            .into());
        }
    }
    own_terminal::revoke_pending(
        conn,
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
        &recipient,
    )
    .await?;
    crate::unit_of_work::commit_parent_membership_current_states(conn, event, commit).await?;
    crate::account_summary::publish_realm_account_summary_in_connection(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    Ok(CommittedReplicaOutcome::Stored)
}

/// Store a direct successor of an anchored held stream. At or below the
/// installed snapshot head it is held for continuity only; after it, the
/// hosted-member basis and visibility are re-verified at local typed current,
/// which the Event then advances.
async fn store_held_successor(
    conn: &mut AsyncPgConnection,
    replica: &CommittedReplica,
    key: &str,
    head: Option<&arkret_wire::StreamCommit>,
    anchor: Option<AnchorRow>,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    let event = &replica.event;
    let commit = &replica.commit;
    let anchored = anchored_head(anchor)?;
    require_direct_successor(head, commit)?;
    if !hosts_joined_member(conn, &commit.stream_ref, &replica.local_service_id).await? {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "no hosted member has the exact replica scope",
        ));
    }
    require_visible(conn, event, &replica.local_service_id, commit.committed_at).await?;
    if commit.stream_position == anchored.stream_position && commit.commit_id != anchored.commit_id
    {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "held successor differs from the exact installed snapshot endpoint",
        ));
    }
    if event.actor_id.as_realm_ghost_id().is_some()
        || (event.applet_id.is_some() && event.actual_signer().as_realm_actor_id().is_some())
    {
        crate::boxed_future(|| {
            crate::realm_authorization_cut::RealmAuthorizationCut::verify_managed_replica(
                conn,
                event,
                commit,
                replica.producer_signer_fact.as_ref(),
                commit.stream_position <= anchored.stream_position,
            )
        })
        .await?;
    }
    if commit.stream_position <= anchored.stream_position {
        // The installed snapshot already carries this Commit's effect.
        store_replica_rows(conn, event, commit, key, replica.received_at).await?;
        return Ok(CommittedReplicaOutcome::Stored);
    }
    crate::realm_lifecycle_current_states::require_replica_live_in_connection(conn, event).await?;
    store_replica_rows(conn, event, commit, key, replica.received_at).await?;
    crate::replica_current::advance_scanned_in_connection(
        conn,
        event,
        commit,
        replica.scan_redaction.as_deref(),
    )
    .await?;
    if crate::account_summary::changes_account_summary_inputs(&event.kind) {
        crate::account_summary::publish_realm_account_summary_in_connection(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
        .await?;
    }
    Ok(CommittedReplicaOutcome::Stored)
}

/// Store one verified withheld Commit as a chain node that directly follows
/// the anchored held head.
pub(super) async fn install_committed_chain_node_in_connection(
    conn: &mut AsyncPgConnection,
    node: &CommittedChainNode,
) -> Result<CommittedReplicaOutcome, PgTransactionError> {
    let commit = &node.commit;
    if *commit
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != node.authority.realm_id
    {
        return Err(invalid("chain node Commit names another Realm").into());
    }
    require_realm_stream(commit)?;
    require_stream_not_quarantined_in_connection(conn, &commit.stream_ref).await?;
    record_remote_authority_in_connection(conn, &node.authority, &node.local_service_id).await?;
    if let Some(outcome) = held_duplicate(conn, commit, None).await? {
        return Ok(outcome);
    }
    if equivocating_commit_at_coordinate_in_connection(
        conn,
        &commit.stream_ref,
        commit.governance_generation,
        commit.stream_position,
        &commit.commit_id,
    )
    .await?
    .is_some()
    {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "an equivocating Commit is already held at this stream coordinate",
        ));
    }
    require_current_replica_authority(
        conn,
        &node.authority,
        commit,
        node.historical_commit.as_ref(),
    )
    .await?;
    let key = stream_key(&commit.stream_ref)?;
    let head = locked_head(conn, &key).await?;
    anchored_head(locked_anchor(conn, &key).await?)?;
    require_direct_successor(head.as_ref(), commit)?;
    insert_commit_row(conn, commit, &key, None).await?;
    // A withheld Event may have changed authorization on either held stream.
    // Its Commit advances continuity, but its undisclosed body cannot advance
    // the verified authorization cut. Reusing the old cut would also reject
    // the next full successor as non-contiguous after this chain node.
    let source = serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?;
    sql_query("DELETE FROM replica_authorization_cuts WHERE realm_id=$1 AND source_stream_ref=$2 AND head_stream_position<$3")
        .bind::<Text, _>(commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Jsonb, _>(source).bind::<BigInt, _>(to_i64(commit.stream_position,"withheld authorization cut")?).execute(&mut *conn).await?;

    Ok(CommittedReplicaOutcome::Stored)
}

pub(super) async fn replica_stream_anchor_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> Result<Option<ReplicaStreamAnchor>, PgTransactionError> {
    replica_anchor_for_stream_in_connection(
        conn,
        &arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
    )
    .await
}

pub(super) async fn replica_anchor_for_stream_in_connection(
    conn: &mut AsyncPgConnection,
    stream: &arkret_wire::StreamRef,
) -> Result<Option<ReplicaStreamAnchor>, PgTransactionError> {
    sql_query(format!("{ANCHOR_SELECT} WHERE a.stream_key=$1"))
        .bind::<Text, _>(stream_key(stream)?)
        .get_result::<AnchorRow>(&mut *conn)
        .await
        .optional()?
        .map(anchor_from_row)
        .transpose()
}

/// The bootstrap command and its anchor carry the same immutable original.
/// Keep the upstream domain command as a checked adapter to the one anchor
/// transaction, not a second writer with different retention semantics.
pub(super) async fn install_replica_bootstrap_in_connection(
    conn: &mut AsyncPgConnection,
    install: &coland_storage::ReplicaBootstrapInstall,
) -> Result<(), PgTransactionError> {
    if install.anchor.genesis_original.0 != install.genesis
        || install.anchor.genesis_original.1 != install.producer_signer_fact
    {
        return Err(
            invalid("bootstrap command and anchor name different founding originals").into(),
        );
    }
    install_replica_anchor_in_connection(conn, &install.anchor).await
}

/// Retain the independently verified founding original without replaying its
/// effects or touching the held stream head, anchor, or history floor.
pub(crate) async fn retain_bootstrap_genesis_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    original: &arkret_wire::CommittedEventFullView,
    fact: Option<&arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
    endpoint: Option<&arkret_wire::EndpointAuthBundleEntry>,
    locks: Option<&crate::issued_realm_snapshots::SnapshotEndpointLocks>,
) -> Result<(), PgTransactionError> {
    arkret_models_kernel::governance::realm_join_intake::validate_bootstrap_genesis_original(
        original, fact,
    )
    .map_err(invalid)?;
    if &original
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != realm_id
    {
        return Err(invalid("bootstrap Genesis belongs to another Realm").into());
    }
    crate::producer_signer_keys::validate_producer_fact_binding(
        &original.event,
        &original.commit,
        fact,
    )?;
    // Do not silently use an undeclared cache entry. The HTTP assembler has
    // already established exact dictionary coverage, including cache hits.
    if fact.and_then(|f| f.user_bundle_ref()) != endpoint.map(|entry| &entry.endpoint_bundle_ref) {
        return Err(invalid("bootstrap Genesis endpoint coverage differs").into());
    }
    // A Human fact freezes the original Device authorization, not the
    // later Realm Commit. Verify its static chain at that historical cut.
    if let Some(device) = fact.and_then(|source| source.as_account_device()) {
        if device.accepted_at > original.commit.committed_at {
            return Err(invalid("Genesis precedes Device authorization").into());
        }
        let entry = endpoint.ok_or_else(|| invalid("missing Genesis Device certificate"))?;
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_user_chain(
            device,
            entry,
            device.accepted_at,
        )
        .map_err(invalid)?;
    }
    // Independently check the same key and chain at Genesis admission and
    // retain the verified bytes with the original, snapshot and stream anchor.
    crate::endpoint_authority::verify_replica_endpoint_at_cut(
        conn,
        fact,
        endpoint,
        &original.event,
        &original.commit,
        locks,
    )
    .await?;
    if held_duplicate(conn, &original.commit, Some(&original.event))
        .await?
        .is_some()
    {
        let frozen = crate::producer_signer_keys::producer_source_for_commit_in_connection(
            conn,
            &original.event,
            &original.commit,
        )
        .await?;
        if frozen.as_ref() != fact {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "bootstrap Genesis producer source differs from frozen original",
            ));
        }
        return Ok(());
    }
    let key = stream_key(&original.commit.stream_ref)?;
    let existing = sql_query("SELECT c.commit_json,e.envelope FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk WHERE c.stream_key=$1 AND c.stream_position=0 FOR UPDATE OF c")
        .bind::<Text,_>(&key).get_result::<HeldRow>(&mut *conn).await.optional()?;
    if let Some(existing) = existing {
        if existing.envelope.is_some()
            || existing.commit_json
                != serde_json::to_value(&original.commit).map_err(PersistenceError::database)?
        {
            return Err(conflict(
                ConflictCode::ForkQuarantine,
                "bootstrap Genesis differs from the held stream origin",
            ));
        }
        super::queue_event_in_connection(conn, &original.event, arkret_canonical::Timestamp::now())
            .await?;
        let token = super::ids::parse_event_id(original.event.event_id.as_str())
            .ok_or_else(|| invalid("bootstrap Genesis Event token is invalid"))?;
        let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1 FOR UPDATE")
            .bind::<super::Binary, _>(token.to_vec())
            .get_result::<EventPkOnlyRow>(&mut *conn)
            .await?
            .pk;
        let attached = sql_query("UPDATE stream_commits SET event_pk=$2 WHERE commit_id=$1 AND event_pk IS NULL AND commit_json=$3")
            .bind::<Text,_>(original.commit.commit_id.as_str()).bind::<BigInt,_>(event_pk)
            .bind::<Jsonb,_>(serde_json::to_value(&original.commit).map_err(PersistenceError::database)?)
            .execute(&mut *conn).await?;
        if attached != 1 {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "bootstrap Genesis attachment changed",
            ));
        }
        let settled = sql_query("UPDATE canonical_events SET state='committed',committed_at=$2,rejection_reason=NULL WHERE pk=$1 AND state='queued'")
            .bind::<BigInt,_>(event_pk).bind::<Timestamptz,_>(original.commit.committed_at).execute(&mut *conn).await?;
        if settled != 1 {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "bootstrap Genesis conflicts with its original terminal state",
            ));
        }
    } else {
        store_replica_rows(
            conn,
            &original.event,
            &original.commit,
            &key,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
    }
    if let Some(fact) = fact {
        crate::producer_signer_keys::retain_prepared_producer_in_connection(
            conn,
            &original.event,
            &original.commit,
            fact,
        )
        .await?;
    }
    Ok(())
}

/// Install a verified bootstrap snapshot and its typed current atomically.
/// A pending stream requires its original opening join. An anchored refresh
/// may use another exact current hosted join, preserving the opening prefix.
pub(super) async fn install_replica_anchor_in_connection(
    conn: &mut AsyncPgConnection,
    install: &ReplicaAnchorInstall,
) -> Result<(), PgTransactionError> {
    install
        .verified_snapshot
        .validate_coverage()
        .map_err(invalid)?;
    crate::sync_cursor::retention::lock(conn, false).await?;
    let realm_stream = install.snapshot_head.stream_ref.clone();
    require_stream_not_quarantined_in_connection(conn, &realm_stream).await?;
    let key = stream_key(&realm_stream)?;
    // Committed replicas take authority before anchor. Bootstrap refresh must
    // use the same order while retaining both locks through installation.
    let current = locked_authority(conn, &install.realm_id)
        .await?
        .ok_or_else(|| {
            conflict(
                ConflictCode::DependencyMissing,
                "replica authority is absent",
            )
        })?;
    let anchor = locked_anchor(conn, &key)
        .await?
        .map(anchor_from_row)
        .transpose()?
        .ok_or_else(|| {
            conflict(
                ConflictCode::DependencyMissing,
                "this Station holds no replica of the Realm stream",
            )
        })?;
    if current.generation != install.governance_generation {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "bootstrap snapshot is outside the current governance tenure",
        ));
    }
    let refresh = if anchor.join_commit.commit_id == install.join_commit_id {
        None
    } else {
        if anchor.anchored_head.is_none() {
            return Err(invalid("a pending anchor names another opening join").into());
        }
        Some(
            bootstrap_readers_in_connection(
                conn,
                &realm_stream,
                &anchor.member_account_id.station_id,
                true,
            )
            .await?
            .into_iter()
            .find(|(_, join)| join.commit_id == install.join_commit_id)
            .ok_or_else(|| invalid("bootstrap refresh has no current hosted opening join"))?,
        )
    };
    let (member_account_id, join) = refresh
        .as_ref()
        .map(|(member, join)| (member, join))
        .unwrap_or((&anchor.member_account_id, &anchor.join_commit));
    if join.commit_id != install.join_commit_id {
        return Err(invalid("the anchor names another opening join").into());
    }
    let head = locked_head(conn, &key).await?;
    if anchor.anchored_head.is_none()
        && head.as_ref().map(|head| &head.commit_id) != Some(&join.commit_id)
    {
        return Err(PersistenceError::Internal(
            "a pending replica stream holds a Commit after its join".to_owned(),
        )
        .into());
    }
    let snapshot_head = &install.snapshot_head;
    if snapshot_head.stream_ref != realm_stream
        || snapshot_head.stream_position < join.stream_position
        || (snapshot_head.stream_position == join.stream_position
            && snapshot_head.commit_id != join.commit_id)
    {
        return Err(invalid("the bootstrap snapshot head does not cover the join").into());
    }
    if let Some(held) = &head
        && (snapshot_head.stream_position < held.stream_position
            || (snapshot_head.stream_position == held.stream_position
                && snapshot_head.commit_id != held.commit_id))
    {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "a refreshed snapshot does not cover the verified held head",
        ));
    }
    if let Some(previous) = &anchor.anchored_head
        && (snapshot_head.stream_position < previous.stream_position
            || (snapshot_head.stream_position == previous.stream_position
                && snapshot_head.commit_id != previous.commit_id))
    {
        return Err(conflict(
            ConflictCode::ForkQuarantine,
            "a refreshed snapshot regresses its verified anchor",
        ));
    }
    let member = arkret_wire::ActorId::account(member_account_id.clone());
    let opening_selector = match &realm_stream {
        arkret_wire::StreamRef::Realm { .. } => arkret_wire::CurrentSelector::MemberState {
            actor_id: member.clone(),
        },
        _ => return Err(invalid("bootstrap has no supported stream").into()),
    };
    let current_opening = install.current_state_entries.iter().any(|entry| matches!(entry, arkret_wire::CurrentState::Value { selector, revision, value } if selector == &opening_selector && revision.commit_id == join.commit_id && revision.stream_position == join.stream_position && value.get("membership").and_then(Value::as_str) == Some("join")));
    if !current_opening {
        return Err(conflict(
            ConflictCode::CapabilityDenied,
            "bootstrap does not prove its exact opening join is still current",
        ));
    }

    let installed_at = arkret_canonical::Timestamp::now();
    let snapshot = &install.verified_snapshot;
    if snapshot.realm_id != install.realm_id
        || snapshot.governance_generation != install.governance_generation
        || snapshot.visible_stream_heads != install.visible_stream_heads
        || snapshot.current_state_entries != install.current_state_entries
        || !snapshot.visible_stream_heads.contains(snapshot_head)
    {
        return Err(invalid("verified bootstrap differs from its installed material").into());
    }
    retain_bootstrap_genesis_in_connection(
        conn,
        &install.realm_id,
        &install.genesis_original.0,
        install.genesis_original.1.as_ref(),
        install.genesis_original.2.as_ref(),
        None,
    )
    .await?;
    // Retaining a byte-identical Genesis for audit does not authorize a new
    // Snapshot copy or a refresh that deletes and reconstructs projections.
    snapshot_erasure::require_open(conn, &install.current_state_entries).await?;
    let retained_snapshot = crate::issued_realm_snapshots::issue_head_in_connection(
        conn,
        member_account_id,
        &coland_storage::RealmStateSnapshotMaterial {
            realm_id: snapshot.realm_id.clone(),
            governance_generation: snapshot.governance_generation,
            visible_stream_heads: snapshot.visible_stream_heads.clone(),
            current_state_entries: snapshot.current_state_entries.clone(),
            retention_and_history_floor: snapshot.retention_and_history_floor.clone(),
        },
        snapshot.clone(),
    )
    .await?;
    let pin_cut = crate::replica_current::pin_disclosure::DisclosureCut::from_snapshot(
        member_account_id,
        &retained_snapshot,
    )?;
    crate::replica_current::install_snapshot_at_heads_in_connection(
        conn,
        &install.realm_id,
        snapshot_head,
        &install.visible_stream_heads,
        &install.current_state_entries,
        Some(&pin_cut),
        installed_at,
    )
    .await?;
    sql_query(
        "UPDATE replica_stream_anchors SET anchor_commit_id = $2, \
         anchor_stream_position = $3, anchored_at = $4, pin_snapshot_disclosure=$5, pin_refresh_pending=FALSE WHERE stream_key = $1",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(snapshot_head.commit_id.as_str())
    .bind::<BigInt, _>(to_i64(snapshot_head.stream_position, "anchor position")?)
    .bind::<Timestamptz, _>(installed_at)
    .bind::<Jsonb,_>(serde_json::to_value(&pin_cut).map_err(PersistenceError::database)?)
    .execute(&mut *conn)
    .await?;
    crate::account_summary::publish_realm_account_summary_in_connection(conn, &install.realm_id)
        .await?;
    Ok(())
}

#[cfg(test)]
mod review_guard_tests {
    use super::*;

    #[tokio::test]
    async fn freeze_excludes_admission_until_commit() {
        let db = crate::test_database::TestDatabase::lease().await;
        let pool = db.pool();
        let mut admission = super::super::pg_conn(&pool).await.unwrap();
        let mut freeze = super::super::pg_conn(&pool).await.unwrap();
        admission.transaction::<_, PgTransactionError, _>(async |conn| {
            lock_quarantine_boundary(conn, "stream-one", false).await?;
            let acquired = sql_query("SELECT pg_try_advisory_xact_lock(hashtextextended('stream-one',7731)) AS present")
                .get_result::<own_terminal::Flag>(&mut *freeze).await?;
            assert!(!acquired.present);
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence).unwrap();
        freeze.transaction::<_, PgTransactionError, _>(async |conn| {
            lock_quarantine_boundary(conn, "stream-one", true).await?;
            let acquired = sql_query("SELECT pg_try_advisory_xact_lock_shared(hashtextextended('stream-one',7731)) AS present")
                .get_result::<own_terminal::Flag>(&mut *admission).await?;
            assert!(!acquired.present);
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence).unwrap();
    }
}
