//! Home-station private stream genesis, retries and versioned context updates.

use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::sidecar::{Sidecar, SidecarParticipantAuthorityCut};
use arkret_models_collaboration::sidecar_operations::{
    SidecarContextRef, SidecarEnsureJournalEntry,
};
use arkret_wire::{Event, EventKind, RealmId, ScopeRef, StreamCommit, StreamRef};
use coland_storage::{ConflictCode, PersistenceError, PersistenceResult, PrivatePosition};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Binary, Jsonb, Nullable, Text, Timestamptz};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

use crate::PgTransactionError;

#[derive(diesel::QueryableByName)]
struct SidecarOwner {
    #[diesel(sql_type = Jsonb)]
    controller_account_id: Value,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct ContextHead {
    #[diesel(sql_type = BigInt)]
    version: i64,
    #[diesel(sql_type = Text)]
    attach_event_id: String,
}

#[derive(diesel::QueryableByName)]
struct SourceValue {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn invalid(detail: &str) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.to_owned())
}

fn denied(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("{}: {detail}", ConflictCode::CapabilityDenied))
}

fn conflict(code: ConflictCode, detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("{code}: {detail}"))
}

fn context_digest(context: &SidecarContextRef) -> PersistenceResult<String> {
    arkret_canonical::canonical_sha256(context).map_err(PersistenceError::database)
}

async fn source_value(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    context: &SidecarContextRef,
) -> PersistenceResult<Option<Value>> {
    let value = match context {
        SidecarContextRef::Strand { strand_id } => {
            sql_query("SELECT value FROM strand_current_states WHERE realm_id=$1 AND strand_id=$2")
                .bind::<Text, _>(realm.as_str())
                .bind::<Text, _>(strand_id.as_str())
                .get_result::<SourceValue>(conn)
                .await
                .optional()
        }
        SidecarContextRef::Relation { relation_id } => sql_query(
            "SELECT value FROM relation_current_states \
             WHERE realm_id=$1 AND relation_id=$2 LIMIT 1",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(relation_id.as_str())
        .get_result::<SourceValue>(conn)
        .await
        .optional(),
    }
    .map_err(PersistenceError::database)?;
    Ok(value.map(|row| row.value))
}

/// A private locator can outlive project membership. It only uses a location
/// already held at H and an accepted prior membership or receipt at H.
async fn require_known_context(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    context: &SidecarContextRef,
    controller: &arkret_wire::AccountId,
) -> PersistenceResult<()> {
    crate::project_head::require_current(conn, realm, &controller.station_id).await?;
    let actor = arkret_wire::ActorId::account(controller.clone());
    let held = sql_query(
        "SELECT EXISTS(SELECT 1 FROM member_state_current_states m
         JOIN realm_authorities a ON a.realm_id=m.realm_id
         JOIN stream_commits c ON c.realm_id=m.realm_id AND c.commit_id=m.current_commit_id
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
         WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join'
           AND member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)
           AND ((e.kind='ak.member.state' AND e.envelope->'payload'->>'membership'='join' AND e.envelope->'payload'->'member_actor_id'=$3)
           OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$3))) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(actor.to_string())
    .bind::<Jsonb, _>(json!(actor))
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await.map_err(PersistenceError::database)?.present;
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let scope = json!(stream);
    if held
        && source_value(conn, realm, context)
            .await?
            .is_some_and(|v| v.get("effective_scope").is_none_or(|value| value == &scope))
    {
        return Ok(());
    }
    // A remote project may have supplied its verified, account-specific snapshot
    // without installing the project's current-state tables at this Station.
    let (kind, id) = match context {
        SidecarContextRef::Strand { strand_id } => ("strand", strand_id.as_str()),
        SidecarContextRef::Relation { relation_id } => ("relation", relation_id.as_str()),
    };
    let known = sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM realm_state_snapshot_issuances issued
            JOIN realm_state_snapshots s ON s.snapshot_id=issued.snapshot_id
            JOIN realm_state_snapshot_pages pg ON pg.snapshot_id=s.snapshot_id
            CROSS JOIN LATERAL jsonb_array_elements(pg.entries) entry
            CROSS JOIN LATERAL jsonb_array_elements(s.snapshot_json->'visible_stream_heads') head
            WHERE s.realm_id=$1 AND issued.account_id=$2 AND head->'stream_ref'=$3
              AND (entry->'revision'->>'stream_position')::bigint <= (head->>'stream_position')::bigint
              AND entry->'selector'->>'kind'=$4 AND jsonb_typeof(entry->'value')='object'
              AND (entry->'value'->'effective_scope' IS NULL OR entry->'value'->'effective_scope'=$3)
              AND CASE WHEN $4='strand' THEN entry->'selector'->>'strand_id'
                       ELSE entry->'value'->>'id' END=$5
        ) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(
        arkret_canonical::canonical_json_string(controller).map_err(PersistenceError::database)?,
    )
    .bind::<Jsonb, _>(scope)
    .bind::<Text, _>(kind)
    .bind::<Text, _>(id)
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if known.present {
        Ok(())
    } else {
        Err(denied("unknown personal context"))
    }
}

async fn admit_context_attach(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let private_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
    let Some(sidecar_id) = private_id.as_ref() else {
        return Err(invalid(
            "Sidecar context requires the native private stream",
        ));
    };
    let payload = event
        .as_sidecar_context_attach()
        .map_err(|_| invalid("Sidecar context payload is invalid"))?;
    if event
        .stream_ref()
        .map_err(PersistenceError::wire_validation)?
        != commit.stream_ref
        || event.executed_by.is_some()
        || event.applet_id.is_some()
    {
        return Err(invalid(
            "Sidecar context needs its native stream and direct actor",
        ));
    }
    let Some(account) = event.actor_id.as_account_id() else {
        return Err(denied(
            "Sidecar context actor is not its controller Account",
        ));
    };
    let owner = sql_query(
        "SELECT controller_account_id,value FROM sidecar_current_states WHERE sidecar_id=$1 FOR UPDATE",
    )
    .bind::<Text, _>(sidecar_id.as_str())
    .get_result::<SidecarOwner>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| denied("Sidecar controller or scope is unavailable"))?;
    if owner.controller_account_id
        != serde_json::to_value(account).map_err(PersistenceError::database)?
        || owner.value["state"] != "active"
    {
        return Err(denied("Sidecar controller or scope is unavailable"));
    }
    // Exact accepted retries must survive a missing HTTP receipt. They still
    // pass through the authority writer's duplicate check and do not project
    // current again; matching only the payload/version would admit stale writes.
    if crate::authority_commit::is_exact_accepted_event_replay(conn, event, commit).await? {
        return Ok(());
    }
    let source_realm: arkret_wire::RealmId =
        serde_json::from_value(owner.value["source_realm_id"].clone())
            .map_err(PersistenceError::database)?;
    // A later version reuses a known locator, but still starts fresh work.
    // Validate membership even if an old snapshot contains the locator.
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &source_realm).await?;
    if !crate::authority_commit::accepted_current_member_joined_in_connection(
        conn,
        &source_realm,
        &event.actor_id,
    )
    .await?
    {
        return Err(denied(
            "context attachment requires a current project membership",
        ));
    }
    if payload.revision == 1 {
        require_known_context(conn, &source_realm, &payload.source_context_ref, account).await?;
    } else {
        crate::project_head::require_current(conn, &source_realm, &account.station_id).await?;
    }
    let digest = context_digest(&payload.source_context_ref)?;
    let head = sql_query(
        "SELECT version,attach_event_id FROM sidecar_context_current_states \
         WHERE sidecar_id=$1 AND context_ref_digest=$2 FOR UPDATE",
    )
    .bind::<Text, _>(sidecar_id.as_str())
    .bind::<Text, _>(&digest)
    .get_result::<ContextHead>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    match head {
        None if payload.revision == 1 && payload.predecessor_event_ref.is_none() => Ok(()),
        Some(head)
            if i64::try_from(payload.revision).ok() == head.version.checked_add(1)
                && payload.predecessor_event_ref.as_ref().map(|id| id.as_str())
                    == Some(head.attach_event_id.as_str()) =>
        {
            Ok(())
        }
        _ => Err(conflict(
            ConflictCode::CasConflict,
            "Sidecar context predecessor or version is stale",
        )),
    }
}

pub(crate) async fn admit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    match event.kind {
        EventKind::SidecarContextAttach => admit_context_attach(conn, event, commit).await,
        EventKind::RealmCreate if event.is_sidecar_genesis() => Err(denied(
            "Sidecar creation requires the atomic ensure operation",
        )),
        _ => Ok(()),
    }
}

pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    if event.kind == EventKind::SidecarContextAttach {
        let private_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
        let Some(sidecar_id) = private_id.as_ref() else {
            return Err(invalid(
                "Sidecar context requires the native private stream",
            ));
        };
        let payload = event
            .as_sidecar_context_attach()
            .map_err(|_| invalid("Sidecar context payload is invalid"))?;
        let position = i64::try_from(commit.stream_position)
            .map_err(|_| invalid("Sidecar stream position exceeds storage"))?;
        let version = i64::try_from(payload.revision)
            .map_err(|_| invalid("Sidecar context version exceeds storage"))?;
        let digest = context_digest(&payload.source_context_ref)?;
        let context = serde_json::to_value(&payload.source_context_ref)
            .map_err(PersistenceError::database)?;
        let value = serde_json::to_value(&payload).map_err(PersistenceError::database)?;
        let written = sql_query(
            "INSERT INTO sidecar_context_current_states \
             (sidecar_id,context_ref_digest,context_ref,version,predecessor_event_ref,attach_event_id,current_commit_id,current_stream_position,source_stream_ref,value,updated_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) \
             ON CONFLICT(sidecar_id,context_ref_digest) DO UPDATE SET \
             version=EXCLUDED.version,predecessor_event_ref=EXCLUDED.predecessor_event_ref, \
             attach_event_id=EXCLUDED.attach_event_id,current_commit_id=EXCLUDED.current_commit_id, \
             current_stream_position=EXCLUDED.current_stream_position,source_stream_ref=EXCLUDED.source_stream_ref, \
             value=EXCLUDED.value,updated_at=EXCLUDED.updated_at \
             WHERE sidecar_context_current_states.version + 1 = EXCLUDED.version \
             AND sidecar_context_current_states.attach_event_id = EXCLUDED.predecessor_event_ref",
        )
        .bind::<Text, _>(sidecar_id.as_str())
        .bind::<Text, _>(digest)
        .bind::<Jsonb, _>(context)
        .bind::<BigInt, _>(version)
        .bind::<diesel::sql_types::Nullable<Text>, _>(payload.predecessor_event_ref.as_ref().map(|id| id.as_str()))
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<Text, _>(commit.commit_id.as_str())
        .bind::<BigInt, _>(position)
        .bind::<Jsonb, _>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
        .bind::<Jsonb, _>(value)
        .bind::<Timestamptz, _>(commit.committed_at)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
        if written != 1 {
            return Err(conflict(
                ConflictCode::CasConflict,
                "Sidecar context predecessor or version is stale",
            ));
        }
        return Ok(());
    }
    if !event.is_sidecar_genesis() {
        return Ok(());
    }
    let controller = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| denied("sidecar_create_denied"))?;
    let id = RealmId::from_event_id(&event.event_id);
    let position = i64::try_from(commit.stream_position)
        .map_err(|_| invalid("Sidecar stream position exceeds storage"))?;
    use arkret_event_draft::EventPayloadExt as _;
    let source = event
        .as_realm_create()
        .map_err(PersistenceError::database)?
        .object
        .source_realm_id
        .ok_or_else(|| invalid("missing source Realm"))?;
    let value: Value = json!({
        "id": arkret_wire::RealmId::from_event_id(&event.event_id),
        "schema": arkret_wire::SchemaId::SIDECAR_V1,
        "source_realm_id":source,
        "controller_account_id": controller,
        "state": "active",
        "created_at": arkret_canonical::format_timestamp_canonical(event.created_at),
        "updated_at": arkret_canonical::format_timestamp_canonical(event.created_at),
    });
    sql_query(
        "INSERT INTO sidecar_current_states \
         (source_realm_id,sidecar_id,controller_account_id,create_event_id,current_commit_id,current_stream_position,source_stream_ref,value,updated_at,deposit_series_id) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind::<Text, _>(source.as_str())
    .bind::<Text, _>(id.as_str())
    .bind::<Jsonb, _>(serde_json::to_value(controller).map_err(PersistenceError::database)?)
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position)
    .bind::<Jsonb, _>(serde_json::to_value(&commit.stream_ref).map_err(PersistenceError::database)?)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .bind::<Text,_>(format!("ak:backup_series:{}",uuid::Uuid::now_v7()))
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

fn committed_ref(c: &StreamCommit) -> arkret_wire::CommittedEventRef {
    arkret_wire::CommittedEventRef {
        event_id: c.event_ref.clone(),
        commit_id: c.commit_id.clone(),
        stream_ref: c.stream_ref.clone(),
        stream_position: c.stream_position,
    }
}

#[derive(diesel::QueryableByName)]
struct Original {
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = Jsonb)]
    commit_json: Value,
}

async fn append(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
) -> Result<(), PgTransactionError> {
    let c = &position.commit;
    crate::authority_commit::queue_event_in_connection(conn, event, c.committed_at).await?;
    let written = sql_query(
        "WITH accepted AS (UPDATE canonical_events SET state='committed', committed_at=$2
            WHERE id=$1 AND state='queued' AND realm_id IS NOT DISTINCT FROM ($5::jsonb->>'realm_id') RETURNING pk,realm_id)
         INSERT INTO stream_commits
           (commit_id, stream_key, stream_ref, stream_position, previous_commit_ref, event_pk,realm_id,
            governance_generation, commit_json, committed_at)
         SELECT $3,$4,$5,$6,$7,pk,realm_id,0,$8,$2 FROM accepted",
    )
    .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
    .bind::<Timestamptz, _>(c.committed_at)
    .bind::<Text, _>(c.commit_id.as_str())
    .bind::<Text, _>(crate::authority_commit::stream_key(&c.stream_ref)?)
    .bind::<Jsonb, _>(json!(c.stream_ref))
    .bind::<BigInt, _>(
        i64::try_from(c.stream_position).map_err(|_| invalid("invalid Sidecar position"))?,
    )
    .bind::<Nullable<Text>, _>(c.previous_commit_ref.as_ref().map(|id| id.as_str()))
    .bind::<Jsonb, _>(json!(c))
    .execute(&mut *conn)
    .await?;
    if written != 1 {
        return Err(conflict(
            ConflictCode::DuplicateConflict,
            "private Event already accepted",
        )
        .into());
    }
    if position.guard.call_station_signer().is_some() {
        let fact = position.guard.call_signer_fact(event, c.committed_at)?;
        crate::producer_signer_keys::retain_prepared_producer_in_connection(conn, event, c, &fact)
            .await?;
    } else if let Some(fact) = &position.fact {
        crate::producer_signer_keys::retain_prepared_account_device_in_connection(
            conn, event, c, fact,
        )
        .await?;
    } else {
        crate::producer_signer_keys::retain_in_connection(conn, event, c, Some(&position.guard))
            .await?;
    }
    commit_in_connection(conn, event, c).await?;
    Ok(())
}

pub(crate) async fn ensure(
    conn: &mut AsyncPgConnection,
    request: &SidecarEnsureJournalEntry,
    positions: &[PrivatePosition],
) -> Result<Option<coland_storage::SidecarEnsureReceipt>, PgTransactionError> {
    use arkret_event_draft::EventPayloadExt as _;
    use coland_storage::SidecarEnsureReceipt;
    request
        .validate_shape()
        .map_err(PersistenceError::wire_validation)?;
    let sidecar_id = request
        .target()
        .map_err(PersistenceError::wire_validation)?;
    let originals = request.events();
    let owner = originals
        .first()
        .and_then(|event| event.actor_id.as_account_id())
        .ok_or_else(|| denied("Sidecar controller required"))?;
    if originals.len() != positions.len() {
        return Err(invalid("Sidecar commit count differs").into());
    }
    let stream = StreamRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let home = crate::human_account_identity::human_realm_in_connection(conn, owner).await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &home).await?;
    crate::pcr_private_authority::require_active_human_account(conn, owner).await?;
    let request_hash = arkret_canonical::canonical_sha256(request.http_body())
        .map_err(PersistenceError::database)?;
    #[derive(diesel::QueryableByName)]
    struct Receipt {
        #[diesel(sql_type=Text)]
        request_hash: String,
        #[diesel(sql_type=Jsonb)]
        committed_refs: Value,
    }
    let receipt=sql_query("SELECT request_hash,committed_refs FROM sidecar_ensure_receipts WHERE controller_account_id=$1 AND idempotency_key=$2")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(request.idempotency_key.as_str()).get_result::<Receipt>(&mut *conn).await.optional()?;
    if let Some(row) = receipt {
        if row.request_hash != request_hash {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "Sidecar idempotency key already used",
            )
            .into());
        }
        for (event, position) in originals.iter().zip(positions) {
            crate::authority_commit::check_self_producer_guard_in_connection(
                conn,
                event,
                &position.guard,
                position.commit.committed_at,
            )
            .await?;
        }
        return Ok(Some(SidecarEnsureReceipt::Duplicate {
            committed_event_refs: serde_json::from_value(row.committed_refs)
                .map_err(PersistenceError::database)?,
        }));
    }
    for pair in positions.windows(2) {
        pair[1]
            .commit
            .validate_successor_of(&pair[0].commit)
            .map_err(PersistenceError::wire_validation)?;
    }
    if let (Some(create), Some(main)) =
        (&request.body.create_event, &request.body.main_strand_event)
    {
        if !create.is_sidecar_genesis()
            || create.scope_ref != ScopeRef::RealmGenesis
            || main.kind != EventKind::StrandCreate
            || main.scope_ref != stream.scope_ref()
            || main.actor_id != create.actor_id
            || positions[0].commit.stream_position != 0
        {
            return Err(
                invalid("Sidecar ensure originals differ from the private genesis stream").into(),
            );
        }
        let founding = [create, main];
        for (event, candidate) in founding.into_iter().zip(positions) {
            let c = &candidate.commit;
            c.validate_content_address()
                .map_err(PersistenceError::wire_validation)?;
            if c.event_ref != event.event_id
                || c.stream_ref != stream
                || c.governance_generation != 0
                || c.authority_ref
                    != arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                        create.event_id.clone(),
                    )
                || event.executed_by.is_some()
                || event.applet_id.is_some()
            {
                return Err(invalid(
                    "Sidecar ensure requires direct controller originals at the home Station",
                )
                .into());
            }
            crate::authority_commit::check_self_producer_guard_in_connection(
                conn,
                event,
                &candidate.guard,
                c.committed_at,
            )
            .await?;
            let fact =
                crate::producer_signer_keys::prepare_local_account_device_source_in_connection(
                    conn,
                    event,
                    c.committed_at,
                )
                .await?;
            if fact.is_none() || fact != candidate.fact {
                return Err(denied("Sidecar signer authority changed before admission").into());
            }
        }
        let source = create
            .as_realm_create()
            .map_err(PersistenceError::database)?
            .object
            .source_realm_id
            .ok_or_else(|| invalid("missing source Realm"))?;
        if sql_query("SELECT EXISTS(SELECT 1 FROM sidecar_current_states WHERE controller_account_id=$1 AND source_realm_id=$2) AS present")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(source.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await?.present {
        return Ok(None);
    }
        // The controller PCR lock above also serializes creates on unrelated
        // projects. Count live rows under the full local AccountId. A tombstone
        // stays unique and is no longer counted, including on terminal replay.
        let full=sql_query("SELECT COALESCE(COUNT(*) >= NULLIF(current_setting('coland.max_sidecars_per_account',true),'')::bigint,false) AS present
        FROM sidecar_current_states WHERE controller_account_id=$1 AND value->>'state' IS DISTINCT FROM 'tombstoned'")
        .bind::<Jsonb,_>(json!(owner))
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await?.present;
        if full {
            return Err(conflict(
                ConflictCode::FailedPrecondition,
                "private Sidecar account capacity reached",
            )
            .into());
        }
        if source == home {
            return Err(denied("Sidecar source must be a project").into());
        }
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &source).await?;
        let cut = crate::realm_authorization_cut::RealmAuthorizationCut::read(
            conn,
            &source,
            &create.actor_id,
        )
        .await?;
        cut.require_open_business_mutation()?;
        if !cut.actor_is_joined() || cut.is_direct_conversation() {
            return Err(denied("Sidecar controller must be a current project member").into());
        }
        crate::project_head::require_current(conn, &source, &owner.station_id).await?;
        let choice = create
            .as_realm_create()
            .map_err(PersistenceError::wire_validation)?;
        choice
            .object
            .validate()
            .map_err(PersistenceError::wire_validation)?;
        append(conn, create, &positions[0]).await?;
        append(conn, main, &positions[1]).await?;
        crate::strand_current_states::commit_sidecar_main_strand_in_connection(
            conn,
            request,
            &positions[0].commit,
            &positions[1].commit,
        )
        .await?;
    }
    let skip = if request.body.create_event.is_some() {
        2
    } else {
        0
    };
    for (event, position) in originals.iter().zip(positions).skip(skip) {
        let outcome = Box::pin(control(conn, event, position)).await?;
        if !matches!(
            outcome,
            arkret_wire::AuthoritySubmitResponseBody::Accepted {
                status: arkret_wire::AuthorityCommitStatus::Committed,
                ..
            }
        ) {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "Sidecar slot is already committed",
            )
            .into());
        }
    }
    let committed_event_refs = positions
        .iter()
        .map(|p| committed_ref(&p.commit))
        .collect::<Vec<_>>();
    sql_query("INSERT INTO sidecar_ensure_receipts(controller_account_id,idempotency_key,sidecar_id,request_hash,committed_refs) VALUES($1,$2,$3,$4,$5)")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(request.idempotency_key.as_str()).bind::<Text,_>(sidecar_id.as_str()).bind::<Text,_>(request_hash).bind::<Jsonb,_>(json!(committed_event_refs)).execute(conn).await?;
    Ok(Some(SidecarEnsureReceipt::Committed {
        committed_event_refs,
    }))
}

/// Serializing on the private genesis row covers both the stream head and
/// all permission CAS comparisons. No project position is assigned or leased.
pub(crate) async fn control(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
) -> Result<arkret_wire::AuthoritySubmitResponseBody, PgTransactionError> {
    use arkret_wire::{AuthorityCommitStatus as Status, AuthoritySubmitResponseBody as Response};
    let id = if let ScopeRef::Call { parent_scope, .. } = &event.scope_ref {
        if !matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit)
            && !crate::call_state_current_states::scope::is_durable_call(&event.kind)
        {
            None
        } else {
            crate::sidecar_authority_cut::private_id(conn, parent_scope).await?
        }
    } else {
        crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?
    };
    let call_mls = matches!(event.scope_ref, ScopeRef::Call { .. })
        && matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit);
    let sidecar_id = id
        .as_ref()
        .ok_or_else(|| denied("private genesis requires ensure"))?;
    let stream = StreamRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let c = &position.commit;
    if c.stream_ref != stream
        || c.event_ref != event.event_id
        || c.governance_generation != 0
        || event.executed_by.is_some()
        || event.applet_id.is_some()
    {
        return Err(denied("direct private stream producer required").into());
    }
    c.validate_content_address()
        .map_err(PersistenceError::wire_validation)?;
    // Owner audience reads qualify the controller PCR before taking a shared
    // lock on the private row. Take the same order here, including on replay:
    // signer verification below reacquires the PCR lock in this transaction.
    // This immutable locator selects a lock only; keep every live check below.
    if let Some(device) = position.guard.human_device_selector() {
        let account =
            arkret_wire::AccountId::new(device.principal_id.clone(), device.station_id.clone());
        let home = crate::producer_signer_keys::immutable_human_pcr_in_connection(conn, &account)
            .await?
            .ok_or_else(|| denied("controller PCR is unavailable"))?;
        crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &home).await?;
    }
    let row=sql_query("SELECT controller_account_id,value FROM sidecar_current_states WHERE sidecar_id=$1 AND value->>'state'='active' FOR UPDATE")
        .bind::<Text,_>(sidecar_id.as_str()).get_result::<SidecarOwner>(&mut *conn).await.optional()?.ok_or_else(||denied("private stream unavailable"))?;
    let sidecar: arkret_models_collaboration::sidecar::Sidecar =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    let owner = &sidecar.controller_account_id;
    if !crate::sidecar_access::is_owning_station_in_connection(conn, owner).await? {
        return Err(denied("private stream belongs to a different home").into());
    }
    crate::authority_commit::check_self_producer_guard_in_connection(
        conn,
        event,
        &position.guard,
        c.committed_at,
    )
    .await?;
    if let Some((issuer, method, _, generation)) = position.guard.call_station_signer() {
        // Loss of participation can itself force a closure. Authenticate the
        // owning Station independently of current controller device access.
        if issuer != &owner.station_id
            || generation != 0
            || c.signature.verification_method != *method
            || event.kind != EventKind::CallState
            || position.fact.is_some()
            || position.invitation.is_some()
            || position.mls_state.is_some()
            || !position.welcomes.is_empty()
            || position.original.is_some()
        {
            return Err(denied("private closure requires the owning Station alone").into());
        }
    } else {
        crate::pcr_private_authority::require_active_human_account(conn, owner).await?;
        let actor = event
            .actor_id
            .as_account_id()
            .ok_or_else(|| denied("direct account required"))?;
        if actor == owner
            || !(call_mls
                || matches!(event.kind, EventKind::MessageCreate)
                || crate::call_state_current_states::scope::is_durable_call(&event.kind))
        {
            if actor != owner || position.fact.is_none() {
                return Err(denied("current controller device required").into());
            }
            let current =
                crate::producer_signer_keys::prepare_local_account_device_source_in_connection(
                    conn,
                    event,
                    c.committed_at,
                )
                .await?;
            if current != position.fact {
                return Err(denied("controller device source changed").into());
            }
        }
    }
    let existing=sql_query("SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1 AND e.state='committed' AND c.stream_ref=$2")
        .bind::<Binary,_>(event.event_id.token_bytes().to_vec()).bind::<Jsonb,_>(json!(stream)).get_result::<Original>(&mut *conn).await.optional()?;
    if let Some(existing) = existing {
        if existing.envelope != json!(event) {
            return Err(conflict(
                ConflictCode::DuplicateConflict,
                "private Event already committed",
            )
            .into());
        }
        if event.kind == EventKind::MlsCommit {
            let record = position
                .original
                .as_ref()
                .ok_or_else(|| invalid("private retry identity is missing"))?;
            crate::idempotency::require_mls_idempotency_in_connection(conn, record, event).await?;
        }
        return Ok(Response::Accepted {
            status: Status::Duplicate,
            commit: serde_json::from_value(existing.commit_json)
                .map_err(PersistenceError::database)?,
        });
    }
    let head=sql_query("SELECT commit_json AS value FROM stream_commits WHERE stream_ref=$1 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Jsonb,_>(json!(stream)).get_result::<SourceValue>(&mut *conn).await?;
    let previous: StreamCommit =
        serde_json::from_value(head.value).map_err(PersistenceError::database)?;
    crate::authority_commit::require_unoccupied_commit_position(&previous, c)?;
    c.validate_successor_of(&previous)
        .map_err(|_| conflict(ConflictCode::CasConflict, "private stream advanced"))?;
    if c.authority_ref != previous.authority_ref {
        return Err(denied("private stream authority changed").into());
    }
    if event.kind == EventKind::MlsGenesis && !call_mls && c.stream_position != 2 {
        return Err(denied("private MLS genesis must follow the founding main strand").into());
    }
    let mut encrypted_content = false;
    match event.kind {
        EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart => {}
        EventKind::SidecarContextAttach => admit_context_attach(conn, event, c).await?,
        EventKind::SidecarExchangeControl => {
            let (cut, checked_at) = crate::sidecar_authority_cut::locked_cut_with_time(
                conn,
                &sidecar.source_realm_id,
                sidecar_id,
                owner,
            )
            .await?;
            let cut = cut.ok_or_else(|| denied("current private membership unavailable"))?;
            let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
            let control = event
                .as_sidecar_exchange_control()
                .map_err(PersistenceError::wire_validation)?;
            crate::message_revision_current_states::require_active_discussion_strand(
                conn,
                sidecar_id,
                &control.strand_id,
                &event.scope_ref,
            )
            .await?;
            encrypted_content = true;
            if let Some(group) = crate::mls_group_current_states::locked_group(conn, &key).await? {
                let current = &group.value;
                let p = &control.encrypted_payload;
                if {
                    p.encryption_context.epoch() != current.epoch
                        || p.encryption_context.group_state_ref()
                            != &current.current_mls_commit_event_ref
                } || current.current_key_access_revision != current.covered_key_access_revision
                    || !crate::sidecar_mls_readiness::tree_authorized_in_connection(
                        conn,
                        &cut,
                        current,
                        &group.public_state,
                        None,
                    )
                    .await?
                {
                    return Err(denied("control requires the current private MLS epoch").into());
                }
            } else {
                return Err(denied("missing private MLS genesis").into());
            }
            crate::sidecar_exchange_controls::commit_in_connection(conn, event, c, true).await?
        }
        EventKind::SidecarPermissionSet => {
            let (cut, checked_at) = crate::sidecar_authority_cut::locked_cut_with_time(
                conn,
                &sidecar.source_realm_id,
                sidecar_id,
                owner,
            )
            .await?;
            let cut = cut.ok_or_else(|| denied("project membership missing"))?;
            let admissions = validate_control(conn, event, position, &cut).await?;
            if !admissions.is_empty() {
                // Anchor the signed generation to H's verified project cut, not
                // the producer's clock. Replays return before this transaction.
                let project = cut.visible_stream_heads.iter().find(|head|
                    matches!(&head.stream_ref, StreamRef::Realm { realm_id } if realm_id == &cut.source_realm_id)
                ).ok_or_else(|| denied("permission lacks the project cut"))?;
                for participant in admissions {
                    sql_query("INSERT INTO sidecar_admission_generations
                        (sidecar_id,agent_account_id,generation,confirmed_project_position,confirmed_at)
                        VALUES ($1,$2,$3,$4,$5) ON CONFLICT(sidecar_id,agent_account_id)
                        DO UPDATE SET generation=EXCLUDED.generation,
                            confirmed_project_position=EXCLUDED.confirmed_project_position,
                            confirmed_at=EXCLUDED.confirmed_at")
                        .bind::<Text,_>(sidecar_id.as_str())
                        .bind::<Jsonb,_>(json!(participant.agent_account_id))
                        .bind::<BigInt,_>(i64::try_from(participant.admission_generation).map_err(PersistenceError::database)?)
                        .bind::<BigInt,_>(i64::try_from(project.stream_position).map_err(PersistenceError::database)?)
                        .bind::<Timestamptz,_>(checked_at)
                        .execute(&mut *conn).await?;
                }
            }
        }
        EventKind::MessageCreate => {
            let actor = event
                .actor_id
                .as_account_id()
                .ok_or_else(|| denied("direct account required"))?;
            let (cut, checked_at) = crate::sidecar_authority_cut::locked_cut_with_time(
                conn,
                &sidecar.source_realm_id,
                sidecar_id,
                owner,
            )
            .await?;
            let cut = cut.ok_or_else(|| denied("current private membership is unavailable"))?;
            let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
            let group = crate::mls_group_current_states::locked_group(conn, &key).await?;
            let payload = event
                .as_message_create()
                .map_err(PersistenceError::wire_validation)?;
            encrypted_content = payload.encrypted_content.is_some();
            if let Some(group) = &group {
                let current = &group.value;
                let source = sql_query(
                    "SELECT e.envelope->'payload'->'governance_binding' AS value
                FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk
                WHERE e.id=$1 AND c.stream_ref=$2 AND e.state='committed'",
                )
                .bind::<Binary, _>(current.current_mls_commit_event_ref.token_bytes().to_vec())
                .bind::<Jsonb, _>(json!(stream))
                .get_result::<SourceValue>(conn)
                .await?;
                let binding: arkret_models_crypto::MlsGovernanceBindingPayload =
                    serde_json::from_value(source.value).map_err(PersistenceError::database)?;
                if binding.effective_scope() != &event.scope_ref
                    || current.current_key_access_revision != current.covered_key_access_revision
                    || !crate::sidecar_mls_readiness::tree_authorized_in_connection(
                        conn,
                        &cut,
                        current,
                        &group.public_state,
                        None,
                    )
                    .await?
                {
                    return Err(denied("private MLS epoch must be reconciled").into());
                }
                if let Some(fact) = position.fact.as_ref() {
                    if !crate::sidecar_mls_readiness::controller_device_ready_in_connection(
                        conn,
                        &cut,
                        current,
                        &fact.device_id,
                    )
                    .await?
                    {
                        return Err(denied("private device is not effective").into());
                    }
                }
                let current_envelope =
                    |context: &arkret_models_crypto::EncryptedEnvelopeEncryptionContext| {
                        context.epoch() == current.epoch
                            && context.group_state_ref() == &current.current_mls_commit_event_ref
                    };
                if payload
                    .encrypted_content
                    .as_ref()
                    .is_none_or(|e| !current_envelope(&e.encryption_context))
                    || payload
                        .encrypted_metadata
                        .as_ref()
                        .is_some_and(|e| !current_envelope(&e.encryption_context))
                {
                    return Err(denied("private Message requires the current MLS state").into());
                }
            } else {
                return Err(denied("missing private MLS genesis").into());
            }
            if let coland_storage::SelfProducerCommitGuard::Agent {
                verification_method,
                authorization_ref,
                ..
            } = &position.guard
            {
                if !crate::sidecar_access::can_reply_in_connection(
                    conn,
                    &sidecar.source_realm_id,
                    sidecar_id,
                    actor,
                    verification_method,
                    Some(&authorization_ref.event_id),
                )
                .await?
                {
                    return Err(denied("private reply requires current authority").into());
                }
                let key = crate::agent_session_authority::bound_native_key_scope(
                    conn,
                    actor,
                    owner,
                    &authorization_ref.event_id,
                    verification_method,
                    c.committed_at,
                )
                .await?;
                let target =
                    arkret_wire::WireResourceSelector::realm(sidecar.source_realm_id.clone());
                let facts = coland_storage::OperationFacts {
                    object_kind: Some("message".into()),
                    ..Default::default()
                };
                let operation = coland_storage::AuthorizationOperation {
                    actor: &event.actor_id,
                    target: &target,
                    actions: &[arkret_wire::CapabilityActionId::SIDECAR_WRITE],
                    facts: &facts,
                    at: c.committed_at,
                };
                crate::agent_management_admission::require_key_scope_content_ceiling(
                    &key.agent_key_scope,
                    &operation,
                )?;
            } else if position.fact.is_none() {
                return Err(denied("direct private endpoint required").into());
            }
            crate::message_revision_current_states::commit_message_create_current_state_in_connection(conn,event,c,None,None).await?;
        }
        EventKind::MlsGenesis | EventKind::MlsCommit => {}
        _ => return Err(denied("unsupported private control operation").into()),
    }
    append(conn, event, position).await?;
    if encrypted_content {
        Box::pin(crate::content_dependencies::commit_private(
            conn, event, position,
        ))
        .await?;
    }
    // Capture validation reads the immutable signer fact written by append.
    // Both operations share this transaction and roll back on admission failure.
    if let coland_storage::SelfProducerCommitGuard::CaptureClosure(source) = &position.guard {
        Box::pin(crate::call_state_current_states::capture::commit_closure(
            conn, event, c, source,
        ))
        .await?;
    } else if let coland_storage::SelfProducerCommitGuard::CallDeadline(source) = &position.guard {
        Box::pin(crate::call_state_current_states::deadline::commit(
            conn, event, c, source,
        ))
        .await?;
    } else if matches!(
        event.kind,
        EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart
    ) {
        Box::pin(crate::call_state_current_states::private::admit(
            conn, event, position, &sidecar,
        ))
        .await?;
    } else if call_mls {
        Box::pin(crate::mls_group_current_states::call::private(
            conn, event, position, &sidecar,
        ))
        .await?;
    } else if event.kind == EventKind::MlsGenesis {
        Box::pin(crate::mls_group_current_states::install_sidecar_genesis(
            conn, event, position, &sidecar,
        ))
        .await?;
    }
    if event.kind == EventKind::MlsCommit {
        if !call_mls {
            Box::pin(crate::mls_group_current_states::install_sidecar_commit(
                conn, event, position, &sidecar,
            ))
            .await?;
        }
        let record = position
            .original
            .as_ref()
            .ok_or_else(|| invalid("private retry identity is missing"))?;
        crate::idempotency::record_native_mls_idempotency_in_connection(conn, record, event)
            .await?;
    }
    Ok(Response::Accepted {
        status: Status::Committed,
        commit: c.clone(),
    })
}

async fn validate_control<'a>(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
    cut: &'a arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
) -> PersistenceResult<&'a [arkret_models_collaboration::sidecar::SidecarParticipantAuthorityAgent]>
{
    let stream = &position.commit.stream_ref;
    match event.kind {
        EventKind::SidecarPermissionSet => {
            let permission = event
                .as_sidecar_permission_set()
                .map_err(PersistenceError::wire_validation)?;
            let admission = cut
                .desired_agents
                .iter()
                .find(|a| {
                    permission.controller_join_event_id == cut.controller_join_event_ref
                        && a.agent_account_id == permission.agent_account_id
                        && a.agent_join_event_ref == permission.agent_join_event_id
                        && a.admission_generation == permission.admission_generation
                })
                .ok_or_else(|| denied("permission does not cover current admission"))?;
            let previous=sql_query("SELECT to_jsonb(c.commit_id) AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                WHERE c.stream_ref=$1 AND e.kind='ak.sidecar.permission.set' AND e.state='committed'
                 AND e.envelope->'payload'->'agent_account_id'=$2 AND e.envelope->'payload'->>'controller_join_event_id'=$3
                 AND e.envelope->'payload'->>'agent_join_event_id'=$4 AND e.envelope->'payload'->>'admission_generation'=$5
                ORDER BY c.stream_position DESC LIMIT 1")
                .bind::<Jsonb,_>(json!(stream)).bind::<Jsonb,_>(json!(permission.agent_account_id))
                .bind::<Text,_>(permission.controller_join_event_id.as_str()).bind::<Text,_>(permission.agent_join_event_id.as_str())
                .bind::<Text,_>(permission.admission_generation.to_string()).get_result::<SourceValue>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if previous.map(|r| r.value) != permission.expected_commit_id.map(|id| json!(id)) {
                return Err(conflict(
                    ConflictCode::CommitRevisionMismatch,
                    "private permission changed",
                ));
            }
            Ok(std::slice::from_ref(admission))
        }
        _ => Err(invalid("unregistered private control")),
    }
}
