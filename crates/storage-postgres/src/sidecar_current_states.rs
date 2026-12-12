//! Home-station private stream genesis, retries and versioned context updates.

use arkret_models_collaboration::events_payloads::sidecar::SidecarContextAttachPayload;
use arkret_models_collaboration::sidecar_operations::{
    SidecarContextRef, SidecarEnsureRequestBody, SidecarEnsureResponseBody,
};
use arkret_wire::{Event, EventKind, ScopeRef, SidecarId, StreamCommit, StreamRef};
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
           AND ((e.kind='ak.member.state' AND e.envelope->'payload'->>'membership'='join' AND e.envelope->'payload'->'member_id'=$3)
           OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$3))) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(actor.to_string())
    .bind::<Jsonb, _>(json!(actor))
    .get_result::<crate::query_rows::ExistsRow>(&mut *conn)
    .await.map_err(PersistenceError::database)?.present;
    if held
        && source_value(conn, realm, context)
            .await?
            .is_some_and(|v| v.get("scope_circle_id").is_none_or(Value::is_null))
    {
        return Ok(());
    }
    // A remote project may have supplied its verified, account-specific snapshot
    // without installing the project's current-state tables at this Station.
    let (kind, id) = match context {
        SidecarContextRef::Strand { strand_id } => ("strand", strand_id.as_str()),
        SidecarContextRef::Relation { relation_id } => ("relation", relation_id.as_str()),
    };
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let known = sql_query(
        "SELECT EXISTS (
            SELECT 1 FROM realm_state_snapshot_issuances issued
            JOIN realm_state_snapshots s ON s.snapshot_id=issued.snapshot_id
            CROSS JOIN LATERAL jsonb_array_elements(s.snapshot_json->'current_state_entries') entry
            WHERE s.realm_id=$1 AND issued.account_id=$2 AND entry->'source_stream_ref'=$3
              AND entry->'selector'->>'kind'=$4 AND entry->'value'->>'scope_circle_id' IS NULL
              AND CASE WHEN $4='strand' THEN entry->'selector'->>'strand_id'
                       ELSE entry->'value'->>'id' END=$5
        ) AS present",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(
        arkret_canonical::canonical_json_string(controller).map_err(PersistenceError::database)?,
    )
    .bind::<Jsonb, _>(json!(stream))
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
    let ScopeRef::Sidecar { sidecar_id } = &event.scope_ref else {
        return Err(invalid(
            "Sidecar context requires the native private stream",
        ));
    };
    let payload: SidecarContextAttachPayload = serde_json::from_value(json!(&event.payload))
        .map_err(|_| invalid("Sidecar context payload is invalid"))?;
    payload
        .validate()
        .map_err(|_| invalid("Sidecar context version/predecessor is invalid"))?;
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
    if payload.version == 1 {
        require_known_context(conn, &source_realm, &payload.source_context_ref, account).await?;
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
        None if payload.version == 1 && payload.predecessor_event_ref.is_none() => Ok(()),
        Some(head)
            if i64::try_from(payload.version).ok() == head.version.checked_add(1)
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
        EventKind::SidecarCreate => Err(denied(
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
        let ScopeRef::Sidecar { sidecar_id } = &event.scope_ref else {
            return Err(invalid(
                "Sidecar context requires the native private stream",
            ));
        };
        let payload: SidecarContextAttachPayload = serde_json::from_value(json!(&event.payload))
            .map_err(|_| invalid("Sidecar context payload is invalid"))?;
        let position = i64::try_from(commit.stream_position)
            .map_err(|_| invalid("Sidecar stream position exceeds storage"))?;
        let version = i64::try_from(payload.version)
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
    if event.kind != EventKind::SidecarCreate {
        return Ok(());
    }
    let controller = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| denied("sidecar_create_denied"))?;
    let id = SidecarId::from_event_id(&event.event_id);
    let position = i64::try_from(commit.stream_position)
        .map_err(|_| invalid("Sidecar stream position exceeds storage"))?;
    use arkret_event_draft::EventPayloadExt as _;
    let source = event
        .as_sidecar_create()
        .map_err(PersistenceError::database)?
        .source_realm_id;
    let value: Value = json!({
        "id": id,
        "schema": arkret_wire::SchemaId::SIDECAR_V1,
        "encryption_mode": event.payload.get("encryption_mode").ok_or_else(|| invalid("Sidecar creation lacks its protection mode"))?,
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
            WHERE id=$1 AND state='queued' AND realm_id IS NULL AND realm_pk IS NULL RETURNING pk)
         INSERT INTO stream_commits
           (commit_id, stream_key, stream_ref, stream_position, previous_commit_ref, event_pk,
            governance_generation, commit_json, committed_at)
         SELECT $3,$4,$5,$6,$7,pk,0,$8,$2 FROM accepted",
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
        crate::agent_producer_signer_keys::retain_prepared_producer_in_connection(
            conn, event, c, &fact,
        )
        .await?;
    } else if let Some(fact) = &position.fact {
        crate::agent_producer_signer_keys::retain_prepared_account_device_in_connection(
            conn, event, c, fact,
        )
        .await?;
    } else {
        crate::agent_producer_signer_keys::retain_in_connection(
            conn,
            event,
            c,
            Some(&position.guard),
        )
        .await?;
    }
    commit_in_connection(conn, event, c).await?;
    Ok(())
}

pub(crate) async fn ensure(
    conn: &mut AsyncPgConnection,
    request: &SidecarEnsureRequestBody,
    positions: &[PrivatePosition; 2],
) -> Result<Option<SidecarEnsureResponseBody>, PgTransactionError> {
    use arkret_event_draft::EventPayloadExt as _;
    let create = &request.create_event;
    let attach = &request.context_attach_event;
    let owner = create
        .actor_id
        .as_account_id()
        .ok_or_else(|| denied("Sidecar controller account required"))?;
    let sidecar_id = SidecarId::from_event_id(&create.event_id);
    let stream = StreamRef::Sidecar {
        sidecar_id: sidecar_id.clone(),
    };
    if create.kind != EventKind::SidecarCreate
        || create.scope_ref != ScopeRef::SidecarGenesis
        || attach.kind != EventKind::SidecarContextAttach
        || attach.scope_ref != stream.scope_ref()
        || attach.actor_id != create.actor_id
        || positions[0].commit.stream_position != 0
    {
        return Err(
            invalid("Sidecar ensure originals differ from the private genesis stream").into(),
        );
    }
    positions[1]
        .commit
        .validate_successor_of(&positions[0].commit)
        .map_err(PersistenceError::wire_validation)?;
    // One Human source lock serializes competing devices and same-key retries
    // across Station workers, without attaching any business Event to the PCR.
    let home = crate::human_account_identity::human_realm_in_connection(conn, owner).await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &home).await?;
    crate::pcr_private_authority::require_active_human_account(conn, owner).await?;
    let originals = [create, attach];
    for (event, candidate) in originals.into_iter().zip(positions) {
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
            crate::agent_producer_signer_keys::prepare_local_account_device_source_in_connection(
                conn,
                event,
                c.committed_at,
            )
            .await?;
        if fact.is_none() || fact != candidate.fact {
            return Err(denied("Sidecar signer authority changed before admission").into());
        }
    }
    let rows=sql_query("SELECT e.envelope,c.commit_json FROM sidecar_ensure_receipts r
        JOIN stream_commits c ON c.stream_ref->>'sidecar_id'=r.sidecar_id AND c.stream_position IN (0,1)
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE r.controller_account_id=$1 AND r.idempotency_key=$2 ORDER BY c.stream_position")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(request.idempotency_key.as_str()).load::<Original>(&mut *conn).await?;
    if !rows.is_empty() {
        let [first, second] = rows.as_slice() else {
            return Err(invalid("incomplete Sidecar ensure receipt").into());
        };
        let original = |row: &Original, event: &Event| -> PersistenceResult<_> {
            if row.envelope != json!(event) {
                return Err(conflict(
                    ConflictCode::DuplicateConflict,
                    "Sidecar idempotency key already used",
                ));
            }
            let c: StreamCommit = serde_json::from_value(row.commit_json.clone())
                .map_err(PersistenceError::database)?;
            Ok(committed_ref(&c))
        };
        return Ok(Some(SidecarEnsureResponseBody::Duplicate {
            committed_event_refs: [original(first, create)?, original(second, attach)?],
        }));
    }
    let source = create
        .as_sidecar_create()
        .map_err(PersistenceError::database)?
        .source_realm_id;
    if sql_query("SELECT EXISTS(SELECT 1 FROM sidecar_current_states WHERE controller_account_id=$1 AND source_realm_id=$2) AS present")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(source.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await?.present {
        return Ok(None);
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
    if create
        .payload
        .get("encryption_mode")
        .and_then(Value::as_str)
        != Some("mls_required")
    {
        return Err(denied("this Station requires private MLS protection").into());
    }
    append(conn, create, &positions[0]).await?;
    admit_context_attach(conn, attach, &positions[1].commit).await?;
    append(conn, attach, &positions[1]).await?;
    sql_query("INSERT INTO sidecar_ensure_receipts(controller_account_id,idempotency_key,sidecar_id) VALUES($1,$2,$3)")
        .bind::<Jsonb,_>(json!(owner)).bind::<Text,_>(request.idempotency_key.as_str()).bind::<Text,_>(sidecar_id.as_str()).execute(conn).await?;
    Ok(Some(SidecarEnsureResponseBody::Committed {
        committed_event_refs: [
            committed_ref(&positions[0].commit),
            committed_ref(&positions[1].commit),
        ],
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
    let call_mls = matches!(event.scope_ref, ScopeRef::Call { .. })
        && matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit);
    let Some(sidecar_id) = event
        .scope_ref
        .sidecar_id()
        .filter(|_| call_mls || matches!(event.scope_ref, ScopeRef::Sidecar { .. }))
    else {
        return Err(denied("private genesis requires ensure").into());
    };
    let stream = StreamRef::Sidecar {
        sidecar_id: sidecar_id.clone(),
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
                || matches!(
                    event.kind,
                    EventKind::SidecarEndpointConfirm | EventKind::MessageCreate
                )
                || crate::call_state_current_states::scope::is_durable_call(&event.kind))
        {
            if actor != owner || position.fact.is_none() {
                return Err(denied("current controller device required").into());
            }
            let current = crate::agent_producer_signer_keys::prepare_local_account_device_source_in_connection(
                conn, event, c.committed_at,
            ).await?;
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
    c.validate_successor_of(&previous)
        .map_err(|_| conflict(ConflictCode::CasConflict, "private stream advanced"))?;
    if c.authority_ref != previous.authority_ref {
        return Err(denied("private stream authority changed").into());
    }
    match event.kind {
        EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart => {}
        EventKind::SidecarContextAttach => admit_context_attach(conn, event, c).await?,
        EventKind::SidecarExchangeControl => {
            crate::sidecar_exchange_controls::commit_in_connection(conn, event, c, true).await?
        }
        EventKind::SidecarPermissionSet
        | EventKind::SidecarAudienceConfirm
        | EventKind::SidecarEndpointConfirm => {
            let cut = crate::sidecar_authority_cut::locked_in_connection(
                conn,
                &sidecar.source_realm_id,
                sidecar_id,
                owner,
            )
            .await?
            .ok_or_else(|| denied("current project participants unavailable"))?;
            validate_control(conn, event, position, &sidecar, &cut).await?;
        }
        EventKind::MessageCreate => {
            let actor = event
                .actor_id
                .as_account_id()
                .ok_or_else(|| denied("direct account required"))?;
            let cut = crate::sidecar_authority_cut::locked_in_connection(
                conn,
                &sidecar.source_realm_id,
                sidecar_id,
                owner,
            )
            .await?
            .ok_or_else(|| denied("current private membership is unavailable"))?;
            let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
            let group = crate::mls_group_current_states::locked_group(conn, &key)
                .await?
                .ok_or_else(|| denied("private group has no accepted MLS Genesis"))?;
            let current = &group.value;
            if !confirmed_audience(conn, &cut, &current.genesis_event_ref).await? {
                return Err(denied("current private audience confirmation required").into());
            }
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
                || binding.sidecar_binding().is_none_or(|proof| {
                    proof.participant_authority_digest != cut.participant_authority_digest
                })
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
            } else if let coland_storage::SelfProducerCommitGuard::Agent {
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
                let (key, provision) = crate::agent_session_authority::bound_native_key_scope(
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
                for scope in [&key.agent_key_scope, &provision] {
                    crate::agent_management_admission::require_key_scope_content_ceiling(
                        scope, &operation,
                    )?;
                }
            } else {
                return Err(denied("direct private endpoint required").into());
            }
            let payload:arkret_models_collaboration::events_payloads::message::MessageCreatePayload=serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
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
            crate::message_revision_current_states::commit_message_create_current_state_in_connection(conn,event,c,None,None).await?;
        }
        EventKind::MlsGenesis | EventKind::MlsCommit => {}
        _ => return Err(denied("unsupported private control operation").into()),
    }
    append(conn, event, position).await?;
    if event.kind == EventKind::MessageCreate {
        Box::pin(crate::content_dependencies::commit_private(
            conn, event, position, owner,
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

/// Contraction is immediate. A previous confirmation remains valid only for
/// the same uninterrupted admissions, owner join and protection choice.
pub(crate) async fn confirmed_audience(
    conn: &mut AsyncPgConnection,
    cut: &arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
    genesis: &arkret_wire::EventId,
) -> PersistenceResult<bool> {
    confirmed_audience_at(conn, cut, genesis, i64::MAX).await
}

pub(crate) async fn confirmed_audience_at(
    conn: &mut AsyncPgConnection,
    cut: &arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
    genesis: &arkret_wire::EventId,
    through: i64,
) -> PersistenceResult<bool> {
    use arkret_models_collaboration::events_payloads::sidecar::SidecarAudienceConfirmPayload;
    use arkret_models_collaboration::sidecar::SidecarEncryptionMode;
    let stream = StreamRef::Sidecar {
        sidecar_id: cut.sidecar_id.clone(),
    };
    let row = sql_query(
        "SELECT e.envelope->'payload' AS value FROM stream_commits c
       JOIN canonical_events e ON e.pk=c.event_pk
       WHERE c.stream_ref=$1 AND c.stream_position<=$2 AND e.kind='ak.sidecar.audience.confirm' AND e.state='committed'
       ORDER BY c.stream_position DESC LIMIT 1",
    )
    .bind::<Jsonb, _>(json!(stream))
    .bind::<BigInt,_>(through)
    .get_result::<SourceValue>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(false) };
    let confirmed: SidecarAudienceConfirmPayload =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    let prior = &confirmed.participant_authority;
    Ok(
        confirmed.encryption_mode == SidecarEncryptionMode::MlsRequired
            && confirmed.genesis_event_ref.as_ref() == Some(genesis)
            && prior.sidecar_id == cut.sidecar_id
            && prior.source_realm_id == cut.source_realm_id
            && prior.controller_account_id == cut.controller_account_id
            && prior.controller_join_event_ref == cut.controller_join_event_ref
            && cut
                .desired_agents
                .iter()
                .all(|agent| prior.desired_agents.contains(agent)),
    )
}

async fn validate_control(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
    sidecar: &arkret_models_collaboration::sidecar::Sidecar,
    cut: &arkret_models_collaboration::sidecar::SidecarParticipantAuthorityCut,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::sidecar::{
        SidecarAudienceConfirmPayload, SidecarEndpointConfirmPayload, SidecarPermissionSetPayload,
    };
    use arkret_models_collaboration::sidecar::SidecarEncryptionMode;
    let stream = &position.commit.stream_ref;
    match event.kind {
        EventKind::SidecarPermissionSet => {
            let permission: SidecarPermissionSetPayload =
                serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
            permission
                .validate()
                .map_err(PersistenceError::wire_validation)?;
            if permission.controller_join_event_id != cut.controller_join_event_ref
                || !cut.desired_agents.iter().any(|a| {
                    a.agent_account_id == permission.agent_account_id
                        && a.agent_join_event_ref == permission.agent_join_event_id
                        && a.admission_generation == permission.admission_generation
                })
            {
                return Err(denied("permission does not cover current admission"));
            }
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
                    ConflictCode::CasConflict,
                    "private permission changed",
                ));
            }
        }
        EventKind::SidecarAudienceConfirm => {
            let audience: SidecarAudienceConfirmPayload =
                serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
            audience
                .validate()
                .map_err(PersistenceError::wire_validation)?;
            let p = &audience.participant_authority;
            if audience.encryption_mode != sidecar.encryption_mode
                || audience.participant_authority_digest != cut.participant_authority_digest
                || p.sidecar_id != cut.sidecar_id
                || p.source_realm_id != cut.source_realm_id
                || p.controller_account_id != cut.controller_account_id
                || p.controller_join_event_ref != cut.controller_join_event_ref
                || p.desired_agents != cut.desired_agents
            {
                return Err(denied("private audience changed"));
            }
            let genesis=sql_query("SELECT e.envelope->'event_id' AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                WHERE c.stream_ref=$1 AND e.kind='ak.mls.genesis' AND e.state='committed'")
                .bind::<Jsonb,_>(json!(stream)).get_result::<SourceValue>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if genesis.map(|r| r.value) != audience.genesis_event_ref.map(|id| json!(id)) {
                return Err(denied("private protection changed"));
            }
        }
        EventKind::SidecarEndpointConfirm => {
            let endpoint: SidecarEndpointConfirmPayload =
                serde_json::from_value(json!(event.payload)).map_err(PersistenceError::database)?;
            endpoint
                .validate()
                .map_err(PersistenceError::wire_validation)?;
            let coland_storage::SelfProducerCommitGuard::Agent {
                authorization_ref,
                verification_method,
                ..
            } = &position.guard
            else {
                return Err(denied("runtime confirmation required"));
            };
            if sidecar.encryption_mode != SidecarEncryptionMode::PlaintextAllowed
                || endpoint.endpoint
                    != (arkret_wire::EndpointId::AgentRuntime {
                        verification_method: verification_method.clone(),
                    })
                || endpoint.authorization_event_ref != authorization_ref.event_id
                || !cut.desired_agents.iter().any(|a| {
                    Some(&a.agent_account_id) == event.actor_id.as_account_id()
                        && a.admission_generation == endpoint.admission_generation
                })
            {
                return Err(denied("runtime authorization or private admission changed"));
            }
            let audience=sql_query("SELECT e.envelope AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                WHERE c.stream_ref=$1 AND e.kind='ak.sidecar.audience.confirm' AND e.state='committed' ORDER BY c.stream_position DESC LIMIT 1")
                .bind::<Jsonb,_>(json!(stream)).get_result::<SourceValue>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(||denied("private audience absent"))?;
            let confirmed: SidecarAudienceConfirmPayload =
                serde_json::from_value(audience.value["payload"].clone())
                    .map_err(PersistenceError::database)?;
            if audience.value["event_id"] != json!(endpoint.audience_event_ref)
                || confirmed.encryption_mode != sidecar.encryption_mode
                || confirmed.participant_authority.controller_join_event_ref
                    != cut.controller_join_event_ref
                || !cut
                    .desired_agents
                    .iter()
                    .all(|a| confirmed.participant_authority.desired_agents.contains(a))
            {
                return Err(denied("current audience confirmation required"));
            }
        }
        _ => return Err(invalid("unregistered private control")),
    }
    Ok(())
}
