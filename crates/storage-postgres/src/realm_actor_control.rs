//! Realm-owned Applet control state, committed with the original Event.
use arkret_models_applet::RealmActorCreatePayload;
use arkret_wire::{ActorId, CurrentState, Event, EventKind, ScopeRef, StreamCommit};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value, json};

fn denied(message: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {message}"))
}

/// Serialize routing authority with the accepted control state, including replay.
pub(crate) async fn require_current_governor(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    governor: &arkret_wire::DidCoreId,
) -> PersistenceResult<()> {
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    #[derive(QueryableByName)]
    struct Authority {
        #[diesel(sql_type = Text)]
        service_id: String,
    }
    let authority = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(realm.as_str())
        .get_result::<Authority>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    if authority.service_id != governor.as_str() {
        return Err(PersistenceError::Conflict(
            "stale_realm_authority: destination is not the current Realm governor".into(),
        ));
    }
    Ok(())
}

/// A server-local index. Only the unmodified signed payload is serialized.
#[derive(Clone, Debug, serde::Serialize)]
#[serde(transparent)]
pub(crate) struct Creation {
    #[serde(skip)]
    pub(crate) actor_id: ActorId,
    pub(crate) payload: RealmActorCreatePayload,
}
impl std::ops::Deref for Creation {
    type Target = RealmActorCreatePayload;
    fn deref(&self) -> &Self::Target {
        &self.payload
    }
}

pub(crate) fn creation(event: &Event) -> PersistenceResult<Option<Creation>> {
    if event.kind != EventKind::RealmActorCreate {
        return Ok(None);
    }
    let candidate: RealmActorCreatePayload =
        serde_json::from_value(json!(event.payload)).map_err(denied)?;
    candidate.validate().map_err(denied)?;
    let actor = arkret_wire::RealmActorId::from_creation(
        candidate
            .creation_scope
            .require_realm_id()
            .map_err(denied)?
            .clone(),
        &event.event_id,
    );
    if event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != actor.realm_id
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: actor.realm_id.clone(),
            })
        || event.actor_id != ActorId::service(candidate.service_id.clone())
        || event.applet_id.as_ref() != Some(&candidate.applet_id)
        || event.authorization_ref.as_deref() != Some(candidate.creation_authorization_ref.as_str())
        || event.executed_by.is_some()
    {
        return Err(denied(
            "creation envelope does not bind the exact candidate",
        ));
    }
    Ok(Some(Creation {
        actor_id: ActorId::realm(actor),
        payload: candidate,
    }))
}

pub(crate) fn effective_scope(event: &Event) -> PersistenceResult<ScopeRef> {
    if matches!(
        event.kind,
        EventKind::RealmGhostCreate | EventKind::RealmActorUpdate | EventKind::RealmActorStatusSet
    ) {
        return Ok(ScopeRef::realm(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        ));
    }
    Ok(creation(event)?.map_or_else(
        || event.scope_ref.clone(),
        |candidate| candidate.payload.creation_scope,
    ))
}

pub(crate) async fn creation_source(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
) -> PersistenceResult<Creation> {
    let subject = actor
        .as_realm_actor_id()
        .ok_or_else(|| denied("Realm actor required"))?;
    let row=sql_query("SELECT e.envelope AS value FROM realm_actor_creations r JOIN stream_commits c ON c.commit_id=r.commit_id AND c.realm_id=r.realm_id JOIN canonical_events e ON e.pk=c.event_pk WHERE r.realm_id=$1 AND r.actor_id=$2 AND e.state='committed' AND e.kind='ak.realm.actor.create'")
        .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor)).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||denied("Realm identity has no accepted creation original"))?;
    let event: Event = serde_json::from_value(row.value).map_err(denied)?;
    let candidate =
        creation(&event)?.ok_or_else(|| denied("identity original is not a creation"))?;
    if &candidate.actor_id != actor {
        return Err(denied("identity original names another complete Actor"));
    }
    Ok(candidate)
}

#[derive(QueryableByName)]
struct JsonRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

/// Read an accepted current and its original writer, never manufacture a source from a head.
pub(crate) async fn current_source(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    selector: Value,
) -> PersistenceResult<(Value, arkret_wire::CommittedEventRef)> {
    optional_current_source(conn, actor, selector)
        .await?
        .ok_or_else(|| denied("accepted Realm control current is unavailable"))
}

/// Absence is meaningful only for an optional, never-written selector. Callers
/// serialize writes with the parent Realm lock or read one repeatable-read cut.
pub(crate) async fn optional_current_source(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    selector: Value,
) -> PersistenceResult<Option<(Value, arkret_wire::CommittedEventRef)>> {
    let subject = actor
        .as_realm_actor_id()
        .ok_or_else(|| denied("Realm actor required"))?;
    let selector: arkret_wire::CurrentSelector =
        serde_json::from_value(selector).map_err(denied)?;
    if arkret_models_applet::realm_actor_selector_subject(&selector) != Some(actor) {
        return Err(denied(
            "private current selector names another complete actor",
        ));
    }
    let Some(row) = sql_query("SELECT jsonb_build_object('value',r.value,'event',e.envelope,'commit',c.commit_json) AS value FROM realm_actor_current_states r LEFT JOIN stream_commits c ON c.commit_id=r.current_commit_id AND c.stream_position=r.current_stream_position AND c.stream_ref=r.source_stream_ref AND c.realm_id=r.realm_id LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE r.realm_id=$1 AND r.actor_id=$2 AND r.selector=$3")
        .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(selector))
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)? else { return Ok(None); };
    let event: Event = serde_json::from_value(row.value["event"].clone()).map_err(denied)?;
    let commit: StreamCommit =
        serde_json::from_value(row.value["commit"].clone()).map_err(denied)?;
    arkret_wire::CommittedEventFullView {
        event,
        commit: commit.clone(),
    }
    .validate_shape()
    .map_err(denied)?;
    if commit.stream_ref
        != (arkret_wire::StreamRef::RealmControl {
            realm_id: subject.realm_id.clone(),
        })
    {
        return Err(denied(
            "current writer is outside the subject's private control stream",
        ));
    }
    Ok(Some((
        row.value["value"].clone(),
        arkret_wire::CommittedEventRef {
            event_id: commit.event_ref,
            commit_id: commit.commit_id,
            stream_ref: commit.stream_ref,
            stream_position: commit.stream_position,
        },
    )))
}

pub(crate) async fn require_free_creation_key(
    conn: &mut AsyncPgConnection,
    event: &Event,
    candidate: &Creation,
) -> PersistenceResult<()> {
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let conflict = sql_query("SELECT to_jsonb(EXISTS(
        SELECT 1 FROM realm_actor_creations WHERE realm_id=$1 AND (actor_id=$2 OR (applet_id=$3 AND request_id=$4))
        UNION ALL SELECT 1 FROM applet_configurations WHERE realm_id=$1 AND applet_id=$3
          AND candidate->'payload'->>'request_id'=$4 AND candidate <> $5
    )) AS value")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(candidate.actor_id))
        .bind::<Text,_>(candidate.applet_id.as_str()).bind::<Text,_>(candidate.request_id.as_str())
        .bind::<Jsonb,_>(json!(event))
        .get_result::<JsonRow>(conn).await.map_err(PersistenceError::database)?;
    if conflict.value == true {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Realm actor identity or candidate key occupied".into(),
        ));
    }
    Ok(())
}

/// Runs under the Realm authority lock before any accepting write.
pub(crate) async fn admit_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(candidate) = creation(event)? else {
        return Ok(());
    };
    require_free_creation_key(conn, event, &candidate).await?;
    if commit.committed_at >= candidate.expires_at {
        return Err(denied("Realm actor candidate expired before acceptance"));
    }
    crate::agent_management_review::applet::require_creation_preview(
        conn,
        &candidate,
        event.created_at,
    )
    .await?;
    arkret_identity::verify_realm_actor_creation_identity(
        &candidate,
        event.created_at,
        commit.committed_at,
    )
    .map_err(denied)?;
    let genesis = sql_query("SELECT e.envelope->'payload'->'object' AS value FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=$1 AND e.kind='ak.realm.create' AND e.state='committed' ORDER BY c.stream_position LIMIT 1")
        .bind::<Text,_>(event_realm_id.as_str()).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| denied("creation requires the accepted collaboration Realm genesis"))?;
    if genesis.value.get("purpose").and_then(Value::as_str) != Some("collaboration") {
        return Err(denied(
            "managed actors require an ordinary collaboration Realm",
        ));
    }
    let registration = crate::managed_message_actor::registration(conn, event).await?;
    if registration.service_id != candidate.service_id {
        return Err(denied("creation manager differs from active registration"));
    }
    let registered = sql_query("SELECT to_jsonb(a) AS value FROM applet_registration_current_states r JOIN applet_registration_instances a ON a.realm_id=r.realm_id AND a.applet_id=r.applet_id AND a.instance_event_ref=r.instance_event_ref WHERE r.realm_id=$1 AND r.applet_id=$2 AND a.registration_event_ref=$3")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(candidate.applet_id.as_str()).bind::<Text,_>(candidate.registration_ref.as_str())
        .get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if registered.is_none() {
        return Err(denied(
            "creation registration instance is no longer current",
        ));
    }
    if candidate
        .profile
        .applet_interaction
        .as_ref()
        .is_some_and(|intent| intent.mode == arkret_models_identity::AppletInteractionMode::Public)
    {
        crate::applet_public_bot_surface::require_public_bot_publish_policy(
            conn,
            &event_realm_id,
            &candidate.applet_id,
            &candidate.service_id,
            &candidate.actor_id,
            commit.committed_at,
            false,
        )
        .await?;
    }
    Ok(())
}

/// The caller has inserted the real Event and Commit in this same transaction.
pub(crate) async fn commit_creation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(candidate) = creation(event)? else {
        return Ok(());
    };
    let rows =
        arkret_models_applet::realm_actor_creation_current_rows(event, commit).map_err(denied)?;
    sql_query("INSERT INTO realm_actor_creations(realm_id,actor_id,applet_id,request_id,candidate_bytes,event_id,commit_id) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(json!(candidate.actor_id))
        .bind::<Text,_>(candidate.applet_id.as_str()).bind::<Text,_>(candidate.request_id.as_str())
        .bind::<Binary,_>(arkret_canonical::canonical_json_bytes(&candidate).map_err(denied)?)
        .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(commit.commit_id.as_str())
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    for CurrentState::Value {
        selector,
        revision,
        value,
    } in rows
    {
        sql_query("INSERT INTO realm_actor_current_states(realm_id,actor_id,selector,source_stream_ref,current_commit_id,current_stream_position,value) VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(json!(candidate.actor_id))
            .bind::<Jsonb,_>(json!(selector)).bind::<Jsonb,_>(json!(&commit.stream_ref))
            .bind::<Text,_>(revision.commit_id.as_str()).bind::<BigInt,_>(i64::try_from(revision.stream_position).map_err(denied)?)
            .bind::<Jsonb,_>(value).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    Box::pin(check_installation_capacity(conn, &candidate.actor_id)).await?;
    Ok(())
}

/// Project one registered writer only after its Event and Commit exist in the
/// same locked transaction. The protocol value is derived by the owning unit.
pub(crate) async fn write_current(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
    selector: Value,
    value: Value,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let selector: arkret_wire::CurrentSelector =
        serde_json::from_value(selector).map_err(denied)?;
    let subject = actor
        .as_realm_actor_id()
        .ok_or_else(|| denied("Realm actor required"))?;
    if arkret_models_applet::realm_actor_selector_subject(&selector) != Some(actor)
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != subject.realm_id
        || commit.stream_ref
            != (arkret_wire::StreamRef::RealmControl {
                realm_id: subject.realm_id.clone(),
            })
    {
        return Err(denied("private current writer identity or stream differs"));
    }
    // Clear only affected live endpoint bindings while the previous roster
    // and new state are both available. A later resume cannot rebind a leaf.
    // The covering MLS Commit must remove every unbound managed leaf before
    // the next application write. Keep private control coordinates private.
    sql_query("WITH removed AS (
       UPDATE mls_endpoint_current_bindings b SET binding=NULL
       FROM realm_actor_current_states a, mls_group_current_states g
       WHERE a.realm_id=$1 AND a.actor_id=$2 AND a.selector->>'kind'='realm_actor_state'
         AND b.actor_id=a.actor_id AND b.scope_key=g.scope_key AND g.realm_id=a.realm_id
         AND b.epoch=(g.value->>'epoch')::bigint AND b.binding IS NOT NULL
         AND ($3->>'owner_status'<>'active' OR $3->>'governance_status'<>'active'
              OR a.value->>'service_id'<>$3->>'service_id'
              OR NOT EXISTS (
                 SELECT 1 FROM jsonb_array_elements(a.value->'active_endpoint_keys') old_key
                 CROSS JOIN LATERAL jsonb_array_elements($3->'active_endpoint_keys') next_key
                 WHERE old_key->>'device_id'=b.binding#>>'{endpoint,device_id}'
                   AND old_key-'possession_signature'=next_key-'possession_signature'))
       RETURNING b.scope_key)
       UPDATE mls_group_current_states g SET value=jsonb_set(g.value,'{current_key_access_revision}',
           to_jsonb((((g.value->>'current_key_access_revision')::numeric+1)::text)))
       WHERE g.scope_key IN (SELECT scope_key FROM removed)")
       .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor))
       .bind::<Jsonb,_>(&value).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let written=sql_query("INSERT INTO realm_actor_current_states(realm_id,actor_id,selector,source_stream_ref,current_commit_id,current_stream_position,value) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(realm_id,selector) DO UPDATE SET source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value WHERE realm_actor_current_states.actor_id=EXCLUDED.actor_id AND realm_actor_current_states.source_stream_ref=EXCLUDED.source_stream_ref AND realm_actor_current_states.current_stream_position<EXCLUDED.current_stream_position")
        .bind::<Text,_>(subject.realm_id.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(selector))
        .bind::<Jsonb,_>(json!(commit.stream_ref)).bind::<Text,_>(commit.commit_id.as_str())
        .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(denied)?).bind::<Jsonb,_>(value)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(denied(
            "private current writer did not advance its accepted source",
        ));
    }
    if matches!(
        selector,
        arkret_wire::CurrentSelector::RealmActorState { .. }
    ) {
        Box::pin(check_installation_capacity(conn, actor)).await?;
    }
    Ok(())
}

/// Run after the tentative manager or membership write, before the same
/// authority transaction commits. Only installation-dependent residents count.
pub(crate) async fn check_installation_capacity(
    conn: &mut AsyncPgConnection,
    actor: &ActorId,
) -> PersistenceResult<()> {
    let Some(subject) = actor.as_realm_actor_id() else {
        return Ok(());
    };
    let realm = &subject.realm_id;
    #[derive(QueryableByName)]
    struct Installation {
        #[diesel(sql_type=Jsonb)]
        record: Value,
    }
    let installed = sql_query("SELECT i.record FROM realm_actor_current_states a
        JOIN applet_installations i ON i.applet_id=a.value->>'applet_id' AND i.service_id=a.value->>'service_id'
        WHERE a.realm_id=$1 AND a.actor_id=$2 AND a.selector->>'kind'='realm_actor_state'
        AND i.record->>'portal_realm_id'=$1 AND i.record->>'status'='installed'
        AND (SELECT count(*) FROM realm_actor_current_states b
             WHERE b.realm_id=$1 AND b.selector->>'kind'='realm_actor_state'
             AND b.value->>'applet_id'=i.applet_id AND b.value->>'service_id'=i.service_id)>64
        FOR UPDATE OF i")
        .bind::<Text,_>(realm.as_str()).bind::<Jsonb,_>(json!(actor))
        .get_result::<Installation>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(Installation { record }) = installed {
        let selector = coland_storage::AppletWidgetInstallSelector {
            applet_id: serde_json::from_value(record["applet_id"].clone()).map_err(denied)?,
            registration_event_ref: serde_json::from_value(
                record["install_response"]["registration_event_id"].clone(),
            )
            .map_err(denied)?,
            registration_epoch: serde_json::from_value(
                record["package"]["registration_epoch"].clone(),
            )
            .map_err(denied)?,
            effective_scope: ScopeRef::realm(realm.clone()),
        };
        let service =
            serde_json::from_value(record["package"]["service_id"].clone()).map_err(denied)?;
        let inventory = crate::realm_actor_creation::revoke_inventory(
            conn,
            &selector,
            &service,
            arkret_wire::AppletRevokeMode::RevokeRuntimeOnly,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        if inventory.members.len() > 64 {
            return Err(PersistenceError::Conflict(
                coland_storage::ConflictCode::LimitExceeded.to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn original(
    conn: &mut AsyncPgConnection,
    source: &arkret_wire::CommittedEventRef,
) -> PersistenceResult<(Event, StreamCommit)> {
    let row = sql_query("SELECT jsonb_build_object('event',e.envelope,'commit',c.commit_json) AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.commit_id=$1 AND e.state='committed'")
        .bind::<Text,_>(source.commit_id.as_str()).get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let event: Event = serde_json::from_value(row.value["event"].clone()).map_err(denied)?;
    let commit: StreamCommit =
        serde_json::from_value(row.value["commit"].clone()).map_err(denied)?;
    arkret_wire::CommittedEventFullView {
        event: event.clone(),
        commit: commit.clone(),
    }
    .validate_shape()
    .map_err(denied)?;
    if source.commit_id != commit.commit_id
        || source.event_id != event.event_id
        || source.stream_ref != commit.stream_ref
        || source.stream_position != commit.stream_position
    {
        return Err(denied(
            "private current writer does not match its full source coordinate",
        ));
    }
    // This also checks the immutable fact digest and the original producer's
    // cryptographic signature. Historical acceptance never reauthorizes today.
    if crate::producer_signer_keys::producer_source_for_commit_in_connection(conn, &event, &commit)
        .await?
        .is_none()
    {
        return Err(denied(
            "private current writer has no retained original signing fact",
        ));
    }
    Ok((event, commit))
}
