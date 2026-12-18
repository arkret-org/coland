//! Same-cut endpoint reference disclosure for complete Relation carriers.

use arkret_wire::relation::{Relation, RelationEndpoint};
use arkret_wire::{ActorId, EventId, RealmId, ScopeRef, StreamRef};

use super::{
    AsyncPgConnection, Jsonb, OptionalExtension, PersistenceError, PersistenceResult,
    QueryableByName, RunQueryDsl, Text, sql_query,
};

#[derive(QueryableByName)]
struct ObjectRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    source_stream_ref: Option<serde_json::Value>,
}

#[derive(QueryableByName)]
struct EventRow {
    #[diesel(sql_type = Jsonb)]
    envelope: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
}

pub(crate) async fn scope_visible(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    caller: &ActorId,
) -> PersistenceResult<bool> {
    Ok(match scope {
        ScopeRef::Realm { realm_id } => {
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm_id, caller)
                .await?
                .is_some()
        }
        _ => false,
    })
}

pub(crate) async fn relation_visible_in_connection(
    conn: &mut AsyncPgConnection,
    relation: &Relation,
    caller: &ActorId,
) -> PersistenceResult<bool> {
    let scope = ScopeRef::Realm {
        realm_id: relation.realm_id.clone(),
    };
    if relation.effective_scope.as_ref() != Some(&scope) {
        return Ok(false);
    }
    references_visible(
        conn,
        &relation.realm_id,
        &scope,
        [&relation.from_ref, &relation.to_ref],
        caller,
    )
    .await
}

async fn references_visible(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    scope: &ScopeRef,
    endpoints: [&RelationEndpoint; 2],
    caller: &ActorId,
) -> PersistenceResult<bool> {
    if !scope_visible(conn, scope, caller).await? {
        return Ok(false);
    }
    for endpoint in endpoints {
        if !endpoint_visible(conn, realm_id, endpoint, caller).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) async fn event_visible_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    caller: &ActorId,
) -> PersistenceResult<bool> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    use arkret_models_collaboration::events_payloads::relation::{
        RelationCreatePayload, RelationReplacePayload, RelationTombstonePayload,
        RelationUpdatePayload,
    };
    let payload = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let definition = if event.kind == arkret_wire::EventKind::RelationCreate {
        let payload: RelationCreatePayload =
            serde_json::from_value(payload).map_err(PersistenceError::database)?;
        payload.relation
    } else {
        let (id, domain) = match event.kind {
            arkret_wire::EventKind::RelationReplace => {
                let payload: RelationReplacePayload =
                    serde_json::from_value(payload).map_err(PersistenceError::database)?;
                payload
                    .validate()
                    .map_err(PersistenceError::wire_validation)?;
                if !references_visible(
                    conn,
                    &event_realm_id,
                    &event.scope_ref,
                    [&payload.relation.from_ref, &payload.relation.to_ref],
                    caller,
                )
                .await?
                {
                    return Ok(false);
                }
                (payload.old_relation_id, payload.old_primary_conflict_domain)
            }
            arkret_wire::EventKind::RelationUpdate => {
                let payload: RelationUpdatePayload =
                    serde_json::from_value(payload).map_err(PersistenceError::database)?;
                (payload.relation_id, payload.primary_conflict_domain)
            }
            arkret_wire::EventKind::RelationTombstone => {
                let payload: RelationTombstonePayload =
                    serde_json::from_value(payload).map_err(PersistenceError::database)?;
                (payload.relation_id, payload.primary_conflict_domain)
            }
            _ => return Ok(false),
        };
        let create_id =
            EventId::from_token_bytes(id.token_bytes()).map_err(PersistenceError::database)?;
        let token = crate::ids::parse_event_id(create_id.as_str()).ok_or_else(|| {
            PersistenceError::SchemaViolation(
                "Relation create identity is not canonical".to_owned(),
            )
        })?;
        let Some(row) = sql_query(
            "SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
             WHERE e.id=$1 AND e.realm_id=$2 AND e.kind IN ('ak.relation.create','ak.relation.replace') AND e.state='committed'",
        ).bind::<diesel::sql_types::Binary, _>(token.to_vec()).bind::<Text, _>(event_realm_id.as_str())
            .get_result::<EventRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        else { return Ok(false); };
        let create: arkret_wire::Event =
            serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
        if create.event_id != create_id
            || create
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != event_realm_id
        {
            return Err(PersistenceError::Database(
                "Relation history names another create".to_owned(),
            ));
        }
        let original = serde_json::to_value(create.payload).map_err(PersistenceError::database)?;
        let definition = if create.kind == arkret_wire::EventKind::RelationReplace {
            let payload: RelationReplacePayload =
                serde_json::from_value(original).map_err(PersistenceError::database)?;
            payload
                .validate()
                .map_err(PersistenceError::wire_validation)?;
            payload.relation
        } else {
            serde_json::from_value::<RelationCreatePayload>(original)
                .map_err(PersistenceError::database)?
                .relation
        };
        domain
            .validate_for_definition(&definition)
            .map_err(PersistenceError::database)?;
        definition
    };
    references_visible(
        conn,
        &event_realm_id,
        &event.scope_ref,
        [&definition.from_ref, &definition.to_ref],
        caller,
    )
    .await
}

async fn endpoint_visible(
    conn: &mut AsyncPgConnection,
    source_realm: &RealmId,
    endpoint: &RelationEndpoint,
    caller: &ActorId,
) -> PersistenceResult<bool> {
    Ok(endpoint_scope(conn, source_realm, endpoint, caller)
        .await?
        .is_some())
}

/// Prove every selector endpoint before disclosing an absent primary domain.
/// The read cut fixes all streams together; an unrelated scoped stream cannot
/// hide an otherwise visible Realm domain or authorize a hidden endpoint.
pub(crate) async fn domain_scope_in_connection(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    domain: &arkret_wire::relation::RelationPrimaryConflictDomain,
    caller: &ActorId,
) -> PersistenceResult<Option<ScopeRef>> {
    let structural =
        arkret_wire::relation::relation_kind_is_structural(domain.relation_kind.as_str());
    let mut effective = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    for (index, endpoint) in std::iter::once(&domain.from_ref)
        .chain(domain.to_ref.iter())
        .enumerate()
    {
        let Some(scope) = endpoint_scope(conn, realm_id, endpoint, caller).await? else {
            return Ok(None);
        };
        if scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != realm_id
        {
            if structural {
                return Ok(None);
            }
            continue;
        }
        // A missing weak edge has no narrower installed source stream. Use
        // its source endpoint's cut, while still proving every target visible.
        // A later create must independently pass its current scope and CAS gates.
        if !structural {
            if index == 0 {
                effective = scope;
            }
            continue;
        }
        match &scope {
            ScopeRef::Realm { .. } => {}
            _ => return Ok(None),
        }
    }
    Ok(Some(effective))
}

async fn endpoint_scope(
    conn: &mut AsyncPgConnection,
    source_realm: &RealmId,
    endpoint: &RelationEndpoint,
    caller: &ActorId,
) -> PersistenceResult<Option<ScopeRef>> {
    let reference = match endpoint {
        RelationEndpoint::Actor(actor) => {
            return Ok((actor == caller
                || crate::authority_commit::accepted_current_member_joined_in_connection(
                    conn,
                    source_realm,
                    actor,
                )
                .await?)
                .then(|| ScopeRef::Realm {
                    realm_id: source_realm.clone(),
                }));
        }
        RelationEndpoint::Object(reference) => reference,
    };
    if let Ok(realm_id) = RealmId::new(reference) {
        let scope = ScopeRef::Realm { realm_id };
        return Ok(scope_visible(conn, &scope, caller).await?.then_some(scope));
    }
    let query = if arkret_wire::StrandId::new(reference).is_ok() {
        Some(
            "SELECT o.realm_id,o.value,c.stream_ref AS source_stream_ref FROM strand_current_states o \
              LEFT JOIN stream_commits c ON c.realm_id=o.realm_id AND c.commit_id=o.current_commit_id \
              AND c.stream_position=o.current_stream_position WHERE o.strand_id=$1",
        )
    } else if arkret_wire::SpaceId::new(reference).is_ok() {
        Some(
            "SELECT o.realm_id,o.value,c.stream_ref AS source_stream_ref FROM space_current_states o \
              LEFT JOIN stream_commits c ON c.realm_id=o.realm_id AND c.commit_id=o.current_commit_id \
              AND c.stream_position=o.current_stream_position WHERE o.space_id=$1",
        )
    } else {
        None
    };
    if let Some(query) = query {
        let Some(row) = sql_query(query)
            .bind::<Text, _>(reference)
            .get_result::<ObjectRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
        else {
            return Ok(None);
        };
        let realm_id = RealmId::new(row.realm_id).map_err(PersistenceError::database)?;
        let (id, home) = if arkret_wire::StrandId::new(reference).is_ok() {
            let object: arkret_models_collaboration::objects::strand::Strand =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            if object.schema != arkret_wire::SchemaId::STRAND_V1 {
                return Err(PersistenceError::Database(
                    "Relation Strand endpoint has another schema".to_owned(),
                ));
            }
            (object.id.map(|id| id.to_string()), object.realm_id)
        } else {
            let object: arkret_models_collaboration::objects::space::Space =
                serde_json::from_value(row.value).map_err(PersistenceError::database)?;
            object.validate().map_err(PersistenceError::database)?;
            if object.schema != arkret_wire::SchemaId::SPACE_V1 {
                return Err(PersistenceError::Database(
                    "Relation Space endpoint has another schema".to_owned(),
                ));
            }
            (object.id.map(|id| id.to_string()), object.realm_id)
        };
        if id.as_deref() != Some(reference.as_str()) || home != realm_id {
            return Err(PersistenceError::Database(
                "Relation endpoint current differs from its native identity".to_owned(),
            ));
        }
        let scope = ScopeRef::Realm { realm_id };
        let covering: StreamRef =
            serde_json::from_value(row.source_stream_ref.ok_or_else(|| {
                PersistenceError::Database(
                    "Relation endpoint has no exact covering Commit".to_owned(),
                )
            })?)
            .map_err(PersistenceError::database)?;
        if covering != StreamRef::from_scope(&scope, None).map_err(PersistenceError::database)? {
            return Err(PersistenceError::Database(
                "Relation endpoint scope differs from its covering Commit".to_owned(),
            ));
        }
        return Ok(scope_visible(conn, &scope, caller).await?.then_some(scope));
    }
    let event_id = if let Ok(message_id) = arkret_wire::MessageId::new(reference) {
        Some(message_id.event_id())
    } else {
        EventId::new(reference).ok()
    };
    let Some(event_id) = event_id else {
        // No target-side reference evidence: source membership never makes an
        // unknown, remote or unproved object reference disclosable.
        return Ok(None);
    };
    let token = crate::ids::parse_event_id(event_id.as_str()).ok_or_else(|| {
        PersistenceError::SchemaViolation("Relation Event endpoint is not canonical".to_owned())
    })?;
    let Some(row) = sql_query(
        "SELECT e.envelope,c.commit_json FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.id=$1 AND e.state='committed' \
         AND NOT EXISTS(SELECT 1 FROM retention_tombstones t WHERE t.event_id=e.id) \
         AND NOT EXISTS(SELECT 1 FROM object_redaction_current_states r WHERE r.realm_id=e.realm_id \
             AND r.target_ref IN ($2,e.envelope->>'event_id'))",
    ).bind::<diesel::sql_types::Binary, _>(token.to_vec()).bind::<Text, _>(reference)
        .get_result::<EventRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
    else { return Ok(None); };
    let event: arkret_wire::Event =
        serde_json::from_value(row.envelope).map_err(PersistenceError::database)?;
    let commit: arkret_wire::StreamCommit =
        serde_json::from_value(row.commit_json).map_err(PersistenceError::database)?;
    if event.event_id != event_id
        || commit.event_ref != event_id
        || StreamRef::from_scope(&event.scope_ref, None).map_err(PersistenceError::database)?
            != commit.stream_ref
    {
        return Err(PersistenceError::Database(
            "Relation Event endpoint differs from its covering Commit".to_owned(),
        ));
    }
    let floor = match &commit.stream_ref {
        StreamRef::Realm { realm_id } => {
            crate::account_stream_scan::caller_realm_floor_in_connection(conn, realm_id, caller)
                .await?
        }
        _ => None,
    };
    if floor.is_none_or(|floor| commit.stream_position < floor.oldest_position) {
        return Ok(None);
    }
    let scope = event.scope_ref.clone();
    let visible = Box::pin(
        crate::committed_disclosure::full_event_for_member_in_connection(
            conn,
            &arkret_wire::CommittedEventFullView { event, commit },
            caller,
            arkret_canonical::Timestamp::now(),
        ),
    )
    .await?;
    Ok(visible.then_some(scope))
}
