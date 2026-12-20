use super::*;

fn relation_current_state_mutation(
    event: &arkret_wire::Event,
) -> PersistenceResult<Option<RelationCurrentStateMutation>> {
    let payload = serde_json::to_value(&event.payload).map_err(|error| {
        PersistenceError::Internal(format!("Relation payload serialization failed: {error}"))
    })?;
    let invalid = |error: serde_json::Error| {
        PersistenceError::SchemaViolation(format!(
            "Relation payload violates its typed SDK contract: {error}"
        ))
    };
    match event.kind {
        arkret_wire::EventKind::RelationCreate => serde_json::from_value(payload)
            .map(RelationCurrentStateMutation::Create)
            .map(Some)
            .map_err(invalid),
        arkret_wire::EventKind::RelationUpdate => serde_json::from_value(payload)
            .map(RelationCurrentStateMutation::Update)
            .map(Some)
            .map_err(invalid),
        arkret_wire::EventKind::RelationTombstone => serde_json::from_value(payload)
            .map(RelationCurrentStateMutation::Tombstone)
            .map(Some)
            .map_err(invalid),
        _ => Ok(None),
    }
}

fn relation_domain_matches_value(
    domain: &arkret_models_collaboration::objects::relation::RelationPrimaryConflictDomain,
    relation: &arkret_models_collaboration::objects::relation::Relation,
) -> bool {
    domain.relation_kind == relation.relation_kind
        && domain.from_ref == relation.from_ref
        && match domain.domain_kind {
            arkret_models_collaboration::objects::relation::RelationPrimaryConflictDomainKind::Tuple => {
                domain.to_ref.as_ref() == Some(&relation.to_ref)
            }
            arkret_models_collaboration::objects::relation::RelationPrimaryConflictDomainKind::From => {
                domain.to_ref.is_none()
            }
        }
}

pub(super) fn relation_revision_matches(
    row: &RelationCurrentStateRow,
    expected: &arkret_wire::StreamCommitId,
) -> bool {
    row.current_commit_id == expected.as_str()
}

pub(super) fn relation_current_value_for_create(
    event: &arkret_wire::Event,
    payload: arkret_models_collaboration::events_payloads::RelationCreatePayload,
    lifecycle_time: arkret_canonical::Timestamp,
) -> PersistenceResult<arkret_models_collaboration::objects::relation::Relation> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    Ok(arkret_models_collaboration::objects::relation::Relation {
        schema: arkret_models_collaboration::objects::relation::Relation::SCHEMA.to_owned(),
        id: Some(arkret_wire::RelationId::from_event_id(&event.event_id)),
        realm_id: event_realm_id.clone(),
        effective_scope: Some(event.scope_ref.clone()),
        relation_kind: payload.relation.relation_kind,
        from_ref: payload.relation.from_ref,
        to_ref: payload.relation.to_ref,
        rank: payload.relation.rank,
        fields: payload.relation.fields.into(),
        encrypted_fields: payload.relation.encrypted_fields,
        state: Some(arkret_wire::RelationState::Active),
        state_changed_at: None,
        created_by: event.actor_id.clone(),
        created_at: lifecycle_time,
        updated_by: None,
        updated_at: None,
    })
}

/// Write the `relation` typed current of one accepted `ak.relation.*`.
///
/// `authorize` is the governing Station's admission: the same-cut capability
/// verdict, source stream and the scope/endpoint rules of
/// `relation.md` sections 3.2 and 4.4. A verified replica fold passes `false`
/// and only replays the primary-domain CAS the authority already decided.
pub(crate) async fn commit_relation_current_state_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    authorize: bool,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind == arkret_wire::EventKind::RelationReplace {
        return Box::pin(relation_replacement::commit_in_connection(
            conn, event, commit, authorize, prepared,
        ))
        .await;
    }
    let Some(mutation) = relation_current_state_mutation(event)? else {
        return Ok(());
    };
    if authorize {
        crate::relation_current_states::authorize_relation_write_in_connection(
            conn, event, commit, prepared,
        )
        .await?;
    }
    let created = matches!(mutation, RelationCurrentStateMutation::Create(_));
    let lifecycle_time = std::cmp::max(event.created_at, commit.committed_at);
    let (domain, expected_commit_id) = match &mutation {
        RelationCurrentStateMutation::Create(payload) => (
            payload.primary_conflict_domain.clone(),
            payload.expected_commit_id.clone(),
        ),
        RelationCurrentStateMutation::Update(payload) => (
            payload.primary_conflict_domain.clone(),
            Some(payload.expected_commit_id.clone()),
        ),
        RelationCurrentStateMutation::Tombstone(payload) => (
            payload.primary_conflict_domain.clone(),
            Some(payload.expected_commit_id.clone()),
        ),
    };
    let domain_key = arkret_canonical::canonical_json_string(&domain).map_err(|error| {
        PersistenceError::Internal(format!(
            "Relation primary conflict domain canonicalization failed: {error}"
        ))
    })?;
    let domain_json = serde_json::to_value(&domain).map_err(|error| {
        PersistenceError::Internal(format!(
            "Relation primary conflict domain serialization failed: {error}"
        ))
    })?;
    let current = lock_relation_domain(conn, &event_realm_id, &domain_key).await?;

    let value = match (mutation, current.as_ref()) {
        (RelationCurrentStateMutation::Create(payload), None) => {
            if expected_commit_id.is_some() {
                return Err(conflict(
                    "failed_precondition: Relation current revision is absent",
                ));
            }
            relation_current_value_for_create(event, payload, lifecycle_time)?
        }
        (RelationCurrentStateMutation::Create(payload), Some(row)) => {
            if row.state != "tombstoned"
                || expected_commit_id
                    .as_ref()
                    .is_none_or(|expected| !relation_revision_matches(row, expected))
            {
                return Err(conflict(
                    "failed_precondition: Relation create requires the exact tombstoned current revision",
                ));
            }
            let current: arkret_models_collaboration::objects::relation::Relation =
                serde_json::from_value(row.value.clone()).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Relation current value is invalid: {error}"
                    ))
                })?;
            if current.id.as_ref().map(|id| id.as_str()) != Some(row.relation_id.as_str())
                || current.state.as_ref() != Some(&arkret_wire::RelationState::Tombstoned)
            {
                return Err(conflict(
                    "failed_precondition: stored Relation tombstone is inconsistent",
                ));
            }
            if !relation_domain_matches_value(&payload.primary_conflict_domain, &current) {
                return Err(PersistenceError::SchemaViolation(
                    "Relation create primary conflict domain does not match current value"
                        .to_owned(),
                ));
            }
            relation_current_value_for_create(event, payload, lifecycle_time)?
        }
        (RelationCurrentStateMutation::Update(payload), Some(row)) => {
            if row.state != "active"
                || row.relation_id != payload.relation_id.as_str()
                || !relation_revision_matches(row, &payload.expected_commit_id)
            {
                return Err(conflict(
                    "failed_precondition: Relation update current value does not match",
                ));
            }
            let current: arkret_models_collaboration::objects::relation::Relation =
                serde_json::from_value(row.value.clone()).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Relation current value is invalid: {error}"
                    ))
                })?;
            if current.id.as_ref().map(|id| id.as_str()) != Some(row.relation_id.as_str())
                || current.state.as_ref() != Some(&arkret_wire::RelationState::Active)
            {
                return Err(conflict(
                    "failed_precondition: stored Relation current value is inconsistent",
                ));
            }
            if !relation_domain_matches_value(&payload.primary_conflict_domain, &current) {
                return Err(PersistenceError::SchemaViolation(
                    "Relation update primary conflict domain does not match current value"
                        .to_owned(),
                ));
            }
            let mut post = payload.patch.apply(&row.value).map_err(|error| {
                PersistenceError::SchemaViolation(format!("Relation update patch failed: {error}"))
            })?;
            let object = post.as_object_mut().ok_or_else(|| {
                PersistenceError::Internal(
                    "stored Relation current value is not an object".to_owned(),
                )
            })?;
            object.insert(
                "updated_by".to_owned(),
                serde_json::to_value(&event.actor_id).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "Relation actor serialization failed: {error}"
                    ))
                })?,
            );
            // The current value carries the canonical `timestamp` form, the
            // same one the typed create and tombstone values serialize to.
            object.insert(
                "updated_at".to_owned(),
                serde_json::Value::String(arkret_canonical::format_timestamp_canonical(
                    lifecycle_time,
                )),
            );
            serde_json::from_value(post).map_err(|error| {
                PersistenceError::SchemaViolation(format!(
                    "Relation update produced an invalid current value: {error}"
                ))
            })?
        }
        (RelationCurrentStateMutation::Tombstone(payload), Some(row)) => {
            if row.state != "active"
                || row.relation_id != payload.relation_id.as_str()
                || !relation_revision_matches(row, &payload.expected_commit_id)
            {
                return Err(conflict(
                    "failed_precondition: Relation tombstone current value does not match",
                ));
            }
            let mut current: arkret_models_collaboration::objects::relation::Relation =
                serde_json::from_value(row.value.clone()).map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Relation current value is invalid: {error}"
                    ))
                })?;
            if current.id.as_ref().map(|id| id.as_str()) != Some(row.relation_id.as_str())
                || current.state.as_ref() != Some(&arkret_wire::RelationState::Active)
            {
                return Err(conflict(
                    "failed_precondition: stored Relation current value is inconsistent",
                ));
            }
            if !relation_domain_matches_value(&payload.primary_conflict_domain, &current) {
                return Err(PersistenceError::SchemaViolation(
                    "Relation tombstone primary conflict domain does not match current value"
                        .to_owned(),
                ));
            }
            current.state = Some(arkret_wire::RelationState::Tombstoned);
            current.state_changed_at = Some(lifecycle_time);
            current.updated_by = Some(event.actor_id.clone());
            current.updated_at = Some(lifecycle_time);
            current
        }
        (RelationCurrentStateMutation::Update(_), None)
        | (RelationCurrentStateMutation::Tombstone(_), None) => {
            return Err(conflict(
                "failed_precondition: Relation current value does not exist",
            ));
        }
    };
    if authorize {
        let before = match current.as_ref() {
            Some(row) if !created => Some(
                serde_json::from_value::<arkret_models_collaboration::objects::relation::Relation>(
                    row.value.clone(),
                )
                .map_err(|error| {
                    PersistenceError::Internal(format!(
                        "stored Relation current value is invalid: {error}"
                    ))
                })?,
            ),
            _ => None,
        };
        crate::relation_current_states::require_relation_value_scope_in_connection(
            conn,
            event,
            commit,
            before.as_ref(),
            &value,
            created,
        )
        .await?;
    }
    store_relation_current(
        conn,
        &event_realm_id,
        &domain_key,
        &domain_json,
        &value,
        commit,
        lifecycle_time,
    )
    .await
}

pub(super) async fn lock_relation_domain(
    conn: &mut AsyncPgConnection,
    event_realm_id: &arkret_wire::RealmId,
    domain_key: &str,
) -> PersistenceResult<Option<RelationCurrentStateRow>> {
    let lock_key = format!("relation:{event_realm_id}:{domain_key}");
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0)) IS NULL AS accepted")
        .bind::<Text, _>(&lock_key)
        .get_result::<AcceptedFlagRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    sql_query(
        "SELECT relation_id,state,current_commit_id,value \
         FROM relation_current_states WHERE realm_id=$1 AND domain_key=$2 FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(domain_key)
    .get_result::<RelationCurrentStateRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)
}

pub(super) async fn store_relation_current(
    conn: &mut AsyncPgConnection,
    event_realm_id: &arkret_wire::RealmId,
    domain_key: &str,
    domain_json: &serde_json::Value,
    value: &arkret_wire::relation::Relation,
    commit: &arkret_wire::StreamCommit,
    lifecycle_time: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let relation_id = value.id.clone().ok_or_else(|| {
        PersistenceError::Internal("Relation current value has no derived id".to_owned())
    })?;
    let state = match value.state.as_ref() {
        Some(arkret_wire::RelationState::Active) => "active",
        Some(arkret_wire::RelationState::Tombstoned) => "tombstoned",
        None => {
            return Err(conflict(
                "failed_precondition: stored Relation current value has no lifecycle state",
            ));
        }
    };
    let value_json = serde_json::to_value(&value).map_err(|error| {
        PersistenceError::Internal(format!(
            "Relation current value serialization failed: {error}"
        ))
    })?;
    let stream_position = i64::try_from(commit.stream_position).map_err(|_| {
        PersistenceError::Internal("Relation stream position exceeds PostgreSQL BIGINT".to_owned())
    })?;
    sql_query(
        "INSERT INTO relation_current_states \
         (realm_id,domain_key,domain,relation_id,state,current_commit_id,current_stream_position,value,updated_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
         ON CONFLICT(realm_id,domain_key) DO UPDATE SET \
           domain=EXCLUDED.domain,relation_id=EXCLUDED.relation_id,state=EXCLUDED.state, \
           current_commit_id=EXCLUDED.current_commit_id, \
           current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(domain_key)
    .bind::<Jsonb, _>(domain_json)
    .bind::<Text, _>(relation_id.as_str())
    .bind::<Text, _>(state)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(stream_position)
    .bind::<Jsonb, _>(&value_json)
    .bind::<Timestamptz, _>(lifecycle_time)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}
