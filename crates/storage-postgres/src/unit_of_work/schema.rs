use super::*;

/// A schema subject is immutable after its first accepted definition.
pub(crate) async fn commit_schema_definition_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    authorize: bool,
    prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != arkret_wire::EventKind::SchemaDefine {
        return Ok(());
    }
    let value = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    arkret_schema::validate_schema_definition_payload(&value)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let payload: arkret_models_kernel::events_payloads::registry_state::SchemaDefineStatePayload =
        serde_json::from_value(value)
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let subject = payload
        .schema_id()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    if event.scope_ref
        != (arkret_wire::ScopeRef::Realm {
            realm_id: event_realm_id.clone(),
        })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || commit.event_ref != event.event_id
    {
        return Err(PersistenceError::Conflict(
            "failed_precondition: schema definition requires its Realm authority cut".to_owned(),
        ));
    }
    if authorize {
        crate::realm_authorization_cut::authorize_capability_gated_event_with_approvals(
            conn, event, commit, prepared,
        )
        .await?;
    }
    let document = serde_json::Value::Object(payload.value.clone());
    let previous = sql_query("SELECT value FROM schema_definition_current_states WHERE realm_id=$1 AND schema_id=$2 FOR UPDATE")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(subject)
        .get_result::<ParentMembershipPolicyRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(previous) = previous {
        if previous.value != document {
            return Err(PersistenceError::SchemaViolation(
                "schema definition subject is already occupied by different bytes".to_owned(),
            ));
        }
        return Ok(());
    }
    let position = i64::try_from(commit.stream_position).map_err(PersistenceError::database)?;
    sql_query("INSERT INTO schema_definition_current_states (realm_id,schema_id,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6)")
        .bind::<Text,_>(event_realm_id.as_str()).bind::<Text,_>(subject)
        .bind::<Text,_>(commit.commit_id.as_str()).bind::<BigInt,_>(position)
        .bind::<Jsonb,_>(&document).bind::<Timestamptz,_>(commit.committed_at)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    Ok(())
}
