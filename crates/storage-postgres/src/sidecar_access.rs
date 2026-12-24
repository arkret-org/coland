//! Native Sidecar membership is derived from its same-cut authority and MLS.

use arkret_wire::{AccountId, ActorId, RealmId};

use super::{
    AsyncPgConnection, Jsonb, OptionalExtension, PersistenceError, PersistenceResult,
    QueryableByName, RunQueryDsl, Text, sql_query,
};

#[derive(QueryableByName)]
struct ControllerRow {
    #[diesel(sql_type = Jsonb)]
    controller_account_id: serde_json::Value,
}

pub(crate) async fn controller_account_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
) -> PersistenceResult<Option<AccountId>> {
    let Some(controller) = sql_query(
        "SELECT s.controller_account_id FROM sidecar_current_states s \
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.commit_id=s.current_commit_id \
          AND c.stream_position=s.current_stream_position \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
        WHERE s.source_realm_id=$1 AND s.sidecar_id=$2 AND s.value->>'state'='active'",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(sidecar.as_str())
    .get_result::<ControllerRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(None);
    };
    let controller: AccountId = serde_json::from_value(controller.controller_account_id)
        .map_err(PersistenceError::database)?;
    Ok(Some(controller))
}

/// H-only native authority collector. G callers use their resource/floor owner.
pub(crate) async fn cut_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
) -> PersistenceResult<Option<crate::sidecar_authority_cut::SidecarParticipantAuthorityCut>> {
    let Some(controller) = controller_account_in_connection(conn, realm, sidecar).await? else {
        return Ok(None);
    };
    if !is_owning_station_in_connection(conn, &controller).await? {
        return Err(PersistenceError::Conflict(format!(
            "{}: Sidecar native participant inputs belong to the owning Station",
            coland_storage::ConflictCode::TemporarilyUnavailable,
        )));
    }
    crate::sidecar_authority_cut::in_connection(conn, realm, sidecar, &controller).await
}

/// Desired authority permits only the restricted public handshake needed to
/// validate a recipient's Welcome. It is not application or delivery access.
pub(crate) fn desired_participant(
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    actor: &ActorId,
) -> bool {
    actor.as_account_id().is_some_and(|account| {
        account == &cut.controller_account_id
            || (account.station_id == cut.controller_account_id.station_id
                && cut
                    .desired_agents
                    .iter()
                    .any(|a| &a.agent_account_id == account))
    })
}

/// Pending recipients may read a handshake only when its signed participant
/// binding equals the currently accepted cut. Content still requires consume.
pub(crate) async fn handshake_event_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    actor: &ActorId,
) -> PersistenceResult<bool> {
    let private_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
    let Some(sidecar_id) = private_id.as_ref() else {
        return Ok(false);
    };
    let binding = match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            serde_json::from_value::<arkret_models_kernel::events_payloads::mls::MlsGenesisPayload>(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
            .governance_binding
        }
        arkret_wire::EventKind::MlsCommit => {
            serde_json::from_value::<arkret_models_crypto::MlsCommitPayload>(
                serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
            .governance_binding()
            .clone()
        }
        _ => return Ok(false),
    };
    let realm_id = &crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    let Some(cut) = cut_in_connection(conn, realm_id, sidecar_id).await? else {
        return Ok(false);
    };
    Ok(desired_participant(&cut, actor)
        && binding.effective_scope() == &event.scope_ref
        && binding.effective_scope()
            == &arkret_wire::ScopeRef::Realm {
                realm_id: cut.realm_id.clone(),
            })
}

/// Use only inside the caller's read/admission transaction. Realm membership,
/// an Agent ownership projection cannot authorize
/// this scope; the exact controller or a currently effective owned Agent can.
pub(crate) async fn participant_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    actor: &ActorId,
) -> PersistenceResult<bool> {
    let Some(account) = actor.as_account_id() else {
        return Ok(false);
    };
    let Some(cut) = cut_in_connection(conn, realm, sidecar).await? else {
        return Ok(false);
    };
    let controller = &cut.controller_account_id;
    if account == controller {
        return Ok(true);
    }
    if account.station_id != controller.station_id
        || !cut
            .desired_agents
            .iter()
            .any(|a| &a.agent_account_id == account)
    {
        return Ok(false);
    }
    Ok(
        crate::sidecar_effective_access::effective_agents_in_connection(conn, &cut)
            .await?
            .contains(&account.principal_id),
    )
}

/// Check the explicit reply grant and exact consumed runtime leaf in the writer's transaction.
pub(crate) async fn can_reply_in_connection(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    sidecar: &RealmId,
    agent: &AccountId,
    method: &arkret_wire::DidUrl,
    key: Option<&arkret_wire::EventId>,
) -> PersistenceResult<bool> {
    let Some(owner) = controller_account_in_connection(conn, realm, sidecar).await? else {
        return Ok(false);
    };
    if owner.station_id != agent.station_id
        || !is_owning_station_in_connection(conn, &owner).await?
    {
        return Ok(false);
    }
    let Some(cut) =
        crate::sidecar_authority_cut::locked_in_connection(conn, realm, sidecar, &owner).await?
    else {
        return Ok(false);
    };
    if !reply_allowed(conn, &cut, agent, i64::MAX as u64).await?
        || !has_context(conn, &owner, realm, sidecar).await?
    {
        return Ok(false);
    }
    Ok(
        crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
            conn,
            &cut,
            Some((&agent.principal_id, method, key)),
        )
        .await?
        .contains(&agent.principal_id),
    )
}

/// Select the local native role from the configured Station identity, never
/// from missing PCR rows or the success of a native-authority query.
pub(crate) async fn is_owning_station_in_connection(
    conn: &mut crate::AsyncPgConnection,
    account: &arkret_wire::AccountId,
) -> PersistenceResult<bool> {
    Ok(account.station_id == local_station_in_connection(conn).await?)
}

async fn local_station_in_connection(
    conn: &mut crate::AsyncPgConnection,
) -> PersistenceResult<arkret_wire::DidCoreId> {
    let row = diesel::sql_query(
        "SELECT to_jsonb(station_id) AS payload FROM device_inventory_station WHERE singleton",
    )
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    serde_json::from_value(row.payload).map_err(PersistenceError::database)
}

pub(crate) async fn reply_allowed(
    conn: &mut AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    agent: &arkret_wire::AccountId,
    through: u64,
) -> PersistenceResult<bool> {
    let Some(entry) = cut
        .desired_agents
        .iter()
        .find(|item| &item.agent_account_id == agent)
    else {
        return Ok(false);
    };
    let permitted = sql_query(
        "SELECT COALESCE((SELECT (e.envelope->'payload'->>'reply_allowed')::boolean
       FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
       WHERE c.stream_ref=$1 AND e.kind='ak.sidecar.permission.set' AND e.state='committed'
         AND e.envelope->'actor_id'=$2 AND e.envelope->'payload'->'agent_account_id'=$3
         AND e.envelope->'payload'->>'controller_join_event_id'=$4
         AND e.envelope->'payload'->>'agent_join_event_id'=$5
         AND e.envelope->'payload'->>'admission_generation'=$6 AND c.stream_position<=$7
       ORDER BY c.stream_position DESC LIMIT 1),FALSE) AS present",
    )
    .bind::<Jsonb, _>(serde_json::json!(arkret_wire::StreamRef::Realm {
        realm_id: cut.realm_id.clone(),
    }))
    .bind::<Jsonb, _>(serde_json::json!(ActorId::account(
        cut.controller_account_id.clone()
    )))
    .bind::<Jsonb, _>(serde_json::json!(agent))
    .bind::<Text, _>(cut.controller_join_event_ref.as_str())
    .bind::<Text, _>(entry.agent_join_event_ref.as_str())
    .bind::<Text, _>(entry.admission_generation.to_string())
    .bind::<diesel::sql_types::BigInt, _>(
        i64::try_from(through).map_err(PersistenceError::database)?,
    )
    .get_result::<crate::query_rows::ExistsRow>(conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(permitted.present)
}

/// The unique (owner, source project) pair identifies one private stream.
/// A valid context is independently backed by the original owner attachment.
pub(crate) async fn has_context(
    conn: &mut AsyncPgConnection,
    owner: &AccountId,
    realm: &RealmId,
    id: &RealmId,
) -> PersistenceResult<bool> {
    let row=sql_query("SELECT EXISTS(SELECT 1 FROM sidecar_context_current_states s
        JOIN sidecar_current_states p ON p.sidecar_id=s.sidecar_id AND p.source_stream_ref=s.source_stream_ref
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.commit_id=s.current_commit_id AND c.stream_position=s.current_stream_position
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' AND e.kind='ak.sidecar.context.attach'
        WHERE p.source_realm_id=$1 AND s.sidecar_id=$2 AND p.controller_account_id=$3 AND p.value->>'state'='active'
        AND e.envelope->'scope_ref'=s.source_stream_ref AND e.envelope->'actor_id'=$4 AND e.envelope->'payload'=s.value
        AND s.value->'source_context_ref'=s.context_ref AND e.envelope->>'event_id'=s.attach_event_id) AS present")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(id.as_str()).bind::<Jsonb,_>(serde_json::json!(owner))
        .bind::<Jsonb,_>(serde_json::json!(ActorId::account(owner.clone())))
        .get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?;
    Ok(row.present)
}

/// Discover potential routes from the most recent committed tree membership.
pub(crate) async fn candidates(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
) -> PersistenceResult<Vec<RealmId>> {
    let rows=sql_query("SELECT to_jsonb(s.sidecar_id) AS payload FROM sidecar_current_states s
        WHERE s.value->>'state'='active' AND (s.controller_account_id=$1 OR
          (SELECT c.sidecar_membership_basis->'agents'
           FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
           WHERE c.stream_ref=s.source_stream_ref AND e.kind IN ('ak.mls.genesis','ak.mls.commit') AND e.state='committed'
           ORDER BY c.stream_position DESC LIMIT 1)
           @> jsonb_build_array(jsonb_build_object('agent_account_id',$1::jsonb)))
        ORDER BY s.sidecar_id")
        .bind::<Jsonb,_>(serde_json::json!(account)).get_results::<crate::JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    rows.into_iter()
        .map(|r| serde_json::from_value(r.payload).map_err(PersistenceError::database))
        .collect()
}

/// The controller PCR locates H's ownership binding. The content ceiling
/// instead names the source project bound to this one private stream.
pub(crate) fn session_project(
    credentials: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<&RealmId> {
    let denied =
        || PersistenceError::Conflict("capability_denied: missing private project binding".into());
    let (_, details) = credentials
        .agent_session_scope
        .as_ref()
        .ok_or_else(denied)?;
    let [realm] = details.realm_ids.as_slice() else {
        return Err(denied());
    };
    if !details.strand_ids.is_empty() || details.constraints.allowed_strand_ids.is_some() {
        return Err(denied());
    }
    Ok(realm)
}
