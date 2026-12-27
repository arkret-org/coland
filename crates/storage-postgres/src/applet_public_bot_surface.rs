//! Authenticated read-time synthesis and publication policy checks for
//! `ExactCurrentStateSelector::AppletPublicBotSurface` (`ak.profile.applet_commands.v1`).

use std::collections::BTreeMap;

use arkret_canonical::Timestamp;
use arkret_models_applet::exact_current_state::{
    AppletPublicBotSurfaceProfile, AppletPublicBotSurfaceSelector, AppletPublicBotSurfaceValue,
    ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody, ExactCurrentStateSelector,
};
use arkret_models_applet::{
    AppletRegistrationPayload, RealmActorStateValue, RealmActorStatusSetPayloadState,
};
use arkret_models_identity::AppletInteractionMode;
use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind,
};
use arkret_models_kernel::governance::operation_wire::{
    AppletPolicyOperation, PolicyResourceKind, PolicyResourceSelector,
};
use arkret_policy::applet_management::{AppletManagementContext, evaluate_applet_management};
use arkret_wire::{
    ActorId, AppletId, CapabilityActionId, CommitStreamHead, DidCoreId, EventId, GrantId,
    PolicyEffect, ProfileId, RealmId, ScopeRef, StreamRef,
};
use coland_storage::{PersistenceError, PersistenceResult, SelfExactCurrentRead};
use diesel::sql_types::{Bool, Jsonb, Text};
use diesel::{OptionalExtension, QueryableByName, sql_query};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde_json::{Value, json};

use crate::PgTransactionError;
use crate::capability_grant_current_states::{
    CapabilityGrantCurrentStateReadRow, RealmAuthorityRootReadRow, accepted_grant_is_current,
    decode_authority_root, decode_row, grant_is_active_at,
};

#[derive(QueryableByName)]
struct BotStateRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(QueryableByName)]
struct ActiveInstallationRow {
    #[diesel(sql_type = Jsonb)]
    registration: Value,
    #[diesel(sql_type = Jsonb)]
    installation: Value,
    #[diesel(sql_type = Bool)]
    globally_fenced: bool,
}

fn denied(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}"))
}

/// Enforce the current Applet management Policy `publish` gate whenever a Bot
/// publishes or transitions into `interaction_visibility == "public"`.
pub(crate) async fn require_public_bot_publish_policy(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    applet_id: &AppletId,
    service_id: &DidCoreId,
    bot_actor_id: &ActorId,
    at: Timestamp,
    allow_pending_review: bool,
) -> PersistenceResult<()> {
    let policies =
        crate::policy_current_states::read_scoped_applet_management_policies_in_connection(
            conn, realm_id,
        )
        .await?;
    let service_actor = ActorId::service(service_id.clone());
    let effective_scope = ScopeRef::realm(realm_id.clone());
    let resources = [PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: Some(realm_id.clone()),
        resource_ref: Some(realm_id.to_string()),
    }];
    let context = AppletManagementContext {
        realm_id,
        requester_actor_id: &service_actor,
        applet_id,
        service_id,
        effective_scope: &effective_scope,
        managed_actor_id: Some(bot_actor_id),
        operation: AppletPolicyOperation::Publish,
        content_action: None,
        device_control: None,
        resources: Some(&resources),
        at,
    };
    let effect = evaluate_applet_management(Some(&policies), &context)
        .map_err(|err| PersistenceError::SchemaViolation(err.to_string()))?;
    match effect {
        PolicyEffect::Allow => Ok(()),
        PolicyEffect::RequireReview if allow_pending_review => Ok(()),
        PolicyEffect::RequireReview | PolicyEffect::Quarantine | PolicyEffect::Deny => Err(denied(
            "current Applet management Policy rejects public Bot surface publication",
        )),
    }
}

pub(crate) async fn has_active_installation_parent_grant(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    registration: &AppletRegistrationPayload,
    installation: &Value,
    at: Timestamp,
) -> PersistenceResult<bool> {
    let Some(grant_events) = installation
        .get("capability_grant_events")
        .and_then(Value::as_array)
    else {
        return Ok(false);
    };
    if grant_events.is_empty() {
        return Ok(false);
    }
    let Some(root_row) = sql_query(
        "SELECT realm_id,controller_actor_id,controller_epoch,authority_generation,authority_event_ref \
         FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<RealmAuthorityRootReadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(false);
    };
    let root = decode_authority_root(root_row)?;
    let rows = sql_query(
        "SELECT realm_id,grant_id,status,current_event_id,current_commit_id,current_stream_ref,current_stream_position,value \
         FROM capability_grant_current_states WHERE realm_id=$1 ORDER BY grant_id",
    )
    .bind::<Text, _>(realm_id.as_str())
    .load::<CapabilityGrantCurrentStateReadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut grants = BTreeMap::new();
    for row in rows {
        if row.retired() {
            continue;
        }
        let decoded = decode_row(row)?;
        grants.insert(decoded.grant_id, decoded.value);
    }
    let service_actor = ActorId::service(registration.service_id.clone());
    for source in grant_events {
        let Some(event_id) = source
            .get("event_id")
            .and_then(Value::as_str)
            .and_then(|raw| raw.parse::<EventId>().ok())
        else {
            continue;
        };
        let grant_id = GrantId::from_event_id(&event_id);
        let Some(grant) = grants.get(&grant_id) else {
            continue;
        };
        if !matches!(&grant.subject, CapabilitySubject::Actor(actor) if actor == &service_actor)
            || !grant_is_active_at(grant, at)
            || source.get("actor_id") != Some(&json!(grant.issuer_id))
        {
            continue;
        }
        let bindings: Vec<_> = grant
            .constraints
            .iter()
            .filter(|c| c.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority))
            .collect();
        let [binding] = bindings.as_slice() else {
            continue;
        };
        if binding.constraint_kind != GrantConstraintKind::AuthorityControl
            || binding.effect != GrantConstraintEffect::Allow
            || binding.applet_id.as_ref() != Some(&registration.applet_id)
            || binding.registration_epoch.as_ref() != Some(&registration.registration_epoch)
            || binding.executed_by.as_ref() != Some(&service_actor)
        {
            continue;
        }
        if matches!(
            accepted_grant_is_current(&grant_id, &grants, &root, realm_id, at),
            Ok(true)
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) async fn exact(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    caller: &ActorId,
    selector: &AppletPublicBotSurfaceSelector,
    generation: u64,
    head: CommitStreamHead,
) -> Result<SelfExactCurrentRead<ExactCurrentStateReadResponseBody>, PgTransactionError> {
    if caller.as_account_id().is_none() {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let Some(bot_id) = selector.actor_id.as_realm_actor_id() else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    if &bot_id.realm_id != realm_id {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    if crate::authority_commit::accepted_ordinary_realm_purpose_in_connection(conn, realm_id)
        .await?
        != Some(arkret_models_kernel::events_payloads::realm::RealmPurpose::Collaboration)
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let bot_joined = sql_query(crate::self_current_reads::MEMBER_PRESENT_SQL)
        .bind::<Text, _>(realm_id.as_str())
        .bind::<Text, _>(selector.actor_id.to_string())
        .get_result::<crate::ExistsRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .present;
    if !bot_joined {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let state_selector = serde_json::to_value(arkret_wire::CurrentSelector::RealmActorState {
        actor_id: selector.actor_id.clone(),
    })
    .map_err(PersistenceError::database)?;
    let Some(state_row) = sql_query(
        "SELECT value FROM realm_actor_current_states \
         WHERE realm_id=$1 AND actor_id=$2 AND selector=$3",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Jsonb, _>(json!(selector.actor_id))
    .bind::<Jsonb, _>(state_selector)
    .get_result::<BotStateRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    let state: RealmActorStateValue =
        serde_json::from_value(state_row.value).map_err(PersistenceError::database)?;
    let expected_scope = ScopeRef::realm(realm_id.clone());
    if state.owner_status != RealmActorStatusSetPayloadState::Active
        || state.governance_status != RealmActorStatusSetPayloadState::Active
        || !state
            .profile
            .applet_interaction
            .as_ref()
            .is_some_and(|intent| {
                intent.effective_scope == expected_scope
                    && intent.mode == AppletInteractionMode::Public
            })
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let scope_key = coland_storage::applet_effective_scope_key(&expected_scope)?;
    let Some(active) = sql_query(
        "SELECT r.value AS registration, i.record AS installation, \
                (m.record->>'globally_fenced_at' IS NOT NULL) AS globally_fenced \
         FROM applet_installations i \
         JOIN applet_registration_current_states r \
           ON r.realm_id=$3 AND r.applet_id=i.applet_id AND r.service_id=i.service_id \
         JOIN applet_registration_instances bot_reg \
           ON bot_reg.realm_id=r.realm_id AND bot_reg.applet_id=r.applet_id \
          AND bot_reg.instance_event_ref=r.instance_event_ref \
          AND bot_reg.registration_event_ref=$5 \
         JOIN applet_registration_instances inst_reg \
           ON inst_reg.realm_id=r.realm_id AND inst_reg.applet_id=r.applet_id \
          AND inst_reg.instance_event_ref=r.instance_event_ref \
          AND inst_reg.registration_event_ref=i.record#>>'{registration_event,event_id}' \
         JOIN applet_managed_identities m \
           ON m.applet_id=i.applet_id AND m.target_station_id=i.record->>'target_station_id' \
         WHERE i.applet_id=$1 AND i.effective_scope_key=$2 AND i.service_id=$4",
    )
    .bind::<Text, _>(state.applet_id.as_str())
    .bind::<Text, _>(scope_key)
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(state.service_id.as_str())
    .bind::<Text, _>(state.registration_ref.as_str())
    .get_result::<ActiveInstallationRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    else {
        return Ok(SelfExactCurrentRead::NotFound);
    };

    if active.globally_fenced
        || active
            .installation
            .get("revoked_at")
            .is_some_and(|v| !v.is_null())
        || active.installation.get("status").and_then(Value::as_str) != Some("installed")
        || active.installation.get("effective_scope") != Some(&json!(expected_scope))
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let registration: AppletRegistrationPayload =
        serde_json::from_value(active.registration).map_err(PersistenceError::database)?;
    if active.installation.pointer("/package/registration_epoch")
        != Some(&json!(registration.registration_epoch))
        || !registration
            .claimed_profiles
            .iter()
            .any(|profile| profile == ProfileId::APPLET_COMMANDS_V1)
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }
    let Some(catalog) = registration.manifest.command_catalog.as_ref() else {
        return Ok(SelfExactCurrentRead::NotFound);
    };
    if catalog.validate().is_err() {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let now = Timestamp::now();
    if !has_active_installation_parent_grant(
        conn,
        realm_id,
        &registration,
        &active.installation,
        now,
    )
    .await?
    {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let policies =
        crate::policy_current_states::read_scoped_applet_management_policies_in_connection(
            conn, realm_id,
        )
        .await?;
    let resources = [PolicyResourceSelector {
        kind: PolicyResourceKind::Realm,
        realm_id: Some(realm_id.clone()),
        resource_ref: Some(realm_id.to_string()),
    }];
    let context = AppletManagementContext {
        realm_id,
        requester_actor_id: caller,
        applet_id: &state.applet_id,
        service_id: &state.service_id,
        effective_scope: &expected_scope,
        managed_actor_id: Some(&selector.actor_id),
        operation: AppletPolicyOperation::Serve,
        content_action: Some(CapabilityActionId::ObjectRead),
        device_control: None,
        resources: Some(&resources),
        at: now,
    };
    if !matches!(
        evaluate_applet_management(Some(&policies), &context),
        Ok(PolicyEffect::Allow)
    ) {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let widget_fenced = active
        .installation
        .get("widget_fenced")
        .and_then(Value::as_bool)
        == Some(true);
    let widget_commands_allowed = !widget_fenced
        && registration.manifest.widget.is_some()
        && registration
            .claimed_profiles
            .iter()
            .any(|profile| profile == ProfileId::APPLET_WIDGET_V1);
    let allowed_command_keys = catalog.allowed_command_keys(widget_commands_allowed);
    if allowed_command_keys.is_empty() {
        return Ok(SelfExactCurrentRead::NotFound);
    }

    let request = ExactCurrentStateReadRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        selector: ExactCurrentStateSelector::AppletPublicBotSurface(selector.clone()),
    };
    let outcome = ExactCurrentStateReadResponseBody::AppletPublicBotSurface {
        realm_id: realm_id.clone(),
        selector: selector.clone(),
        governance_generation: generation,
        effective_stream_head: head,
        surface: AppletPublicBotSurfaceValue {
            applet_id: state.applet_id,
            service_id: state.service_id,
            registration_event_id: state.registration_ref,
            registration_epoch: registration.registration_epoch,
            profile: AppletPublicBotSurfaceProfile {
                display_name: state.profile.display_name,
                avatar_blob_ref: state.profile.avatar_blob_ref,
            },
            widget_commands_allowed,
            allowed_command_keys,
        },
    };
    outcome
        .validate_for_request(&request, generation)
        .map_err(|err| PersistenceError::Database(err.to_string()))?;
    Ok(SelfExactCurrentRead::Answer(outcome))
}
