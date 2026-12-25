//! A fresh governing exact read holds the original local credential through delivery.
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadResponseBody as Outcome, ExactCurrentStateSelector as Selector,
};
use arkret_wire::{ResourceSelectorKind as Kind, WireResourceSelector};
use diesel::sql_types::{BigInt, Jsonb};

use super::*;

fn object_target(realm: &arkret_wire::RealmId, reference: &str) -> WireResourceSelector {
    let mut target = WireResourceSelector::realm(realm.clone());
    target.kind = Kind::Object;
    target.object_ref = Some(reference.to_owned());
    if let Ok(id) = arkret_wire::StrandId::new(reference) {
        return WireResourceSelector::strand(realm.clone(), id);
    }
    if let Ok(id) = arkret_wire::SpaceId::new(reference) {
        return WireResourceSelector::space(realm.clone(), id);
    }
    if let Ok(id) = arkret_wire::MessageId::new(reference) {
        target.kind = Kind::Message;
        target.message_id = Some(id);
    } else if let Ok(id) = arkret_wire::EventId::new(reference) {
        target.kind = Kind::Event;
        target.event_id = Some(id);
    } else if let Ok(id) = arkret_wire::RelationId::new(reference) {
        target.kind = Kind::Relation;
        target.relation_id = Some(id);
    }
    target
}

fn operations(
    request: &arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody,
    outcome: &Outcome,
) -> PersistenceResult<Vec<PrivateDeliveryOperation>> {
    let realm = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let mut action = CapabilityActionId::ObjectRead;
    let targets = match &request.selector {
        Selector::ObjectRedaction(
            arkret_models_applet::exact_current_state::ObjectRedactionSelector::ObjectRedaction {
                target_ref,
            },
        ) => vec![object_target(realm, target_ref)],
        Selector::MessageRevision(
            arkret_models_applet::exact_current_state::MessageRevisionSelector::MessageRevision {
                message_id,
            },
        ) => vec![object_target(realm, message_id.as_str())],
        Selector::ActorProfileRealmOverride(selector) => {
            vec![object_target(realm, selector.actor_profile_id.as_str())]
        }
        Selector::MlsGroup(_)
        | Selector::StrandWatch(_)
        | Selector::MemberJoinOrigin(_)
        | Selector::MemberCleanupBasis(_)
        | Selector::AppletPublicBotSurface(_) => {
            vec![WireResourceSelector::realm(realm.clone())]
        }
        Selector::Sidecar(_) => {
            return Err(PersistenceError::Conflict(
                "private current requires the owning Station".into(),
            ));
        }
        Selector::Relation(selector) => std::iter::once(&selector.primary_conflict_domain.from_ref)
            .chain(selector.primary_conflict_domain.to_ref.iter())
            .map(|endpoint| match endpoint {
                arkret_wire::relation::RelationEndpoint::Object(reference) => {
                    object_target(realm, reference)
                }
                arkret_wire::relation::RelationEndpoint::Actor(actor) => {
                    let mut target = WireResourceSelector::realm(realm.clone());
                    target.kind = Kind::Actor;
                    target.actor_id = Some(actor.clone());
                    target
                }
            })
            .collect(),
        Selector::ModerationState(selector) => {
            vec![object_target(realm, selector.target_ref.as_str())]
        }
        Selector::CalendarScheduleSource(selector) => vec![WireResourceSelector::strand(
            realm.clone(),
            selector.strand_id.clone(),
        )],
        Selector::AgentActionRequestDecision(_) => vec![WireResourceSelector::realm(realm.clone())],
        Selector::AgentInteraction(selector) => {
            let mut target = WireResourceSelector::realm(realm.clone());
            target.kind = Kind::Actor;
            target.actor_id = Some(ActorId::account(selector.agent_account_id.clone()));
            vec![target]
        }
        Selector::Policy(_) => {
            action = CapabilityActionId::PolicySet;
            let source = arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            };
            if !matches!(
                outcome,
                Outcome::Present {
                    current_state:
                        arkret_models_applet::exact_current_state::ExactCurrentState::Policy(_),
                    ..
                } | Outcome::NeverWritten { .. }
            ) {
                return Err(unavailable("Policy exact read has no matching source"));
            }
            vec![crate::policy_current_states::management_policy_scope_target(realm, &source)?]
        }
        Selector::AppletRegistration(_) => {
            action = CapabilityActionId::RealmAdmin;
            vec![WireResourceSelector::realm(realm.clone())]
        }
        Selector::CapabilityGrant(selector) => {
            vec![object_target(realm, selector.grant_id.as_str())]
        }
    };
    Ok(targets
        .into_iter()
        .map(|target| PrivateDeliveryOperation {
            facts: coland_storage::OperationFacts {
                strand_id: target.strand_id.as_ref().map(ToString::to_string),
                ..Default::default()
            },
            target,
            action,
        })
        .collect())
}

pub(super) async fn acquire(
    pool: &crate::PgPool,
    account: &AccountId,
    station: &DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> PersistenceResult<Option<Box<dyn AccountContentDeliveryGuard>>> {
    let (request, outcome, authority) = input
        .governed_exact_read
        .as_ref()
        .ok_or_else(|| unavailable("remote exact witness is absent"))?;
    let expires_at = input
        .credential_expires_at
        .ok_or_else(|| unavailable("remote exact credential has no expiry"))?;
    if account.station_id != *station
        || authority.realm_id
            != *request
                .stream_ref
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || !input.realms.is_empty()
        || !input.exact_reads.is_empty()
        || input.remote_watch_read.is_some()
        || !input.watch_reads.is_empty()
        || !input.committed_events.is_empty()
        || !input.current_views.is_empty()
        || !input.projection_lists.is_empty()
        || !input.realm_link_reads.is_empty()
        || !input.snapshots.is_empty()
        || !input.future_materials.is_empty()
        || !input.notifications.is_empty()
        || !input.blobs.is_empty()
        || !input.unresolved_content_realms.is_empty()
    {
        return Err(unavailable(
            "remote exact delivery is not one original self response",
        ));
    }
    outcome
        .validate_for_request(request, authority.generation)
        .map_err(PersistenceError::database)?;
    // Agent scope custody locks the controller Account and rechecks its
    // lifecycle after any lock wait. The Realm authority lock below then
    // fences the exact result through handoff.
    let isolation = if input.agent_endpoint.is_some() {
        "BEGIN ISOLATION LEVEL READ COMMITTED"
    } else {
        "BEGIN ISOLATION LEVEL REPEATABLE READ"
    };
    let mut held = DeliveryGuard::begin_with_sql(pool, isolation).await?;
    lock_scope_evidence_owner(held.connection(), input).await?;
    #[derive(QueryableByName)]
    struct ObservedAuthority {
        #[diesel(sql_type=BigInt)]
        generation: i64,
        #[diesel(sql_type=Text)]
        service_id: String,
        #[diesel(sql_type=Jsonb)]
        authority_ref: serde_json::Value,
    }
    let observed = sql_query("SELECT generation,service_id,authority_ref FROM realm_authorities WHERE realm_id=$1 FOR SHARE")
        .bind::<Text,_>(request.stream_ref.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).get_result::<ObservedAuthority>(held.connection()).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| unavailable("remote exact authority observation is absent"))?;
    if u64::try_from(observed.generation).map_err(PersistenceError::database)?
        != authority.generation
        || observed.service_id != authority.service_id.as_str()
        || observed.authority_ref
            != serde_json::to_value(&authority.authority_ref).map_err(PersistenceError::database)?
    {
        return Err(unavailable(
            "remote exact governor was superseded or conflicts",
        ));
    }
    if authority.service_id == *station {
        let fresh = crate::self_current_reads::exact_current_state_in_connection(
            held.connection(),
            request,
            account,
            station,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        let coland_storage::SelfExactCurrentRead::Answer(fresh) = fresh else {
            return Err(unavailable("governing exact disclosure was withdrawn"));
        };
        if arkret_canonical::canonical_json_bytes(&fresh).map_err(PersistenceError::database)?
            != arkret_canonical::canonical_json_bytes(outcome)
                .map_err(PersistenceError::database)?
        {
            return Err(unavailable(
                "governing exact result differs from the held delivery cut",
            ));
        }
    }
    if let Outcome::Present {
        effective_stream_head,
        ..
    }
    | Outcome::NeverWritten {
        effective_stream_head,
        ..
    } = outcome
    {
        let head = effective_stream_head;
        let key = crate::authority_commit::stream_key(&head.stream_ref)?;
        let newer = sql_query("SELECT EXISTS(SELECT 1 FROM stream_commits WHERE realm_id=$1 AND stream_key=$2 AND (stream_position>$3 OR (stream_position=$3 AND commit_id<>$4))) AS present")
        .bind::<Text,_>(request.stream_ref.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(key).bind::<BigInt,_>(i64::try_from(head.stream_position).map_err(PersistenceError::database)?)
        .bind::<Text,_>(head.commit_id.as_str()).get_result::<crate::ExistsRow>(held.connection()).await.map_err(PersistenceError::database)?.present;
        if newer {
            return Err(unavailable(
                "remote exact answer conflicts with observed accepted provenance",
            ));
        }
    }
    let mut scope_operations = Vec::new();
    for operation in operations(request, outcome)? {
        scope_operations.push((
            ActorId::account(account.clone()),
            operation.target.clone(),
            operation.facts.clone(),
            operation.action,
        ));
        validate_private_delivery_credentials(
            &mut held, account, station, input, operation, expires_at,
        )
        .await?;
    }
    if let Some(clock) = &mut held.clock {
        clock.scope_operations = scope_operations;
    }
    let guard = Box::new(RemoteWatchGuard { held, expires_at });
    if !guard.permits_handoff() {
        return Err(unavailable(
            "remote exact credential expired before delivery",
        ));
    }
    Ok(Some(guard))
}
