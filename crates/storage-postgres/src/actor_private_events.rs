//! `ak.self.actor_private_events.command.submit.v1` over PostgreSQL
//! (actor-private-effects.md §2.1, §3.2, §3.3).
//!
//! One transaction serializes the Event identity and the effect's unique key,
//! answers an exact retry from the actor-private ledger, rechecks the producer
//! guard, decides the branch's `concurrency` precondition and then writes the
//! value projection together with the ledger row and its first outcome. Every
//! refusal is decided before the first write, so it writes nothing. No
//! StreamCommit is produced or read.

use arkret_models_identity::device_push_route::{
    DevicePushRoutePayload, ServerRevisionCasDecision, decide_server_revision_cas,
};
use arkret_wire::ActorPrivateEventSubmitResponseBody;
use coland_storage::{
    ActorPrivateEventEffect, ActorPrivateEventRefusal, ActorPrivateEventStore,
    ActorPrivateEventSubmission, ActorPrivateEventSubmitResult, AgentActionRequestControlCommand,
    AgentActionRequestControlOperation, AgentActionRequestControlResponse,
    HomeAgentActionRequestRecord,
};

use crate::{
    AsyncConnection, AsyncPgConnection, BigInt, Binary, Jsonb, Nullable, OptionalExtension,
    PersistenceError, PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    Text, Timestamptz, async_trait, pg_conn, sql_query,
};

#[derive(Clone)]
pub struct PgActorPrivateEventStore {
    pub(crate) pool: PgPool,
}

impl PgActorPrivateEventStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[derive(QueryableByName)]
struct LedgerRow {
    #[diesel(sql_type = Binary)]
    canonical_event_digest: Vec<u8>,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    outcome: Option<serde_json::Value>,
}

#[derive(QueryableByName)]
struct RevisionRow {
    #[diesel(sql_type = BigInt)]
    revision: i64,
}

#[derive(QueryableByName)]
struct RequestStateRow {
    #[diesel(sql_type = BigInt)]
    workflow_revision: i64,
    #[diesel(sql_type = Text)]
    workflow_state: String,
}

#[derive(QueryableByName)]
struct PresentRow {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    present: i32,
}

fn internal(error: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Internal(error.to_string())
}

async fn lock(conn: &mut AsyncPgConnection, key: String) -> Result<(), PgTransactionError> {
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind::<Text, _>(key)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Check that the decoded effect is exactly the submitted Event's kind and
/// that its owner is the one this submission names.
fn bind_effect(submission: &ActorPrivateEventSubmission) -> PersistenceResult<()> {
    use arkret_wire::EventKind;
    let owner = &submission.owner;
    let bound = match &submission.effect {
        ActorPrivateEventEffect::DevicePushRoute(payload) => {
            submission.event.kind == EventKind::DevicePushRoute
                && &payload.scope().account_id == owner
        }
        ActorPrivateEventEffect::AgentActionRequest(payload, attestation) => {
            let target_descriptor =
                serde_json::from_value(serde_json::to_value(&payload.target).map_err(internal)?)
                    .map_err(internal)?;
            let descriptor = arkret_wire::HomeRequestDescriptor {
                request_id: payload.request_id.clone(),
                proposed_action: payload.proposed_action.clone(),
                request_canonical_digest: payload.request_canonical_digest.clone(),
                target_descriptor,
            };
            submission.event.kind == EventKind::AgentActionRequest
                && &payload.controller_account_id == owner
                && &attestation.controller_account_id == owner
                && attestation.request_event_id == submission.event.event_id
                && attestation.agent_id == payload.agent_id
                && attestation.request_expires_at == payload.expires_at
                && attestation.verify_descriptor(&descriptor).is_ok()
        }
        ActorPrivateEventEffect::AgentActionReject {
            payload,
            request_id,
        } => {
            submission.event.kind == EventKind::AgentActionReject
                && submission.event.actor_id.as_account_id() == Some(owner)
                && payload.request_id.as_str() == request_id.as_str()
        }
        ActorPrivateEventEffect::AgentParticipationSet(payload) => {
            submission.event.kind == EventKind::AgentParticipationSet
                && submission.event.actor_id.as_account_id() == Some(owner)
                && payload.validate().is_ok()
        }
        ActorPrivateEventEffect::AgentActionRequestControl(_) => false,
    };
    if !bound || submission.canonical_event_digest.len() != 32 {
        return Err(PersistenceError::SchemaViolation(
            "actor-private submission effect is not bound to its Event and owner".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) async fn submit_in_connection(
    conn: &mut AsyncPgConnection,
    submission: &ActorPrivateEventSubmission,
) -> Result<ActorPrivateEventSubmitResult, PgTransactionError> {
    apply_private_event(conn, submission, false).await
}
async fn apply_private_event(
    conn: &mut AsyncPgConnection,
    submission: &ActorPrivateEventSubmission,
    replay_only: bool,
) -> Result<ActorPrivateEventSubmitResult, PgTransactionError> {
    bind_effect(submission)?;
    // The selected storage owner can be a controller Account while the
    // actual signer is its Agent. Fence that owner before any private ledger
    // read, exact retry disclosure or new effect; canonical logs are untouched.
    crate::pcr_private_authority::require_active_account_owner(conn, &submission.owner).await?;
    let event = &submission.event;
    lock(conn, format!("actor-private-event:{}", event.event_id)).await?;
    if let Some(row) = sql_query(
        "SELECT canonical_event_digest, outcome FROM actor_private_events WHERE event_id=$1",
    )
    .bind::<Text, _>(event.event_id.as_str())
    .get_result::<LedgerRow>(&mut *conn)
    .await
    .optional()?
    {
        if row.canonical_event_digest != submission.canonical_event_digest {
            return Ok(ActorPrivateEventSubmitResult::Refused(
                ActorPrivateEventRefusal::DuplicateConflict(
                    "the actor-private Event identity carries other bytes",
                ),
            ));
        }
        let outcome = serde_json::from_value::<ActorPrivateEventSubmitResponseBody>(
            row.outcome
                .ok_or_else(|| internal("accepted actor-private Event has no outcome"))?,
        )
        .map_err(internal)?;
        if outcome.event_kind() != event.kind {
            return Err(internal("stored actor-private outcome is of another kind").into());
        }
        return Ok(ActorPrivateEventSubmitResult::Replayed(outcome));
    }
    if replay_only {
        return Ok(ActorPrivateEventSubmitResult::Refused(
            ActorPrivateEventRefusal::FailedPrecondition(
                "a push route requires its signed registration or unregistration intent",
            ),
        ));
    }
    if let Some(guard) = &submission.producer_guard {
        crate::authority_commit::check_self_producer_guard_in_connection(
            conn,
            event,
            guard,
            submission.accepted_at,
        )
        .await?;
    }
    let owner_key = submission.owner.to_string();
    let decided = match &submission.effect {
        ActorPrivateEventEffect::DevicePushRoute(payload) => {
            push_route(conn, submission, &owner_key, payload).await?
        }
        ActorPrivateEventEffect::AgentActionRequest(payload, attestation) => {
            let key = format!(
                "agent-action-request:{owner_key}:{}:{}",
                payload.agent_id, payload.request_id
            );
            lock(conn, key).await?;
            let occupied = sql_query(
                "SELECT 1 AS present FROM agent_action_requests \
                 WHERE controller_account_key=$1 AND agent_id=$2 AND request_id=$3",
            )
            .bind::<Text, _>(&owner_key)
            .bind::<Text, _>(payload.agent_id.as_str())
            .bind::<Text, _>(payload.request_id.as_str())
            .get_result::<PresentRow>(&mut *conn)
            .await
            .optional()?
            .filter(|row| row.present == 1)
            .is_some();
            if occupied {
                Err(ActorPrivateEventRefusal::DuplicateConflict(
                    "the action request key is occupied by another Event",
                ))
            } else if submission.accepted_at >= payload.expires_at {
                Err(ActorPrivateEventRefusal::FailedPrecondition(
                    "the action request is expired",
                ))
            } else {
                sql_query(
                    "INSERT INTO agent_action_requests \
                     (controller_account_key, agent_id, request_id, request, workflow_state, \
                      accepted_event_id, accepted_at, expires_at, rejection_handle, attestation) \
                     VALUES ($1,$2,$3,$4,'requested',$5,$6,$7,NULL,$8)",
                )
                .bind::<Text, _>(&owner_key)
                .bind::<Text, _>(payload.agent_id.as_str())
                .bind::<Text, _>(payload.request_id.as_str())
                .bind::<Jsonb, _>(serde_json::to_value(payload).map_err(internal)?)
                .bind::<Text, _>(event.event_id.as_str())
                .bind::<Timestamptz, _>(submission.accepted_at)
                .bind::<Timestamptz, _>(payload.expires_at)
                .bind::<Jsonb, _>(serde_json::to_value(attestation).map_err(internal)?)
                .execute(&mut *conn)
                .await?;
                Ok(ActorPrivateEventSubmitResponseBody::AgentActionRequest {
                    accepted_event_id: event.event_id.clone(),
                })
            }
        }
        ActorPrivateEventEffect::AgentActionReject {
            payload,
            request_id,
        } => reject(conn, submission, &owner_key, payload, request_id).await?,
        ActorPrivateEventEffect::AgentParticipationSet(payload) => {
            participation_set(conn, submission, payload).await?
        }
        ActorPrivateEventEffect::AgentActionRequestControl(_) => {
            return Err(internal("control operation reached private event ledger").into());
        }
    };
    let outcome = match decided {
        Ok(outcome) => outcome,
        Err(refusal) => return Ok(ActorPrivateEventSubmitResult::Refused(refusal)),
    };
    sql_query(
        "INSERT INTO actor_private_events \
         (id, event_id, actor_id, kind, canonical_event_digest, envelope, outcome, accepted_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
    )
    .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(event.actor_id.to_string())
    .bind::<Text, _>(event.kind.as_str())
    .bind::<Binary, _>(&submission.canonical_event_digest)
    .bind::<Jsonb, _>(serde_json::to_value(event).map_err(internal)?)
    .bind::<Jsonb, _>(serde_json::to_value(&outcome).map_err(internal)?)
    .bind::<Timestamptz, _>(submission.accepted_at)
    .execute(&mut *conn)
    .await?;
    Ok(ActorPrivateEventSubmitResult::Accepted(outcome))
}

#[derive(QueryableByName)]
struct ParticipationVersionRow {
    #[diesel(sql_type = BigInt)]
    version: i64,
}

async fn participation_conflict(
    conn: &mut AsyncPgConnection,
    agent_id: &str,
    scope_key: &str,
) -> PersistenceResult<ActorPrivateEventRefusal> {
    #[derive(QueryableByName)]
    struct Current {
        #[diesel(sql_type = BigInt)]
        version: i64,
        #[diesel(sql_type = Jsonb)]
        selection: serde_json::Value,
    }
    let current = sql_query(
        "SELECT version,jsonb_build_object(
        'message_creation_allowed',message_creation_allowed,
        'reaction_addition_allowed',reaction_addition_allowed,
        'reaction_removal_allowed',reaction_removal_allowed,
        'third_party_mention_delivery_allowed',third_party_mention_delivery_allowed,
        'acting_on_behalf_allowed',acting_on_behalf_allowed) AS selection
        FROM agent_participation WHERE agent_id=$1 AND scope_key=$2 FOR SHARE",
    )
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(scope_key)
    .get_result::<Current>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let (revision, selection) = match current {
        Some(row) => (
            u64::try_from(row.version).map_err(internal)?,
            Some(serde_json::from_value(row.selection).map_err(internal)?),
        ),
        None => (0, None),
    };
    Ok(ActorPrivateEventRefusal::ParticipationConflict {
        revision,
        selection,
    })
}

async fn participation_set(
    conn: &mut AsyncPgConnection,
    submission: &ActorPrivateEventSubmission,
    payload: &arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload,
) -> Result<Result<ActorPrivateEventSubmitResponseBody, ActorPrivateEventRefusal>, PgTransactionError>
{
    let expected_version = i64::try_from(payload.expected_server_revision)
        .map_err(|_| internal("agent participation expected_server_revision overflow"))?;
    let next_version = expected_version
        .checked_add(1)
        .ok_or_else(|| internal("agent participation version overflow"))?;
    let agent_id = payload.agent_id.as_str();
    let scope_key = payload.target_scope.scope_key();
    let (scope_kind, realm_id) = match &payload.target_scope {
        arkret_models_identity::ParticipationScope::Realm { realm_id } => {
            ("realm", realm_id.as_str())
        }
        arkret_models_identity::ParticipationScope::Strand { realm_id, .. } => {
            ("strand", realm_id.as_str())
        }
    };
    let scope = serde_json::to_value(&payload.target_scope).map_err(internal)?;
    crate::agent_participation_admission::lock_selection(conn, agent_id, false).await?;
    let present =
        sql_query("SELECT version FROM agent_participation WHERE agent_id=$1 AND scope_key=$2")
            .bind::<Text, _>(agent_id)
            .bind::<Text, _>(&scope_key)
            .get_result::<ParticipationVersionRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    if present.map(|row| row.version).unwrap_or(0) != expected_version {
        return Ok(Err(
            participation_conflict(conn, agent_id, &scope_key).await?
        ));
    }
    crate::realm_identity::ensure_realm_pk(conn, realm_id).await?;
    let written = sql_query(
        "INSERT INTO agent_participation \
         (id, agent_id, scope_kind, scope_key, realm_id, scope, version, message_creation_allowed, \
          reaction_addition_allowed, reaction_removal_allowed, third_party_mention_delivery_allowed, acting_on_behalf_allowed, updated_at) \
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW() \
         WHERE $13=0 OR EXISTS(SELECT 1 FROM agent_participation WHERE agent_id=$2 AND scope_key=$4 AND version=$13) \
         ON CONFLICT (agent_id, scope_key) DO UPDATE SET \
         scope_kind = EXCLUDED.scope_kind, realm_id = EXCLUDED.realm_id, \
         scope = EXCLUDED.scope, version = EXCLUDED.version, \
         message_creation_allowed = EXCLUDED.message_creation_allowed, \
         reaction_addition_allowed = EXCLUDED.reaction_addition_allowed, \
         reaction_removal_allowed = EXCLUDED.reaction_removal_allowed, \
         third_party_mention_delivery_allowed = EXCLUDED.third_party_mention_delivery_allowed, \
         acting_on_behalf_allowed = EXCLUDED.acting_on_behalf_allowed, updated_at = NOW() \
         WHERE agent_participation.version = $13 RETURNING version",
    )
    .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::now_v7())
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(scope_kind)
    .bind::<Text, _>(&scope_key)
    .bind::<Text, _>(realm_id)
    .bind::<Jsonb, _>(&scope)
    .bind::<BigInt, _>(next_version)
    .bind::<diesel::sql_types::Bool, _>(payload.selection.message_creation_allowed)
    .bind::<diesel::sql_types::Bool, _>(payload.selection.reaction_addition_allowed)
    .bind::<diesel::sql_types::Bool, _>(payload.selection.reaction_removal_allowed)
    .bind::<diesel::sql_types::Bool, _>(payload.selection.third_party_mention_delivery_allowed)
    .bind::<diesel::sql_types::Bool, _>(payload.selection.acting_on_behalf_allowed)
    .bind::<BigInt, _>(expected_version)
    .get_result::<ParticipationVersionRow>(&mut *conn)
    .await.optional()?;
    let Some(written) = written else {
        return Ok(Err(
            participation_conflict(conn, agent_id, &scope_key).await?
        ));
    };
    Ok(Ok(
        ActorPrivateEventSubmitResponseBody::AgentParticipationSet {
            revision: u64::try_from(written.version).map_err(internal)?,
            accepted_event_id: submission.event.event_id.clone(),
        },
    ))
}

/// `server_revision_cas`: the route is replaced as a whole value only when
/// `expected_server_revision` equals the stored revision (0 when absent).
async fn push_route(
    conn: &mut AsyncPgConnection,
    submission: &ActorPrivateEventSubmission,
    owner_key: &str,
    payload: &DevicePushRoutePayload,
) -> Result<Result<ActorPrivateEventSubmitResponseBody, ActorPrivateEventRefusal>, PgTransactionError>
{
    let scope = payload.scope();
    lock(
        conn,
        format!("device-push-route:{owner_key}:{}", scope.device_id),
    )
    .await?;
    let current = sql_query(
        "SELECT revision FROM device_push_routes \
         WHERE account_key=$1 AND device_id=$2 AND push_route=$3 FOR UPDATE",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(scope.device_id.as_str())
    .bind::<Text, _>(&scope.push_route)
    .get_result::<RevisionRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| u64::try_from(row.revision).map_err(internal))
    .transpose()?;
    let revision = match decide_server_revision_cas(current, payload.expected_server_revision()) {
        ServerRevisionCasDecision::Accepted { next_revision } => {
            match i64::try_from(next_revision) {
                Ok(revision) => revision,
                Err(_) => {
                    return Ok(Err(ActorPrivateEventRefusal::PushRevisionConflict(
                        current.unwrap_or(0),
                    )));
                }
            }
        }
        ServerRevisionCasDecision::Conflict => {
            return Ok(Err(ActorPrivateEventRefusal::PushRevisionConflict(
                current.unwrap_or(0),
            )));
        }
        ServerRevisionCasDecision::Overflow => {
            return Ok(Err(ActorPrivateEventRefusal::PushRevisionConflict(
                current.unwrap_or(0),
            )));
        }
    };
    let revoked = matches!(payload, DevicePushRoutePayload::Revoked(_));
    if !revoked {
        #[derive(QueryableByName)]
        struct CountRow {
            #[diesel(sql_type = BigInt)]
            count: i64,
        }
        let active = sql_query("SELECT count(*) AS count FROM device_push_routes WHERE account_key=$1 AND device_id=$2 AND push_route<>$3 AND NOT revoked AND (NOT route_value ? 'expires_at' OR (route_value->>'expires_at')::timestamptz>$4)")
            .bind::<Text,_>(owner_key).bind::<Text,_>(scope.device_id.as_str())
            .bind::<Text,_>(&scope.push_route).bind::<Timestamptz,_>(submission.accepted_at)
            .get_result::<CountRow>(&mut *conn).await?.count;
        if active >= 16 {
            return Ok(Err(ActorPrivateEventRefusal::PushRouteLimitExceeded));
        }
        // The immutable accepted ledger is the budget source. Exact retries
        // returned above; failed CAS and revocation never consume this window.
        let lower = submission.accepted_at - jiff::SignedDuration::from_secs(60);
        let recent = sql_query("SELECT count(*) AS count FROM (SELECT 1 FROM actor_private_events WHERE actor_id=$1 AND kind='ak.device.push_route' AND envelope->'payload'->>'device_id'=$2 AND NOT (envelope->'payload' ? 'revoked') AND accepted_at>$3 LIMIT 8) recent")
            .bind::<Text,_>(submission.event.actor_id.to_string()).bind::<Text,_>(scope.device_id.as_str())
            .bind::<Timestamptz,_>(lower).get_result::<CountRow>(&mut *conn).await?.count;
        if recent >= 8 {
            tracing::warn!(
                reason_code = arkret_wire::ReasonCode::PUSH_ROUTE_REGISTRATION_RATE_LIMITED,
                "device push route registration exceeded its accepted write window"
            );
            return Ok(Err(
                ActorPrivateEventRefusal::PushRouteRegistrationRateLimited,
            ));
        }
    }
    sql_query(
        "INSERT INTO device_push_routes \
         (account_key, device_id, push_route, route_value, revoked, revision, accepted_event_id) \
         VALUES ($1,$2,$3,$4,$5,$6,$7) \
         ON CONFLICT (account_key, device_id, push_route) DO UPDATE SET \
         route_value=EXCLUDED.route_value, revoked=EXCLUDED.revoked, \
         revision=EXCLUDED.revision, accepted_event_id=EXCLUDED.accepted_event_id",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(scope.device_id.as_str())
    .bind::<Text, _>(&scope.push_route)
    .bind::<Jsonb, _>(serde_json::to_value(payload).map_err(internal)?)
    .bind::<diesel::sql_types::Bool, _>(revoked)
    .bind::<BigInt, _>(revision)
    .bind::<Text, _>(submission.event.event_id.as_str())
    .execute(&mut *conn)
    .await?;
    Ok(Ok(ActorPrivateEventSubmitResponseBody::DevicePushRoute {
        accepted_event_id: submission.event.event_id.clone(),
        revision: revision.unsigned_abs(),
    }))
}

/// `target_state_cas`: the rejection id is unused and the one named request
/// of the same controller and Agent is present, `requested` and unexpired.
async fn reject(
    conn: &mut AsyncPgConnection,
    submission: &ActorPrivateEventSubmission,
    owner_key: &str,
    payload: &arkret_models_collaboration::events_payloads::agent::AgentActionRejectPayload,
    request_id: &str,
) -> Result<Result<ActorPrivateEventSubmitResponseBody, ActorPrivateEventRefusal>, PgTransactionError>
{
    let agent_id = payload.agent_id.as_str();
    lock(
        conn,
        format!(
            "agent-action-rejection:{owner_key}:{agent_id}:{}",
            payload.rejection_handle
        ),
    )
    .await?;
    lock(
        conn,
        format!("agent-action-request:{owner_key}:{agent_id}:{request_id}"),
    )
    .await?;
    let reused = sql_query(
        "SELECT 1 AS present FROM agent_action_rejections \
         WHERE controller_account_key=$1 AND agent_id=$2 AND rejection_handle=$3",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(&payload.rejection_handle)
    .get_result::<PresentRow>(&mut *conn)
    .await
    .optional()?
    .filter(|row| row.present == 1)
    .is_some();
    if reused {
        return Ok(Err(ActorPrivateEventRefusal::DuplicateConflict(
            "the rejection id is already used by another Event",
        )));
    }
    let Some(target) = sql_query(
        "SELECT workflow_state,workflow_revision FROM agent_action_requests \
         WHERE controller_account_key=$1 AND agent_id=$2 AND request_id=$3 FOR UPDATE",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(request_id)
    .get_result::<RequestStateRow>(&mut *conn)
    .await
    .optional()?
    else {
        return Ok(Err(ActorPrivateEventRefusal::FailedPrecondition(
            "the rejection target is missing for this controller and Agent",
        )));
    };
    if target.workflow_state != "requested" {
        let state = match target.workflow_state.as_str() {
            "approved" => "approved",
            "rejected" => "rejected",
            "closed_expired" => "closed_expired",
            _ => return Err(internal("invalid action workflow state").into()),
        };
        return Ok(Err(ActorPrivateEventRefusal::WorkflowConflict {
            revision: u64::try_from(target.workflow_revision).map_err(internal)?,
            state,
        }));
    }
    // Local rejection remains available for a pending workflow even after
    // expiry or loss of Realm read access. It never edits the governor slot.
    sql_query(
        "INSERT INTO agent_action_rejections \
         (controller_account_key, agent_id, rejection_handle, rejection, request_id, accepted_event_id) \
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(&payload.rejection_handle)
    .bind::<Jsonb, _>(serde_json::to_value(payload).map_err(internal)?)
    .bind::<Text, _>(request_id)
    .bind::<Text, _>(submission.event.event_id.as_str())
    .execute(&mut *conn)
    .await?;
    let transitioned = sql_query(
        "UPDATE agent_action_requests SET workflow_state='rejected', workflow_revision=workflow_revision+1, rejection_handle=$4 \
         WHERE controller_account_key=$1 AND agent_id=$2 AND request_id=$3 \
           AND workflow_state='requested'",
    )
    .bind::<Text, _>(owner_key)
    .bind::<Text, _>(agent_id)
    .bind::<Text, _>(request_id)
    .bind::<Text, _>(&payload.rejection_handle)
    .execute(&mut *conn)
    .await?;
    if transitioned != 1 {
        return Err(internal("the locked rejection target changed state").into());
    }
    Ok(Ok(ActorPrivateEventSubmitResponseBody::AgentActionReject {
        accepted_event_id: submission.event.event_id.clone(),
    }))
}

#[derive(QueryableByName)]
struct HomeActionRequestRow {
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Text)]
    request_id: String,
    #[diesel(sql_type = Text)]
    accepted_event_id: String,
    #[diesel(sql_type = Timestamptz)]
    accepted_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Jsonb)]
    request: serde_json::Value,
    #[diesel(sql_type = Text)]
    workflow_state: String,
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    workflow_revision: i64,
    #[diesel(sql_type = Nullable<Jsonb>)]
    attestation: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    terminal_decision: Option<serde_json::Value>,
}

fn decode_home_request_row(
    owner: &arkret_wire::AccountId,
    row: HomeActionRequestRow,
) -> PersistenceResult<HomeAgentActionRequestRecord> {
    let agent_id = arkret_wire::DidCoreId::new(row.agent_id)
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let accepted_event_id = arkret_wire::EventId::new(row.accepted_event_id)
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let request = serde_json::from_value(row.request).map_err(PersistenceError::database)?;
    let attestation = row
        .attestation
        .map(serde_json::from_value)
        .transpose()
        .map_err(PersistenceError::database)?;
    let terminal_decision = if matches!(row.workflow_state.as_str(), "approved" | "closed_expired")
    {
        row.terminal_decision
            .map(serde_json::from_value)
            .transpose()
            .map_err(PersistenceError::database)?
    } else {
        None
    };
    Ok(HomeAgentActionRequestRecord {
        controller_account_id: owner.clone(),
        agent_id,
        request_id: row.request_id,
        accepted_event_id,
        accepted_at: row.accepted_at,
        request,
        workflow_state: row.workflow_state,
        attestation: attestation
            .ok_or_else(|| PersistenceError::NotFound("missing Home attestation".into()))?,
        workflow_revision: row.workflow_revision,
        terminal_decision,
    })
}

async fn execute_control_in_connection(
    conn: &mut AsyncPgConnection,
    owner: &arkret_wire::AccountId,
    operation: &AgentActionRequestControlOperation,
) -> Result<(), PgTransactionError> {
    let response = match &operation.command {
        AgentActionRequestControlCommand::StageVerifiedRequestAttestation {
            approve_event_id,
            descriptor,
            attestation,
        } => {
            crate::agent_confirmation_admission::stage_verified_request_attestation(
                conn,
                approve_event_id,
                descriptor,
                attestation,
            )
            .await?;
            AgentActionRequestControlResponse::Unit
        }
        AgentActionRequestControlCommand::ListHomeAgentActionRequests {
            through_accepted_at,
            after,
            limit,
        } => {
            crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
            let max_rows =
                i64::try_from(*limit).map_err(|_| internal("request page limit overflow"))?;
            let rows = if let Some((after_at, after_event_id)) = after {
                sql_query(
                    "SELECT agent_id, request_id, accepted_event_id, accepted_at, request, \
                            workflow_state, workflow_revision, attestation, terminal_decision \
                     FROM agent_action_requests \
                     WHERE controller_account_key = $1 \
                       AND workflow_state <> 'rejected' \
                       AND (request->'target'->>'realm_id') IS NOT NULL \
                       AND accepted_at <= $2 \
                       AND (accepted_at > $3 OR (accepted_at = $3 AND accepted_event_id > $4)) \
                     ORDER BY accepted_at ASC, accepted_event_id ASC \
                     LIMIT $5",
                )
                .bind::<Text, _>(owner.to_string())
                .bind::<Timestamptz, _>(*through_accepted_at)
                .bind::<Timestamptz, _>(*after_at)
                .bind::<Text, _>(after_event_id.as_str())
                .bind::<BigInt, _>(max_rows)
                .load::<HomeActionRequestRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?
            } else {
                sql_query(
                    "SELECT agent_id, request_id, accepted_event_id, accepted_at, request, \
                            workflow_state, workflow_revision, attestation, terminal_decision \
                     FROM agent_action_requests \
                     WHERE controller_account_key = $1 \
                       AND workflow_state <> 'rejected' \
                       AND (request->'target'->>'realm_id') IS NOT NULL \
                       AND accepted_at <= $2 \
                     ORDER BY accepted_at ASC, accepted_event_id ASC \
                     LIMIT $3",
                )
                .bind::<Text, _>(owner.to_string())
                .bind::<Timestamptz, _>(*through_accepted_at)
                .bind::<BigInt, _>(max_rows)
                .load::<HomeActionRequestRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?
            };
            let mut records = Vec::with_capacity(rows.len());
            for row in rows {
                records.push(decode_home_request_row(owner, row)?);
            }
            AgentActionRequestControlResponse::Listed(records)
        }
        AgentActionRequestControlCommand::GetHomeAgentActionRequest {
            agent_id,
            request_id,
        } => {
            crate::pcr_private_authority::require_active_account_owner(conn, owner).await?;
            let row = sql_query(
                "SELECT agent_id, request_id, accepted_event_id, accepted_at, request, \
                        workflow_state, workflow_revision, attestation, terminal_decision \
                 FROM agent_action_requests \
                 WHERE controller_account_key = $1 AND agent_id = $2 AND request_id = $3",
            )
            .bind::<Text, _>(owner.to_string())
            .bind::<Text, _>(agent_id.as_str())
            .bind::<Text, _>(request_id)
            .get_result::<HomeActionRequestRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            let record = row
                .map(|r| decode_home_request_row(owner, r).map(Box::new))
                .transpose()?;
            AgentActionRequestControlResponse::Found(record)
        }
        AgentActionRequestControlCommand::RecordHomeRequestTerminalDecision {
            workflow_revision,
            request_event_id,
            decision,
        } => {
            crate::agent_confirmation_admission::sync_local_request_terminal(
                conn,
                owner,
                request_event_id,
                *workflow_revision,
                decision,
            )
            .await?;
            AgentActionRequestControlResponse::Unit
        }
        AgentActionRequestControlCommand::SettleGovernedAgentActionRequest {
            governor_service_id,
            attestation,
        } => {
            let decision =
                crate::agent_confirmation_admission::settle_governed_agent_action_request(
                    conn,
                    governor_service_id,
                    attestation,
                )
                .await?;
            AgentActionRequestControlResponse::Settled(decision)
        }
    };
    operation.put_response(response)?;
    Ok(())
}

#[async_trait]
impl ActorPrivateEventStore for PgActorPrivateEventStore {
    async fn replay(
        &self,
        submission: &ActorPrivateEventSubmission,
    ) -> PersistenceResult<ActorPrivateEventSubmitResult> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            apply_private_event(conn, submission, true).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
    async fn submit(
        &self,
        submission: &ActorPrivateEventSubmission,
    ) -> PersistenceResult<ActorPrivateEventSubmitResult> {
        if let ActorPrivateEventEffect::AgentActionRequestControl(operation) = &submission.effect {
            let owner = submission.owner.clone();
            let op = operation.clone();
            let mut conn = pg_conn(&self.pool).await?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                execute_control_in_connection(conn, &owner, &op).await
            })
            .await
            .map_err(PgTransactionError::into_persistence)?;
            return Ok(ActorPrivateEventSubmitResult::Accepted(
                ActorPrivateEventSubmitResponseBody::AgentActionRequest {
                    accepted_event_id: submission.event.event_id.clone(),
                },
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            submit_in_connection(conn, submission).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}
