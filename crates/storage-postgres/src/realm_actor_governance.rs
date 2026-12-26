//! Account Device governance commands on the private Realm control stream.
use arkret_models_applet::*;
use arkret_wire::{ActorId, Event, EventKind, ScopeRef, StreamCommit};
use coland_storage::{EventApprovalCommit, PersistenceError};
use serde_json::{Value, json};

use crate::realm_actor_control::{current_source, write_current};
use crate::{AsyncPgConnection, PgTransactionError};

fn invalid(detail: impl std::fmt::Display) -> PgTransactionError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}")).into()
}
fn decode<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, PgTransactionError> {
    serde_json::from_value(value).map_err(invalid)
}
pub(crate) fn is_command(event: &Event) -> bool {
    matches!(
        event.kind,
        EventKind::RealmActorStatusSet
            | EventKind::RealmGhostStatusSet
            | EventKind::RealmGhostProfileUpdate
    ) && event.actor_id.as_account_id().is_some()
}
/// On an Account governance command the Applet is a target, never an executor.
/// The accepting cut still verifies the Account Device and target-specific grant.
pub(crate) fn targets_applet(event: &Event) -> bool {
    event.kind == EventKind::RealmActorStatusSet
        && event.actor_id.as_account_id().is_some()
        && event.executed_by.is_none()
        && matches!(event.scope_ref, ScopeRef::RealmControl { .. })
        && event.payload.get("gate").and_then(Value::as_str) == Some("governance")
}

/// Called only after the ordinary unit verified the local or forwarded real Device.
#[inline(never)]
pub(crate) fn commit<'a>(
    conn: &'a mut AsyncPgConnection,
    event: &'a Event,
    commit: &'a StreamCommit,
    prepared: Option<&'a EventApprovalCommit>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PgTransactionError>> + Send + 'a>>
{
    if !is_command(event) {
        return Box::pin(std::future::ready(Ok(())));
    }
    crate::boxed_future(|| commit_inner(conn, event, commit, prepared))
}

async fn commit_inner(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    prepared: Option<&EventApprovalCommit>,
) -> Result<(), PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.executed_by.is_some()
        || event.scope_ref
            != (ScopeRef::RealmControl {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(invalid(
            "governance requires a direct Account Device and private scope",
        ));
    }
    if matches!(
        event.kind,
        EventKind::RealmGhostStatusSet | EventKind::RealmGhostProfileUpdate
    ) {
        return crate::realm_ghost::commit_update(conn, event, commit, prepared).await;
    }
    let actor: ActorId = decode(
        event
            .payload
            .get("target_actor_id")
            .cloned()
            .ok_or_else(|| invalid("target absent"))?,
    )?;
    if actor
        .as_realm_actor_id()
        .is_none_or(|a| a.realm_id != event_realm_id)
    {
        return Err(invalid("governance target belongs to another Realm"));
    }
    crate::realm_actor_control::creation_source(conn, &actor).await?;
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_private_management(
        conn,
        event,
        commit,
        prepared,
        arkret_wire::WireResourceSelector::realm_actor(actor.clone()).map_err(invalid)?,
    )
    .await?;
    let selector = json!({"kind":"realm_actor_state","actor_id":actor});
    let (state, source) = current_source(conn, &actor, selector.clone()).await?;
    let mut state: RealmActorStateValue = decode(state)?;
    let payload: RealmActorStatusSetPayload = decode(json!(event.payload))?;
    if event.applet_id.as_ref() != Some(&state.applet_id)
        || payload.gate != RealmActorStatusSetPayloadGate::Governance
        || state.governance_status == RealmActorStatusSetPayloadState::Retired
        || (state.owner_status == RealmActorStatusSetPayloadState::Retired
            && payload.state != RealmActorStatusSetPayloadState::Retired)
    {
        return Err(invalid("governance gate or terminal state differs"));
    }
    if payload.expected_commit_id != source.commit_id {
        return Err(PersistenceError::Conflict(
            "commit_revision_mismatch: governance predecessor differs".into(),
        )
        .into());
    }
    state.governance_status = payload.state;
    write_current(conn, &actor, selector, json!(state), commit).await?;
    // Preparation preserves the original signature list order; reconstruct the exact
    // registered self submission, never a normalized Event-only digest.
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission {
            device_revoke_approval: None,
            request_attestation: None,
            request_descriptor: None,
            recovery_policy_approval: None,
            mls_group_state_material: None,
            mls_join_keypackage_grant: None,
            authority_locator_hints: None,
            event: event.clone(),
            approval_signatures: prepared
                .map(|p| p.methods.iter().map(|m| m.signature.clone()).collect()),
            agent_runtime_key_claim: None,
        },
    );
    let digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&request).map_err(invalid)?)
            .map_err(invalid)?;
    let outcome = arkret_wire::AuthoritySubmitResponseBody::Accepted {
        status: arkret_wire::AuthorityCommitStatus::Committed,
        commit: commit.clone(),
    };
    crate::realm_actor_material::retain_outcome(
        conn,
        event,
        &actor,
        &digest,
        &outcome,
        commit.committed_at,
    )
    .await?;
    Ok(())
}
