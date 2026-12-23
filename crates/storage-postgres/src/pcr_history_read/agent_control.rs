//! Narrow controller access to accepted Agent control originals (content-history §8.2).

use arkret_wire::{
    AccountId, ActorId, CommittedEventFullView, CommittedEventRef, EventKind, GenesisGovernance,
    RealmId, StreamRef,
};
use coland_storage::PersistenceResult;

use super::unavailable;
use crate::{AsyncPgConnection, PgTransactionError};

/// Resolve the immutable provision only for routing. Qualification, including
/// the controller's current device, is performed under the delivery guard.
pub(super) async fn route(
    conn: &mut AsyncPgConnection,
    owner: &AccountId,
    realm: &RealmId,
) -> PersistenceResult<Option<(RealmId, AccountId)>> {
    let declared =
        crate::agent_provisioning::declared_agent_provision_snapshot_in_connection(conn, realm)
            .await
            .map_err(PgTransactionError::into_persistence)?;
    let Some((owner_pcr, provision, _)) = declared else {
        if matches!(
            crate::account_stream_scan::realm_purpose(conn, realm).await?,
            Some(arkret_models_kernel::events_payloads::realm::RealmPurpose::AgentControl)
        ) {
            return Err(unavailable("Agent control original unavailable"));
        }
        return Ok(None);
    };
    if provision.controller_principal_id != owner.principal_id {
        return Err(unavailable("Agent control original unavailable"));
    }
    let agent = AccountId::new(provision.agent_id, owner.station_id.clone());
    Ok(Some((owner_pcr, agent)))
}

/// Called after locking the controller PCR and qualifying its current device,
/// using the same lock order as the control-event admission transaction.
pub(crate) async fn qualify(
    conn: &mut AsyncPgConnection,
    owner: &AccountId,
    owner_pcr: &RealmId,
    realm: &RealmId,
    agent: &AccountId,
) -> PersistenceResult<CommittedEventRef> {
    let authority = crate::authority_commit::locked_authority(conn, realm)
        .await
        .map_err(PgTransactionError::into_persistence)?
        .ok_or_else(|| unavailable("Agent control authority unavailable"))?;
    let origin = crate::pcr_private_authority::validate_installed_governance(conn, realm).await?;
    if origin != GenesisGovernance::Agent(agent.clone())
        || authority.service_id != owner.station_id
        || authority.generation != 0
        || agent.station_id != owner.station_id
        || owner == agent
    {
        return Err(unavailable(
            "Agent control origin differs from its controller",
        ));
    }
    let provenance = crate::agent_interaction_current_states::owned_control_archive_provenance(
        conn,
        agent,
        owner,
        arkret_canonical::Timestamp::now(),
    )
    .await?
    .ok_or_else(|| unavailable("Agent control delegation unavailable"))?;
    let provision: arkret_wire::Event =
        serde_json::from_value(provenance["provision"]["event"].clone()).map_err(unavailable)?;
    let commit: arkret_wire::StreamCommit =
        serde_json::from_value(provenance["provision"]["commit"].clone()).map_err(unavailable)?;
    let birth: arkret_wire::Event =
        serde_json::from_value(provenance["bootstrap"]["genesis_event"].clone())
            .map_err(unavailable)?;
    if provision.require_realm_id().map_err(unavailable)? != *owner_pcr
        || birth.require_realm_id().map_err(unavailable)? != *realm
        || commit.governance_generation != 0
    {
        return Err(unavailable(
            "Agent control provenance differs from its original PCRs",
        ));
    }
    Ok(CommittedEventRef {
        event_id: provision.event_id,
        commit_id: commit.commit_id,
        stream_ref: commit.stream_ref,
        stream_position: commit.stream_position,
    })
}

/// The registered current_agent_controller exposure applies to these exact
/// originals, with neither business data nor controller PCR contents included.
pub(super) async fn validate_original(
    conn: &mut AsyncPgConnection,
    owner_pcr: &RealmId,
    provision: &CommittedEventRef,
    original: &CommittedEventFullView,
    owner: &AccountId,
    agent: &AccountId,
    realm: &RealmId,
) -> PersistenceResult<()> {
    let event = &original.event;
    if !matches!(
        event.kind,
        EventKind::RealmCreate
            | EventKind::IdentityResolutionUpdate
            | EventKind::PolicySet
            | EventKind::ActorProfileCreate
            | EventKind::ActorProfileUpdate
            | EventKind::AgentKeyAuthorize
            | EventKind::AgentKeyRevoke
            | EventKind::AgentPause
            | EventKind::AgentResume
            | EventKind::AgentDeactivate
            | EventKind::MlsHistoryRecovery
    ) || event.actor_id.as_account_id() != Some(agent)
        || original.commit.stream_ref
            != (StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || original.commit.governance_generation != 0
        || original.commit.event_ref != event.event_id
    {
        return Err(unavailable(
            "Agent control original is outside its registered exposure",
        ));
    }
    original.validate_shape().map_err(unavailable)?;
    event
        .verify_event_id_matches_content_with_digest_suite(realm.digest_suite_code().digest_suite())
        .map_err(unavailable)?;
    original
        .commit
        .validate_content_address()
        .map_err(unavailable)?;
    // §8.2 permits the controller to read §10 progress, never to sign it.
    if event.kind == EventKind::MlsHistoryRecovery {
        return crate::security_transactions::recovery_checkpoint::verify_agent_archive(
            conn, original, owner, realm,
        )
        .await;
    }
    let expected = if event.kind == EventKind::RealmCreate {
        arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF.to_owned()
    } else {
        realm.event_id().to_string()
    };
    if event.executed_by.as_ref().and_then(ActorId::as_account_id) != Some(owner)
        || event.authorization_ref.as_deref() != Some(expected.as_str())
    {
        return Err(unavailable("Agent control original delegation differs"));
    }
    crate::agent_interaction_current_states::require_owned_controller_source(
        conn,
        event,
        &original.commit,
        owner,
        owner_pcr,
        if event.kind == EventKind::RealmCreate {
            "agent_pcr_genesis"
        } else {
            "agent_pcr_controller"
        },
        Some(provision),
    )
    .await
}
