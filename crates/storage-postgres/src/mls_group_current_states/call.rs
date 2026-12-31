//! A call shares the accepted parent stream but never its chat tree or history.
use arkret_models_collaboration::events_payloads::call::{
    CallLifecycleState, CallParticipant, CallRosterCurrentValue, CallStateCurrentValue,
};
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
use arkret_wire::{ActorId, EndpointId, Event, EventId, StreamCommit, StreamCommitId};
use coland_storage::{
    MlsStateInstallation, PrivatePosition, SelfProducerCommitGuard, VerifiedMlsWelcome,
};
use serde_json::json;

use super::*;

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type=Jsonb)]
    state: serde_json::Value,
    #[diesel(sql_type=Jsonb)]
    roster: serde_json::Value,
    #[diesel(sql_type=Jsonb)]
    create: serde_json::Value,
}
pub(crate) struct Roster {
    creator: ActorId,
    legs: Vec<(CallParticipant, StreamCommit)>,
}
impl Roster {
    pub(crate) fn active_at(&self, actor: &ActorId, position: u64) -> bool {
        self.legs
            .iter()
            .any(|(p, join)| &p.actor_id == actor && join.stream_position <= position)
    }

    pub(crate) fn joined(&self, actor: &ActorId, endpoint: &EndpointId) -> Option<&StreamCommitId> {
        self.legs
            .iter()
            .find(|(p, _)| &p.actor_id == actor && &p.endpoint == endpoint)
            .map(|(_, c)| &c.commit_id)
    }
}

fn stale() -> PersistenceError {
    failed_precondition("current call leg, scope or key access changed")
}

pub(crate) async fn roster(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
) -> PersistenceResult<Option<Roster>> {
    let ScopeRef::Call {
        parent_scope,
        call_id,
    } = scope
    else {
        return Ok(None);
    };
    let stream = arkret_wire::StreamRef::from_scope(parent_scope, None)
        .map_err(PersistenceError::wire_validation)?;
    let row=sql_query("SELECT s.value AS state,r.value AS roster,e.envelope AS create
        FROM call_state_current_states s
        JOIN call_component_current_states r ON r.source_stream_ref=s.source_stream_ref AND r.call_id=s.call_id AND r.selector->>'kind'='call_roster'
        JOIN stream_commits c ON c.stream_ref=s.source_stream_ref AND c.commit_json->>'event_id'=s.create_event_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.kind='ak.call.create' AND e.state='committed'
        WHERE s.source_stream_ref=$1 AND s.call_id=$2")
        .bind::<Jsonb,_>(json!(stream)).bind::<Text,_>(call_id.as_str()).get_result::<Row>(conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    let state: CallStateCurrentValue =
        serde_json::from_value(row.state).map_err(PersistenceError::database)?;
    let create: Event = serde_json::from_value(row.create).map_err(PersistenceError::database)?;
    if !matches!(
        state.to,
        CallLifecycleState::Ringing | CallLifecycleState::Connecting | CallLifecycleState::Active
    ) || &create.scope_ref != parent_scope.as_ref()
        || &arkret_wire::CallId::from_event_id(&create.event_id) != call_id
    {
        return Ok(None);
    }
    let roster: CallRosterCurrentValue =
        serde_json::from_value(row.roster).map_err(PersistenceError::database)?;
    let legs = roster
        .active_participants()
        .map_err(PersistenceError::database)?;
    if legs.iter().any(|(_, commit)| commit.stream_ref != stream) {
        return Err(stale());
    }
    Ok(Some(Roster {
        creator: create.actor_id,
        legs,
    }))
}

pub(super) async fn realm(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let (actor, endpoint, authorization) = match tx.producer_signer_fact.as_ref() {
        Some(Fact::AccountDevice(f)) => (
            f.actor.clone(),
            EndpointId::Device {
                device_id: f.device_id.clone(),
            },
            f.key.authorization_ref.event_id.clone(),
        ),
        Some(Fact::AgentRuntime(f)) => (
            f.actor_id.clone(),
            EndpointId::AgentRuntime {
                verification_method: f.verification_method.clone(),
            },
            f.authorization_event_ref.clone(),
        ),
        Some(Fact::RealmDevice(f)) => (
            f.actor_id.clone(),
            EndpointId::Device {
                device_id: f.device_id.clone(),
            },
            f.authorization_event_id.clone(),
        ),
        None if tx.event.kind == EventKind::MlsCommit => {
            let group = locked_group(conn, &scope_key(&tx.event.scope_ref)?)
                .await?
                .ok_or_else(stale)?;
            let producer = crate::content_endpoint_bindings::current_producer_in_connection(
                conn,
                tx,
                &group.value,
            )
            .await?;
            (
                producer.actor_id,
                producer.endpoint,
                producer.authorization_event_ref,
            )
        }
        _ => return Err(stale()),
    };
    if actor != tx.event.actor_id {
        return Err(stale());
    }
    let installation = tx.mls_state.as_ref().ok_or_else(stale)?;
    install(
        conn,
        &tx.event,
        &tx.commit,
        installation,
        &tx.welcomes,
        tx.recipient_queue_capacity,
        endpoint,
        authorization,
    )
    .await
}

pub(crate) async fn private(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &PrivatePosition,
    sidecar: &arkret_models_collaboration::sidecar::Sidecar,
) -> PersistenceResult<()> {
    let (endpoint, authorization) = match (&position.fact, &position.guard) {
        (Some(f), _) if event.actor_id.as_account_id() == Some(&sidecar.controller_account_id) => (
            EndpointId::Device {
                device_id: f.device_id.clone(),
            },
            f.key.authorization_ref.event_id.clone(),
        ),
        (
            None,
            SelfProducerCommitGuard::Agent {
                verification_method,
                authorization_ref,
                ..
            },
        ) => (
            EndpointId::AgentRuntime {
                verification_method: verification_method.clone(),
            },
            authorization_ref.event_id.clone(),
        ),
        _ => return Err(stale()),
    };
    let installation = position.mls_state.as_ref().ok_or_else(stale)?;
    install(
        conn,
        event,
        &position.commit,
        installation,
        &position.welcomes,
        position.recipient_queue_capacity,
        endpoint,
        authorization,
    )
    .await
}

pub(crate) async fn leg_current(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    actor: &ActorId,
    endpoint: &EndpointId,
    authorization: &EventId,
) -> PersistenceResult<bool> {
    let ScopeRef::Call { parent_scope, .. } = scope else {
        return Ok(false);
    };
    let is_sidecar = crate::sidecar_authority_cut::private_id(conn, parent_scope.as_ref()).await?;
    match (parent_scope.as_ref(), is_sidecar.as_ref()) {
        (ScopeRef::Realm { .. }, Some(sidecar_id)) => {
            let Some(account) = actor.as_account_id() else {
                return Ok(false);
            };
            let realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            if !crate::sidecar_mls_readiness::endpoint_current_in_connection(
                conn,
                account,
                endpoint,
                authorization,
            )
            .await?
                || crate::sidecar_authority_cut::caller_floor_in_connection(
                    conn, &realm, sidecar_id, actor,
                )
                .await?
                .is_none()
            {
                return Ok(false);
            }
            crate::project_head::require_current(conn, &realm, &account.station_id).await?;
            let key = scope_key(parent_scope)?;
            Ok(sql_query("SELECT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings b
                JOIN mls_group_current_states g ON g.scope_key=b.scope_key AND b.current_event_ref=g.value->>'current_mls_commit_event_id'
                WHERE b.scope_key=$1 AND b.actor_id=$2 AND b.binding->'endpoint'=$3 AND b.binding->>'authorization_event_id'=$4
                AND g.value->>'current_key_access_revision'=g.value->>'covered_key_access_revision') AS present")
                .bind::<Text,_>(key).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(endpoint)).bind::<Text,_>(authorization.as_str())
                .get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present)
        }
        (ScopeRef::Realm { realm_id }, None) => {
            let cut =
                crate::realm_authorization_cut::RealmAuthorizationCut::read(conn, realm_id, actor)
                    .await?;
            if !cut.actor_is_joined() || cut.require_open_business_mutation().is_err() {
                return Ok(false);
            }
            if cut.is_direct_conversation() {
                return Ok(actor.as_account_id().is_some());
            }
            let target = arkret_wire::WireResourceSelector::realm(realm_id.clone());
            Ok(cut.permits_unreserved_current_actions(
                &[
                    arkret_wire::CapabilityActionId::CALL_JOIN,
                    arkret_wire::CapabilityActionId::CALL_SIGNAL_SEND,
                ],
                &target,
                arkret_canonical::Timestamp::now(),
            ))
        }
        _ => Ok(false),
    }
}

pub(crate) async fn call_removal_leaf_indices(
    conn: &mut AsyncPgConnection,
    key: &str,
    roster: &Roster,
    scope: &ScopeRef,
    current: &MlsGroupValue,
    public_state: &[u8],
) -> PersistenceResult<Vec<u32>> {
    #[derive(QueryableByName)]
    struct Binding {
        #[diesel(sql_type = BigInt)]
        leaf_index: i64,
        #[diesel(sql_type = Jsonb)]
        binding: serde_json::Value,
        #[diesel(sql_type = diesel::sql_types::Bool)]
        revoked: bool,
    }
    let rows = sql_query(
        "SELECT b.leaf_index::bigint AS leaf_index, b.binding, EXISTS (
            SELECT 1 FROM call_mls_leg_revocations r WHERE r.scope_key=b.scope_key
            AND r.actor_id=b.actor_id AND r.origin_event_ref=b.origin_event_ref
         ) AS revoked FROM mls_endpoint_current_bindings b
         WHERE b.scope_key=$1 AND b.current_event_ref=$2 ORDER BY b.leaf_index",
    )
    .bind::<Text, _>(key)
    .bind::<Text, _>(current.current_mls_commit_event_ref.as_str())
    .load::<Binding>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let gid = scope.canonical_mls_group_id().map_err(binding_mismatch)?;
    let tracker =
        arkret_mls::MlsPublicGroupTracker::restore(public_state, gid.as_str(), current.epoch)
            .map_err(binding_mismatch)?;
    let mut leaves = tracker.leaves().map_err(binding_mismatch)?;
    leaves.sort_by_key(|leaf| leaf.leaf_index);
    if leaves.len() != rows.len() {
        return Err(stale());
    }
    let mut required = Vec::new();
    for (row, leaf) in rows.into_iter().zip(leaves) {
        let binding: arkret_models_crypto::ContentEndpoint =
            serde_json::from_value(row.binding).map_err(|_| stale())?;
        if row.leaf_index != i64::from(leaf.leaf_index)
            || binding.actor_id != leaf.actor_id
            || binding.signature_key_base64url != leaf.signature_key.as_str()
        {
            return Err(stale());
        }
        if row.revoked
            || roster
                .joined(&binding.actor_id, &binding.endpoint)
                .is_none()
            || !leg_current(
                conn,
                scope,
                &binding.actor_id,
                &binding.endpoint,
                &binding.authorization_event_ref,
            )
            .await?
        {
            required.push(leaf.leaf_index);
        }
    }
    required.sort_unstable();
    required.dedup();
    Ok(required)
}

// A pending exclusion is evaluated against the winning *base* tree. Checking
// only the surviving roster cannot detect an extra removal of a retained leg.
async fn require_call_repair(
    conn: &mut AsyncPgConnection,
    key: &str,
    roster: &Roster,
    event: &Event,
    current: &MlsGroupValue,
    public_state: &[u8],
    installation: &MlsStateInstallation,
) -> PersistenceResult<()> {
    let required =
        call_removal_leaf_indices(conn, key, roster, &event.scope_ref, current, public_state)
            .await?;
    let gid = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(binding_mismatch)?;
    let mut tracker =
        arkret_mls::MlsPublicGroupTracker::restore(public_state, gid.as_str(), current.epoch)
            .map_err(binding_mismatch)?;
    let payload = event.as_mls_commit().map_err(binding_mismatch)?;
    let bytes =
        arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(binding_mismatch)?;
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        pure_removals: Some(mut removed),
        sender_leaf: Some(sender),
        ..
    } = tracker
        .process_public_handshake(&bytes)
        .map_err(binding_mismatch)?
    else {
        return Err(stale());
    };
    removed.sort_unstable();
    if required.is_empty()
        || removed != required
        || sender.actor_id != event.actor_id
        || required.contains(&sender.leaf_index)
        || tracker.leaves().map_err(binding_mismatch)?
            != arkret_mls::MlsPublicGroupTracker::restore(
                &installation.public_state,
                gid.as_str(),
                installation.epoch,
            )
            .and_then(|tree| tree.leaves())
            .map_err(binding_mismatch)?
    {
        return Err(stale());
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "The call roster and commit inputs must be installed together."
)]
async fn install(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    installation: &MlsStateInstallation,
    welcomes: &[VerifiedMlsWelcome],
    capacity: usize,
    endpoint: EndpointId,
    authorization: EventId,
) -> PersistenceResult<()> {
    let scope = &event.scope_ref;
    let roster = roster(conn, scope).await?.ok_or_else(stale)?;
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event
            .stream_ref()
            .map_err(PersistenceError::wire_validation)?
            != commit.stream_ref
        || installation.recovery_source.is_some()
        || installation.effective_scope != *scope
        || !installation.member_principals.contains(&event.actor_id)
        || roster.joined(&event.actor_id, &endpoint).is_none()
        || !leg_current(conn, scope, &event.actor_id, &endpoint, &authorization).await?
    {
        return Err(stale());
    }
    let key = scope_key(scope)?;
    let current = locked_group(conn, &key).await?;
    super::capacity::reserve(event, installation, current.as_ref(), 0)?;
    let next = match event.kind {
        EventKind::MlsGenesis => {
            let payload = event.as_mls_genesis().map_err(binding_mismatch)?;
            let binding = &payload.governance_binding;
            if current.is_some()
                || installation.base.is_some()
                || installation.epoch != 0
                || binding.next_epoch() != 0
                || binding.key_access_revision() != 0
                || binding.effective_scope() != scope
                || !welcomes.is_empty()
                || roster.creator != event.actor_id
                || roster.legs.len() != 1
                || roster.joined(&event.actor_id, &endpoint) != commit.previous_commit_ref.as_ref()
                || installation.member_principals.len() != 1
                || payload.creator_leaf_authority.endpoint != endpoint
                || payload.creator_leaf_authority.authorization_event_ref != authorization
            {
                return Err(stale());
            }
            MlsGroupValue {
                effective_scope: scope.clone(),
                genesis_event_ref: event.event_id.clone(),
                cipher_suite: payload.cipher_suite,
                current_mls_commit_event_ref: event.event_id.clone(),
                epoch: 0,
                current_key_access_revision: 0,
                covered_key_access_revision: 0,
                public_tree_ref: payload.ratchet_tree_ref,
            }
        }
        EventKind::MlsCommit => {
            let locked = current.ok_or_else(stale)?;
            let current = locked.value;
            let payload = event.as_mls_commit().map_err(binding_mismatch)?;
            let base = installation.base.as_ref().ok_or_else(stale)?;
            let rev = current.current_key_access_revision;
            if current.effective_scope != *scope
                || payload.recovery_binding().is_some()
                || base.current_mls_commit_event_ref != current.current_mls_commit_event_ref
                || base.epoch != current.epoch
                || payload.base_group_state_ref() != &current.current_mls_commit_event_ref
                || payload.base_epoch() != current.epoch
                || payload.next_epoch() != installation.epoch
                || payload.governance_binding().effective_scope() != scope
                || payload.governance_binding().key_access_revision() != rev
                || payload.covered_key_access_revision() != rev
            {
                return Err(stale());
            }
            if current.covered_key_access_revision != rev {
                if !welcomes.is_empty() {
                    return Err(stale());
                }
                require_call_repair(
                    conn,
                    &key,
                    &roster,
                    event,
                    &current,
                    &locked.public_state,
                    installation,
                )
                .await?;
            }
            let known=sql_query("SELECT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND actor_id=$2
                 AND current_event_ref=$3 AND binding->'endpoint'=$4 AND binding->>'authorization_event_id'=$5) AS present")
                .bind::<Text,_>(&key).bind::<Jsonb,_>(json!(event.actor_id)).bind::<Text,_>(current.current_mls_commit_event_ref.as_str())
                .bind::<Jsonb,_>(json!(endpoint)).bind::<Text,_>(authorization.as_str()).get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
            if !known {
                return Err(stale());
            }
            freeze_consumed_proposals(conn, event, commit, installation, &key).await?;
            freeze_add_claims(conn, event, commit, welcomes, installation, &key).await?;
            MlsGroupValue {
                current_mls_commit_event_ref: event.event_id.clone(),
                epoch: installation.epoch,
                covered_key_access_revision: rev,
                public_tree_ref: payload.ratchet_tree_ref().clone(),
                ..current
            }
        }
        _ => return Err(stale()),
    };
    write_group(conn, &key, &next, &installation.public_state, commit).await?;
    store_public_blobs(conn, event, &installation.public_blobs, commit).await?;
    crate::content_endpoint_bindings::install_verified(conn, event, installation, welcomes).await?;
    let retained=sql_query("SELECT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings b JOIN call_mls_leg_revocations r
        ON r.scope_key=b.scope_key AND r.actor_id=b.actor_id AND r.origin_event_ref=b.origin_event_ref WHERE b.scope_key=$1) AS present")
        .bind::<Text,_>(&key).get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
    if retained {
        return Err(stale());
    }
    let bindings=sql_query("SELECT binding AS payload FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND current_event_ref=$2")
        .bind::<Text,_>(&key).bind::<Text,_>(event.event_id.as_str()).load::<crate::query_rows::JsonPayloadRow>(conn).await.map_err(PersistenceError::database)?;
    let mut served = std::collections::BTreeSet::new();
    for row in bindings {
        let leaf: arkret_models_crypto::ContentEndpoint =
            serde_json::from_value(row.payload).map_err(|_| stale())?;
        if roster.joined(&leaf.actor_id, &leaf.endpoint).is_none()
            || !served.insert(leaf.actor_id.clone())
            || !leg_current(
                conn,
                scope,
                &leaf.actor_id,
                &leaf.endpoint,
                &leaf.authorization_event_ref,
            )
            .await?
        {
            return Err(stale());
        }
    }
    if served != installation.member_principals {
        return Err(stale());
    }
    let mut deadlines = Vec::new();
    for w in welcomes {
        let proof = &w.claim_source.as_ref().ok_or_else(stale)?.claim_attestation;
        let delivery = &w.delivery;
        if proof.target_membership_commit_id.is_none()
            || proof.target_membership_commit_id.as_ref()
                != roster.joined(&proof.actor_id, &proof.endpoint)
            || proof.intended_scope != *scope
            || proof.requester_actor_id != event.actor_id
            || proof.endpoint != delivery.recipient_endpoint
            || proof.actor_id != delivery.recipient_actor_id
            || proof.claim_id != delivery.keypackage_claim_ref
            || delivery.effective_scope != *scope
            || delivery.commit_event_ref != event.event_id
            || !served.contains(&proof.actor_id)
        {
            return Err(stale());
        }
        deadlines.push(proof.expires_at);
        if let Some(claim) = &w.claim {
            require_native_welcome_target(conn, w).await?;
            deadlines.push(require_live_claim(conn, claim, None, false).await?);
            let pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1 AND state='committed'")
                .bind::<Binary, _>(event.event_id.token_bytes().to_vec())
                .get_result::<EventPkRow>(conn)
                .await
                .map_err(PersistenceError::database)?
                .pk;
            crate::devices::enqueue_mls_welcome_in_connection(
                conn,
                delivery,
                pk,
                commit.committed_at,
                Some(capacity),
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
            bind_claim_welcome_in_connection(conn, claim, delivery).await?;
            crate::realm_fanout::freeze_welcomes_in_connection(conn, event, commit, &[delivery])
                .await
                .map_err(crate::PgTransactionError::into_persistence)?;
        } else if crate::sidecar_authority_cut::private_id(conn, scope)
            .await?
            .is_some()
        {
            return Err(stale());
        }
    }
    require_live_claim_deadlines(conn, &deadlines).await
}

/// Serialize the loss of an admitted leg with its roster or moderation winner.
/// A later join never makes an existing leaf valid again.
pub(crate) async fn axis_changed(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    payload: &arkret_models_collaboration::events_payloads::call::CallStatePayload,
    kind: &str,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::events_payloads::call::{
        CallModerationDelta, CallRosterDelta,
    };
    let (actor, endpoint) = match (
        kind,
        payload.roster_delta.as_ref(),
        payload.moderation_delta.as_ref(),
    ) {
        (
            "call_roster",
            Some(CallRosterDelta::Leave {
                actor_id, endpoint, ..
            }),
            _,
        ) => (actor_id, Some(endpoint)),
        ("call_moderation", _, Some(CallModerationDelta::RemoveParticipant { removal })) => {
            (&removal.actor_id, removal.endpoint.as_ref())
        }
        _ => return Ok(()),
    };
    let scope = ScopeRef::call(event.scope_ref.clone(), payload.call_id.clone())
        .map_err(PersistenceError::wire_validation)?;
    let key = scope_key(&scope)?;
    let Some(group) = locked_group(conn, &key).await? else {
        return Ok(());
    };
    let count = sql_query(
        "INSERT INTO call_mls_leg_revocations(scope_key,actor_id,origin_event_ref,withdrawn_by)
         SELECT scope_key,actor_id,origin_event_ref,$4 FROM mls_endpoint_current_bindings
         WHERE scope_key=$1 AND actor_id=$2 AND ($3 IS NULL OR binding->'endpoint'=$3)
         ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(&key)
    .bind::<Jsonb, _>(json!(actor))
    .bind::<Nullable<Jsonb>, _>(endpoint.map(|e| json!(e)))
    .bind::<Text, _>(commit.commit_id.as_str())
    .execute(conn)
    .await
    .map_err(PersistenceError::database)?;
    if count != 0 {
        let mut value = group.value;
        value.current_key_access_revision = value
            .current_key_access_revision
            .checked_add(1)
            .ok_or_else(stale)?;
        write_group(conn, &key, &value, &group.public_state, commit).await?;
    }
    Ok(())
}
