//! The member Station side of a held Realm replica stream
//! (`federation.md` §4.1.1): bootstrap anchoring and gap filling.
//!
//! A hosted member's own join opens the held stream pending anchor. This
//! Station then asks the governing Station for
//! `ak.peer.realm_join.read.bootstrap.v1` with that join's Commit, verifies
//! the authority bundle, the snapshot signature and generation, that the
//! snapshot's Realm stream floor is the join position and that its head is
//! not below it -- the prefix evidence -- and installs the snapshot's typed
//! current anchored at its head. It then pulls every Commit after its held
//! head through `ak.peer.committed_event.read.scan.v1` up to the advertised
//! head: a full row is stored exactly like a replica, a withheld row as a
//! continuity-only chain node. The same scan fills the gap in front of any
//! replica the sender delivered before its predecessors, so the sender's
//! retry of that replica is stored. Nothing here admits, re-signs or fans
//! out; a failed attempt leaves the stream as it was for the next one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use arkret_models_kernel::governance::realm_join_bootstrap::RealmJoinBootstrapAssembly;
use arkret_models_kernel::governance::realm_join_intake::{
    PeerRealmJoinBootstrapRequestBody, PeerRealmJoinBootstrapResponseBody,
};
use arkret_wire::{
    CommitStreamHead, CommittedEventView, DidCoreId, RealmId, RequestId, StreamCommit, StreamRef,
    StreamScanDirection, StreamScanRequestBody,
};
use coland_services::committed_receipt::{
    CommitContinuity, ReceivedProducer, verify_committed_event_receipt_with_source,
};
use coland_storage::{
    CommittedChainNode, CommittedReplica, CommittedReplicaRole, ReplicaAnchorInstall,
    ReplicaStreamAnchor, ScannedReplica,
};

use super::AppState;
use crate::routing::realm_join::LocatedRealmAuthority;

async fn verify_native_genesis_producer(
    state: &AppState,
    original: &arkret_wire::CommittedEventFullView,
) -> Result<(), String> {
    use arkret_models_identity::{
        HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
    };
    let event = &original.event;
    let unavailable = "bootstrap native Genesis producer authorization is unavailable";
    if event.actual_signer().as_account_id().is_none() {
        return Err(unavailable.to_owned());
    }
    let proof = event.producer_proof.as_ref().ok_or(unavailable)?;
    let selector = SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::Agent {
            actor: event.actual_signer().clone(),
            verification_method: proof.verification_method.clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                event_id: event.event_id.clone(),
                commit_id: original.commit.commit_id.clone(),
                stream_position: original.commit.stream_position,
            },
        },
    };
    // Only an immutable native source retained at this exact accepted target
    // may supply authorization. Current keys and projections are not sources.
    let resolution = state
        .authority_commits()
        .historical_producer_signer_key(
            &event.require_realm_id().map_err(|e| e.to_string())?,
            &selector,
        )
        .await
        .map_err(temporary)?
        .ok_or(unavailable)?;
    if resolution.selector() != &selector {
        return Err(unavailable.to_owned());
    }
    resolution
        .validate(&event.require_realm_id().map_err(|e| e.to_string())?)
        .map_err(temporary)?;
    let SignerKeyResolution::HistoricalResolved { key, .. } = resolution else {
        return Err(unavailable.to_owned());
    };
    let material = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(key.public_key_base64url.as_str())
            .map_err(temporary)?,
    };
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new()
            .envelope_bytes(event)
            .map_err(temporary)?,
        &event.actor_id,
        &material,
        event
            .require_realm_id()
            .map_err(|e| e.to_string())?
            .digest_suite_code()
            .digest_suite(),
    )
    .map_err(temporary)
}

const BOOTSTRAP_PATH: &str = "/_arkret/peer/realm-joins/bootstrap";
const SCAN_PATH: &str = "/_arkret/peer/streams/scan";
/// Every response, including the evidence-bearing manifest, is bounded.
const BOOTSTRAP_MAX_BYTES: usize = 8 * 1024 * 1024;
const SCAN_MAX_BYTES: usize = 16 * 1024 * 1024;
const SCAN_PAGE_LIMIT: u16 = 128;
/// How often the pending anchors a restart or an unreachable governing
/// Station left behind are retried.
const PENDING_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);

static IN_FLIGHT: LazyLock<Mutex<BTreeSet<(String, String)>>> =
    LazyLock::new(|| Mutex::new(BTreeSet::new()));
type ConvergenceGate = tokio::sync::Mutex<()>;
static REALM_CONVERGENCE: LazyLock<Mutex<BTreeMap<(String, String), Weak<ConvergenceGate>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

fn realm_convergence_gate(state: &AppState, stream: &StreamRef) -> Option<Arc<ConvergenceGate>> {
    let mut gates = REALM_CONVERGENCE.lock().ok()?;
    gates.retain(|_, gate| gate.strong_count() > 0);
    let key = (
        state.service_id().to_owned(),
        stream.require_realm_id().ok()?.to_string(),
    );
    if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
        return Some(gate);
    }
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    gates.insert(key, Arc::downgrade(&gate));
    Some(gate)
}

struct ConvergenceInFlight((String, String));

impl Drop for ConvergenceInFlight {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = IN_FLIGHT.lock() {
            in_flight.remove(&self.0);
        }
    }
}

pub(crate) fn spawn_converge_stream(state: &AppState, stream: StreamRef) {
    spawn_stream_convergence(state, stream, false);
}

fn try_acquire_stream_convergence(
    state: &AppState,
    stream: &StreamRef,
) -> Option<ConvergenceInFlight> {
    let key = (
        state.service_id().to_owned(),
        arkret_canonical::canonical_json_string(&stream).unwrap_or_default(),
    );
    let mut in_flight = IN_FLIGHT.lock().ok()?;
    if !in_flight.insert(key.clone()) {
        return None;
    }
    Some(ConvergenceInFlight(key))
}

fn spawn_stream_convergence(state: &AppState, stream: StreamRef, refresh_pending: bool) {
    let Some(in_flight) = try_acquire_stream_convergence(state, &stream) else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        let _in_flight = in_flight;
        if let Err(reason) = converge(&state, &stream, refresh_pending).await {
            tracing::warn!(?stream, %reason, "held replica did not converge");
        }
    });
}

/// Let live tests settle replication before measuring another delivery rail.
#[cfg(test)]
pub(super) async fn wait_for_converge_stream(state: &AppState, stream: &StreamRef) {
    let key = (
        state.service_id().to_owned(),
        arkret_canonical::canonical_json_string(stream).unwrap(),
    );
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if !IN_FLIGHT.lock().unwrap().contains(&key) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replica convergence must settle before the receipt-only snapshot");
}

// Only explicit project views register here. A private stream never changes
// the station pair's timer, selection, retry or convergence schedule.
type ViewKey = (DidCoreId, RealmId, arkret_wire::ActorId);
static PROJECT_VIEWS: LazyLock<Mutex<BTreeMap<ViewKey, usize>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub(crate) struct ProjectViews(Vec<ViewKey>);
impl Drop for ProjectViews {
    fn drop(&mut self) {
        let mut views = PROJECT_VIEWS.lock().unwrap_or_else(|e| e.into_inner());
        for key in self.0.drain(..) {
            if let Some(count) = views.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    views.remove(&key);
                }
            }
        }
    }
}

pub(crate) fn activate_project_views(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    projects: impl IntoIterator<Item = RealmId>,
) -> ProjectViews {
    let mut guard = ProjectViews(Vec::new());
    if !state.config().federation_outbound_enabled {
        return guard;
    }
    let Ok(actor) =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)
    else {
        return guard;
    };
    let mut views = PROJECT_VIEWS.lock().unwrap_or_else(|e| e.into_inner());
    for realm in projects.into_iter().collect::<BTreeSet<_>>() {
        let key = (state.service_core_id(), realm, actor.clone());
        *views.entry(key.clone()).or_default() += 1;
        guard.0.push(key);
    }
    guard
}

async fn refresh_project_views(state: &AppState) {
    let local = state.service_core_id();
    let active = PROJECT_VIEWS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .filter(|(station, ..)| station == &local)
        .cloned()
        .collect::<Vec<_>>();
    let mut batches = BTreeMap::<DidCoreId, BTreeSet<RealmId>>::new();
    for (_, realm, actor) in active {
        if let Ok(Some(governor)) = state
            .authority_commits()
            .project_head_destination(&realm, &actor)
            .await
            && governor != local
        {
            batches.entry(governor).or_default().insert(realm);
        }
    }
    // Bound concurrent destinations without letting one offline governor
    // exhaust the entire refresh budget of other active station pairs.
    use futures_util::StreamExt;
    futures_util::stream::iter(batches)
        .for_each_concurrent(8, |(governor, realms)| async move {
            // 128 leaves room for the maximum supported ID spelling in both
            // the 16 KiB request and the 64 KiB signed response.
            for ids in realms.into_iter().collect::<Vec<_>>().chunks(128) {
                if state.is_draining() {
                    return;
                }
                if let Err(error) = refresh_project_batch(state, &governor, ids).await {
                    tracing::debug!(%error,"project head batch did not advance");
                }
            }
        })
        .await;
}

async fn refresh_project_batch(
    state: &AppState,
    governor: &DidCoreId,
    ids: &[RealmId],
) -> Result<(), String> {
    use arkret_models_kernel::authority_commit::{
        ProjectHead, ProjectHeadBranch, ProjectHeadFreshness, ProjectHeadQuery,
    };
    let query = ProjectHeadQuery {
        branch: ProjectHeadBranch::HeadFreshness,
        request_nonce: arkret_canonical::base64url_encode(rand::random::<[u8; 16]>()),
        realm_ids: ids.to_vec(),
    };
    query.validate().map_err(temporary)?;
    let start = std::time::Instant::now();
    let body = post_peer(state, governor, SCAN_PATH, &query, 64 * 1024).await?;
    let response: ProjectHeadFreshness = serde_json::from_slice(&body).map_err(temporary)?;
    let local = state.service_core_id();
    let now = crate::wire::now();
    response
        .validate_for_request(&query, governor, &local, now)
        .map_err(temporary)?;
    let method = &response.signature.verification_method;
    let did = arkret_identity::verification_method_did(method.as_str()).map_err(temporary)?;
    let doc = state.dids().resolve_did(&did).await.map_err(temporary)?;
    arkret_identity::validate_verification_method_relationship(
        &doc,
        method,
        &did,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(temporary)?;
    let value = doc
        .verification_methods
        .get(method.as_str())
        .ok_or("missing current project signer")?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: value.clone(),
    };
    arkret_signatures::detached_object::verify_detached_object_signature(
        &response.signature,
        &response.unsigned_body(),
        arkret_wire::DetachedSignatureContext::ProjectHeadFreshness,
        &key,
    )
    .map_err(temporary)?;
    let received = std::time::Instant::now();
    let deadline = received
        + response
            .remaining_at(crate::wire::now(), received.duration_since(start))
            .ok_or("project head lease expired in flight")?;
    state
        .authority_commits()
        .observe_project_heads(governor, &response, deadline)
        .await
        .map_err(temporary)?;
    for head in response.heads {
        if let ProjectHead::Visible {
            realm_id,
            stream_position,
            governance_generation,
            ..
        } = head
        {
            let stream = StreamRef::Realm {
                realm_id: realm_id.clone(),
            };
            if let Ok(Some(authority)) =
                state.authority_commits().current_authority(&realm_id).await
                && &authority.service_id == governor
                && authority.generation == governance_generation
                && let Ok(Some(held)) = state
                    .authority_commits()
                    .held_stream_head_commit(&stream)
                    .await
                && held.stream_position < stream_position
            {
                spawn_stream_convergence(state, stream, false);
            }
        }
    }
    Ok(())
}

/// Retry every pending anchor periodically. Needs outbound federation.
pub fn spawn_pending_anchor_sweeper(state: AppState) -> Option<tokio::task::JoinHandle<()>> {
    if !state.config().federation_outbound_enabled {
        return None;
    }
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(PENDING_SWEEP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut drain = state.subscribe_connection_drain();
        let mut tasks = tokio::task::JoinSet::new();
        let budget = arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness
            .rule()
            .max_elapsed_ms
            .expect("project request budget");
        let mut refresh =
            tokio::time::interval(std::time::Duration::from_millis(budget as u64 / 2));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        loop {
            if state.is_draining() {
                break;
            }
            tokio::select! {
                _ = refresh.tick() => {
                    if let Ok(permit)=budget.clone().try_acquire_owned(){
                        let state=state.clone();
                        tasks.spawn(async move{
                            let _permit=permit;
                            let _=tokio::time::timeout(std::time::Duration::from_secs(25),refresh_project_views(&state)).await;
                        });
                    }
                }
                _ = interval.tick() => {
                    if state.is_draining() {
                        break;
                    }
                    match state.authority_commits().pending_replica_streams().await {
                        Ok(pending) => {
                            for stream in pending {
                                if state.is_draining() {
                                    break;
                                }
                                let Some(in_flight) = try_acquire_stream_convergence(&state, &stream) else {
                                    continue;
                                };
                                let state = state.clone();
                                tasks.spawn(async move {
                                    let _in_flight = in_flight;
                                    if let Err(reason) = converge(&state, &stream, true).await {
                                        tracing::warn!(?stream, %reason, "held replica did not converge");
                                    }
                                });
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "pending replica anchors are unreadable");
                        }
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                changed = drain.changed() => {
                    if changed.is_err() || drain.borrow().is_some() {
                        break;
                    }
                }
            }
        }
        while tasks.join_next().await.is_some() {}
    }))
}

async fn converge(
    state: &AppState,
    stream: &StreamRef,
    refresh_pending: bool,
) -> Result<(), String> {
    let realm_id = stream.require_realm_id().map_err(|e| e.to_string())?;
    let commits = state.authority_commits();
    let Some(anchor) = commits
        .replica_anchor_for_stream(stream)
        .await
        .map_err(|error| error.to_string())?
    else {
        return Ok(());
    };
    // A former governor can relay a nonce-bound successor bundle. Never use
    // the route from the cache as authority for the next scan.
    let mut located = super::authority_locator::scan_authority(state, realm_id)
        .await
        .map_err(temporary)?;
    let mut relocated = false;
    let (governance, floor_passed) = loop {
        let authority = located.current_authority();
        let governance = authority.service_id.clone();
        if governance == state.service_core_id() {
            return Err("revision_unavailable".into());
        }
        commits
            .record_remote_authority(&authority, &state.service_core_id())
            .await
            .map_err(temporary)?;
        // An installed anchor remains durable prefix evidence after membership ends.
        let anchored = match &anchor.anchored_head {
            Some(head) => head.clone(),
            None => anchor_stream(state, &anchor, &governance, &mut located).await?,
        };
        match fill_to_head(state, realm_id, &governance, &anchored, &mut located, None).await {
            Ok(()) => break (governance, false),
            Err(reason) if reason == "scan_floor_passed" => break (governance, true),
            Err(reason) if !relocated && reason == "revision_unavailable" => {
                let next = super::authority_locator::scan_authority(state, realm_id)
                    .await
                    .map_err(|_| reason.clone())?;
                if next.authority.current_generation() <= authority.generation {
                    return Err(reason);
                }
                // Re-read the durable cursor in fill_to_head. Never reuse the
                // previous page or its already fetched exact responses.
                located = next;
                relocated = true;
            }
            Err(reason) => return Err(reason),
        }
    };
    // Grant and policy replicas invalidate the previous authorization cut.
    // Holding their Commit chain cannot reconstruct the governing inputs
    // deliberately omitted from a member bootstrap. Refresh the signed cut
    // through the same nonce-bound, exact-opening-join bootstrap verifier.
    // Fill first so a terminal membership Commit is still held even when a
    // fresh bootstrap correctly refuses the no-longer-current opening join.
    if floor_passed
        || (refresh_pending && anchor.anchored_head.is_some())
        || commits
            .replica_authorization_head(stream)
            .await
            .map_err(temporary)?
            .is_none()
    {
        let readers = commits
            .replica_bootstrap_readers(stream, &state.service_core_id())
            .await
            .map_err(temporary)?;
        // The original anchor is durable prefix evidence, not a permanent
        // reader lease. Another hosted current join can authorize refresh.
        let mut failure = None;
        for (member_account_id, join_commit) in readers {
            let reader = ReplicaStreamAnchor {
                realm_id: realm_id.clone(),
                member_account_id,
                join_commit,
                anchored_head: anchor.anchored_head.clone(),
            };
            match anchor_stream(state, &reader, &governance, &mut located).await {
                Ok(refreshed) => {
                    return fill_to_head(
                        state,
                        realm_id,
                        &governance,
                        &refreshed,
                        &mut located,
                        None,
                    )
                    .await;
                }
                Err(error) => failure = Some(error),
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if floor_passed {
            return Err("revision_unavailable".into());
        }
    }
    Ok(())
}

fn temporary(detail: impl std::fmt::Display) -> String {
    detail.to_string()
}

/// Refresh a hosted Account's exact original governing Snapshot. Native
/// replica folding remains the only source of local current state. The read
/// binds its known heads before the network round trip, then rechecks the
/// original disclosure against the current durable replica cut.
pub(crate) async fn refresh_account_snapshot(
    state: &AppState,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
) -> Result<arkret_wire::RealmStateSnapshot, String> {
    let (snapshot, mut located, material, genesis_original) =
        verified_account_snapshot(state, realm_id, account).await?;
    let refresh = async {
        complete_snapshot_tails(state, &snapshot, &material, &mut located).await?;
        state
            .authority_commits()
            .install_verified_account_bootstrap_snapshot(
                account,
                &state.service_core_id(),
                &snapshot,
                &material,
                &genesis_original,
            )
            .await
            .map_err(temporary)
    }
    .await;
    let issued = match refresh {
        Ok(issued) => issued,
        Err(error) => {
            for head in &snapshot.visible_stream_heads {
                if matches!(head.stream_ref, StreamRef::Realm { .. })
                    || !material.visible_stream_heads.contains(head)
                {
                    spawn_converge_stream(state, head.stream_ref.clone());
                }
            }
            return Err(temporary(error));
        }
    };
    // Same-cut issuance may retain an earlier signed original. Verify that
    // actual object under this read's fresh authority before emitting its ID.
    verify_snapshot(state, &mut located, &issued).await?;
    Ok(issued)
}

/// A replica may have accepted a successor which invalidates the authorization
/// cut. Reacquire a signed baseline for this hosted reader before repeating
/// the ordinary disclosure check. The held Commit itself grants no access.
pub(crate) async fn recover_member_read_cut(
    state: &AppState,
    commit: &arkret_wire::StreamCommit,
    account: &arkret_wire::AccountId,
) -> Result<(), String> {
    if account.station_id != state.service_core_id() {
        return Err("reader is not hosted here".into());
    }
    let commits = state.authority_commits();
    let held = commits
        .held_stream_head_commit(&commit.stream_ref)
        .await
        .map_err(temporary)?
        .ok_or("missing held stream head")?;
    let cut = commits
        .replica_authorization_head(&commit.stream_ref)
        .await
        .map_err(temporary)?;
    if !cut.is_some_and(|cut| {
        cut.stream_ref == held.stream_ref
            && cut.stream_position == held.stream_position
            && cut.commit_id == held.commit_id
    }) {
        crate::boxed_future(|| refresh_current_baseline(state, commit, Some(account))).await?;
    }
    Ok(())
}

/// Install the governing Snapshot for a current hosted opening join and check
/// that it covers the required original before using its authorization rows.
pub(crate) async fn refresh_current_baseline(
    state: &AppState,
    required: &arkret_wire::StreamCommit,
    reader: Option<&arkret_wire::AccountId>,
) -> Result<(), String> {
    let required_realm_id = required
        .require_realm_id()
        .map_err(|e| e.to_string())?
        .clone();
    let commits = state.authority_commits();
    let mut anchor = commits
        .replica_anchor_for_stream(&required.stream_ref)
        .await
        .map_err(temporary)?
        .ok_or("current baseline has no held reader anchor")?;
    if anchor.realm_id != required_realm_id
        || anchor.member_account_id.station_id != state.service_core_id()
    {
        return Err("baseline reader does not bind this hosted Realm".into());
    }
    let readers = commits
        .replica_bootstrap_readers(&required.stream_ref, &state.service_core_id())
        .await
        .map_err(temporary)?;
    let (account, join) = readers
        .into_iter()
        .find(|(account, join)| match reader {
            Some(reader) => account == reader,
            None => {
                account == &anchor.member_account_id
                    && join.commit_id == anchor.join_commit.commit_id
            }
        })
        .ok_or("the requested reader has no current hosted opening join")?;
    anchor.member_account_id = account;
    anchor.join_commit = join;
    let governance = commits
        .current_authority(&required_realm_id)
        .await
        .map_err(temporary)?
        .ok_or("Reaction baseline has no governing authority")?
        .service_id;
    let mut located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        &required_realm_id,
        &governance,
    )
    .await
    .map_err(|error| error.message)?;
    // The existing bootstrap validates this exact Account's membership,
    // scope, floors, authority tenure and whole original before atomically
    // installing current plus its stream cut. It never advances a stale projection from the new
    // Event alone.
    anchor_stream(state, &anchor, &governance, &mut located).await?;
    let head = commits
        .replica_authorization_head(&required.stream_ref)
        .await
        .map_err(temporary)?
        .ok_or("governing Snapshot did not establish this stream's current cut")?;
    if head.stream_position < required.stream_position
        || (head.stream_position == required.stream_position
            && head.commit_id != required.commit_id)
    {
        return Err("governing Snapshot does not cover the required accepted Commit".into());
    }
    Ok(())
}

/// Pull only the missing tails of this already verified original. Re-fetching
/// a newer Snapshot after every replica lag can starve a continuously busy
/// stream. This retains real authenticated chain nodes, never invented heads.
#[inline(never)]
fn complete_snapshot_tails<'a>(
    state: &'a AppState,
    snapshot: &'a arkret_wire::RealmStateSnapshot,
    minimum: &'a coland_storage::RealmStateSnapshotMaterial,
    located: &'a mut LocatedRealmAuthority,
) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        let governance = located.authority.current_service_id().clone();
        for target in &snapshot.visible_stream_heads {
            if minimum.visible_stream_heads.contains(target) {
                continue;
            }
            let anchor = state
                .authority_commits()
                .replica_anchor_for_stream(&target.stream_ref)
                .await
                .map_err(temporary)?
                .and_then(|anchor| anchor.anchored_head)
                .ok_or("the disclosed stream has no installed replica anchor")?;
            fill_to_head(
                state,
                &snapshot.realm_id,
                &governance,
                &anchor,
                located,
                Some(target),
            )
            .await?;
        }
        Ok(())
    })
}

/// Verify the current disclosure without archiving or installing its cut.
async fn verified_account_snapshot(
    state: &AppState,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
) -> Result<
    (
        arkret_wire::RealmStateSnapshot,
        LocatedRealmAuthority,
        coland_storage::RealmStateSnapshotMaterial,
        coland_storage::BootstrapGenesisOriginal,
    ),
    String,
> {
    use arkret_wire::{CurrentSelector, CurrentState};

    if account.station_id != state.service_core_id() {
        return Err("the Account is not hosted by this member Station".to_owned());
    }
    let commits = state.authority_commits();
    let material = commits
        .realm_state_snapshot_material_for_account(realm_id, account)
        .await
        .map_err(temporary)?
        .ok_or("the Account has no disclosed current cut")?;
    let actor = arkret_wire::ActorId::account(account.clone());
    let realm_stream = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };
    let own_join = material
        .current_state_entries
        .iter()
        .find(|row| {
            matches!(row,
                CurrentState::Value {
                    selector: CurrentSelector::MemberState { actor_id }, value, ..
                } if actor_id == &actor
                    && serde_json::from_value::<arkret_wire::MemberStateValue>(value.clone())
                        .is_ok_and(|member| member.membership == arkret_wire::MembershipState::Join)
            )
        })
        .ok_or("the hosted Account has no accepted current opening join")?;
    let CurrentState::Value { revision, .. } = own_join;
    let governance = commits
        .current_authority(realm_id)
        .await
        .map_err(temporary)?
        .ok_or("the Realm has no governing authority")?
        .service_id;
    let mut located = crate::routing::realm_join::resolve_verified_authority_of_service(
        state,
        realm_id,
        &governance,
    )
    .await
    .map_err(|error| error.message)?;
    let known_endpoint_bundle_refs =
        cached_genesis_bundle_refs(state, &located.bundle.genesis_event).await;
    let request = PeerRealmJoinBootstrapRequestBody {
        known_endpoint_bundle_refs,
        snapshot_id: None,
        cursor: None,
        governance_generation: None,
        content_intent: None,
        request_id: RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))
            .map_err(temporary)?,
        realm_id: realm_id.clone(),
        member_account_id: account.clone(),
        membership_commit_id: revision.commit_id.clone(),
    };
    let body = post_peer(
        state,
        &governance,
        BOOTSTRAP_PATH,
        &request,
        BOOTSTRAP_MAX_BYTES,
    )
    .await?;
    let outcome = collect_bootstrap(state, &governance, &request, &body)
        .await
        .map_err(temporary)?;
    if outcome.request_id != request.request_id || outcome.snapshot.realm_id != *realm_id {
        return Err("bootstrap answer does not bind the Account Snapshot request".to_owned());
    }
    let nonce = crate::routing::realm_join::nonce_for_request(&request.request_id)
        .map_err(|error| error.message)?;
    let served = crate::routing::realm_join::verify_served_bundle(
        state,
        outcome.authority_bundle.clone(),
        &nonce,
    )
    .await
    .map_err(|error| error.message)?;
    if served.authority.current_service_id() != &governance
        || served.authority.current_generation() != located.authority.current_generation()
    {
        return Err("bootstrap bundle names another governing tenure".to_owned());
    }
    located = served;
    let genesis_original = (
        verify_bootstrap_genesis(state, &outcome, &mut located).await?,
        outcome.producer_signer_fact.clone(),
        outcome.endpoint_auth_bundles.first().cloned(),
    );
    RealmJoinBootstrapAssembly::new(outcome.clone()).map_err(temporary)?;
    let snapshot = outcome.snapshot;
    verify_snapshot(state, &mut located, &snapshot).await?;
    let expected_floor = commits
        .member_station_bootstrap_floor(realm_id, account, &revision.commit_id)
        .await
        .map_err(temporary)?
        .ok_or("the hosted opening join has no provable bootstrap floor")?;
    if !snapshot.current_state_entries.contains(own_join)
        || snapshot
            .retention_and_history_floor
            .stream_floors
            .iter()
            .find(|floor| floor.stream_ref == realm_stream)
            .is_none_or(|floor| floor.oldest_position != expected_floor)
        || snapshot
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == realm_stream)
            .is_none_or(|head| {
                head.stream_position < revision.stream_position
                    || (head.stream_position == revision.stream_position
                        && head.commit_id != revision.commit_id)
            })
    {
        return Err(
            "the governing Snapshot does not bind the hosted Account's current join".to_owned(),
        );
    }
    Ok((snapshot, located, material, genesis_original))
}

/// Prove recoverable lag through the current governor, without installing a
/// snapshot, predecessor, notification, or cursor. A low head alone is not proof.
pub(crate) async fn account_continuation_recoverable(
    state: &AppState,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
    minimum_heads: &[CommitStreamHead],
) -> Result<bool, String> {
    const MAX_PAGES: usize = 16;
    const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
    let (snapshot, mut located, original_material, _genesis_original) =
        verified_account_snapshot(state, realm_id, account).await?;
    let governance = located.authority.current_service_id().clone();
    if governance == state.service_core_id() {
        return Err("a governor cannot prove lost history from its own incomplete store".into());
    }
    let commits = state.authority_commits();
    let mut pages_left = MAX_PAGES;
    let mut total_bytes = 0usize;
    let mut lag = false;
    let mut original_heads = Vec::new();
    for required in minimum_heads {
        let remote = snapshot
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == required.stream_ref)
            .ok_or("the required stream is not currently disclosed")?;
        let floor = snapshot
            .retention_and_history_floor
            .stream_floors
            .iter()
            .find(|floor| floor.stream_ref == required.stream_ref)
            .ok_or("the required stream has no authenticated readable floor")?;
        let mut held = commits
            .held_stream_head_commit(&required.stream_ref)
            .await
            .map_err(temporary)?
            .ok_or("the required stream has no verified local prefix")?;
        if required
            .stream_ref
            .require_realm_id()
            .map_err(|e| e.to_string())?
            != realm_id
            || remote.stream_position < required.stream_position
            || held.stream_position < floor.oldest_position
            || held.stream_position > remote.stream_position
            || (held.stream_position == remote.stream_position
                && held.commit_id != remote.commit_id)
        {
            return Err("the continuation is outside a provable recoverable prefix".into());
        }
        ensure_historical_method_key(state, &mut located, &held.signature).await?;
        located
            .authority
            .verify_commit(&held, &located.keys)
            .map_err(temporary)?;
        original_heads.push(held.clone());
        if held.stream_position >= required.stream_position {
            if !commits
                .account_continuation_heads_covered(
                    realm_id,
                    account,
                    std::slice::from_ref(required),
                )
                .await
                .map_err(temporary)?
            {
                return Err("the local continuation identity is missing or inconsistent".into());
            }
            continue;
        }
        lag = true;
        let mut target_verified = false;
        while held.stream_position < remote.stream_position {
            if pages_left == 0 {
                return Err("continuation recovery page budget exhausted".into());
            }
            pages_left -= 1;
            let request = StreamScanRequestBody {
                stream_ref: required.stream_ref.clone(),
                direction: StreamScanDirection::After(Some(held.stream_position)),
                limit: SCAN_PAGE_LIMIT,
            };
            let body = post_peer(state, &governance, SCAN_PATH, &request, SCAN_MAX_BYTES).await?;
            total_bytes = total_bytes
                .checked_add(body.len())
                .ok_or("continuation recovery byte budget overflow")?;
            if total_bytes > MAX_TOTAL_BYTES {
                return Err("continuation recovery byte budget exhausted".into());
            }
            let page: arkret_models_kernel::authority_commit::PeerStreamScanResponseBody =
                serde_json::from_slice(&body).map_err(temporary)?;
            page.validate_for_request(&request).map_err(temporary)?;
            if page.committed_events.is_empty() {
                return Err("the governor did not supply the recoverable tail".into());
            }
            let mut facts = page.producer_signer_facts.iter();
            for item in &page.committed_events {
                let commit = item.commit();
                if commit.stream_position > remote.stream_position {
                    break;
                }
                let fact = match item {
                    CommittedEventView::Full(full)
                        if full.commit.producer_signer_fact_digest.is_some() =>
                    {
                        facts.next()
                    }
                    _ => None,
                };
                ensure_historical_method_key(state, &mut located, &commit.signature).await?;
                match item {
                    CommittedEventView::Full(view) => {
                        verify_committed_event_receipt_with_source(
                            state.persistence(),
                            &view.event,
                            commit,
                            CommitContinuity::After(&held),
                            &located.authority,
                            &located.keys,
                            &state.service_core_id(),
                            state.projections().realm_digest_suite(realm_id.as_str()),
                            fact,
                        )
                        .await
                        .map_err(temporary)?;
                    }
                    CommittedEventView::Withheld(_) => {
                        located
                            .authority
                            .verify_commit(commit, &located.keys)
                            .map_err(temporary)?;
                        commit.validate_successor_of(&held).map_err(temporary)?;
                    }
                }
                if commit.stream_position == required.stream_position {
                    if commit.commit_id != required.commit_id {
                        return Err("the requested position belongs to another Commit".into());
                    }
                    target_verified = true;
                }
                held = commit.clone();
            }
            if !page.truncated && held.stream_position < remote.stream_position {
                return Err("the recoverable tail ended before the signed disclosure head".into());
            }
        }
        if !target_verified || held.commit_id != remote.commit_id {
            return Err(
                "the verified prefix does not reach both continuation and current cut".into(),
            );
        }
    }
    // Reject a tenure or held-prefix replacement during network verification.
    if commits
        .current_authority(realm_id)
        .await
        .map_err(temporary)?
        .as_ref()
        != Some(&located.current_authority())
    {
        return Err("the local authority changed during continuation verification".into());
    }
    for original in original_heads {
        if commits
            .held_stream_head_commit(&original.stream_ref)
            .await
            .map_err(temporary)?
            .as_ref()
            != Some(&original)
        {
            return Err("the local prefix changed during continuation verification".into());
        }
    }
    if commits
        .realm_state_snapshot_material_for_account(realm_id, account)
        .await
        .map_err(temporary)?
        .as_ref()
        != Some(&original_material)
    {
        return Err("the Account disclosure cut changed during continuation verification".into());
    }
    Ok(lag)
}

/// Intersect an issuer's home-qualified actions with fresh, exact group
/// replies. No result is retained for a later issuance, publication or page.
pub(crate) async fn foreign_content_ceiling(
    state: &AppState,
    issue: &coland_storage::AgentSessionAuthorityRequest,
    home: &coland_storage::HomeContentQueries,
) -> Result<coland_storage::AgentSessionAuthorityView, String> {
    use arkret_models_kernel::governance::realm_join_intake::OwnedAgentContentResponseBody;
    // An H-only write has no project intent. It is bounded by the source
    // project verified at H, never sent to G as a project capability query.
    if !home.intents.is_empty() {
        let located = crate::routing::realm_join::resolve_verified_authority_of_service(
            state,
            &home.realm,
            &home.governor,
        )
        .await
        .map_err(|e| e.message)?;
        if located.authority.current_generation() != home.generation
            || located.authority.current_service_id() != &home.governor
        {
            return Err("hosted Realm tenure changed".into());
        }
    }
    let mut view = coland_storage::AgentSessionAuthorityView {
        budget_result: coland_storage::AgentIssuanceBudgetResult::NotApplicable,
        binding: issue.clone(),
        granted_scope: home.service_operations.clone(),
        approval_required: false,
        realm_ids: vec![],
        strand_ids: vec![],
        allowed_tracks: vec![],
        allowed_data_labels: vec![],
        allowed_endpoints: vec![],
        capability_grant_refs: vec![],
        policy_refs: vec![],
    };
    for intent in &home.intents {
        let query = PeerRealmJoinBootstrapRequestBody {
            known_endpoint_bundle_refs: Vec::new(),
            snapshot_id: None,
            cursor: None,
            governance_generation: None,
            request_id: RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))
                .map_err(temporary)?,
            realm_id: home.realm.clone(),
            member_account_id: issue.agent_account_id.clone(),
            membership_commit_id: home.membership.clone(),
            content_intent: Some(intent.clone()),
        };
        let bytes = post_peer(
            state,
            &home.governor,
            BOOTSTRAP_PATH,
            &query,
            BOOTSTRAP_MAX_BYTES,
        )
        .await?;
        let reply: OwnedAgentContentResponseBody =
            serde_json::from_slice(&bytes).map_err(temporary)?;
        reply.validate_binding(&query).map_err(temporary)?;
        let d = reply.scope_details;
        if d.resources.realm_ids != issue.resource_scope.realm_ids
            || d.resources.strand_ids != issue.resource_scope.strand_ids
            || d.realm_ids != d.resources.realm_ids
            || d.strand_ids != d.resources.strand_ids
            || !d.constraints.allowed_tracks.is_empty()
            || !d.constraints.allowed_data_labels.is_empty()
            || !d.constraints.allowed_endpoints.is_empty()
            || d.constraints
                .allowed_strand_ids
                .as_ref()
                .is_some_and(|ids| ids != &d.strand_ids)
            || d.participations.is_some()
        {
            continue;
        }
        let refs = d
            .capability_grant_refs
            .into_iter()
            .map(arkret_wire::GrantId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(temporary)?;
        // The flat issuer carrier cannot correlate distinct grant sets to individual actions.
        if (!view.realm_ids.is_empty() || !view.strand_ids.is_empty())
            && (view.capability_grant_refs != refs || view.policy_refs != d.policy_refs)
        {
            continue;
        }
        let action = serde_json::to_value(intent.action).map_err(temporary)?;
        view.granted_scope.push(
            action
                .as_str()
                .ok_or("content action is not a string")?
                .to_owned(),
        );
        view.realm_ids = d.realm_ids;
        view.strand_ids = d.strand_ids;
        view.capability_grant_refs = refs;
        view.policy_refs = d.policy_refs;
    }
    if view.realm_ids.is_empty()
        && view
            .granted_scope
            .iter()
            .any(|action| action == arkret_wire::CapabilityActionId::SIDECAR_WRITE)
    {
        if issue.resource_scope.realm_ids.as_slice() != [home.realm.clone()]
            || !issue.resource_scope.strand_ids.is_empty()
        {
            return Err("private write lacks its source project binding".into());
        }
        view.realm_ids = issue.resource_scope.realm_ids.clone();
    }
    let current = state
        .content_authority()
        .home_content_queries(issue)
        .await
        .map_err(temporary)?;
    if current.as_ref() != Some(home) {
        return Err("home authority changed during content issue".into());
    }
    Ok(view)
}

/// The caller owns the native delivery guard. A narrow bootstrap establishes
/// the member generation's floor. Only the subsequent live scan supplies bytes.
pub(crate) async fn verify_foreign_project_history(
    state: &AppState,
    governor: &DidCoreId,
    session: &coland_services::identity::SessionIdentityState,
    local_secret: &str,
    query: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
    guard: &mut dyn coland_storage::HostedAgentHistoryRead,
    archived: Option<&arkret_wire::RealmStateSnapshot>,
) -> Result<LocatedRealmAuthority, crate::error::AppError> {
    let unavailable = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "governing history proof is unavailable",
        )
    };
    let denied = || crate::error::AppError::capability_denied("Agent history is unavailable");
    let request = PeerRealmJoinBootstrapRequestBody {
        known_endpoint_bundle_refs: Vec::new(),
        snapshot_id: None,
        cursor: None,
        governance_generation: None,
        realm_id: query
            .scan
            .stream_ref
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            .clone(),
        request_id: RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))
            .map_err(|_| unavailable())?,
        member_account_id: query.member_account_id.clone(),
        membership_commit_id: query.membership_commit_id.clone(),
        content_intent: None,
    };
    if !guard.permits_request().await {
        tracing::warn!("hosted project history authorization changed before bootstrap");
        return Err(denied());
    }
    crate::routing::identity::auth::revalidate_current_read_session(
        state,
        session,
        Some(local_secret),
    )
    .await
    .map_err(|cause| {
        tracing::warn!(
            status = cause.0.as_u16(),
            code = cause.1,
            "hosted project history session changed before bootstrap"
        );
        denied()
    })?;
    let body = post_history_request(
        state,
        governor,
        BOOTSTRAP_PATH,
        &request,
        BOOTSTRAP_MAX_BYTES,
    )
    .await?;
    let outcome = collect_bootstrap(state, governor, &request, &body)
        .await
        .map_err(|_| unavailable())?;
    if outcome.request_id != request.request_id {
        return Err(unavailable());
    }
    outcome
        .snapshot
        .validate_coverage()
        .map_err(|_| unavailable())?;
    if outcome.snapshot.realm_id != request.realm_id
        || !outcome
            .snapshot
            .visible_stream_heads
            .iter()
            .any(|h| h.stream_ref == query.scan.stream_ref)
        || outcome
            .snapshot
            .active_realm_member_revision(&arkret_wire::ActorId::account(
                query.member_account_id.clone(),
            ))
            .is_none_or(|r| r.commit_id != query.membership_commit_id)
    {
        return Err(unavailable());
    }
    let nonce = crate::routing::realm_join::nonce_for_request(&request.request_id)
        .map_err(|_| unavailable())?;
    let mut served = crate::routing::realm_join::verify_served_bundle(
        state,
        outcome.authority_bundle.clone(),
        &nonce,
    )
    .await
    .map_err(|_| unavailable())?;
    if served.authority.current_service_id() != governor
        || served.bundle.current_assertion.realm_id != request.realm_id
    {
        return Err(unavailable());
    }
    verify_bootstrap_genesis(state, &outcome, &mut served)
        .await
        .map_err(|_| unavailable())?;
    verify_snapshot(state, &mut served, &outcome.snapshot)
        .await
        .map_err(|_| unavailable())?;
    guard
        .accept_history(&outcome.snapshot)
        .await
        .map_err(|cause| {
            tracing::warn!(%cause, "home Station rejected the signed project history cut");
            unavailable()
        })?;
    if let Some(original) = archived {
        guard
            .qualify_archived_history(original)
            .await
            .map_err(|_| denied())?;
        let current = &outcome.snapshot;
        let member = arkret_wire::ActorId::account(query.member_account_id.clone());
        let still_covered = original
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == query.scan.stream_ref)
            && original.active_realm_member_revision(&member)
                == current.active_realm_member_revision(&member)
            && original.visible_stream_heads.iter().all(|old| {
                current.visible_stream_heads.iter().any(|new| {
                    new.stream_ref == old.stream_ref
                        && (new.stream_position > old.stream_position || new == old)
                })
            })
            && original
                .retention_and_history_floor
                .stream_floors
                .iter()
                .all(|old| {
                    current
                        .retention_and_history_floor
                        .stream_floors
                        .iter()
                        .any(|new| {
                            new.stream_ref == old.stream_ref
                                && new.oldest_position <= old.oldest_position
                        })
                })
            && original
                .current_state_entries
                .iter()
                .all(|row| current.current_state_entries.contains(row));
        if !still_covered {
            // A changed value requires historical source disclosure checks at the current cut.
            let rechecked = state
                .authority_commits()
                .issued_realm_state_snapshot(
                    query
                        .scan
                        .stream_ref
                        .require_realm_id()
                        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
                    &query.member_account_id,
                    &original.snapshot_id,
                    &state.service_core_id(),
                )
                .await
                .map_err(|_| unavailable())?;
            if rechecked.as_ref() != Some(original) {
                return Err(unavailable());
            }
        }
    }
    Ok(served)
}

pub(crate) async fn read_foreign_project_page(
    state: &AppState,
    governor: &DidCoreId,
    session: &coland_services::identity::SessionIdentityState,
    local_secret: &str,
    query: &arkret_models_kernel::authority_commit::OwnedAgentStreamScanRequestBody,
    guard: &mut dyn coland_storage::HostedAgentHistoryRead,
    archived: Option<&arkret_wire::RealmStateSnapshot>,
) -> Result<arkret_wire::StreamScanResponseBody, crate::error::AppError> {
    let unavailable = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "governing history proof is unavailable",
        )
    };
    let denied = || crate::error::AppError::capability_denied("Agent history is unavailable");
    let mut served = verify_foreign_project_history(
        state,
        governor,
        session,
        local_secret,
        query,
        guard,
        archived,
    )
    .await?;
    if !guard.permits_request().await
        || crate::routing::identity::auth::revalidate_current_read_session(
            state,
            session,
            Some(local_secret),
        )
        .await
        .is_err()
    {
        return Err(denied());
    }
    let body = post_history_request(state, governor, SCAN_PATH, query, SCAN_MAX_BYTES).await?;
    let page: arkret_wire::StreamScanResponseBody =
        serde_json::from_slice(&body).map_err(|_| unavailable())?;
    page.validate_for_request(&query.scan)
        .map_err(|_| unavailable())?;
    for row in &page.committed_events {
        let commit = row.commit();
        ensure_historical_method_key(state, &mut served, &commit.signature)
            .await
            .map_err(|_| unavailable())?;
        match row {
            CommittedEventView::Full(full) => {
                // The Event ID omits its producer proof. Verify that proof as
                // well as the governor's signature on this disclosed original.
                let fact = state
                    .authority_commits()
                    .producer_signer_fact(&full.event, commit)
                    .await
                    .map_err(|_| unavailable())?;
                verify_committed_event_receipt_with_source(
                    state.persistence(),
                    &full.event,
                    commit,
                    CommitContinuity::Standalone,
                    &served.authority,
                    &served.keys,
                    &state.service_core_id(),
                    commit
                        .require_realm_id()
                        .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
                        .digest_suite_code()
                        .digest_suite(),
                    fact.as_ref(),
                )
                .await
                .map_err(|_| unavailable())?;
            }
            CommittedEventView::Withheld(_) => served
                .authority
                .verify_commit(commit, &served.keys)
                .map_err(|_| unavailable())?,
        }
    }
    guard.accept_page(&page).await.map_err(|cause| {
        tracing::warn!(%cause, "home Station rejected the project history page");
        denied()
    })?;
    Ok(page)
}

async fn post_history_request<T: serde::Serialize>(
    state: &AppState,
    governor: &DidCoreId,
    path: &str,
    request: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, crate::error::AppError> {
    let unavailable =
        || crate::app_error!(TemporarilyUnavailable, "governing history is unavailable",);
    let body = arkret_canonical::canonical_json_bytes(request).map_err(|_| unavailable())?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        governor.as_str(),
        path,
        &body,
        max_bytes,
    )
    .await
    .map_err(|_| unavailable())?;
    match response.status {
        200 => Ok(response.body),
        401 | 403 | 404 => {
            tracing::warn!(
                status = response.status,
                path,
                "governing Station refused project history"
            );
            Err(crate::error::AppError::capability_denied(
                "Agent history is unavailable",
            ))
        }
        _ => Err(unavailable()),
    }
}

async fn post_peer<T: serde::Serialize>(
    state: &AppState,
    governance: &DidCoreId,
    path: &str,
    request: &T,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let body = arkret_canonical::canonical_json_bytes(request).map_err(temporary)?;
    let response = crate::routing::federation::outbox::signed_peer_request(
        state,
        governance.as_str(),
        path,
        &body,
        max_bytes,
    )
    .await?;
    if !(200..300).contains(&response.status) {
        return Err(format!("{path} answered HTTP {}", response.status));
    }
    Ok(response.body)
}

pub(crate) async fn ensure_historical_method_key(
    state: &AppState,
    located: &mut LocatedRealmAuthority,
    signature: &arkret_wire::DetachedObjectSignature,
) -> Result<(), String> {
    if arkret_identity::RealmAuthorityKeyDirectory::public_key_at(
        &located.keys,
        &signature.verification_method,
        signature.created_at,
    )
    .is_none()
    {
        crate::routing::realm_join::insert_historical_method_key(
            state,
            &mut located.keys,
            &signature.verification_method,
            signature.created_at,
            &located.bundle,
        )
        .await
        .map_err(|error| error.message)?;
    }
    Ok(())
}

/// Verify the snapshot identity and signature under the verified authority
/// chain: the signer is the governing Station of the snapshot's generation,
/// and that generation is the current one.
async fn verify_snapshot(
    state: &AppState,
    located: &mut LocatedRealmAuthority,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> Result<(), String> {
    if !arkret_wire::ProtocolTimeToleranceScenario::RealmSnapshot
        .accepts_at(snapshot.created_at, arkret_canonical::Timestamp::now())
    {
        return Err(
            "bootstrap snapshot creation time exceeds the permitted clock window".to_owned(),
        );
    }
    if snapshot.governance_generation != located.authority.current_generation() {
        return Err("bootstrap snapshot context or generation is not current".to_owned());
    }
    let identity = arkret_canonical::unsigned_value(snapshot, &["signature", "snapshot_id"])
        .map_err(temporary)?;
    let identity_bytes = arkret_canonical::canonical_json_bytes(&identity).map_err(temporary)?;
    if snapshot.snapshot_id
        != arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            &identity_bytes,
        ))
    {
        return Err("bootstrap snapshot id differs from its identity body".to_owned());
    }
    let signer_did =
        arkret_identity::verification_method_did(snapshot.signature.verification_method.as_str())
            .map_err(temporary)?;
    let signer = arkret_wire::project_did_to_core_id(&signer_did).map_err(temporary)?;
    if located
        .authority
        .authority_service_at(snapshot.governance_generation)
        != Some(&signer)
    {
        return Err("bootstrap snapshot signer is not the governing Station".to_owned());
    }
    ensure_historical_method_key(state, located, &snapshot.signature).await?;
    let key = arkret_identity::RealmAuthorityKeyDirectory::public_key_at(
        &located.keys,
        &snapshot.signature.verification_method,
        snapshot.signature.created_at,
    )
    .ok_or("bootstrap snapshot signing method has no verified key")?;
    let unsigned = arkret_canonical::unsigned_value(snapshot, &["signature"]).map_err(temporary)?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &key,
    )
    .map_err(temporary)?;
    for commit in arkret_models_collaboration::events_payloads::call::call_current_source_commits(
        &snapshot.current_state_entries,
    )
    .map_err(temporary)?
    {
        if commit.governance_generation > snapshot.governance_generation {
            return Err("Call source is from a future governance generation".into());
        }
        ensure_historical_method_key(state, located, &commit.signature).await?;
        located
            .authority
            .verify_commit(&commit, &located.keys)
            .map_err(temporary)?;
    }
    let snapshot_realm_id = &snapshot.realm_id;
    let realm_scope = arkret_wire::ScopeRef::Realm {
        realm_id: snapshot_realm_id.clone(),
    };
    for row in &snapshot.current_state_entries {
        let arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::CallRoster { call_id },
            value,
            ..
        } = row
        else {
            continue;
        };
        let roster: arkret_models_collaboration::events_payloads::call::CallRosterCurrentValue =
            serde_json::from_value(value.clone()).map_err(temporary)?;
        arkret_signatures::media::verify_call_roster_bindings(&realm_scope, call_id, &roster)
            .map_err(temporary)?;
        for entry in &roster.entries {
            let arkret_models_collaboration::events_payloads::call::CallRosterDelta::Join {
                participant,
            } = &entry.value
            else {
                continue;
            };
            if let Some(binding) = &participant.participant_binding {
                ensure_call_issuer_history(state, &binding.issuer_kid).await?;
            }
        }
    }
    Ok(())
}

/// Cache an independently authenticated native issuer history before the
/// database installer selects its key at the original join Commit time.
async fn ensure_call_issuer_history(
    state: &AppState,
    kid: &arkret_wire::DidUrl,
) -> Result<(), String> {
    let did = arkret_identity::verification_method_did(kid.as_str()).map_err(temporary)?;
    if did.method() == "key" {
        return Ok(());
    }
    let issuer = arkret_wire::project_did_to_core_id(&did).map_err(temporary)?;
    if issuer == state.service_core_id() {
        // A held Realm can contain a join signed by this Station itself.
        // Retain its complete native history through the same independently
        // verified durable floor instead of looking for ourselves as a peer.
        let evidence =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                state,
            )
            .await
            .map_err(|error| temporary(error.message))?;
        let projection = evidence.projection().map_err(temporary)?;
        if projection.service_id != issuer || projection.did != did {
            return Err("local media issuer history has a different identity".into());
        }
        let route = arkret_models_identity::VerifiedServiceRoute::new(
            projection,
            arkret_canonical::Timestamp::now(),
        );
        return match coland_storage::ServiceRouteStore::publish_route_cache(
            state.persistence(),
            evidence,
            route,
        )
        .await
        .map_err(temporary)?
        {
            coland_storage::MonotonicRouteWrite::Applied
            | coland_storage::MonotonicRouteWrite::Replay => Ok(()),
            _ => Err("local media issuer native history is stale or conflicting".into()),
        };
    }
    match crate::routing::federation::resolved_peer_route(state, issuer.as_str(), "station", true)
        .await
    {
        Ok(_) => Ok(()),
        Err(_) => crate::routing::federation::resolved_peer_route(
            state,
            issuer.as_str(),
            "media_service",
            true,
        )
        .await
        .map(|_| ())
        .map_err(temporary),
    }
}

/// Anchor a pending held stream on the governing Station's bootstrap
/// snapshot and return the anchored head.
async fn anchor_stream(
    state: &AppState,
    anchor: &ReplicaStreamAnchor,
    governance: &DidCoreId,
    located: &mut LocatedRealmAuthority,
) -> Result<CommitStreamHead, String> {
    // Only bootstrap replaces a Realm's complete current cut. Queue those
    // background operations before acquiring a database connection, while
    // independent stream tails and ordinary command writers remain free.
    let gate = realm_convergence_gate(state, &anchor.join_commit.stream_ref)
        .ok_or("the Realm bootstrap queue is unavailable")?;
    let _serial = gate.lock().await;
    anchor_stream_with_forward_source(state, anchor, governance, located, None).await
}

async fn anchor_stream_with_forward_source(
    state: &AppState,
    anchor: &ReplicaStreamAnchor,
    governance: &DidCoreId,
    located: &mut LocatedRealmAuthority,
    forward_source: Option<(
        &coland_services::identity::SessionIdentityState,
        &arkret_wire::Event,
    )>,
) -> Result<CommitStreamHead, String> {
    let realm_id = &anchor.realm_id;
    let join = &anchor.join_commit;
    let known_endpoint_bundle_refs =
        cached_genesis_bundle_refs(state, &located.bundle.genesis_event).await;
    let request = PeerRealmJoinBootstrapRequestBody {
        known_endpoint_bundle_refs,
        snapshot_id: None,
        cursor: None,
        governance_generation: None,
        content_intent: None,
        request_id: RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))
            .map_err(temporary)?,
        realm_id: realm_id.clone(),
        member_account_id: anchor.member_account_id.clone(),
        membership_commit_id: join.commit_id.clone(),
    };
    let body = post_peer(
        state,
        governance,
        BOOTSTRAP_PATH,
        &request,
        BOOTSTRAP_MAX_BYTES,
    )
    .await?;
    if let Some((session, event)) = forward_source {
        require_forward_source(state, session, event, located).await?;
    }
    let outcome = collect_bootstrap(state, governance, &request, &body)
        .await
        .map_err(temporary)?;
    if outcome.request_id != request.request_id || outcome.snapshot.realm_id != *realm_id {
        return Err("bootstrap answer does not bind the request".to_owned());
    }
    let nonce = crate::routing::realm_join::nonce_for_request(&request.request_id)
        .map_err(|error| error.message)?;
    let served = crate::routing::realm_join::verify_served_bundle(
        state,
        outcome.authority_bundle.clone(),
        &nonce,
    )
    .await
    .map_err(|error| error.message)?;
    if served.authority.current_service_id() != governance
        || served.authority.current_generation() != located.authority.current_generation()
    {
        return Err("bootstrap bundle names another governing tenure".to_owned());
    }
    *located = served;
    let genesis_original = verify_bootstrap_genesis(state, &outcome, located).await?;
    RealmJoinBootstrapAssembly::new(outcome.clone()).map_err(temporary)?;
    let snapshot = &outcome.snapshot;
    verify_snapshot(state, located, snapshot).await?;
    let realm_stream = join.stream_ref.clone();
    // A single opening join anchors at itself; a held registered founding
    // unit proves its position-zero floor. The head must cover the join.
    let floor = snapshot
        .retention_and_history_floor
        .stream_floors
        .iter()
        .find(|floor| floor.stream_ref == realm_stream)
        .ok_or("bootstrap snapshot has no Realm stream floor")?;
    let expected_floor = state
        .authority_commits()
        .member_station_bootstrap_floor(realm_id, &anchor.member_account_id, &join.commit_id)
        .await
        .map_err(temporary)?
        .ok_or("bootstrap opening join has no provable floor")?;
    if floor.oldest_position != expected_floor {
        return Err("bootstrap snapshot floor differs from its exact opening unit".to_owned());
    }
    let head = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == realm_stream)
        .ok_or("bootstrap snapshot has no Realm stream head")?
        .clone();
    if head.stream_position < join.stream_position
        || (head.stream_position == join.stream_position && head.commit_id != join.commit_id)
    {
        return Err("bootstrap snapshot head does not cover the join".to_owned());
    }
    if let Some((session, event)) = forward_source {
        require_forward_source(state, session, event, located).await?;
    }
    state
        .authority_commits()
        .install_replica_anchor(&ReplicaAnchorInstall {
            realm_id: realm_id.clone(),
            genesis_original: (
                genesis_original,
                outcome.producer_signer_fact.clone(),
                outcome.endpoint_auth_bundles.first().cloned(),
            ),
            join_commit_id: join.commit_id.clone(),
            governance_generation: snapshot.governance_generation,
            snapshot_head: head.clone(),
            visible_stream_heads: snapshot.visible_stream_heads.clone(),
            current_state_entries: snapshot.current_state_entries.clone(),
            verified_snapshot: snapshot.clone(),
        })
        .await
        .map_err(temporary)?;
    tracing::info!(%realm_id, anchor_position = head.stream_position,
        "held Realm replica anchored on its bootstrap snapshot");
    Ok(head)
}

async fn cached_genesis_bundle_refs(
    state: &AppState,
    genesis_event: &arkret_wire::Event,
) -> Vec<arkret_wire::EndpointBundleRef> {
    let Some(account) = genesis_event.actual_signer().as_account_id() else {
        return Vec::new();
    };
    let mut refs = state
        .persistence()
        .endpoint_authority()
        .cached_endpoint_bundle_refs_for_account(account)
        .await
        .unwrap_or_default();
    refs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    refs.dedup();
    refs.truncate(64);
    refs
}

async fn verify_bootstrap_genesis(
    state: &AppState,
    outcome: &PeerRealmJoinBootstrapResponseBody,
    located: &mut LocatedRealmAuthority,
) -> Result<arkret_wire::CommittedEventFullView, String> {
    let original = outcome.genesis_original().map_err(temporary)?;
    if located.bundle.genesis_event != original.event
        || located.bundle.genesis_commit != original.commit
    {
        return Err("bootstrap Genesis differs from its verified authority bundle".into());
    }
    ensure_historical_method_key(state, located, &original.commit.signature).await?;
    let producer = verify_committed_event_receipt_with_source(
        state.persistence(),
        &original.event,
        &original.commit,
        CommitContinuity::StreamStart,
        &located.authority,
        &located.keys,
        &state.service_core_id(),
        original.event.event_id.digest_suite_code().digest_suite(),
        outcome.producer_signer_fact.as_ref(),
    )
    .await
    .map_err(temporary)?;
    if producer == ReceivedProducer::OtherSigner {
        // A digestless native original still needs its exact retained
        // historical authority. A current DID document is not a fallback.
        verify_native_genesis_producer(state, &original).await?;
    }
    Ok(original)
}

/// Revalidate the nonce-bound chain for every physical page. A changed
/// cut invalidates this attempt, including its snapshot or forward target.
async fn refresh_scan_authority(
    state: &AppState,
    realm: &RealmId,
    located: &mut LocatedRealmAuthority,
) -> Result<(), String> {
    let fresh = super::authority_locator::scan_authority(state, realm)
        .await
        .map_err(|_| "revision_unavailable".to_owned())?;
    if fresh.current_authority() != located.current_authority() {
        return Err("revision_unavailable".into());
    }
    *located = fresh;
    Ok(())
}

/// Pull every Commit after the held head from the governing Station and
/// store it in order, until the peer scan reports no more.
async fn fill_to_head(
    state: &AppState,
    realm_id: &RealmId,
    governance: &DidCoreId,
    anchored: &CommitStreamHead,
    located: &mut LocatedRealmAuthority,
    target: Option<&CommitStreamHead>,
) -> Result<(), String> {
    let realm_stream = anchored.stream_ref.clone();
    loop {
        let mut held = state
            .authority_commits()
            .held_stream_head_commit(&realm_stream)
            .await
            .map_err(temporary)?
            .ok_or("the held Realm stream has no head")?;
        if let Some(target) = target {
            if target.stream_ref != realm_stream {
                return Err("the signed target belongs to another stream".into());
            }
            if held.stream_position >= target.stream_position {
                if held.stream_position == target.stream_position
                    && held.commit_id != target.commit_id
                {
                    return Err("the signed target conflicts with the held stream head".into());
                }
                return Ok(());
            }
        }
        let request = StreamScanRequestBody {
            stream_ref: realm_stream.clone(),
            direction: StreamScanDirection::After(Some(held.stream_position)),
            limit: SCAN_PAGE_LIMIT,
        };
        refresh_scan_authority(state, realm_id, located).await?;
        if governance != located.authority.current_service_id()
            || state
                .authority_commits()
                .current_authority(realm_id)
                .await
                .map_err(temporary)?
                .as_ref()
                != Some(&located.current_authority())
        {
            return Err("revision_unavailable".to_owned());
        }
        let body = post_peer(state, governance, SCAN_PATH, &request, SCAN_MAX_BYTES).await?;
        let page: arkret_models_kernel::authority_commit::PeerStreamScanResponseBody =
            serde_json::from_slice(&body).map_err(temporary)?;
        page.validate_for_request(&request).map_err(temporary)?;
        if page
            .readable_floor
            .as_ref()
            .is_some_and(|floor| held.stream_position < floor.oldest_position)
        {
            return Err("scan_floor_passed".into());
        }
        if page.committed_events.is_empty() {
            if target.is_some() {
                return Err("the peer scan ended before the signed Snapshot head".into());
            }
            return Ok(());
        }
        verify_scanned_page(state, realm_id, located, &held, &page).await?;
        require_scanned_snapshot_target(&page, target)?;
        let mut baselines =
            scan_redaction_baselines(state, governance, located, anchored, &page).await?;
        let atomic = !baselines.is_empty();
        let mut staged = Vec::new();
        let mut index = 0;
        let mut facts = page.producer_signer_facts.iter();
        while index < page.committed_events.len() {
            let item = &page.committed_events[index];

            let fact = match item {
                CommittedEventView::Full(full)
                    if full.commit.producer_signer_fact_digest.is_some() =>
                {
                    facts.next()
                }
                _ => None,
            };
            let row = prepare_scanned(
                state,
                realm_id,
                located,
                &held,
                item,
                ScannedItemEvidence {
                    redaction: baselines.remove(&item.commit().stream_position),
                    bundles: &page.endpoint_auth_bundles,
                    producer_signer_fact: fact,
                },
            )
            .await?;
            staged.push(row);
            if !atomic {
                install_scanned(state, anchored, &mut staged, false, false).await?;
            }
            held = item.commit().clone();
            index += 1;
        }
        if atomic {
            install_scanned(state, anchored, &mut staged, true, false).await?;
        }
        // Fold the complete authenticated page, including any observed
        // revocation after the target, before rechecking Account disclosure.
        if target.is_some_and(|target| held.stream_position >= target.stream_position) {
            return Ok(());
        }
        if !page.truncated {
            if target.is_some() {
                return Err("the peer scan omitted the signed Snapshot head".into());
            }
            return Ok(());
        }
    }
}

fn require_scanned_snapshot_target(
    page: &arkret_models_kernel::authority_commit::PeerStreamScanResponseBody,
    target: Option<&CommitStreamHead>,
) -> Result<(), String> {
    let Some(target) = target else {
        return Ok(());
    };
    for item in &page.committed_events {
        let commit = item.commit();
        if commit.stream_position == target.stream_position {
            if commit.commit_id != target.commit_id {
                return Err("the peer scan conflicts with the signed Snapshot head".into());
            }
        }
    }
    Ok(())
}

/// Resolve only one frozen submission through an already authorized held stream.
/// The acknowledgement is not a replay floor or an installed current cut.
/// A bounded attempt may retain valid predecessors; it never installs a withheld target.
pub(crate) async fn ensure_forwarded_target(
    state: &AppState,
    governance: &DidCoreId,
    event: &arkret_wire::Event,
    expected: Option<&StreamCommit>,
    located: &mut LocatedRealmAuthority,
    session: &coland_services::identity::SessionIdentityState,
) -> Result<Option<StreamCommit>, String> {
    let event_realm_id = event.require_realm_id().map_err(|e| e.to_string())?;
    const MAX_PAGES: usize = 16;
    const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
    let stream = event.stream_ref().map_err(temporary)?;
    if located.authority.realm_id() != &event_realm_id
        || located.authority.current_service_id() != governance
    {
        return Err("forward recovery names another governing authority".into());
    }
    let commits = state.authority_commits();
    // The original Accepted is not a replica. Only the host's own opening join
    // may acquire its original through the governor's existing member scan.
    let mut total_bytes = 0usize;
    let mut pages_left = MAX_PAGES;
    let anchor = match commits
        .replica_anchor_for_stream(&stream)
        .await
        .map_err(temporary)?
    {
        Some(anchor) if anchor.anchored_head.is_some() => {
            let accepted_own_join = expected.is_some_and(|commit| {
                commit != &anchor.join_commit
                    && super::committed_replication::hosted_member_join(state, event, commit)
                        .is_some_and(|member| {
                            event.actor_id.as_account_id() == Some(&member)
                                && session
                                    .session_grant
                                    .as_ref()
                                    .map(|grant| &grant.account_id)
                                    == Some(&member)
                        })
            });
            if accepted_own_join {
                // A rejoin may reopen after all hosted members left. Acquire
                // its exact authorized Full, then let the locked installer
                // decide whether this is an opening or a direct successor.
                open_forwarded_join(
                    state,
                    governance,
                    event,
                    expected,
                    located,
                    session,
                    Some(anchor),
                    &mut pages_left,
                    &mut total_bytes,
                    MAX_TOTAL_BYTES,
                )
                .await?
            } else {
                anchor
            }
        }
        prior => {
            open_forwarded_join(
                state,
                governance,
                event,
                expected,
                located,
                session,
                prior,
                &mut pages_left,
                &mut total_bytes,
                MAX_TOTAL_BYTES,
            )
            .await?
        }
    };
    let anchored = anchor
        .anchored_head
        .as_ref()
        .ok_or("forward recovery replica anchor is not installed")?;
    if anchored.stream_ref != stream
        || anchor.member_account_id.station_id != state.service_core_id()
    {
        return Err("forward recovery anchor is not hosted on this exact stream".into());
    }
    for attempt in 0..=pages_left {
        require_forward_source(state, session, event, located).await?;
        if let Some(original) = commits
            .committed_event(&event.event_id)
            .await
            .map_err(temporary)?
        {
            if original.event != *event || expected.is_some_and(|c| c != &original.commit) {
                return Err("forward recovery conflicts with the exact accepted original".into());
            }
            let held = commits
                .held_stream_head_commit(&stream)
                .await
                .map_err(temporary)?
                .ok_or("forward recovery has no held head")?;
            if held.stream_position < original.commit.stream_position
                || (held.stream_position == original.commit.stream_position
                    && held.commit_id != original.commit.commit_id)
            {
                return Err("forward recovery original is not covered by the held prefix".into());
            }
            let fact = commits
                .producer_signer_fact(&original.event, &original.commit)
                .await
                .map_err(temporary)?;
            ensure_historical_method_key(state, located, &original.commit.signature).await?;
            verify_committed_event_receipt_with_source(
                state.persistence(),
                &original.event,
                &original.commit,
                CommitContinuity::Standalone,
                &located.authority,
                &located.keys,
                &state.service_core_id(),
                state
                    .projections()
                    .realm_digest_suite(event_realm_id.as_str()),
                fact.as_ref(),
            )
            .await
            .map_err(temporary)?;
            require_forward_source(state, session, event, located).await?;
            require_forward_bound_result_visibility(
                state,
                event,
                &original.commit,
                expected,
                session,
            )
            .await?;
            require_forward_source(state, session, event, located).await?;
            return Ok(Some(original.commit));
        }
        let mut held = commits
            .held_stream_head_commit(&stream)
            .await
            .map_err(temporary)?
            .ok_or("forward recovery has no held head")?;
        if expected.is_some_and(|target| held.stream_position >= target.stream_position) {
            // A snapshot may cover the position without containing its Full original.
            return Err("forward target Full is absent below the held head".into());
        }
        if attempt == pages_left {
            return Err("forward recovery page budget exhausted".into());
        }
        let request = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction: StreamScanDirection::After(Some(held.stream_position)),
            limit: SCAN_PAGE_LIMIT,
        };
        refresh_scan_authority(state, &event_realm_id, located).await?;
        if governance != located.authority.current_service_id() {
            return Err("revision_unavailable".to_owned());
        }
        let body = post_peer(state, governance, SCAN_PATH, &request, SCAN_MAX_BYTES).await?;
        require_forward_source(state, session, event, located).await?;
        total_bytes = total_bytes
            .checked_add(body.len())
            .ok_or("forward recovery byte budget overflow")?;
        if total_bytes > MAX_TOTAL_BYTES {
            return Err("forward recovery byte budget exhausted".into());
        }
        let page: arkret_models_kernel::authority_commit::PeerStreamScanResponseBody =
            serde_json::from_slice(&body).map_err(temporary)?;
        page.validate_for_request(&request).map_err(temporary)?;
        verify_scanned_page(state, &event_realm_id, located, &held, &page).await?;
        for item in &page.committed_events {
            validate_forward_scan_target(item, event, expected)?;
        }
        let mut baselines =
            scan_redaction_baselines(state, governance, located, anchored, &page).await?;
        let atomic = !baselines.is_empty();
        let mut staged = Vec::new();
        let mut facts = page.producer_signer_facts.iter();
        for item in &page.committed_events {
            let commit = item.commit();
            if expected.is_some_and(|target| commit.stream_position > target.stream_position) {
                return Err("forward target is absent from the authorized prefix".into());
            }
            let fact = match item {
                CommittedEventView::Full(full)
                    if full.commit.producer_signer_fact_digest.is_some() =>
                {
                    facts.next()
                }
                _ => None,
            };
            let is_target = validate_forward_scan_target(item, event, expected)?;
            if is_target {
                let CommittedEventView::Full(full) = item else {
                    unreachable!("the target validator requires Full");
                };
                ensure_historical_method_key(state, located, &commit.signature).await?;
                verify_committed_event_receipt_with_source(
                    state.persistence(),
                    &full.event,
                    commit,
                    CommitContinuity::After(&held),
                    &located.authority,
                    &located.keys,
                    &state.service_core_id(),
                    state
                        .projections()
                        .realm_digest_suite(event_realm_id.as_str()),
                    fact,
                )
                .await
                .map_err(temporary)?;
                require_forward_source(state, session, event, located).await?;
                // Ordinary Event identity is complete by itself. A scan cannot
                // reconstruct the original complete MLS retry status or key.
                if !atomic && event.kind != arkret_wire::EventKind::MlsCommit {
                    commits
                        .retain_forwarded_outcome(
                            event,
                            &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                                commit: commit.clone(),
                            },
                            crate::wire::now(),
                        )
                        .await
                        .map_err(temporary)?;
                }
            }
            require_forward_source(state, session, event, located).await?;
            let row = prepare_scanned(
                state,
                &event_realm_id,
                located,
                &held,
                item,
                ScannedItemEvidence {
                    redaction: baselines.remove(&item.commit().stream_position),
                    bundles: &page.endpoint_auth_bundles,
                    producer_signer_fact: fact,
                },
            )
            .await?;
            staged.push(row);
            if !atomic || is_target {
                require_forward_source(state, session, event, located).await?;
                let retain = atomic && is_target && event.kind != arkret_wire::EventKind::MlsCommit;
                install_scanned(state, anchored, &mut staged, atomic, retain).await?;
            }
            require_forward_source(state, session, event, located).await?;
            held = commit.clone();
            if is_target {
                require_forward_bound_result_visibility(state, event, commit, expected, session)
                    .await?;
                require_forward_source(state, session, event, located).await?;
                return Ok(Some(commit.clone()));
            }
        }
        if atomic {
            require_forward_source(state, session, event, located).await?;
            install_scanned(state, anchored, &mut staged, true, false).await?;
        }
        if !page.truncated {
            return if expected.is_some() {
                Err("accepted forward target is not available at this authorized cut".into())
            } else {
                Ok(None)
            };
        }
    }
    Err("forward recovery page budget exhausted".into())
}

/// Acquire only an already Accepted, exact own opening join. No acknowledgement
/// becomes a Full row: the existing governor scan must disclose that original
/// and its immutable fact. Other page items are never installed here.
async fn open_forwarded_join(
    state: &AppState,
    governance: &DidCoreId,
    event: &arkret_wire::Event,
    expected: Option<&StreamCommit>,
    located: &mut LocatedRealmAuthority,
    session: &coland_services::identity::SessionIdentityState,
    prior: Option<ReplicaStreamAnchor>,
    pages_left: &mut usize,
    total_bytes: &mut usize,
    max_total_bytes: usize,
) -> Result<ReplicaStreamAnchor, String> {
    let event_realm_id = event.require_realm_id().map_err(|e| e.to_string())?;
    let commit = expected.ok_or("forward recovery has no authorized replica anchor")?;
    // The same hosted opening-join classifier used by committed replication
    // is reused here. The accepted Realm join is checked by the
    // transactional OpeningJoin installer before it can create an anchor.
    let member = super::committed_replication::hosted_member_join(state, event, commit)
        .ok_or("forward recovery is not a hosted opening join")?;
    if event.actor_id.as_account_id() != Some(&member)
        || session
            .session_grant
            .as_ref()
            .map(|grant| &grant.account_id)
            != Some(&member)
    {
        return Err("forward opening join does not bind the exact session Account".into());
    }
    require_forward_source(state, session, event, located).await?;
    let commits = state.authority_commits();
    let held_fallback = prior
        .as_ref()
        .filter(|anchor| {
            anchor.join_commit != *commit
                && anchor.join_commit.stream_ref == commit.stream_ref
                && anchor.member_account_id.station_id == state.service_core_id()
                && anchor
                    .anchored_head
                    .as_ref()
                    .is_some_and(|head| head.stream_ref == commit.stream_ref)
        })
        .cloned();
    let anchor = if let Some(anchor) = prior.filter(|_| held_fallback.is_none()) {
        if anchor.member_account_id != member || anchor.join_commit != *commit {
            return Err("forward opening join differs from the pending anchor".into());
        }
        let original = commits
            .committed_event(&event.event_id)
            .await
            .map_err(temporary)?
            .ok_or("pending opening join has no Full original")?;
        if original.event != *event || original.commit != *commit {
            return Err("pending opening join differs from its frozen Full".into());
        }
        let fact = commits
            .producer_signer_fact(&original.event, &original.commit)
            .await
            .map_err(temporary)?;
        ensure_historical_method_key(state, located, &commit.signature).await?;
        verify_committed_event_receipt_with_source(
            state.persistence(),
            &original.event,
            &original.commit,
            CommitContinuity::Standalone,
            &located.authority,
            &located.keys,
            &state.service_core_id(),
            state
                .projections()
                .realm_digest_suite(event_realm_id.as_str()),
            fact.as_ref(),
        )
        .await
        .map_err(temporary)?;
        require_forward_source(state, session, event, located).await?;
        anchor
    } else {
        // A rejoin can follow an interval this peer could never read. Seek the
        // exact accepted join through the registered authorized scan; this
        // selector is not a replay floor. The locked installer still decides
        // whether it may open a new interval or requires direct succession.
        if *pages_left == 0 {
            return Err("forward recovery page budget exhausted".into());
        }
        *pages_left -= 1;
        let mut original = None;
        {
            let request = StreamScanRequestBody {
                stream_ref: commit.stream_ref.clone(),
                direction: StreamScanDirection::Before(Some(
                    commit
                        .stream_position
                        .checked_add(1)
                        .ok_or("opening target position overflow")?,
                )),
                limit: 1,
            };
            if governance != located.authority.current_service_id() {
                return Err("revision_unavailable".to_owned());
            }
            let body = post_peer(state, governance, SCAN_PATH, &request, SCAN_MAX_BYTES).await?;
            require_forward_source(state, session, event, located).await?;
            *total_bytes = total_bytes
                .checked_add(body.len())
                .ok_or("forward recovery byte budget overflow")?;
            if *total_bytes > max_total_bytes {
                return Err("forward recovery byte budget exhausted".into());
            }
            let page: arkret_models_kernel::authority_commit::PeerStreamScanResponseBody =
                serde_json::from_slice(&body).map_err(temporary)?;
            page.validate_for_request(&request).map_err(temporary)?;
            let mut facts = page.producer_signer_facts.iter();
            for item in &page.committed_events {
                let fact = match item {
                    CommittedEventView::Full(full)
                        if full.commit.producer_signer_fact_digest.is_some() =>
                    {
                        facts.next().cloned()
                    }
                    _ => None,
                };
                if item.commit().stream_position > commit.stream_position {
                    return Err("opening target is absent from the authorized page".into());
                }
                if validate_forward_scan_target(item, event, Some(commit))? {
                    let CommittedEventView::Full(full) = item else {
                        unreachable!("exact target must be Full");
                    };
                    ensure_historical_method_key(state, located, &commit.signature).await?;
                    require_forward_source(state, session, event, located).await?;
                    verify_committed_event_receipt_with_source(
                        state.persistence(),
                        &full.event,
                        &full.commit,
                        CommitContinuity::Standalone,
                        &located.authority,
                        &located.keys,
                        &state.service_core_id(),
                        state
                            .projections()
                            .realm_digest_suite(event_realm_id.as_str()),
                        fact.as_ref(),
                    )
                    .await
                    .map_err(temporary)?;
                    require_forward_source(state, session, event, located).await?;
                    let bundle = fact
                        .as_ref()
                        .and_then(|f| f.user_bundle_ref())
                        .and_then(|id| {
                            page.endpoint_auth_bundles
                                .iter()
                                .find(|entry| &entry.endpoint_bundle_ref == id)
                        })
                        .cloned();
                    original = Some((full.clone(), fact, bundle));
                    break;
                }
            }
        }
        let (full, fact, bundle) =
            original.ok_or("opening target is absent from the authorized page")?;
        require_forward_source(state, session, event, located).await?;
        let installed = commits
            .install_committed_replica(&CommittedReplica {
                scan_redaction: None,
                join_grant: None,
                local_service_id: state.service_core_id(),
                authority: located.current_authority(),
                historical_commit: (full.commit.governance_generation
                    < located.authority.current_generation())
                .then(|| {
                    located
                        .authority
                        .verify_historical_commit(&full.commit, &located.keys)
                })
                .transpose()
                .map_err(temporary)?,
                event: full.event,
                commit: full.commit,
                producer_signer_fact: fact,
                endpoint_auth_bundle: bundle,
                genesis_event_ref: None,
                role: CommittedReplicaRole::OpeningJoin {
                    member_account_id: member.clone(),
                },
                received_at: crate::wire::now(),
                welcomes: Vec::new(),
            })
            .await;
        if let Err(error) = installed {
            if error.conflict_code() == Some(coland_storage::ConflictCode::DependencyMissing)
                && let Some(anchor) = held_fallback
            {
                // Another hosted member may still authorize the old interval.
                // The failed transaction wrote nothing; continue through the
                // ordinary contiguous scan rather than skipping its gap.
                require_forward_source(state, session, event, located).await?;
                return Ok(anchor);
            }
            return Err(temporary(error));
        }
        require_forward_source(state, session, event, located).await?;
        let anchor = commits
            .replica_anchor_for_stream(&commit.stream_ref)
            .await
            .map_err(temporary)?
            .ok_or("verified opening join created no pending anchor")?;
        // The installer may retain the existing anchor when another hosted
        // member is still joined. In that case it required direct succession
        // rather than opening a new interval; the ordinary held-prefix and
        // exact target checks below remain mandatory.
        anchor
    };
    require_forward_source(state, session, event, located).await?;
    // Preserve the existing nonce-bound bundle, Snapshot/floor/head/current
    // validator. A failed bootstrap leaves only the legitimate pending join.
    if anchor.anchored_head.is_none() {
        anchor_stream_with_forward_source(
            state,
            &anchor,
            governance,
            located,
            Some((session, event)),
        )
        .await?;
        require_forward_source(state, session, event, located).await?;
    }
    commits
        .replica_anchor_for_stream(&commit.stream_ref)
        .await
        .map_err(temporary)?
        .ok_or_else(|| "verified opening join lost its anchor".into())
}

/// Coordinate and original-content gate only. Cryptographic and disclosure
/// checks remain mandatory before the caller can retain or install the target.
pub(super) fn validate_forward_scan_target(
    item: &CommittedEventView,
    event: &arkret_wire::Event,
    expected: Option<&StreamCommit>,
) -> Result<bool, String> {
    let commit = item.commit();
    if expected
        .is_some_and(|target| target.stream_position == commit.stream_position && target != commit)
    {
        return Err("forward target coordinate conflicts with its accepted acknowledgement".into());
    }
    if commit.event_ref != event.event_id {
        return Ok(false);
    }
    let CommittedEventView::Full(full) = item else {
        return Err("forward target is withheld at the authorized cut".into());
    };
    if full.event != *event || expected.is_some_and(|target| target != commit) {
        return Err("forward target differs from the frozen original".into());
    }
    Ok(true)
}

async fn require_forward_source(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    event: &arkret_wire::Event,
    located: &LocatedRealmAuthority,
) -> Result<(), String> {
    super::authority_forward::validate_recovery_caller(state, session, event)
        .await
        .map_err(temporary)?;
    require_forward_authority(state, located).await
}

async fn require_forward_authority(
    state: &AppState,
    located: &LocatedRealmAuthority,
) -> Result<(), String> {
    let current = state
        .authority_commits()
        .current_authority(located.authority.realm_id())
        .await
        .map_err(temporary)?;
    if current.as_ref() != Some(&located.current_authority()) {
        return Err("forward recovery governing tenure changed".into());
    }
    Ok(())
}

/// A terminal own submission remains a bound write outcome. Installing its
/// leave must not demand the ordinary joined-member read it just terminated.
/// This is not a scan/get/key-query authorization exception.
async fn require_forward_bound_result_visibility(
    state: &AppState,
    event: &arkret_wire::Event,
    commit: &StreamCommit,
    expected: Option<&StreamCommit>,
    session: &coland_services::identity::SessionIdentityState,
) -> Result<(), String> {
    super::authority_forward::validate_recovery_caller(state, session, event)
        .await
        .map_err(temporary)?;
    if expected == Some(commit) {
        // The original publisher already owns the signed Event. This path
        // returns only its authenticated, locally materialized governing receipt.
        if let Some(agent) = session.agent_session()
            && event.executed_by.is_none()
            && event.applet_id.is_none()
            && commit.event_ref == event.event_id
            && event.actor_id.as_account_id() == Some(&agent.metadata.account_id)
            && agent.metadata.account_id.station_id == state.service_core_id()
            && (event.kind == arkret_wire::EventKind::MessageCreate
                || own_runtime_recovery_receipt(event, &agent.metadata))
        {
            return Ok(());
        }
        let account = &session
            .session_grant
            .as_ref()
            .ok_or("bound leave recovery lacks an authenticated grant")?
            .account_id;
        if state
            .authority_commits()
            .accepted_own_leave_bound_result(event, commit, account, &state.service_core_id())
            .await
            .map_err(temporary)?
        {
            super::authority_forward::validate_recovery_caller(state, session, event)
                .await
                .map_err(temporary)?;
            return Ok(());
        }
    }
    require_forward_visibility(state, event, commit).await
}

fn own_runtime_recovery_receipt(
    event: &arkret_wire::Event,
    session: &arkret_models_identity::SessionGrantMetadata,
) -> bool {
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_models_identity::SessionGrantHolderBinding;
    let SessionGrantHolderBinding::AgentRuntime {
        agent_id,
        agent_key_authorization_ref,
        verification_method,
    } = &session.holder_binding
    else {
        return false;
    };
    let Ok(payload) = event.as_mls_commit() else {
        return false;
    };
    payload.recovery_binding().is_some_and(|binding| {
        binding.replacement.actor_id == event.actor_id
            && &session.account_id.principal_id == agent_id
            && &binding.replacement.authorization_event_ref == agent_key_authorization_ref
            && matches!(&binding.replacement.endpoint,
                arkret_wire::EndpointId::AgentRuntime { verification_method: method }
                if method == verification_method)
            && event
                .producer_proof
                .as_ref()
                .is_some_and(|proof| &proof.verification_method == verification_method)
    })
}

async fn require_forward_visibility(
    state: &AppState,
    event: &arkret_wire::Event,
    commit: &StreamCommit,
) -> Result<(), String> {
    let account = event
        .actor_id
        .as_account_id()
        .ok_or("forward recovery producer is not a full Account")?;
    if account.station_id != state.service_core_id() {
        return Err("forward recovery producer is not hosted here".into());
    }
    let request = StreamScanRequestBody {
        stream_ref: commit.stream_ref.clone(),
        direction: StreamScanDirection::Before(Some(
            commit
                .stream_position
                .checked_add(1)
                .ok_or("forward target position overflow")?,
        )),
        limit: 1,
    };
    let commits = state.authority_commits();
    let view = commits
        .scan_stream_for_account(&request, account, &state.service_core_id())
        .await;
    // A held original can retire the reader's authorization cut. Inspect the
    // actual cut before reacquiring signed current; a receipt is no read grant.
    let view = match view {
        Err(error)
            if error.conflict_code()
                == Some(coland_storage::ConflictCode::TemporarilyUnavailable) =>
        {
            recover_member_read_cut(state, commit, account)
                .await
                .map_err(|_| temporary(error))?;
            // A concurrent installer may already have completed the cut after
            // the first read. Recheck exactly once even when no fetch was needed.
            commits
                .scan_stream_for_account(&request, account, &state.service_core_id())
                .await
        }
        other => other,
    };
    match view.map_err(temporary)? {
        coland_storage::AccountStreamScan::Page(page) if page.committed_events.len() == 1 => {
            match &page.committed_events[0] {
                CommittedEventView::Full(full)
                    if full.event == *event && full.commit == *commit =>
                {
                    Ok(())
                }
                _ => Err("forward target is not exactly visible to its original Account".into()),
            }
        }
        _ => Err("forward target visibility is not available to its original Account".into()),
    }
}

/// Authenticate supplemental projections before the first write of this physical
/// page. They are disclosure evidence, never a replacement stream cursor.
async fn scan_redaction_baselines(
    state: &AppState,
    governance: &DidCoreId,
    located: &LocatedRealmAuthority,
    anchored: &CommitStreamHead,
    page: &arkret_models_kernel::authority_commit::PeerStreamScanResponseBody,
) -> Result<std::collections::BTreeMap<u64, Box<arkret_wire::CurrentState>>, String> {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector, ObjectRedactionSelector, PeerExactCurrentStateReadRequestBody,
    };
    let unavailable = || "revision_unavailable".to_owned();
    let mut rows = std::collections::BTreeMap::new();
    let mut bytes_used = 0usize;
    for item in &page.committed_events {
        let CommittedEventView::Full(view) = item else {
            continue;
        };
        let commit = item.commit();
        if commit.stream_position <= anchored.stream_position {
            continue;
        }
        let target = match view.event.kind {
            arkret_wire::EventKind::MessageRedact => view
                .event
                .payload
                .get("message_id")
                .and_then(|v| v.as_str())
                .ok_or_else(unavailable)?,
            arkret_wire::EventKind::Redaction => {
                let target = view
                    .event
                    .payload
                    .get("target_ref")
                    .and_then(|v| v.as_str())
                    .ok_or_else(unavailable)?;
                if !target.starts_with("ak:event:") {
                    continue;
                }
                target
            }
            _ => continue,
        };
        let arkret_wire::StreamRef::Realm { realm_id } = &commit.stream_ref else {
            return Err(unavailable());
        };
        let commits = state.authority_commits();
        if commits
            .has_redaction_predecessor(realm_id, target)
            .await
            .map_err(|_| unavailable())?
        {
            continue;
        }
        let anchor = commits
            .replica_anchor_for_stream(&commit.stream_ref)
            .await
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if anchor.member_account_id.station_id != state.service_core_id()
            || commit.stream_ref != anchored.stream_ref
        {
            return Err(unavailable());
        }
        let request = ExactCurrentStateReadRequestBody {
            stream_ref: commit.stream_ref.clone(),
            selector: ExactCurrentStateSelector::ObjectRedaction(
                ObjectRedactionSelector::ObjectRedaction {
                    target_ref: target.to_owned(),
                },
            ),
        };
        let peer = PeerExactCurrentStateReadRequestBody {
            realm_id: realm_id.clone(),
            requester_account_id: anchor.member_account_id,
            selector: request.selector.clone(),
        };
        let body = arkret_canonical::canonical_json_bytes(&peer).map_err(|_| unavailable())?;
        let expiry = located
            .authority
            .current_assertion_expires_at()
            .filter(|expiry| *expiry > crate::wire::now())
            .ok_or_else(unavailable)?;
        let response = crate::routing::federation::outbox::signed_peer_request(
            state,
            governance.as_str(),
            "/_arkret/peer/current-state/exact",
            &body,
            2 * 1024 * 1024,
        )
        .await
        .map_err(|_| unavailable())?;
        if response.status != 200 || crate::wire::now() >= expiry {
            return Err(unavailable());
        }
        let bytes = response.body;
        bytes_used += bytes.len();
        if bytes_used > SCAN_MAX_BYTES {
            return Err(unavailable());
        }
        let response: ExactCurrentStateReadResponseBody =
            serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        response
            .validate_scan_redaction(
                &request,
                located.authority.current_generation(),
                commit,
                &view.event,
            )
            .map_err(|_| unavailable())?;
        let ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::ObjectRedaction(entry),
            ..
        } = response
        else {
            return Err(unavailable());
        };
        rows.insert(
            commit.stream_position,
            Box::new(arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::ObjectRedaction {
                    target_ref: target.to_owned(),
                },
                revision: entry.revision,
                value: serde_json::to_value(entry.value).map_err(|_| unavailable())?,
            }),
        );
    }
    // No page item has been installed yet. A handoff invalidates every answer.
    let realm = anchored
        .stream_ref
        .require_realm_id()
        .map_err(|_| unavailable())?;
    if state
        .authority_commits()
        .current_authority(realm)
        .await
        .map_err(|_| unavailable())?
        .as_ref()
        != Some(&located.current_authority())
    {
        return Err(unavailable());
    }
    Ok(rows)
}

struct ScannedItemEvidence<'a> {
    redaction: Option<Box<arkret_wire::CurrentState>>,
    bundles: &'a [arkret_wire::EndpointAuthBundleEntry],
    producer_signer_fact:
        Option<&'a arkret_models_kernel::authority_commit::HistoricalProducerSignerFact>,
}

/// Authenticate the complete physical page before retaining its first row.
/// Later source, ownership and locked installer checks still fence each write.
#[inline(never)]
fn verify_scanned_page<'a>(
    state: &'a AppState,
    realm_id: &'a RealmId,
    located: &'a mut LocatedRealmAuthority,
    held: &'a StreamCommit,
    page: &'a arkret_models_kernel::authority_commit::PeerStreamScanResponseBody,
) -> std::pin::Pin<Box<impl std::future::Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        let mut previous = held;
        let mut facts = page.producer_signer_facts.iter();
        for item in &page.committed_events {
            let commit = item.commit();
            ensure_historical_method_key(state, located, &commit.signature).await?;
            match item {
                CommittedEventView::Full(full) => {
                    let fact = if full.commit.producer_signer_fact_digest.is_some() {
                        facts.next()
                    } else {
                        None
                    };
                    verify_committed_event_receipt_with_source(
                        state.persistence(),
                        &full.event,
                        commit,
                        CommitContinuity::After(previous),
                        &located.authority,
                        &located.keys,
                        &state.service_core_id(),
                        state.projections().realm_digest_suite(realm_id.as_str()),
                        fact,
                    )
                    .await
                    .map_err(temporary)?;
                }
                CommittedEventView::Withheld(_) => {
                    located
                        .authority
                        .verify_commit(commit, &located.keys)
                        .map_err(temporary)?;
                    commit.validate_successor_of(previous).map_err(temporary)?;
                }
            }
            previous = commit;
        }
        Ok(())
    })
}

async fn prepare_scanned(
    state: &AppState,
    realm_id: &RealmId,
    located: &mut LocatedRealmAuthority,
    held: &StreamCommit,
    item: &CommittedEventView,
    evidence: ScannedItemEvidence<'_>,
) -> Result<ScannedReplica, String> {
    let fact = evidence.producer_signer_fact;
    let commit = item.commit();
    ensure_historical_method_key(state, located, &commit.signature).await?;
    if let CommittedEventView::Full(view) = item
        && view.event.kind == arkret_wire::EventKind::CallState
    {
        let payload: arkret_models_collaboration::events_payloads::call::CallStatePayload =
            serde_json::from_value(serde_json::to_value(&view.event.payload).map_err(temporary)?)
                .map_err(temporary)?;
        if let Some(arkret_models_collaboration::events_payloads::call::CallRosterDelta::Join {
            participant,
        }) = payload.roster_delta
            && let Some(binding) = participant.participant_binding
        {
            ensure_call_issuer_history(state, &binding.issuer_kid).await?;
        }
    }
    match item {
        CommittedEventView::Full(view) => {
            verify_committed_event_receipt_with_source(
                state.persistence(),
                &view.event,
                commit,
                CommitContinuity::After(held),
                &located.authority,
                &located.keys,
                &state.service_core_id(),
                state.projections().realm_digest_suite(realm_id.as_str()),
                fact,
            )
            .await
            .map_err(temporary)?;

            Ok(ScannedReplica::Full(Box::new(CommittedReplica {
                scan_redaction: evidence.redaction,
                join_grant: None,
                local_service_id: state.service_core_id(),
                authority: located.current_authority(),
                historical_commit: (commit.governance_generation
                    < located.authority.current_generation())
                .then(|| {
                    located
                        .authority
                        .verify_historical_commit(commit, &located.keys)
                })
                .transpose()
                .map_err(temporary)?,
                event: view.event.clone(),
                commit: commit.clone(),
                producer_signer_fact: fact.cloned(),
                endpoint_auth_bundle: fact
                    .and_then(|f| f.user_bundle_ref())
                    .and_then(|id| {
                        evidence
                            .bundles
                            .iter()
                            .find(|entry| &entry.endpoint_bundle_ref == id)
                    })
                    .cloned(),
                genesis_event_ref: None,
                role: CommittedReplicaRole::HeldStream,
                received_at: crate::wire::now(),
                // A scanned item carries no Welcome; its item's
                // committed replication queues them.
                welcomes: Vec::new(),
            })))
        }
        CommittedEventView::Withheld(_) => {
            located
                .authority
                .verify_commit(commit, &located.keys)
                .map_err(temporary)?;
            commit.validate_successor_of(held).map_err(temporary)?;
            Ok(ScannedReplica::Withheld(Box::new(CommittedChainNode {
                local_service_id: state.service_core_id(),
                authority: located.current_authority(),
                historical_commit: (commit.governance_generation
                    < located.authority.current_generation())
                .then(|| {
                    located
                        .authority
                        .verify_historical_commit(commit, &located.keys)
                })
                .transpose()
                .map_err(temporary)?,
                commit: commit.clone(),
            })))
        }
    }
}

async fn install_scanned(
    state: &AppState,
    anchored: &CommitStreamHead,
    staged: &mut Vec<ScannedReplica>,
    atomic: bool,
    retain_forward: bool,
) -> Result<(), String> {
    let commits = state.authority_commits();
    let outcomes = if atomic {
        commits
            .install_scan_page(staged, retain_forward)
            .await
            .map_err(|err| match err {
                coland_services::ServiceError::Conflict(reason)
                    if reason == "revision_unavailable" =>
                {
                    reason
                }
                other => temporary(other),
            })?
    } else {
        let [row] = staged.as_slice() else {
            return Err("expected a single unbatched scan item".to_owned());
        };
        vec![
            match row {
                ScannedReplica::Full(row) => commits.install_committed_replica(row).await,
                ScannedReplica::Withheld(node) => commits.install_committed_chain_node(node).await,
            }
            .map_err(temporary)?,
        ]
    };
    // No notifications for transactions that roll back or for anchor history.
    for (item, outcome) in staged.drain(..).zip(outcomes) {
        if let ScannedReplica::Full(row) = item
            && matches!(outcome, coland_storage::CommittedReplicaOutcome::Stored)
            && row.commit.stream_position > anchored.stream_position
        {
            crate::routing::events::notify::dispatch_committed_event_notifications(
                state, &row.event,
            )
            .await;
        }
    }
    Ok(())
}

async fn collect_bootstrap(
    state: &AppState,
    governor: &DidCoreId,
    request: &PeerRealmJoinBootstrapRequestBody,
    bytes: &[u8],
) -> Result<PeerRealmJoinBootstrapResponseBody, String> {
    use arkret_models_kernel::governance::realm_join_intake::{
        PeerBootstrapFirst, PeerBootstrapPage,
    };
    let first: PeerBootstrapFirst = serde_json::from_slice(bytes).map_err(temporary)?;
    if first.request_id != request.request_id
        || first.snapshot.manifest.realm_id != request.realm_id
    {
        return Err("unbound peer manifest".into());
    }
    let endpoint = first
        .validate_genesis_endpoint_evidence(&request.known_endpoint_bundle_refs)
        .map_err(temporary)?;
    let endpoint_auth_bundles = match (
        endpoint,
        first
            .producer_signer_fact
            .as_ref()
            .and_then(|f| f.user_bundle_ref()),
    ) {
        (Some(entry), _) => vec![entry.clone()],
        (None, Some(id)) => {
            // Only a declared cache hit can omit a referenced bundle. Its
            // exact durable bytes must still exist at assembly time.
            let cached = state
                .persistence()
                .endpoint_authority()
                .endpoint_auth_bundle_by_id(id)
                .await
                .map_err(temporary)?;
            cached.validate_content_address().map_err(temporary)?;
            if cached.endpoint_bundle_ref != *id {
                return Err("bootstrap cached Genesis bundle differs".into());
            }
            vec![cached]
        }
        (None, None) => Vec::new(),
    };
    let generation = first.snapshot.manifest.governance_generation;
    let mut assembly = first.snapshot.start().map_err(temporary)?;
    while let Some((id, token)) = assembly.continuation().map_err(temporary)? {
        let mut next = request.clone();
        next.known_endpoint_bundle_refs.clear();
        next.snapshot_id = Some(id.clone());
        next.cursor = Some(token.to_owned());
        next.governance_generation = Some(generation);
        let bytes = post_peer(state, governor, BOOTSTRAP_PATH, &next, BOOTSTRAP_MAX_BYTES).await?;
        let page: PeerBootstrapPage = serde_json::from_slice(&bytes).map_err(temporary)?;
        if page.request_id != request.request_id {
            return Err("unbound peer snapshot page".into());
        }
        assembly.push(page.snapshot_page).map_err(temporary)?;
    }
    Ok(PeerRealmJoinBootstrapResponseBody {
        request_id: first.request_id,
        authority_bundle: first.authority_bundle,
        producer_signer_fact: first.producer_signer_fact,
        endpoint_auth_bundles,
        snapshot: assembly.finish().map_err(temporary)?,
    })
}
