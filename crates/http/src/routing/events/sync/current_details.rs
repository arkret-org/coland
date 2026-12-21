//! Realm detail delivery: caller-proved stream windows at one frozen cut.
//!
//! A window is frozen by `freeze_account_realm_window` at a single durable cut
//! that proves the Account's complete disclosure, delivers the live delta
//! after the head this cursor already delivered (or, without one, the last
//! `max_window_event_count` Commits of the Realm stream), and names a
//! `window_start_basis` only when an exact snapshot already issued to the
//! Account sits at the anchor and is reserved for the window's consumable
//! period; otherwise a limited window is `preview_only`. The window deadline,
//! the basis reservation and the Account cursor that carries the window's
//! progress share one `expires_at_ms`.
//!
//! Each selected visible stream has its own window and basis. The current
//! result retains every stream head disclosed at the same signed cut.

use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountFilter, AccountSubscribeFrame, AccountSubscribeFrameKind, AccountSubscribeRealms,
    RealmSyncEntry,
};
use arkret_models_collaboration::sync_frames::current_states::AccountStateView;
use arkret_models_collaboration::sync_frames::demand_sync::{
    ACCOUNT_SYNC_DEFAULT_MAX_WINDOW_EVENT_COUNT, ACCOUNT_SYNC_MAX_FRAME_BYTES,
    RealmDetailErrorCode, RealmDetailUnavailable,
};
use coland_storage::{AccountDetailProgress, AccountRealmWindowRequest};

use super::*;

/// Consumable period of a frozen window and of its basis reservation. It is
/// the longest a reservation may claim, which is also the Account cursor's
/// own maximum lifetime.
const WINDOW_TTL_MS: i64 = coland_storage::MAX_ACCOUNT_WINDOW_RESERVATION_MS;
/// A delivered window is refrozen once less than this remains, so the cursor
/// lineage that carries it is not forced to expire with the old window.
const WINDOW_RENEW_BEFORE_MS: i64 = WINDOW_TTL_MS / 2;
/// Frame bytes kept for the envelope, cursor, window scalars and any
/// `unavailable` siblings; the atomic window rows get the rest.
const DETAIL_ENVELOPE_RESERVATION: usize = 64 * 1024;

fn control(kind: &str) -> AccountSubscribeFrame {
    serde_json::from_value(json!({ "kind": kind })).expect("closed control frame")
}

/// The part of the stream selection this Station can serve for one Realm.
#[derive(Debug, PartialEq, Eq)]
enum RealmSelection {
    /// Default bounded visible set.
    Default,
    /// Exact caller-selected streams for this Realm.
    Explicit(Vec<arkret_wire::StreamRef>),
    /// `stream_refs` selects none of this Realm's streams: nothing is owed.
    NotSelected,
}

fn realm_selection(filter: &AccountFilter, realm: &RealmId) -> RealmSelection {
    let Some(stream_refs) = &filter.stream_refs else {
        return RealmSelection::Default;
    };
    let selected = stream_refs
        .iter()
        .filter(|stream_ref| stream_ref.realm_id() == Some(realm))
        .cloned()
        .collect::<Vec<_>>();
    if selected.is_empty() {
        RealmSelection::NotSelected
    } else {
        RealmSelection::Explicit(selected)
    }
}

pub(super) async fn sidecar_selection(
    state: &AppState,
    body: &AccountSubscribeParameters,
) -> coland_services::ServiceResult<bool> {
    let Some(filter) = &body.filter else {
        return Ok(false);
    };
    for stream in filter.stream_refs.iter().flatten() {
        if state
            .authority_commits()
            .sidecar_private_realm_id(&stream.scope_ref())
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn private_streams(
    state: &AppState,
    filter: &AccountFilter,
) -> coland_services::ServiceResult<Vec<arkret_wire::StreamRef>> {
    let mut selected = Vec::new();
    for stream in filter.stream_refs.iter().flatten() {
        if state
            .authority_commits()
            .sidecar_private_realm_id(&stream.scope_ref())
            .await?
            .is_some()
        {
            selected.push(stream.clone());
        }
    }
    Ok(selected)
}

async fn private_continuation(
    state: &AppState,
    session: Option<&SessionIdentityState>,
    account: &arkret_wire::AccountId,
    filter: &AccountFilter,
    after: &SyncCursor,
) -> coland_services::ServiceResult<bool> {
    let mut minimum = Vec::new();
    for stream in private_streams(state, filter).await? {
        let Some(sidecar_id) = stream.realm_id() else {
            continue;
        };
        if let Some(progress) = after.detail_positions.get(sidecar_id.as_str()) {
            if progress.stream_heads.len() != 1 || progress.stream_heads[0].stream_ref != stream {
                return Ok(false);
            }
            minimum.extend(progress.stream_heads.iter().cloned());
        }
    }
    if minimum.is_empty() {
        return Ok(true);
    }
    let Some(session) = session else {
        return Ok(false);
    };
    let Some((reader, pcr)) =
        crate::routing::events::pcr_history::private_reader(state, session, account)
            .await
            .map_err(|_| {
                coland_services::ServiceError::SchemaViolation("private reader unavailable".into())
            })?
    else {
        return Ok(false);
    };
    state
        .authority_commits()
        .owner_sidecar_visible_heads(&reader, &pcr, &state.service_core_id(), &minimum)
        .await?;
    Ok(true)
}

/// Only bindings still selected by this request owe minimum-head coverage.
pub(super) async fn continuation_heads_covered(
    state: &AppState,
    session: Option<&SessionIdentityState>,
    account: &arkret_wire::AccountId,
    body: &AccountSubscribeParameters,
    after: &SyncCursor,
) -> coland_services::ServiceResult<bool> {
    let Some(filter) = body.filter.as_ref() else {
        return Ok(true);
    };
    for realm in filter.realm_ids.iter().flatten() {
        let Some(progress) = after.detail_positions.get(realm.as_str()) else {
            continue;
        };
        let selection = realm_selection(filter, realm);
        let (heads, _) = selected_visible_heads(&progress.stream_heads, realm, &selection);
        if heads.is_empty() {
            continue;
        }
        if !state
            .authority_commits()
            .account_continuation_heads_covered(realm, account, &heads)
            .await?
        {
            return Ok(false);
        }
    }
    private_continuation(state, session, account, filter, after).await
}

/// Classify only a completely verified, currently disclosed remote prefix.
/// The verifier has no installation or issuance side effects.
pub(super) async fn continuation_recoverable(
    state: &AppState,
    session: &SessionIdentityState,
    account: &arkret_wire::AccountId,
    body: &AccountSubscribeParameters,
    after: &SyncCursor,
) -> Result<bool, String> {
    let Some(filter) = body.filter.as_ref() else {
        return Ok(false);
    };
    let mut lag = false;
    let mut covered = Vec::new();
    let mut disclosures = Vec::new();

    for realm in filter.realm_ids.iter().flatten() {
        let Some(progress) = after.detail_positions.get(realm.as_str()) else {
            continue;
        };
        let selection = realm_selection(filter, realm);
        let (heads, _) = selected_visible_heads(&progress.stream_heads, realm, &selection);
        if heads.is_empty() {
            continue;
        }
        let material = state
            .authority_commits()
            .realm_state_snapshot_material_for_account(realm, account)
            .await
            .map_err(|error| error.to_string())?
            .ok_or("the continuation has no current Account disclosure")?;
        disclosures.push((realm, material));
        if !state
            .authority_commits()
            .account_continuation_heads_covered(realm, account, &heads)
            .await
            .map_err(|error| error.to_string())?
        {
            lag |= crate::state::account_continuation_recoverable(state, realm, account, &heads)
                .await?;
        } else {
            covered.push((realm, heads));
        }
    }
    for (realm, heads) in covered {
        if !state
            .authority_commits()
            .account_continuation_heads_covered(realm, account, &heads)
            .await
            .map_err(|error| error.to_string())?
        {
            return Err(
                "a covered Account disclosure changed during continuation verification".into(),
            );
        }
    }
    // A later Realm's peer verification must not outlive an earlier cut.
    for (realm, material) in disclosures {
        if state
            .authority_commits()
            .realm_state_snapshot_material_for_account(realm, account)
            .await
            .map_err(|error| error.to_string())?
            .as_ref()
            != Some(&material)
        {
            return Err("an Account disclosure changed during continuation verification".into());
        }
    }
    if sidecar_selection(state, body)
        .await
        .map_err(|error| error.to_string())?
        && !private_continuation(state, Some(session), account, filter, after)
            .await
            .map_err(|error| error.to_string())?
    {
        return Err("private continuation lost its authorized prefix".into());
    }
    Ok(lag)
}

/// Whether a delivered window must be replaced by a newly frozen one.
fn selected_visible_heads(
    visible: &[arkret_wire::CommitStreamHead],
    realm: &RealmId,
    selection: &RealmSelection,
) -> (Vec<arkret_wire::CommitStreamHead>, bool) {
    let mut heads = match selection {
        RealmSelection::Default => visible.to_vec(),
        RealmSelection::Explicit(refs) => refs
            .iter()
            .filter_map(|stream| {
                visible
                    .iter()
                    .find(|head| &head.stream_ref == stream)
                    .cloned()
            })
            .collect(),
        RealmSelection::NotSelected => Vec::new(),
    };
    heads.sort_by_key(|head| {
        arkret_canonical::canonical_json_bytes(&head.stream_ref).unwrap_or_default()
    });
    let limited = matches!(selection, RealmSelection::Default) && heads.len() > 64;
    if limited {
        let realm_ref = arkret_wire::StreamRef::Realm {
            realm_id: realm.clone(),
        };
        let realm_head = heads
            .iter()
            .find(|head| head.stream_ref == realm_ref)
            .cloned();
        heads.retain(|head| head.stream_ref != realm_ref);
        heads.truncate(if realm_head.is_some() { 63 } else { 64 });
        if let Some(realm_head) = realm_head {
            heads.push(realm_head);
        }
        heads.sort_by_key(|head| {
            arkret_canonical::canonical_json_bytes(&head.stream_ref).unwrap_or_default()
        });
    }
    (heads, limited)
}

fn prioritize_private_refresh(
    selected: &mut [arkret_wire::StreamRef],
    positions: &std::collections::BTreeMap<String, AccountDetailProgress>,
) {
    selected.sort_by_key(|stream| {
        // All windows share the same TTL. Probe the least recently frozen
        // first so a busy stream cannot starve a sibling's revocation.
        let previous = stream.realm_id().and_then(|id| positions.get(id.as_str()));
        (
            previous.is_some_and(|p| !p.sidecar_refresh_pending),
            previous.map(|p| p.expires_at_ms),
            stream.clone(),
        )
    });
}

fn audience_changed(
    previous: Option<&coland_storage::SidecarAudienceCut>,
    current: Option<&arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>,
) -> bool {
    previous
        != current
            .map(coland_storage::SidecarAudienceCut::from)
            .as_ref()
}

fn needs_new_window(
    progress: Option<&AccountDetailProgress>,
    generation: u64,
    selected_heads: &[arkret_wire::CommitStreamHead],
    streams_limited: bool,
    now_ms: i64,
) -> bool {
    progress.is_none_or(|progress| {
        progress.sidecar_refresh_pending
            || progress.expires_at_ms - now_ms < WINDOW_RENEW_BEFORE_MS
            || progress.governance_generation != generation
            || progress.streams_limited != streams_limited
            || progress.stream_heads.len() != selected_heads.len()
            || selected_heads.iter().any(|selected| {
                progress
                    .stream_heads
                    .iter()
                    .find(|head| head.stream_ref == selected.stream_ref)
                    != Some(selected)
            })
    })
}

fn unavailable(error_code: RealmDetailErrorCode) -> RealmSyncEntry {
    RealmSyncEntry {
        unavailable: Some(RealmDetailUnavailable { error_code }),
        ..RealmSyncEntry::default()
    }
}

/// The window, its rows, and the typed current of the same proved cut. The
/// current is the Station's result at the window head: it never depends on
/// the window start, so a `preview_only` window still carries it and the
/// client decides what it may install.
fn window_entry(
    realm: &RealmId,
    window: coland_storage::AccountRealmWindow,
    cursor: &str,
    baseline_revision: Option<u64>,
    whole_coverage: bool,
) -> RealmSyncEntry {
    let mut windows = vec![window.window];
    windows.extend(window.additional_windows);
    windows.sort_by_key(|entry| {
        arkret_canonical::canonical_json_bytes(&entry.stream_ref).unwrap_or_default()
    });
    RealmSyncEntry {
        baseline: baseline_revision.map(|cut_revision| {
            arkret_models_collaboration::sync_frames::account_subscribe::RealmDetailBaseline {
                snapshot_cursor: format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()),
                cut_revision,
                coverage: arkret_models_collaboration::sync_frames::current_states::AccountCurrentCoverage {
                    realm_id: realm.clone(),
                    stream_heads: window.current_stream_heads.clone(),
                    complete_for_authorized_streams: whole_coverage,
                },
                complete: whole_coverage,
            }
        }),
        streams: Some(windows),
        streams_limited: window.streams_limited.then_some(true),
        window_snapshot_cursor: Some(cursor.to_owned()),
        current: Some(AccountStateView {
            realm_id: realm.clone(),
            governance_generation: window.governance_generation,
            stream_heads: window.current_stream_heads,
            entries: window.current_state_entries,
        }),
        committed_events: Some(window.committed_events),
        ..RealmSyncEntry::default()
    }
}

/// Order the requested Realms so the scan resumes after the Realm the
/// previous detail frame answered.
fn round_robin(mut realms: Vec<RealmId>, last: Option<&str>) -> Vec<RealmId> {
    realms.sort();
    realms.dedup();
    let start = realms
        .iter()
        .position(|realm| last.is_none_or(|last| realm.as_str() > last))
        .unwrap_or(0);
    realms.rotate_left(start);
    realms
}

enum Freeze {
    Window(
        Box<RealmSyncEntry>,
        AccountDetailProgress,
        Option<Box<coland_storage::OwnerSidecarWindowPublication>>,
    ),
    Unavailable(RealmDetailErrorCode),
}

async fn freeze(
    state: &AppState,
    owner: Option<&coland_storage::OwnerSidecarHistoryReader>,
    account: &arkret_wire::AccountId,
    realm: &RealmId,
    max_window_event_count: u32,
    delivered_heads: Vec<arkret_wire::CommitStreamHead>,
    selected_stream_refs: Option<Vec<arkret_wire::StreamRef>>,
) -> Result<Freeze, String> {
    // Reserve the Account-summary cut first (0441): the reservation keeps
    // it readable until the cursor that carries `retained_revision` is saved.
    let (retained_revision, _) = state
        .sync()
        .account_sync_watermarks()
        .await
        .map_err(|error| error.to_string())?;
    let now_ms = arkret_canonical::Timestamp::now().as_millisecond();
    let window_cursor =
        arkret_wire::Cursor::new(format!("ak:cursor:{}", uuid::Uuid::now_v7().as_simple()))
            .map_err(|error| error.to_string())?;
    let expires_at_ms = now_ms + WINDOW_TTL_MS;
    let request = AccountRealmWindowRequest {
        realm_id: realm.clone(),
        account: account.clone(),
        issuer: state.service_core_id(),
        max_window_event_count,
        window_cursor: window_cursor.as_str().to_owned(),
        expires_at_ms,
        now_ms,
        byte_budget: ACCOUNT_SYNC_MAX_FRAME_BYTES - DETAIL_ENVELOPE_RESERVATION,
        delivered_heads,
        selected_stream_refs,
    };
    let baseline_revision = if request.delivered_heads.is_empty() {
        Some(u64::try_from(retained_revision).map_err(|error| error.to_string())?)
    } else {
        None
    };
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(|error| error.to_string())?;
    let signing_key = state.station_signing_key();
    let commits = state.authority_commits();
    let freeze_window = || async {
        match owner {
            Some(reader) => {
                commits
                    .freeze_owner_sidecar_window(
                        reader,
                        &request,
                        &verification_method,
                        signing_key.as_ref(),
                        crate::wire::now(),
                    )
                    .await
            }
            None => {
                commits
                    .freeze_account_realm_window(
                        &request,
                        &verification_method,
                        signing_key.as_ref(),
                        crate::wire::now(),
                    )
                    .await
            }
        }
    };
    let mut frozen = freeze_window().await;
    if owner.is_none()
        && baseline_revision.is_some()
        && frozen.as_ref().is_err_and(|error| {
            error.conflict_code() == Some(coland_storage::ConflictCode::DependencyMissing)
        })
        && commits
            .current_authority(realm)
            .await
            .map_err(|error| error.to_string())?
            .is_some_and(|authority| authority.service_id != state.service_core_id())
    {
        if crate::state::refresh_account_snapshot(state, realm, account)
            .await
            .is_err()
        {
            return Ok(Freeze::Unavailable(
                RealmDetailErrorCode::TemporarilyUnavailable,
            ));
        }
        frozen = freeze_window().await;
    }
    match frozen {
        Ok(Some(mut window)) => {
            let publication = window.owner_publication.take();
            let heads = std::iter::once(&window.window)
                .chain(window.additional_windows.iter())
                .map(|entry| arkret_wire::CommitStreamHead {
                    stream_ref: entry.stream_ref.clone(),
                    stream_position: entry.next_position - 1,
                    commit_id: entry.head_commit_ref.clone(),
                })
                .collect();
            let progress = AccountDetailProgress {
                sidecar_audience: None,
                sidecar_refresh_pending: false,
                window_cursor: window_cursor.clone(),
                expires_at_ms,
                retained_revision,
                governance_generation: window.governance_generation,
                stream_heads: heads,
                streams_limited: window.streams_limited,
            };
            Ok(Freeze::Window(
                Box::new(window_entry(
                    realm,
                    window,
                    window_cursor.as_str(),
                    baseline_revision,
                    owner.is_none(),
                )),
                progress,
                publication.map(Box::new),
            ))
        }
        Ok(None) => Ok(Freeze::Unavailable(RealmDetailErrorCode::NotFound)),
        Err(coland_services::ServiceError::SchemaViolation(reason)) => {
            tracing::info!(%reason, realm_id = %realm, "Account window cannot be proved at this cut");
            Ok(Freeze::Unavailable(if reason.contains("byte budget") {
                RealmDetailErrorCode::LimitExceeded
            } else {
                RealmDetailErrorCode::TemporarilyUnavailable
            }))
        }
        Err(error)
            if matches!(
                error.conflict_code(),
                Some(
                    coland_storage::ConflictCode::TemporarilyUnavailable
                        | coland_storage::ConflictCode::DependencyMissing
                )
            ) =>
        {
            Ok(Freeze::Unavailable(
                RealmDetailErrorCode::TemporarilyUnavailable,
            ))
        }
        Err(error) => Err(error.to_string()),
    }
}

/// Answer the requested Realm details before the account-global turn.
///
/// Returns `None` when no requested Realm owes a new window, so the global
/// channels get their turn. A newly frozen window is always delivered; an
/// `unavailable` answer is repeated only on a detail turn, so a Realm that
/// cannot be served never starves the global channels.
pub(super) async fn frame(
    state: &AppState,
    session: Option<&SessionIdentityState>,
    body: &AccountSubscribeParameters,
    after: &SyncCursor,
    owner_publication: &mut Option<coland_storage::OwnerSidecarWindowPublication>,
) -> Result<Option<AccountSubscribeFrame>, Box<arkret_wire::Problem>> {
    let Some(filter) = body.filter.as_ref() else {
        return Ok(None);
    };
    let realms = filter.realm_ids.clone().unwrap_or_default();
    let has_sidecar = sidecar_selection(state, body)
        .await
        .map_err(|_| Box::new(continuation_unavailable()))?;
    if realms.is_empty() && !has_sidecar {
        return Ok(None);
    }
    let Some(session) = session else {
        return Ok(Some(control("unauthorized")));
    };
    let account = match crate::routing::identity::session_actor::session_actor_from_credential(
        state, session,
    ) {
        Ok(actor) => actor.as_account_id().cloned(),
        Err(_) => return Ok(Some(control("unauthorized"))),
    };
    let max_window_event_count = filter
        .max_window_event_count
        .unwrap_or(ACCOUNT_SYNC_DEFAULT_MAX_WINDOW_EVENT_COUNT);
    let report_unavailable = after.detail_turn || body.after.is_none();
    let now_ms = arkret_canonical::Timestamp::now().as_millisecond();
    let mut positions = after.detail_positions.clone();
    if let Some(account) = &account
        && has_sidecar
    {
        use arkret_models_collaboration::sync_frames::account_subscribe::SidecarSyncEntry;
        let Some((reader, pcr)) =
            crate::routing::events::pcr_history::private_reader(state, session, account)
                .await
                .map_err(|_| Box::new(continuation_unavailable()))?
        else {
            return Ok(Some(control("unauthorized")));
        };
        let visible = state
            .authority_commits()
            .owner_sidecar_visible_heads(&reader, &pcr, &state.service_core_id(), &[])
            .await
            .map_err(|_| Box::new(continuation_unavailable()))?;
        let mut selected = private_streams(state, filter)
            .await
            .map_err(|_| Box::new(continuation_unavailable()))?;
        if selected
            .iter()
            .any(|stream| !visible.iter().any(|h| h.stream_ref == *stream))
        {
            return Err(Box::new(arkret_wire::Problem::from_code(
                "capability_denied",
                "private selection is unavailable",
            )));
        }
        prioritize_private_refresh(&mut selected, &positions);
        for stream in selected {
            let Some(sidecar_id) = stream.realm_id() else {
                continue;
            };
            let key = sidecar_id.to_string();
            let prior = positions.get(&key);
            let heads = visible
                .iter()
                .filter(|h| h.stream_ref == stream)
                .cloned()
                .collect::<Vec<_>>();
            if !needs_new_window(prior, 0, &heads, false, now_ms) {
                // The business head can stay fixed through a protection change,
                // loss of eligibility, or a new admission generation.
                let current = state
                    .authority_commits()
                    .owner_sidecar_audience(&reader, &stream, &state.service_core_id())
                    .await
                    .map_err(|_| Box::new(continuation_unavailable()))?;
                if !audience_changed(
                    prior.and_then(|p| p.sidecar_audience.as_ref()),
                    current.as_ref(),
                ) {
                    continue;
                }
            }

            let delivered = prior.map_or_else(Vec::new, |p| p.stream_heads.clone());
            let Ok(Freeze::Window(mut detail, mut progress, Some(publication))) = freeze(
                state,
                Some(&reader),
                account,
                &pcr,
                max_window_event_count,
                delivered,
                Some(vec![stream.clone()]),
            )
            .await
            else {
                return Err(Box::new(continuation_unavailable()));
            };
            let mut windows = detail.streams.take().unwrap_or_default();
            if windows.len() != 1 || windows[0].stream_ref != stream {
                return Err(Box::new(continuation_unavailable()));
            }
            let audience = publication.audience_state.as_ref();
            if audience.is_some_and(|cut| {
                &cut.realm_id != sidecar_id || cut.governance_station_id != state.service_core_id()
            }) {
                return Err(Box::new(continuation_unavailable()));
            }
            progress.sidecar_audience = audience.map(coland_storage::SidecarAudienceCut::from);
            let audience_state = audience
                .cloned()
                .map(crate::routing::identity::agents::sidecar::sign_audience(
                    state,
                ))
                .transpose()
                .map_err(|_| Box::new(continuation_unavailable()))?;
            let entry = SidecarSyncEntry {
                audience_state,
                window: windows.remove(0),
                committed_events: detail.committed_events.take().unwrap_or_default(),
            };
            positions.insert(key, progress);
            let filter_value = sync_filter_value(body.filter.as_ref());
            let cursor = cursor::sync_token_for_account_positions(
                state,
                Some(session),
                filter_value.as_ref(),
                after.positions.clone(),
                after.account_positions.clone(),
                after.to_device_position,
                after.account_summary_position,
                after.account_data_change_position,
                after.global_baseline.clone(),
                positions,
                false,
                after.detail_next_realm.clone(),
                &after.input_authorities,
                after.to_device_ack.as_deref(),
            )
            .await
            .map_err(cursor::issuance_problem)?;
            let mut frame = account_checkpoint_frame(Some(cursor));
            frame.kind = AccountSubscribeFrameKind::Delta;
            frame.sidecar_windows = Some(vec![entry]);
            if frame.validate().is_err()
                || arkret_canonical::canonical_json_bytes(&frame)
                    .map_or(true, |bytes| bytes.len() > ACCOUNT_SYNC_MAX_FRAME_BYTES)
            {
                return Err(Box::new(continuation_unavailable()));
            }
            *owner_publication = Some(*publication);
            return Ok(Some(frame));
        }
    }
    if session.agent_session().is_some() {
        return Ok(None);
    }
    let mut entries = BTreeMap::new();
    let mut last_realm = None;
    let mut delivered_window = false;
    for realm in round_robin(realms, after.detail_next_realm.as_deref()) {
        let selection = realm_selection(filter, &realm);
        if selection == RealmSelection::NotSelected {
            continue;
        }
        let joined = match account.as_ref() {
            Some(account) if !is_realm_deleted(state, realm.as_str()).await => {
                match crate::routing::realm_state_snapshot::account_is_joined_member(
                    state,
                    realm.as_str(),
                    account,
                )
                .await
                {
                    Ok(joined) => joined,
                    Err(error) => {
                        tracing::warn!(%error, realm_id = %realm, "Account membership proof unavailable");
                        if report_unavailable {
                            entries.insert(
                                realm.to_string(),
                                unavailable(RealmDetailErrorCode::TemporarilyUnavailable),
                            );
                            last_realm = Some(realm.to_string());
                        }
                        continue;
                    }
                }
            }
            _ => false,
        };
        let code = match (selection, account.as_ref()) {
            (RealmSelection::NotSelected, _) => continue,
            (RealmSelection::Default | RealmSelection::Explicit(_), None) => {
                Some(RealmDetailErrorCode::NotFound)
            }
            (RealmSelection::Default | RealmSelection::Explicit(_), Some(_)) if !joined => {
                Some(RealmDetailErrorCode::NotFound)
            }
            (selection, Some(account)) => {
                // Decide wakeups from this Account's proved visible set. A
                // newly visible Sidecar can establish position 0 without moving
                // the Realm head; unfiltered frontier activity may disclose
                // private stream existence through timing.
                let heads = state
                    .authority_commits()
                    .realm_state_snapshot_material_for_account(&realm, account)
                    .await
                    .map(|cut| cut.map(|m| (m.governance_generation, m.visible_stream_heads)));
                let (generation, visible_heads) = match heads {
                    Ok(Some(cut)) => cut,
                    Ok(None) => {
                        positions.remove(realm.as_str());
                        if report_unavailable {
                            entries.insert(
                                realm.to_string(),
                                unavailable(RealmDetailErrorCode::NotFound),
                            );
                            last_realm = Some(realm.to_string());
                        }
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, realm_id = %realm, "Account visible stream heads unavailable");
                        if report_unavailable {
                            entries.insert(
                                realm.to_string(),
                                unavailable(RealmDetailErrorCode::TemporarilyUnavailable),
                            );
                            last_realm = Some(realm.to_string());
                        }
                        continue;
                    }
                };
                let (selected_heads, streams_limited) =
                    selected_visible_heads(&visible_heads, &realm, &selection);
                if session.agent_session().is_some()
                    && matches!(&selection, RealmSelection::Explicit(targets) if selected_heads.len() != targets.len())
                {
                    return Err(Box::new(arkret_wire::Problem::from_code(
                        "capability_denied",
                        "the complete private stream selection is unavailable",
                    )));
                }
                let delivered = positions.get(realm.as_str());
                if !needs_new_window(
                    delivered,
                    generation,
                    &selected_heads,
                    streams_limited,
                    now_ms,
                ) {
                    continue;
                }
                let delivered_heads =
                    delivered.map_or_else(Vec::new, |progress| progress.stream_heads.clone());
                let selected_stream_refs = match selection {
                    RealmSelection::Explicit(refs) => Some(refs),
                    _ => None,
                };
                match freeze(
                    state,
                    None,
                    account,
                    &realm,
                    max_window_event_count,
                    delivered_heads,
                    selected_stream_refs,
                )
                .await
                {
                    Ok(Freeze::Window(entry, progress, _)) => {
                        positions.insert(realm.to_string(), progress);
                        entries.insert(realm.to_string(), *entry);
                        last_realm = Some(realm.to_string());
                        delivered_window = true;
                        // One atomic window per frame keeps every window
                        // inside the frame budget it was frozen against.
                        break;
                    }
                    Ok(Freeze::Unavailable(code)) => Some(code),
                    Err(error) => {
                        tracing::warn!(%error, realm_id = %realm, "Account window freeze failed");
                        Some(RealmDetailErrorCode::TemporarilyUnavailable)
                    }
                }
            }
        };
        if let Some(code) = code {
            if code == RealmDetailErrorCode::NotFound {
                positions.remove(realm.as_str());
            }
            if report_unavailable {
                entries.insert(realm.to_string(), unavailable(code));
                last_realm = Some(realm.to_string());
            }
        }
    }
    if !delivered_window && !report_unavailable {
        return Ok(None);
    }
    if entries.is_empty() {
        return Ok(None);
    }
    let filter_value = sync_filter_value(body.filter.as_ref());
    let cursor = match cursor::sync_token_for_account_positions(
        state,
        Some(session),
        filter_value.as_ref(),
        after.positions.clone(),
        after.account_positions.clone(),
        after.to_device_position,
        after.account_summary_position,
        after.account_data_change_position,
        after.global_baseline.clone(),
        positions,
        false,
        last_realm,
        &after.input_authorities,
        after.to_device_ack.as_deref(),
    )
    .await
    {
        Ok(cursor) => cursor,
        Err(error) => {
            tracing::warn!(?error, "Realm detail continuation unavailable");
            return Err(cursor::issuance_problem(error));
        }
    };
    let frame = AccountSubscribeFrame {
        sidecar_windows: None,
        sidecar_admissions: None,
        kind: AccountSubscribeFrameKind::Delta,
        cursor: Some(cursor),
        realms_page: Some(AccountSubscribeRealms { entries }),
        to_device: None,
        device_lists: None,
        account_data: None,

        notifications: None,
        priority: None,
        reconnect_after_ms: None,
        realm_list: None,
        realm_list_changes: None,
        baseline: None,
        realm_invalidations: None,
    };
    if frame.validate().is_err()
        || arkret_canonical::canonical_json_bytes(&frame)
            .map_or(true, |bytes| bytes.len() > ACCOUNT_SYNC_MAX_FRAME_BYTES)
    {
        // The freeze budget must make this unreachable; never emit a frame
        // the closed contract or its byte bound would reject.
        tracing::error!("Realm detail frame failed its own closed contract");
        return Err(Box::new(continuation_unavailable()));
    }
    Ok(Some(frame))
}

fn continuation_unavailable() -> arkret_wire::Problem {
    arkret_wire::Problem::from_code(
        "temporarily_unavailable",
        "Account detail cut could not be proved",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn realm(seed: u8) -> RealmId {
        RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [seed; 32],
        ))
    }

    fn head(realm: &RealmId, position: u64, seed: u8) -> arkret_wire::CommitStreamHead {
        arkret_wire::CommitStreamHead {
            stream_ref: arkret_wire::StreamRef::Realm {
                realm_id: realm.clone(),
            },
            stream_position: position,
            commit_id: arkret_wire::StreamCommitId::from_digest([seed; 32]),
        }
    }

    fn filter(value: Value) -> AccountFilter {
        let filter: AccountFilter = serde_json::from_value(value).unwrap();
        filter.validate().unwrap();
        filter
    }

    #[test]
    fn stream_selection_keeps_explicit_scopes() {
        let (a, b) = (realm(1), realm(2));
        let sidecar = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [9; 32],
        ));
        let default = filter(json!({"realm_ids": [a, b]}));
        assert_eq!(realm_selection(&default, &a), RealmSelection::Default);
        let only_a = filter(json!({
            "realm_ids": [a, b],
            "stream_refs": [{"kind": "realm", "realm_id": a}],
        }));
        assert_eq!(
            realm_selection(&only_a, &a),
            RealmSelection::Explicit(vec![arkret_wire::StreamRef::Realm {
                realm_id: a.clone()
            }])
        );
        assert_eq!(realm_selection(&only_a, &b), RealmSelection::NotSelected);
        let with_sidecar = filter(json!({
            "realm_ids": [a],
            "stream_refs": [
                {"kind": "realm", "realm_id": a},
                {"kind": "realm", "realm_id": sidecar},
            ],
        }));
        assert_eq!(
            realm_selection(&with_sidecar, &a),
            RealmSelection::Explicit(vec![arkret_wire::StreamRef::Realm {
                realm_id: a.clone()
            },])
        );
    }

    #[test]
    fn a_delivered_window_is_refrozen_on_generation_head_or_expiry_change() {
        let a = realm(1);
        let now = 1_000_000_000;
        let heads = vec![head(&a, 8, 3)];
        let progress = AccountDetailProgress {
            sidecar_audience: None,
            sidecar_refresh_pending: false,
            window_cursor: arkret_wire::Cursor::new("ak:cursor:window".to_owned()).unwrap(),
            expires_at_ms: now + WINDOW_TTL_MS,
            retained_revision: 4,
            governance_generation: 0,
            stream_heads: heads.clone(),
            streams_limited: false,
        };
        assert!(needs_new_window(None, 0, &heads, false, now));
        assert!(!needs_new_window(Some(&progress), 0, &heads, false, now));
        assert!(needs_new_window(Some(&progress), 1, &heads, false, now));
        assert!(needs_new_window(
            Some(&progress),
            0,
            &[head(&a, 9, 4)],
            false,
            now
        ));
        let sidecar = RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [9; 32],
        ));
        let sidecar_head = arkret_wire::CommitStreamHead {
            stream_ref: arkret_wire::StreamRef::Realm { realm_id: sidecar },
            stream_position: 0,
            commit_id: arkret_wire::StreamCommitId::from_digest([10; 32]),
        };
        // A first Sidecar event establishes a new visible stream without moving
        // the already delivered Realm head. The account-visible cut wakes it.
        let (selected, limited) = selected_visible_heads(
            &[heads[0].clone(), sidecar_head.clone()],
            &a,
            &RealmSelection::Default,
        );
        assert!(needs_new_window(
            Some(&progress),
            0,
            &selected,
            limited,
            now
        ));
        // An undisclosed Sidecar is absent from the account-visible material.
        let (selected, limited) = selected_visible_heads(&heads, &a, &RealmSelection::Default);
        assert!(!needs_new_window(
            Some(&progress),
            0,
            &selected,
            limited,
            now
        ));
        let (selected, limited) = selected_visible_heads(
            &[heads[0].clone(), sidecar_head.clone()],
            &a,
            &RealmSelection::Explicit(vec![sidecar_head.stream_ref.clone()]),
        );
        assert_eq!(selected, vec![sidecar_head]);
        assert!(needs_new_window(
            Some(&progress),
            0,
            &selected,
            limited,
            now
        ));
        assert!(needs_new_window(Some(&progress), 0, &heads, true, now));
        assert!(needs_new_window(
            Some(&progress),
            0,
            &heads,
            false,
            now + WINDOW_TTL_MS - WINDOW_RENEW_BEFORE_MS + 1,
        ));
    }

    #[test]
    fn reconnect_pages_all_64_private_streams_without_replaying_heads() {
        let mut selected = (1..=64)
            .map(|seed| head(&realm(seed), 8, seed).stream_ref)
            .collect::<Vec<_>>();
        let mut positions = std::collections::BTreeMap::new();
        for seed in 1..=64 {
            let id = realm(seed);
            positions.insert(
                id.to_string(),
                AccountDetailProgress {
                    sidecar_audience: None,
                    sidecar_refresh_pending: true,
                    window_cursor: arkret_wire::Cursor::new("ak:cursor:window".to_owned()).unwrap(),
                    expires_at_ms: 1_000_000_000,
                    retained_revision: 4,
                    governance_generation: 0,
                    stream_heads: vec![head(&id, 8, seed)],
                    streams_limited: false,
                },
            );
        }
        for _ in 0..64 {
            prioritize_private_refresh(&mut selected, &positions);
            let key = selected[0].realm_id().unwrap().as_str();
            let prior = positions.get_mut(key).unwrap();
            assert!(needs_new_window(
                Some(prior),
                0,
                &prior.stream_heads,
                false,
                1
            ));
            prior.sidecar_refresh_pending = false;
            assert!(!needs_new_window(
                Some(prior),
                0,
                &prior.stream_heads,
                false,
                1
            ));
            positions = serde_json::from_slice(&serde_json::to_vec(&positions).unwrap()).unwrap();
        }
        assert!(positions.values().all(|p| !p.sidecar_refresh_pending));
        let busy = selected[0].clone();
        positions
            .get_mut(busy.realm_id().unwrap().as_str())
            .unwrap()
            .expires_at_ms += 1;
        prioritize_private_refresh(&mut selected, &positions);
        assert_eq!(selected.last(), Some(&busy));
    }

    #[test]
    fn fixed_business_head_tracks_authority_changes_but_ignores_resigning() {
        use arkret_models_collaboration::sidecar::SidecarAudienceUnsigned;
        use arkret_models_kernel::sidecar_types::SidecarEncryptionMode;
        let hash = |seed| arkret_wire::Hash::new(arkret_canonical::sha256_digest(&[seed])).unwrap();
        let mut current = SidecarAudienceUnsigned {
            realm_id: realm(1),
            participant_authority_digest: hash(1),
            audience_revision: 7,
            encryption_mode: SidecarEncryptionMode::PlaintextAllowed,
            confirmation_pending: false,
            governance_station_id: arkret_wire::DidCoreId::new(
                "ak:did_core:web:station.example".to_owned(),
            )
            .unwrap(),
            issued_at: arkret_canonical::Timestamp::now(),
        };
        let cut = coland_storage::SidecarAudienceCut::from(&current);
        assert!(audience_changed(None, Some(&current)));
        assert!(audience_changed(Some(&cut), None));
        assert!(!audience_changed(None, None));
        current.issued_at += jiff::SignedDuration::from_secs(1);
        assert!(!audience_changed(Some(&cut), Some(&current)));
        for changed in [
            SidecarAudienceUnsigned {
                audience_revision: 8,
                ..current.clone()
            },
            SidecarAudienceUnsigned {
                participant_authority_digest: hash(2),
                ..current.clone()
            },
            SidecarAudienceUnsigned {
                confirmation_pending: true,
                ..current.clone()
            },
            SidecarAudienceUnsigned {
                encryption_mode: SidecarEncryptionMode::MlsRequired,
                ..current
            },
        ] {
            assert!(audience_changed(Some(&cut), Some(&changed)));
        }
        let value = serde_json::to_value(&cut).unwrap();
        assert_eq!(value["audience_revision"], "7");
        assert_eq!(
            serde_json::from_value::<coland_storage::SidecarAudienceCut>(value).unwrap(),
            cut
        );
    }

    #[test]
    fn detail_progress_is_closed_and_carries_the_retention_floor() {
        let a = realm(1);
        let progress = AccountDetailProgress {
            sidecar_audience: None,
            sidecar_refresh_pending: false,
            window_cursor: arkret_wire::Cursor::new("ak:cursor:window".to_owned()).unwrap(),
            expires_at_ms: 7,
            retained_revision: 4,
            governance_generation: 0,
            stream_heads: vec![head(&a, 8, 3)],
            streams_limited: false,
        };
        let value = serde_json::to_value(&progress).unwrap();
        assert_eq!(value["retained_revision"], 4);
        assert_eq!(value["governance_generation"], 0);
        let mut open = value.clone();
        open["timeline_limit"] = json!(20);
        assert!(serde_json::from_value::<AccountDetailProgress>(open).is_err());
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove("retained_revision");
        assert!(serde_json::from_value::<AccountDetailProgress>(missing).is_err());
        let mut missing_generation = value;
        missing_generation
            .as_object_mut()
            .unwrap()
            .remove("governance_generation");
        assert!(serde_json::from_value::<AccountDetailProgress>(missing_generation).is_err());
    }

    #[test]
    fn round_robin_resumes_after_the_last_answered_realm() {
        let (a, b, c) = (realm(1), realm(2), realm(3));
        let mut sorted = vec![a.clone(), b.clone(), c.clone()];
        sorted.sort();
        let order = round_robin(sorted.clone(), Some(sorted[0].as_str()));
        assert_eq!(
            order,
            vec![sorted[1].clone(), sorted[2].clone(), sorted[0].clone()]
        );
        assert_eq!(
            round_robin(sorted.clone(), Some(sorted[2].as_str())),
            sorted
        );
        assert_eq!(round_robin(vec![c, a, b], None), sorted);
    }

    #[test]
    fn unavailable_details_are_exclusive_closed_entries() {
        let entry = serde_json::to_value(unavailable(RealmDetailErrorCode::TemporarilyUnavailable))
            .unwrap();
        assert_eq!(
            entry,
            json!({"unavailable": {"error_code": "temporarily_unavailable"}})
        );
    }
}
