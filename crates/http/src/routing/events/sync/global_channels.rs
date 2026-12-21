use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountDataContainer, AccountSubscribeDeviceListChanges, NotificationContainer,
    StationCasAccountDataContainer, StationCasAccountDataRemoval,
};
use arkret_models_collaboration::sync_frames::demand_sync::{
    AccountBaselineChannel, AccountBaselineSegment,
};

use super::*;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobalProgress {
    snapshot_cursor: arkret_wire::Cursor,
    snapshot_watermark: i64,
    snapshot_expires_at_ms: i64,
    offsets: BTreeMap<String, String>,
    completed: BTreeSet<String>,
    positions: BTreeMap<String, i64>,
}

pub(crate) struct GlobalDelta {
    pub context: Value,
    pub baseline: Option<AccountBaselineSegment>,
    pub account_data: AccountDataContainer,
    pub notifications: NotificationContainer,
    pub device_lists: AccountSubscribeDeviceListChanges,
}

#[derive(Debug)]
pub(crate) enum GlobalReadError {
    ResyncRequired,
    Cursor(SyncCursorError),
    Unavailable(String),
}

impl From<String> for GlobalReadError {
    fn from(message: String) -> Self {
        Self::Unavailable(message)
    }
}

impl From<&str> for GlobalReadError {
    fn from(message: &str) -> Self {
        Self::Unavailable(message.to_owned())
    }
}

impl From<SyncCursorError> for GlobalReadError {
    fn from(error: SyncCursorError) -> Self {
        Self::Cursor(error)
    }
}

fn global_baseline_complete(progress: &GlobalProgress) -> bool {
    global_baseline_complete_channels(&progress.completed)
}

pub(super) fn global_baseline_complete_channels(completed: &BTreeSet<String>) -> bool {
    let required = vec![
        "account_data_events",
        "station_cas",
        "notifications",
        "device_lists",
    ];

    required
        .into_iter()
        .all(|channel| completed.contains(channel))
}

pub(crate) async fn read(
    state: &AppState,
    session: &SessionIdentityState,
    after: &SyncCursor,
    initial_snapshot: Option<(i64, i64)>,
) -> Result<GlobalDelta, GlobalReadError> {
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)
            .map_err(|_| "invalid account actor".to_owned())?;
    let actor_key = actor.canonical_key().map_err(|error| error.to_string())?;
    // Authentication already revalidates the human device authorization on
    // every request. Agent and recovery credentials must not receive this
    // controller-holder-private projection.

    let watermark = state
        .sync()
        .account_global_watermark()
        .await
        .map_err(|error| error.to_string())?;
    let mut progress = if let Some(context) = &after.global_baseline {
        serde_json::from_value::<GlobalProgress>(context.clone())
            .map_err(|_| GlobalReadError::ResyncRequired)?
    } else {
        GlobalProgress {
            snapshot_cursor: arkret_wire::Cursor::new(format!(
                "ak:cursor:{}",
                uuid::Uuid::now_v7().simple()
            ))
            .map_err(|error| error.to_string())?,
            snapshot_watermark: initial_snapshot.map_or(watermark, |(cut, _)| cut),
            snapshot_expires_at_ms: initial_snapshot.map_or_else(
                || arkret_canonical::Timestamp::now().as_millisecond() + 3_600_000,
                |(_, deadline)| deadline,
            ),
            offsets: BTreeMap::new(),
            completed: BTreeSet::new(),
            positions: BTreeMap::new(),
        }
    };
    if !global_baseline_complete(&progress)
        && progress.snapshot_expires_at_ms <= arkret_canonical::Timestamp::now().as_millisecond()
    {
        return Err(GlobalReadError::ResyncRequired);
    }
    let mut account_data = AccountDataContainer::default();
    let mut cas = StationCasAccountDataContainer::default();
    let mut notifications = NotificationContainer::default();
    let mut device_lists = AccountSubscribeDeviceListChanges {
        changed_ids: Vec::new(),
        left_ids: Vec::new(),
    };

    let mut channels = Vec::new();
    let mut completed_channels = Vec::new();
    let mut remaining_bytes = 6 * 1024 * 1024;
    let channel_defs = vec![
        (
            "account_data_events",
            AccountBaselineChannel::AccountDataEvents,
        ),
        ("station_cas", AccountBaselineChannel::StationCas),
        ("notifications", AccountBaselineChannel::Notifications),
        ("device_lists", AccountBaselineChannel::DeviceLists),
    ];

    for (name, channel) in channel_defs {
        let baseline = !progress.completed.contains(name);
        let cut = if baseline {
            progress.snapshot_watermark
        } else {
            watermark
        };
        let position = progress
            .positions
            .get(name)
            .copied()
            .unwrap_or(progress.snapshot_watermark);
        let offset = progress.offsets.get(name).cloned().unwrap_or_default();
        let rows = state
            .sync()
            .account_global_page(
                &actor_key,
                name,
                cut,
                &offset,
                (!baseline).then_some(position),
                101,
            )
            .await
            .map_err(|error| error.to_string())?;
        let mut consumed = 0usize;
        let mut by_key = BTreeMap::new();

        for row in &rows {
            if row.payload.get("_oversized").and_then(Value::as_bool) == Some(true) {
                return Err("one account-global value exceeds the byte budget".into());
            }
            if row.payload.get("_budget_boundary").is_some() {
                break;
            }
            if consumed >= 100 {
                break;
            }
            // A removal needs its immediate predecessor. Never coalesce two
            // changes to one station register across that revision boundary.
            if !baseline && name == "station_cas" && by_key.contains_key(&row.item_key) {
                break;
            }
            let mut payload = row.payload.clone();
            let mut bytes = arkret_canonical::canonical_json_bytes(&payload)
                .map_err(|error| error.to_string())?
                .len()
                + 256;
            if bytes > remaining_bytes
                && name == "notifications"
                && payload.get("action").and_then(Value::as_str) == Some("upsert")
                && payload
                    .get_mut("data")
                    .and_then(Value::as_object_mut)
                    .is_some_and(|data| data.remove("preview").is_some())
            {
                bytes = arkret_canonical::canonical_json_bytes(&payload)
                    .map_err(|error| error.to_string())?
                    .len()
                    + 256;
            }
            if bytes > remaining_bytes {
                if consumed == 0 && remaining_bytes == 6 * 1024 * 1024 {
                    return Err("account global item exceeds frame byte budget".into());
                }
                break;
            }
            remaining_bytes -= bytes;
            consumed += 1;
            if baseline {
                progress
                    .offsets
                    .insert(name.to_owned(), row.item_key.clone());
            } else {
                progress.positions.insert(name.to_owned(), row.revision);
            }

            by_key.insert(row.item_key.clone(), (row.deleted, payload));
        }
        let terminal_page = consumed == rows.len() && rows.len() < 101;
        if baseline {
            channels.push(channel);

            if terminal_page {
                progress.completed.insert(name.to_owned());
                progress.positions.insert(name.to_owned(), cut);
                progress.offsets.remove(name);
                completed_channels.push(channel);
            }
        } else {
            if terminal_page {
                progress.positions.insert(name.to_owned(), cut);
            }
        }
        for (deleted, payload) in by_key.into_values() {
            if baseline && deleted {
                continue;
            }
            match name {
                "account_data_events" => {
                    if payload["source"] == "invalidated" {
                        return Err(GlobalReadError::ResyncRequired);
                    }
                    let event: arkret_wire::Event =
                        serde_json::from_value(payload["value"].clone())
                            .map_err(|error| error.to_string())?;
                    let key = event
                        .payload
                        .get("key")
                        .and_then(Value::as_str)
                        .ok_or("account data key absent")?;
                    if event.actor_id!=actor || crate::routing::identity::account_data::is_service_internal_account_data_key(key) || (session.agent_session().is_some() && crate::routing::identity::account_data::is_controller_private_account_data_key(key)) {continue;}
                    account_data.events.push(event);
                }

                "station_cas" => {
                    let key = payload["account_data_key"]
                        .as_str()
                        .ok_or("CAS key absent")?;
                    if !crate::routing::identity::account_data::is_station_cas_account_data_key(key)
                    {
                        continue;
                    }
                    let revision = payload["revision"].as_u64().ok_or("CAS revision absent")?;
                    let updated_at = serde_json::from_value(payload["updated_at"].clone())
                        .map_err(|error| error.to_string())?;
                    if deleted || (!baseline && payload.get("dismiss_entry_key").is_some()) {
                        cas.removals.push(StationCasAccountDataRemoval {
                            account_data_key: key.to_owned(),
                            dismiss_entry_key: payload
                                .get("dismiss_entry_key")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            expected_entry_revision: payload
                                .get("expected_entry_revision")
                                .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok())),
                            revision,
                            updated_at,
                        });
                    } else {
                        cas.upserts
                            .push(arkret_models_identity::account::AccountDataEntry {
                                account_data_key: key.to_owned(),
                                revision,
                                content: payload["payload"].clone(),
                                updated_at,
                            });
                    }
                }
                "notifications" => notifications
                    .items
                    .push(serde_json::from_value(payload).map_err(|error| error.to_string())?),
                "device_lists" => {
                    let owner =
                        serde_json::from_value(payload).map_err(|error| error.to_string())?;
                    if deleted {
                        device_lists.left_ids.push(owner);
                    } else {
                        device_lists.changed_ids.push(owner);
                    }
                }

                _ => unreachable!(),
            }
        }
    }
    if !cas.upserts.is_empty()
        || !cas.removals.is_empty()
        || channels.contains(&AccountBaselineChannel::StationCas)
    {
        account_data.station_cas = Some(cas);
    }
    let baseline = (!channels.is_empty()).then(|| AccountBaselineSegment {
        snapshot_cursor: progress.snapshot_cursor.to_string(),
        channels,
        completed_channels,
    });

    Ok(GlobalDelta {
        context: serde_json::to_value(progress).map_err(|error| error.to_string())?,
        baseline,
        account_data,
        notifications,
        device_lists,
    })
}
