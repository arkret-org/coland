//! Live handoff evidence shared by Signal transports and the local capture
//! admission cut. A Join Commit identifies one exact participant leg.
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

use arkret_models_collaboration::SignalStreamFrame;
use arkret_wire::StreamCommitId;
use chrono::{DateTime, Utc};

struct Release {
    issued: DateTime<Utc>,
    expires: DateTime<Utc>,
    deadline: Instant,
    revision: u64,
}

#[derive(Default)]
struct Live {
    clock: Option<DateTime<Utc>>,
    legs: BTreeMap<StreamCommitId, Release>,
}
static LIVE: LazyLock<Mutex<Live>> = LazyLock::new(Default::default);

/// Publish only on the final authenticated write, never when enqueuing.
pub fn handoff(frame: &SignalStreamFrame) -> bool {
    let SignalStreamFrame::CallMediaLease {
        roster_join_commit_id,
        issued_at,
        authority_valid_until,
        call_key_access_revision,
        ..
    } = frame
    else {
        return false;
    };
    let Ok(mut live) = LIVE.lock() else {
        return false;
    };
    let now = Utc::now();
    let tick = Instant::now();
    let issued = arkret_canonical::normalize_timestamp_canonical(*issued_at);
    let expires = arkret_canonical::normalize_timestamp_canonical(*authority_valid_until);
    if live.clock.is_some_and(|last| now < last)
        || now < issued
        || expires <= now
        || frame.validate().is_err()
    {
        return false;
    }
    live.clock = Some(now);
    live.legs
        .retain(|_, entry| entry.expires > now && entry.deadline > tick);
    if live
        .legs
        .get(roster_join_commit_id)
        .is_some_and(|entry| entry.issued >= issued || entry.revision > *call_key_access_revision)
    {
        return false;
    }
    let Ok(duration) = (expires - now).to_std() else {
        return false;
    };
    live.legs.insert(
        roster_join_commit_id.clone(),
        Release {
            issued,
            expires,
            deadline: tick + duration,
            revision: *call_key_access_revision,
        },
    );
    true
}

pub fn covers(join: &StreamCommitId, revision: u64, at: DateTime<Utc>) -> bool {
    let now = Utc::now();
    LIVE.lock().is_ok_and(|live| {
        live.clock.is_none_or(|t| now >= t)
            && live.legs.get(join).is_some_and(|entry| {
                entry.revision == revision
                    && at >= entry.issued
                    && now.max(at) < entry.expires
                    && Instant::now() < entry.deadline
            })
    })
}
