//! Call media lease validation shared by Signal transports and PostgreSQL
//! lease persistence (`call-state.md` §5). A Join Commit identifies one exact
//! participant leg.

use arkret_models_collaboration::SignalStreamFrame;
use arkret_wire::StreamCommitId;
use chrono::{DateTime, Utc};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedCallLease {
    pub roster_join_commit_id: StreamCommitId,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub call_key_access_revision: u64,
}

/// Validate one `CallMediaLease` frame at `now` before persisting it into the
/// durable lease ledger.
pub fn validate_lease_handoff(
    frame: &SignalStreamFrame,
    now: DateTime<Utc>,
) -> Option<ValidatedCallLease> {
    let SignalStreamFrame::CallMediaLease {
        roster_join_commit_id,
        issued_at,
        authority_valid_until,
        call_key_access_revision,
        ..
    } = frame
    else {
        return None;
    };
    let issued = arkret_canonical::normalize_timestamp_canonical(*issued_at);
    let expires = arkret_canonical::normalize_timestamp_canonical(*authority_valid_until);
    if now < issued || expires <= now || frame.validate().is_err() {
        return None;
    }
    Some(ValidatedCallLease {
        roster_join_commit_id: roster_join_commit_id.clone(),
        issued_at: issued,
        expires_at: expires,
        call_key_access_revision: *call_key_access_revision,
    })
}
