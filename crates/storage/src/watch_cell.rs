//! Private watch-cell storage and commit guards.
use arkret_models_collaboration::strand_watch_operations::{
    CurrentStrandWatch, StrandWatchCurrentSelector,
};
use arkret_wire::{ActorId, CommitStreamHead, RealmId, StrandId, StreamRef};
use serde::{Deserialize, Serialize};

const STRAND_WATCH_CURRENT_MAX_BYTES: usize = 16 * 1024;
/// Storage key for a single watch cell. Only generic exact-current reads cross HTTP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchCellKey {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub watcher_actor_id: ActorId,
}

impl WatchCellKey {
    pub fn validate(&self) -> Result<(), arkret_wire::WireError> {
        if arkret_canonical::canonical_json_bytes(self)
            .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))?
            .len()
            > STRAND_WATCH_CURRENT_MAX_BYTES
        {
            return Err(arkret_wire::WireError::ProtocolCode {
                code: arkret_wire::ErrorCode::PayloadTooLarge,
                message: "watch-current request exceeds its canonical budget".to_owned(),
            });
        }
        Ok(())
    }
}

/// Absence is an explicit Station-confirmed fact, never inferred from a
/// missing snapshot entry or local raw Event order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum WatchCellRead {
    NeverWritten {
        realm_id: RealmId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        stream_head: CommitStreamHead,
        selector: StrandWatchCurrentSelector,
    },
    Current {
        realm_id: RealmId,
        #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
        governance_generation: u64,
        stream_head: CommitStreamHead,
        current_state: CurrentStrandWatch,
    },
}

impl WatchCellRead {
    pub const fn governance_generation(&self) -> u64 {
        match self {
            Self::NeverWritten {
                governance_generation,
                ..
            }
            | Self::Current {
                governance_generation,
                ..
            } => *governance_generation,
        }
    }

    /// The Account Station supplies its fresh nonce-bound verified authority.
    pub fn validate_for_generation(
        &self,
        request: &WatchCellKey,
        generation: u64,
    ) -> Result<(), &'static str> {
        self.validate_for_request(request)?;
        if self.governance_generation() != generation {
            return Err("watch-current response differs from the verified governing generation");
        }
        Ok(())
    }

    /// Reject a validly shaped response for a different requested cell or
    /// Realm. Authorization and current authority verification stay server-side.
    pub fn validate_for_request(&self, request: &WatchCellKey) -> Result<(), &'static str> {
        if arkret_canonical::canonical_json_bytes(self)
            .map_err(|_| "watch-current response is not canonical JSON")?
            .len()
            > STRAND_WATCH_CURRENT_MAX_BYTES
        {
            return Err("watch-current response exceeds its canonical budget");
        }
        let (realm_id, head, selector, revision) = match self {
            Self::NeverWritten {
                realm_id,
                stream_head,
                selector,
                ..
            } => (realm_id, stream_head, selector, None),
            Self::Current {
                realm_id,
                stream_head,
                current_state,
                ..
            } => (
                realm_id,
                stream_head,
                &current_state.selector,
                Some(&current_state.revision),
            ),
        };
        if !matches!(&head.stream_ref, StreamRef::Realm { .. }) {
            return Err("watch-current head is not a Realm namespace");
        }
        if realm_id != &request.realm_id || head.stream_ref.realm_id() != Some(&request.realm_id) {
            return Err("watch-current response Realm differs from request");
        }
        if selector.strand_id != request.strand_id
            || selector.watcher_actor_id != request.watcher_actor_id
        {
            return Err("watch-current response selector differs from request");
        }
        if let Some(revision) = revision {
            if revision.stream_position > head.stream_position
                || (revision.stream_position == head.stream_position
                    && revision.commit_id != head.commit_id)
            {
                return Err("watch-current revision is not bounded by the confirmed stream head");
            }
        }
        Ok(())
    }
}
