//! Wire adapters keep original rows available to every admission gate.
//! The SDK owns the projection rules for both transport bindings.
use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;
use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
    project_delta, project_scan,
};
use arkret_wire::StreamScanResponseBody;
use serde::{Serialize, Serializer};

pub(crate) struct SelfScan(pub StreamScanResponseBody, pub bool);

impl Serialize for SelfScan {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.1 {
            return self.0.serialize(serializer);
        }
        project_scan(&self.0, false)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

pub(super) struct AccountDelta<'a>(pub &'a AccountSubscribeFrame, pub bool);

impl Serialize for AccountDelta<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.1 {
            return self.0.serialize(serializer);
        }
        project_delta(self.0)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}
