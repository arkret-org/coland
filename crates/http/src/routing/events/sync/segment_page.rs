//! A Self read may omit only ordinary, non-terminal original signatures.
//! The stored page and every authorization input remain fully signed.
use arkret_wire::{CommittedEventView, StreamScanResponseBody};
use serde::{Serialize, Serializer};
use serde_json::Value;

pub(super) fn may_omit(row: &CommittedEventView) -> bool {
    match row {
        CommittedEventView::Full(full) => serde_json::to_value(&full.event.payload)
            .is_ok_and(|payload| !full.event.kind.requires_authority_signature(&payload, None)),
        // No disclosed Event from which to determine a sensitivity exception.
        CommittedEventView::Withheld(_) => false,
    }
}

pub(crate) struct SelfScan(pub StreamScanResponseBody, pub bool);

impl Serialize for SelfScan {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.1 {
            return self.0.serialize(serializer);
        }
        let mut value = serde_json::to_value(&self.0).map_err(serde::ser::Error::custom)?;
        project(&self.0.committed_events, &mut value["committed_events"]);
        value.serialize(serializer)
    }
}

/// The tail is the highest position even on a descending before-position page.
/// Keep the original on every break. An omitted row must have an immediate
/// successor in this delivery, in the same stream and authority generation.
fn project(rows: &[CommittedEventView], value: &mut Value) {
    let cores: std::collections::BTreeMap<_, _> = rows
        .iter()
        .map(|row| {
            let c = row.commit();
            ((&c.stream_ref, c.stream_position), c)
        })
        .collect();
    for (index, row) in rows.iter().enumerate() {
        let c = row.commit();
        if cores
            .get(&(&c.stream_ref, c.stream_position.saturating_add(1)))
            .is_some_and(|next| {
                next.governance_generation == c.governance_generation
                    && next.previous_commit_ref.as_ref() == Some(&c.commit_id)
            })
            && may_omit(row)
            && let Some(object) = value[index]["commit"].as_object_mut()
        {
            object.remove("signature");
        }
    }
}

use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame;

pub(super) struct AccountDelta<'a>(pub &'a AccountSubscribeFrame, pub bool);
impl Serialize for AccountDelta<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.1 {
            return self.0.serialize(serializer);
        }
        let mut value = serde_json::to_value(self.0).map_err(serde::ser::Error::custom)?;
        project_account(self.0, &mut value);
        value.serialize(serializer)
    }
}

pub(super) fn project_account(frame: &AccountSubscribeFrame, value: &mut Value) {
    if let Some(realms) = &frame.realms_page {
        for (id, realm) in &realms.entries {
            if let Some(rows) = &realm.committed_events {
                project(
                    rows,
                    &mut value["realms_page"][id.as_str()]["committed_events"],
                );
            }
        }
    }
    for (i, window) in frame.sidecar_windows.iter().flatten().enumerate() {
        project(
            &window.committed_events,
            &mut value["sidecar_windows"][i]["committed_events"],
        );
    }
}
