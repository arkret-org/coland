//! Per-reader projection of current Pin entries before a Snapshot is signed.

use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::objects::productivity::{PinAddPayload, PinCurrentValue};
use arkret_wire::{CommittedEventRef, CommittedEventView, PinScope, StreamCommitId};

use super::*;

pub(super) type ReadableNotes = BTreeMap<StreamCommitId, (PinScope, String, CommittedEventRef)>;

pub(super) async fn readable_notes(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    rows: &[CurrentState],
    actor: &ActorId,
    realm_floor: Option<&ReadableFloor>,
    sidecar_floors: &BTreeMap<arkret_wire::RealmId, ReadableFloor>,
) -> PersistenceResult<ReadableNotes> {
    let mut notes = ReadableNotes::new();
    for row in rows {
        let CurrentState::Value {
            selector: CurrentSelector::Pin { pin_scope },
            revision,
            value,
        } = row
        else {
            continue;
        };
        let roster: PinCurrentValue =
            serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
        let default_stream = StreamRef::Realm {
            realm_id: realm_id.clone(),
        };
        let source_stream_ref = roster
            .entries()
            .iter()
            .find_map(|entry| entry.note_source.as_ref().map(|source| &source.stream_ref))
            .unwrap_or(&default_stream);
        roster
            .validate_at(source_stream_ref, revision)
            .map_err(PersistenceError::database)?;
        let floor = match source_stream_ref {
            StreamRef::Realm {
                realm_id: source_realm,
            } if source_realm == realm_id => realm_floor,
            StreamRef::Realm {
                realm_id: source_realm,
            } => sidecar_floors.get(source_realm),
            _ => None,
        };
        let Some(floor) = floor else { continue };
        for entry in roster.entries() {
            let Some(source) = entry.note_source.as_ref() else {
                continue;
            };
            if source.stream_position < floor.oldest_position {
                continue;
            }
            let Some(full) = crate::committed_disclosure::accepted_full_event_in_connection(
                conn,
                &source.event_id,
            )
            .await?
            else {
                continue;
            };
            if full.event.kind != EventKind::PinAdd {
                continue;
            }
            let add: PinAddPayload = serde_json::from_value(
                serde_json::to_value(&full.event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?;
            if &add.pin_scope != pin_scope
                || add.target_ref != entry.target_ref
                || (add.note.is_none() && add.encrypted_note.is_none())
            {
                continue;
            }
            let result = crate::boxed_future(|| {
                crate::committed_disclosure::disclose_to_member_in_connection(
                    conn,
                    vec![full],
                    actor,
                )
            })
            .await;
            let disclosed = match result {
                Ok(items) => items,
                Err(PersistenceError::NotFound(_)) => continue,
                Err(error)
                    if matches!(
                        error.conflict_code(),
                        Some(
                            coland_storage::ConflictCode::CapabilityDenied
                                | coland_storage::ConflictCode::FailedPrecondition
                        )
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if disclosed
                .iter()
                .any(|item| matches!(item, CommittedEventView::Full(_)) && source.matches(item))
            {
                notes.insert(
                    source.commit_id.clone(),
                    (pin_scope.clone(), entry.target_ref.clone(), source.clone()),
                );
            }
        }
    }
    Ok(notes)
}

/// Most snapshots omit MessageRevision, even though Pin positions still
/// need the original Message stream and its current carrier's disclosure.
pub(super) fn message_targets(
    rows: &[CurrentState],
) -> PersistenceResult<BTreeSet<arkret_wire::MessageId>> {
    let mut messages = BTreeSet::new();
    for row in rows {
        if let CurrentState::Value {
            selector: CurrentSelector::Pin { .. },
            value,
            ..
        } = row
        {
            let roster: PinCurrentValue =
                serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
            messages.extend(
                roster.entries().iter().filter_map(|entry| {
                    arkret_wire::MessageId::new(entry.target_ref.as_str()).ok()
                }),
            );
        }
    }
    Ok(messages)
}

pub(super) fn restrict(
    material: &mut coland_storage::RealmStateSnapshotMaterial,
    can_disclose_unlisted_message: impl Fn(&str) -> bool,
    can_disclose_note: impl Fn(&PinScope, &str, &CommittedEventRef) -> bool,
) -> PersistenceResult<()> {
    if !material.current_state_entries.iter().any(|row| {
        matches!(
            row,
            CurrentState::Value {
                selector: CurrentSelector::Pin { .. },
                ..
            }
        )
    }) {
        return Ok(());
    }
    let visible_targets: BTreeSet<String> = material
        .current_state_entries
        .iter()
        .filter_map(|row| {
            let CurrentState::Value {
                selector, value, ..
            } = row;
            match selector {
                CurrentSelector::MessageRevision { message_id } => Some(message_id.to_string()),
                CurrentSelector::Strand { strand_id } if value["state"] != "redacted" => {
                    Some(strand_id.to_string())
                }
                CurrentSelector::Space { space_id } if value["state"] != "redacted" => {
                    Some(space_id.to_string())
                }
                CurrentSelector::Relation { .. } if value["state"] != "tombstoned" => {
                    value["id"].as_str().map(str::to_owned)
                }
                _ => None,
            }
        })
        .collect();
    for row in &mut material.current_state_entries {
        let CurrentState::Value {
            selector: CurrentSelector::Pin { pin_scope },
            value,
            ..
        } = row
        else {
            continue;
        };
        let roster: PinCurrentValue =
            serde_json::from_value(value.clone()).map_err(PersistenceError::database)?;
        let entries = roster
            .entries()
            .iter()
            .filter(|entry| {
                visible_targets.contains(&entry.target_ref)
                    || can_disclose_unlisted_message(&entry.target_ref)
            })
            .cloned()
            .map(|mut entry| {
                if entry
                    .note_source
                    .as_ref()
                    .is_some_and(|note| !can_disclose_note(pin_scope, &entry.target_ref, note))
                {
                    entry.note_source = None;
                }
                entry
            })
            .collect::<Vec<_>>();
        *value = serde_json::json!({"entries": entries});
    }
    Ok(())
}
