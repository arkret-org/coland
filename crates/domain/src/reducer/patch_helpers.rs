//! Strand patch + object-field helpers and push-route cell helpers.
//!
//! Realm-scoped object admission derives identity from the signed scope.

use std::collections::BTreeMap;

use arkret_event_draft::ProjectedEventOperation as Operation;
use serde_json::Value;

pub(crate) fn utc_timestamp_z(now: arkret_canonical::Timestamp) -> String {
    arkret_canonical::format_timestamp_canonical(now)
}

pub(crate) fn strand_position_from_lifecycle_payload(
    payload: &Value,
) -> Option<(String, String, Option<String>)> {
    let board_space_id = payload
        .get("board_space_id")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())?
        .to_owned();
    let list_space_id = payload
        .get("target_space_id")
        .or_else(|| payload.get("space_id"))
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())?
        .to_owned();
    let rank = payload
        .get("rank")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned);
    Some((board_space_id, list_space_id, rank))
}

pub(crate) enum PatchAction<'a> {
    Set(&'a Value),
    Unset,
    Ignore,
}

pub(crate) fn patch_action(value: &Value) -> PatchAction<'_> {
    let Some(object) = value.as_object() else {
        return PatchAction::Set(value);
    };
    let Some(op) = object.get("$op").and_then(Value::as_str) else {
        return PatchAction::Set(value);
    };
    match op {
        "set" | "add" => object
            .get("value")
            .map(PatchAction::Set)
            .unwrap_or(PatchAction::Ignore),
        "unset" | "remove" => PatchAction::Unset,
        _ => PatchAction::Ignore,
    }
}

pub(crate) fn patch_string_value(
    patch: &serde_json::Map<String, Value>,
    path: &str,
) -> Option<Option<String>> {
    match patch.get(path).map(patch_action)? {
        PatchAction::Set(value) => value
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .map(|value| Some(value.to_owned())),
        PatchAction::Unset => Some(None),
        PatchAction::Ignore => None,
    }
}

pub fn validate_patch_semantic_safety(
    patch: &serde_json::Map<String, Value>,
    object_kind: Option<&str>,
) -> Result<(), &'static str> {
    for (path, value) in patch {
        if patch_path_targets_reducer_managed(path, object_kind) {
            return Err(arkret_wire::ReasonCode::PATCH_PATH_REDUCER_MANAGED);
        }
        if patch_op_removes_value(value) && patch_path_targets_redactable_unset(path) {
            return Err(arkret_wire::ReasonCode::PATCH_UNSET_REDACTABLE_FIELD);
        }
        if patch_entry_targets_forbidden_wire(path, value, object_kind) {
            return Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
        }
    }
    Ok(())
}

/// Whether a patch path addresses a field the generic update surface does not
/// own, decided against the registered set of `object_kind` when it is known.
///
/// The path set is the canonical projection of
/// `registry/reducer-managed-path-registry.json` and is owned by
/// `arkret_wire::patch::reducer_managed_patch_reason`; this module never spells
/// its own list. The full normalized dotted path is handed over (never just
/// the root segment) so registered dotted paths and their descendants match.
/// `None` means the object kind was not proven, so the conservative
/// object-agnostic superset applies with the same descendant-cover rule and no
/// registered carve-out is honoured (`event-and-patch.md` 4.2.5).
fn patch_path_targets_reducer_managed(path: &str, object_kind: Option<&str>) -> bool {
    let Some(subject) = normalized_patch_subject(path) else {
        return false;
    };
    if let Some(object_kind) = object_kind {
        return arkret_wire::patch::reducer_managed_patch_reason(object_kind, &subject).is_some();
    }
    arkret_wire::generated::REDUCER_MANAGED_ANY_OBJECT_PATCH_PATHS
        .iter()
        .any(|registered| arkret_wire::patch::patch_path_covers(registered, &subject))
}

/// Normalize a wire patch path to the dotted subject the registries address:
/// selector suffixes are stripped per segment, a backtick-quoted segment cannot
/// match a registered snake_case path and voids the match, and a leading
/// `object.` wrapper addresses the same fields one segment deeper.
fn normalized_patch_subject(path: &str) -> Option<String> {
    let mut segments = Vec::new();
    for segment in path.split('.') {
        segments.push(patch_segment_head(segment)?);
    }
    if segments.first() == Some(&"object") {
        segments.remove(0);
    }
    if segments.is_empty() {
        return None;
    }
    Some(segments.join("."))
}

fn patch_entry_targets_forbidden_wire(
    path: &str,
    value: &Value,
    object_kind: Option<&str>,
) -> bool {
    use arkret_wire::EventKind;
    let kind = match object_kind {
        Some("strand") => EventKind::StrandUpdate,
        Some("relation") => EventKind::RelationUpdate,
        Some("space") => EventKind::SpaceUpdate,
        _ => return false,
    };
    normalized_patch_subject(path).is_some_and(|subject| {
        arkret_wire::forbidden_wire::forbidden_patch_entry(&kind, &subject, value)
    })
}

/// Whether a patch path addresses a registered redactable content-carrier slot.
///
/// The slot set is the canonical projection of
/// `registry/redactable-field-registry.json`; this module never spells its own
/// list. `metadata`, `metadata.summary`, `encrypted_metadata`, `body` and
/// `attachments` are ordinary optional members, not content slots, so their
/// `$op="unset"` MUST be accepted (`event-and-patch.md` §4.2.4).
fn patch_path_targets_redactable_unset(path: &str) -> bool {
    arkret_wire::generated::REDACTABLE_FIELD_PATHS
        .iter()
        .any(|slot| path == *slot || path.starts_with(&format!("{slot}.")))
}

fn patch_segment_head(segment: &str) -> Option<&str> {
    if segment.starts_with('`') {
        return None;
    }
    let head = segment.split_once('[').map_or(segment, |(head, _)| head);
    (!head.is_empty()).then_some(head)
}

fn patch_op_removes_value(value: &Value) -> bool {
    value
        .as_object()
        .and_then(|object| object.get("$op").and_then(Value::as_str))
        .is_some_and(|op| matches!(op, "unset" | "remove"))
}

pub(crate) fn patch_metadata_string_value(
    patch: &serde_json::Map<String, Value>,
    key: &str,
) -> Option<Option<String>> {
    let dotted = format!("metadata.{key}");
    if let Some(value) = patch_string_value(patch, &dotted) {
        return Some(value);
    }
    patch
        .get("metadata")
        .and_then(|metadata_patch| match patch_action(metadata_patch) {
            PatchAction::Set(value) => value.get(key).and_then(|value| {
                value
                    .as_str()
                    .filter(|value| !value.trim().is_empty())
                    .map(|value| Some(value.to_owned()))
            }),
            PatchAction::Unset => Some(None),
            PatchAction::Ignore => None,
        })
}

pub(crate) fn strand_metadata_fields_value(value: &Value) -> Option<BTreeMap<String, Value>> {
    value.as_object().map(|fields| {
        fields
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<BTreeMap<_, _>>()
    })
}

pub(crate) fn apply_metadata_fields_value(fields: &mut BTreeMap<String, Value>, value: &Value) {
    if let Some(values) = strand_metadata_fields_value(value) {
        for (field_name, field_value) in values {
            fields.insert(field_name, field_value);
        }
    }
}

pub(crate) fn strand_id_from_payload(payload: &Value) -> Option<&str> {
    payload
        .get("strand_id")
        .and_then(Value::as_str)
        .filter(|value| value.starts_with("ak:strand:"))
}

pub(crate) fn apply_strand_fields_patch(
    fields: &mut BTreeMap<String, Value>,
    patch: &serde_json::Map<String, Value>,
) {
    for (path, value) in patch {
        if path == "metadata" {
            match patch_action(value) {
                PatchAction::Set(Value::Object(metadata)) => {
                    if let Some(value) = metadata.get("fields") {
                        apply_metadata_fields_value(fields, value);
                    }
                }
                PatchAction::Unset => fields.clear(),
                PatchAction::Set(_) | PatchAction::Ignore => {}
            }
            continue;
        }
        if path == "metadata.fields" {
            match patch_action(value) {
                PatchAction::Set(value) => apply_metadata_fields_value(fields, value),
                PatchAction::Unset => fields.clear(),
                PatchAction::Ignore => {}
            }
            continue;
        }
        let Some(field_name) = path.strip_prefix("metadata.fields.") else {
            continue;
        };
        if field_name.is_empty() {
            continue;
        }
        match patch_action(value) {
            PatchAction::Set(value) => {
                fields.insert(field_name.to_owned(), value.clone());
            }
            PatchAction::Unset => {
                fields.remove(field_name);
            }
            PatchAction::Ignore => {}
        }
    }
}

/// Apply a patch to the root-level Relation fields.
pub(crate) fn apply_relation_fields_patch(
    fields: &mut BTreeMap<String, Value>,
    patch: &serde_json::Map<String, Value>,
) {
    for (path, value) in patch {
        if path == "fields" {
            match patch_action(value) {
                PatchAction::Set(value) => apply_metadata_fields_value(fields, value),
                PatchAction::Unset => fields.clear(),
                PatchAction::Ignore => {}
            }
            continue;
        }
        let Some(field_name) = path.strip_prefix("fields.") else {
            continue;
        };
        if field_name.is_empty() {
            continue;
        }
        match patch_action(value) {
            PatchAction::Set(value) => {
                fields.insert(field_name.to_owned(), value.clone());
            }
            PatchAction::Unset => {
                fields.remove(field_name);
            }
            PatchAction::Ignore => {}
        }
    }
}

pub(crate) fn projection_object_realm_id(
    object: &serde_json::Map<String, Value>,
    operation: &Operation,
) -> Option<String> {
    let realm = operation.require_realm_id().ok()?;
    if object
        .get("realm_id")
        .and_then(Value::as_str)
        .is_some_and(|id| id != realm.as_str())
    {
        return None;
    }
    Some(realm.to_string())
}

/// Human-facing redaction justification. Both redaction payload classes
/// (`message_redact_payload`, `cross_object_redaction_payload`) are closed and
/// register exactly one such member, `reason`; alternative spellings are not
/// wire-reachable.
pub(crate) fn redaction_human_reason(payload: &Value) -> Option<String> {
    payload
        .get("reason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn patch(value: Value) -> serde_json::Map<String, Value> {
        value.as_object().expect("patch object").clone()
    }

    #[test]
    fn forbidden_wire_dotted_path_is_rejected_for_strand() {
        let patch = patch(json!({"metadata.fields.status": "done"}));
        assert_eq!(
            validate_patch_semantic_safety(&patch, Some("strand")),
            Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION)
        );
    }

    #[test]
    fn forbidden_wire_whole_fields_set_is_rejected_for_strand() {
        let patch = patch(json!({
            "metadata.fields": {"jira_status": "open", "status": "done"}
        }));
        assert_eq!(
            validate_patch_semantic_safety(&patch, Some("strand")),
            Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION)
        );
    }

    #[test]
    fn forbidden_wire_nested_metadata_set_is_rejected_for_strand() {
        let patch = patch(json!({
            "metadata": {"fields": {"stage_reason": "because"}}
        }));
        assert_eq!(
            validate_patch_semantic_safety(&patch, Some("strand")),
            Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION)
        );
    }

    #[test]
    fn placement_and_ordering_use_their_own_authority() {
        for (kind, value) in [
            ("relation", json!({"fields.rank": "a"})),
            (
                "space",
                json!({"fields": {"$op":"set", "value":{"rank":"a"}}}),
            ),
            ("strand", json!({"metadata.fields": {"list_space_id":"a"}})),
        ] {
            assert_eq!(
                validate_patch_semantic_safety(&patch(value), Some(kind)),
                Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION)
            );
        }
    }

    #[test]
    fn ordinary_strand_patch_paths_are_accepted() {
        for value in [
            json!({"metadata.title": "renamed"}),
            json!({"metadata.fields.jira_status": "open"}),
            json!({"metadata": {"fields": {"jira_status": "open"}}}),
        ] {
            let patch = patch(value);
            assert_eq!(
                validate_patch_semantic_safety(&patch, Some("strand")),
                Ok(())
            );
        }
    }

    #[test]
    fn forbidden_wire_check_is_a_no_op_without_a_proven_object_kind() {
        // `metadata.fields.status` is forbidden for strands only; with no
        // proven kind the conservative reducer-managed superset still applies
        // but the forbidden-wire contexts do not.
        let patch = patch(json!({"metadata.fields.status": "done"}));
        assert_eq!(validate_patch_semantic_safety(&patch, None), Ok(()));
    }
}
