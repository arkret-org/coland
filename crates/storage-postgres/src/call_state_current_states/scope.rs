//! Exact adopted Call scope; no home PCR or Sidecar projection becomes a Call authority.
use arkret_models_collaboration::events_payloads::realm::RealmPurpose;
use arkret_wire::{
    CallId, CommittedEventFullView, Event, EventId, EventKind, RealmId, ScopeRef, StreamCommit,
    StreamRef,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel_async::AsyncPgConnection;

pub(crate) fn exact(realm: &RealmId, scope: &ScopeRef, stream: &StreamRef) -> bool {
    matches!(
        (scope, stream),
        (ScopeRef::Realm { realm_id: scoped }, StreamRef::Realm { realm_id: streamed })
            if scoped == realm && streamed == realm
    )
}

pub(crate) fn accepting(event: &Event, commit: &StreamCommit) -> bool {
    let Ok(event_realm_id) = event.require_realm_id() else {
        return false;
    };
    let Ok(commit_realm_id) = commit.require_realm_id().cloned() else {
        return false;
    };
    event_realm_id == commit_realm_id
        && event.event_id == commit.event_ref
        && exact(&event_realm_id, &event.scope_ref, &commit.stream_ref)
}

pub(crate) fn is_durable_call(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart
    )
}

pub(crate) async fn eligible_realm(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    generation: u64,
) -> PersistenceResult<Option<RealmPurpose>> {
    Ok(
        match crate::authority_commit::accepted_ordinary_realm_purpose_in_connection(conn, realm)
            .await?
        {
            Some(RealmPurpose::Collaboration) => Some(RealmPurpose::Collaboration),
            Some(RealmPurpose::DirectConversation) if generation == 0 => {
                Some(RealmPurpose::DirectConversation)
            }
            _ => None,
        },
    )
}

/// The covered original comes from the caller's existing accepted Event/Commit store.
/// Never use a projected current row, home PCR, or a Sidecar source as a substitute.
pub(crate) async fn accepted_creation(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    call: &CallId,
) -> PersistenceResult<Option<(Box<CommittedEventFullView>, RealmPurpose)>> {
    let id = EventId::from_token_bytes(call.token_bytes()).map_err(PersistenceError::database)?;
    let Some(original) = crate::boxed_future(|| {
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &id)
    })
    .await?
    else {
        return Ok(None);
    };
    if original.event.kind != EventKind::CallCreate
        || original
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != *realm
        || !accepting(&original.event, &original.commit)
    {
        return Ok(None);
    }
    let Some(purpose) = eligible_realm(conn, realm, original.commit.governance_generation).await?
    else {
        return Ok(None);
    };
    Ok(Some((Box::new(original), purpose)))
}

type CreationCut = (u64, RealmPurpose);
pub(crate) type DisclosureFacts =
    std::collections::BTreeMap<(RealmId, CallId), Option<CreationCut>>;

/// Caller authorization and history-floor checks remain outside this
/// structural disclosure condition. No original bytes are returned to a caller.
pub(crate) async fn disclose_original(
    conn: &mut AsyncPgConnection,
    row: &CommittedEventFullView,
    facts: &mut DisclosureFacts,
) -> PersistenceResult<bool> {
    let event = &row.event;
    if !is_durable_call(&event.kind) {
        return Ok(true);
    }
    if !accepting(event, &row.commit) {
        return Ok(false);
    }
    if event.kind == EventKind::CallCreate {
        return Ok(eligible_realm(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            row.commit.governance_generation,
        )
        .await?
        .is_some());
    }
    let Some(call) = event
        .payload
        .get("call_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| CallId::new(value).ok())
    else {
        return Ok(false);
    };
    let key = (
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        call,
    );
    if !facts.contains_key(&key) {
        let original = accepted_creation(conn, &key.0, &key.1)
            .await?
            .map(|(original, purpose)| (original.commit.stream_position, purpose));
        facts.insert(key.clone(), original);
    }
    Ok(facts
        .get(&key)
        .and_then(Option::as_ref)
        .is_some_and(|(position, purpose)| {
            *position < row.commit.stream_position
                && (*purpose != RealmPurpose::DirectConversation
                    || row.commit.governance_generation == 0)
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_call_scope_uses_both_ordinary_realm_coordinates() {
        let realm = RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
        let other = RealmId::new("ak:realm:ASReu6ls3Ao5vTK0TGXBCAvLLQChFejCEmN9KaSceZOt").unwrap();
        let sidecar =
            arkret_wire::SidecarId::new("ak:sidecar:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7")
                .unwrap();
        let ordinary = ScopeRef::realm(realm.clone());
        let stream = StreamRef::Realm {
            realm_id: realm.clone(),
        };
        assert!(exact(&realm, &ordinary, &stream));
        assert!(!exact(&other, &ordinary, &stream));
        assert!(!exact(&realm, &ScopeRef::realm(other.clone()), &stream));
        assert!(!exact(
            &realm,
            &ordinary,
            &StreamRef::Realm { realm_id: other }
        ));
        assert!(!exact(&realm, &ScopeRef::RealmGenesis, &stream));
        assert!(!exact(
            &realm,
            &ScopeRef::RealmControl {
                realm_id: realm.clone()
            },
            &stream
        ));
        assert!(!exact(
            &realm,
            &ScopeRef::Sidecar {
                sidecar_id: sidecar.clone()
            },
            &stream
        ));
        assert!(!exact(
            &realm,
            &ordinary,
            &StreamRef::Sidecar {
                sidecar_id: sidecar
            }
        ));
    }
}
