//! Read cursor (`ak.self.read_cursor.*`) handlers.
//!
//! Protocol writes are caller-signed `ak.read_cursor.advance` actor-private
//! Events. Their only durable effect is the account-private
//! `ak.private.read_cursor.v1` winner (actor-private-effects.md §3.4); no
//! StreamCommit, Realm reducer or shared history is involved. Mounted on the
//! protocol surface at `/_arkret/self/read-cursors*`.

use arkret_models_collaboration::objects::read_receipts::{BoundReadCursor, ReadCursorPage};
use arkret_wire::{ActorPrivateEventSubmitResponseBody, Event, ReadCursorScope, ReadScopeKind};
use coland_http::error::AppError;
use coland_storage::{ReadCursorAdvanceOutcome, ReadCursorAdvanceRefusal};
use salvo::extract::QueryParam;
use salvo::prelude::*;

use super::AuthArgs;
use crate::state::AppState;
use crate::{JsonResult, json_ok};

pub(super) async fn submit_read_cursor(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    event: Event,
) -> Result<ActorPrivateEventSubmitResponseBody, AppError> {
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)?;
    let device_id = session.human_device_id().ok_or_else(|| {
        AppError::capability_denied("read cursor advance requires a human device session")
    })?;
    let cursor = validate_caller_signed_read_cursor(&actor, device_id, &event)?;
    let owner = cursor
        .actor_id
        .as_account_id()
        .cloned()
        .ok_or_else(|| AppError::capability_denied("a read cursor is owned by an Account"))?;
    if owner.station_id != state.service_core_id() {
        return Err(AppError::param_invalid(
            "the actor-private owner AccountId belongs to another Station",
        ));
    }
    let accepted_event_id = event.event_id.clone();
    let producer_guard = crate::state::verify_self_event_producer(state, session, &event)
        .await
        .map_err(crate::state::actor_private_refusal)?;
    let canonical_event_digest = crate::state::canonical_event_digest(&event)
        .map_err(crate::state::actor_private_refusal)?;
    let advance = coland_storage::ReadCursorAdvance {
        event,
        canonical_event_digest,
        cursor,
        owner,
        per_device_queue_capacity: state.config().to_device_queue_capacity,
        producer_guard: Some(producer_guard),
        station_id: state.service_core_id(),
        accepted_at: arkret_canonical::Timestamp::now(),
    };
    let outcome = state
        .persistence()
        .advance_read_cursor(&advance)
        .await
        .map_err(|error| crate::state::actor_private_refusal(error.into()))?;
    let marker = match outcome {
        ReadCursorAdvanceOutcome::Accepted {
            marker,
            candidate_won,
        } => {
            if candidate_won {
                // Latency hint only. The winner transaction already recorded
                // every eligible sibling's pending projection.
                let _ = state.publish_event_notification(crate::state::EventNotification::account(
                    advance.owner,
                    advance.station_id,
                ));
            }
            marker
        }
        // The first outcome, without another write or device fanout.
        ReadCursorAdvanceOutcome::Replayed(marker) => marker,
        ReadCursorAdvanceOutcome::Refused(refusal) => return Err(advance_refusal(refusal)),
    };
    Ok(ActorPrivateEventSubmitResponseBody::ReadCursorAdvance {
        accepted_event_id,
        marker: Box::new(marker),
    })
}

/// Every refusal of the actor-private contract writes nothing. A position this
/// Station cannot prove visible or causally ordered stays provisional and is
/// retryable; the caller cannot tell a missing Event from an invisible one.
fn advance_refusal(refusal: ReadCursorAdvanceRefusal) -> AppError {
    match refusal {
        ReadCursorAdvanceRefusal::DuplicateConflict => crate::app_error!(
            DuplicateConflict,
            "advance_event is already accepted with different canonical bytes"
        ),
        ReadCursorAdvanceRefusal::NotMember => {
            AppError::capability_denied("the read cursor owner is not a joined Realm member")
        }
        ReadCursorAdvanceRefusal::PositionNotInRealm => {
            AppError::param_invalid("position.event_id is not a committed Event of realm_id")
        }
        // Decision 0108 (0809): a known position outside the owner's readable
        // interval is `param_invalid`, not a retryable unproved position.
        ReadCursorAdvanceRefusal::PositionNotReadable => {
            AppError::param_invalid("position.event_id is outside the owner's readable interval")
        }
        ReadCursorAdvanceRefusal::Unproved(detail) => {
            crate::app_error!(
                TemporarilyUnavailable,
                "read cursor position unproved: {detail}"
            )
        }
    }
}

fn validate_caller_signed_read_cursor(
    actor: &arkret_wire::ActorId,
    session_device_id: &str,
    event: &Event,
) -> Result<BoundReadCursor, AppError> {
    if event.kind != arkret_wire::EventKind::ReadCursorAdvance {
        return Err(AppError::param_invalid(
            "event.kind must be ak.read_cursor.advance",
        ));
    }
    if &event.actor_id != actor {
        return Err(AppError::param_invalid(
            "event.actor_id must be the authenticated caller",
        ));
    }
    let device_id = arkret_wire::DeviceId::new(session_device_id)
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let producer = event
        .account_device_producer()
        .map_err(|e| AppError::param_invalid(e.to_string()))?
        .ok_or_else(|| {
            AppError::param_invalid("read cursor requires the authenticated session device")
        })?;
    if producer.device_id != device_id || Some(&producer.account_id) != actor.as_account_id() {
        return Err(AppError::param_invalid(
            "signed producer must match the session device",
        ));
    }
    let cursor = BoundReadCursor::from_event(event, device_id)
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    // No payload/envelope timestamp comparison: the cursor object carries no
    // `updated_at` at all (read-receipts.md §6.1). A payload that still ships
    // one is rejected above by the closed `ReadCursor` shape.
    validate_read_scope(&cursor.read_scope)?;
    // `position` needs no local check: `ReadCursorPosition` carries the SDK
    // `EventId` and `Hlc` newtypes, so a non-canonical Event token or HLC is
    // already rejected when the payload is decoded.
    Ok(cursor)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.read_cursor.read.list",
        summary = "List read cursors",
        tags("read_cursor")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.read_cursor.read.list.v1"))]
pub(super) async fn get_read_cursors(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
    realm_id: QueryParam<String, false>,
) -> JsonResult<ReadCursorPage> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let Some(owner) = actor.as_account_id() else {
        return json_ok(ReadCursorPage {
            markers: Vec::new(),
            next_cursor: None,
            has_more: false,
        });
    };
    let realm_id = realm_id
        .into_inner()
        .filter(|value| !value.is_empty())
        .map(|value| {
            arkret_wire::RealmId::new(value)
                .map_err(|error| AppError::param_invalid(format!("realm_id: {error}")))
        })
        .transpose()?;
    let page = crate::routing::frozen_self_list::page(
        state,
        req,
        &session,
        owner,
        "ak.self.read_cursor.read.list.v1",
        &realm_id,
        100,
        200,
        &["realm_id"],
        || async {
            let markers = state
                .persistence()
                .read_cursor_winners(owner, realm_id.as_ref())
                .await
                .map_err(|error| AppError::internal(error.to_string()))?;
            let mut ordered = markers
                .into_iter()
                .map(|marker| {
                    arkret_canonical::canonical_json_bytes(&(
                        marker.realm_id.as_str(),
                        &marker.read_scope,
                    ))
                    .map(|key| (key, marker))
                    .map_err(|error| AppError::internal(error.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            ordered.sort_by(|left, right| left.0.cmp(&right.0));
            Ok(ordered.into_iter().map(|(_, marker)| marker).collect())
        },
        |markers, next_cursor, has_more| ReadCursorPage {
            markers,
            next_cursor,
            has_more,
        },
    )
    .await?;
    page.validate()
        .map_err(|error| AppError::internal(error.to_string()))?;
    json_ok(page)
}

fn validate_read_scope(scope: &ReadCursorScope) -> Result<(), AppError> {
    // A read cursor supports only the realm/space/strand/thread subset of
    // the shared read-scope discriminator family (read-cursor.schema.json §2.2).
    // The view/message kinds belong only to receipts.
    if !scope.kind.valid_for_read_cursor() {
        return Err(AppError::param_invalid(
            "read_scope.kind must be one of realm/space/strand/thread for a read cursor",
        ));
    }
    match &scope.kind {
        ReadScopeKind::Realm => {
            if scope.container_ref.is_some() || scope.track.is_some() {
                return Err(AppError::param_invalid(
                    "read_scope.container_ref/track_name must be omitted when kind is realm",
                ));
            }
        }
        _ => {
            let Some(container_ref) = scope
                .container_ref
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            else {
                return Err(AppError::param_invalid(
                    "read_scope.container_ref is required when kind is not realm",
                ));
            };
            validate_scope_ref(&scope.kind, container_ref)?;
            if !matches!(scope.kind, ReadScopeKind::Strand) && scope.track.is_some() {
                return Err(AppError::param_invalid(
                    "read_scope.track_name is only valid when kind is strand",
                ));
            }
        }
    }

    if matches!(scope.kind, ReadScopeKind::Strand)
        && let Some(track) = scope.track.as_deref()
    {
        validate_track(track)?;
    }

    Ok(())
}

fn validate_scope_ref(kind: &ReadScopeKind, object_ref: &str) -> Result<(), AppError> {
    let expected_prefix = match kind {
        ReadScopeKind::Space => "ak:space:",
        ReadScopeKind::Strand => "ak:strand:",
        ReadScopeKind::Thread => "ak:message:",
        ReadScopeKind::Realm => return Ok(()),
        _ => {
            return Err(AppError::param_invalid(
                "read_scope.kind must be one of realm/space/strand/thread for a read cursor",
            ));
        }
    };
    if !object_ref.starts_with(expected_prefix) {
        return Err(AppError::param_invalid(format!(
            "read_scope.ref must use {expected_prefix} for this kind"
        )));
    }
    Ok(())
}

fn validate_track(track: &str) -> Result<(), AppError> {
    let mut bytes = track.bytes();
    let Some(first) = bytes.next() else {
        return Err(AppError::param_invalid(
            "read_scope.track_name must not be empty",
        ));
    };
    if !first.is_ascii_lowercase()
        || track.len() > 64
        || !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(AppError::param_invalid("invalid read_scope.track_name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ACTOR_DID: &str = "did:webvh:z6mkalice:alice.example";
    const ACTOR_ID: &str = "ak:did_core:webvh:z6mkalice";
    const DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000001";
    const REALM_ID: &str = "ak:realm:ATp5qI_DaGqeL1spvchnU-p10lfIfsboDfYyWaObd1Y6";

    fn actor() -> arkret_wire::ActorId {
        crate::test_account_actor(&arkret_wire::Did::new(ACTOR_DID).unwrap())
    }

    fn signed_shape() -> Event {
        let created_at = "2026-08-08T00:00:00.000Z".parse().expect("timestamp");
        let mut event = crate::test_event::raw_event_at(
            arkret_wire::EventKind::ReadCursorAdvance.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: arkret_identifiers::RealmId::new(REALM_ID).expect("realm"),
            },
            crate::test_actor_id_str(ACTOR_DID),
            1,
            "019641370000-0000-00000001".parse().expect("hlc"),
            json!({
                "read_scope": {"kind": "realm"},
                "position": {
                    "event_id": "ak:event:Aaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq",
                    "hlc": "019641370000-0000-00000001"
                }
            }),
            created_at,
        )
        .expect("event");
        event.producer_proof = Some(arkret_wire::ProducerEventProof {
            verification_method: arkret_wire::DidUrl::new(format!("{ACTOR_DID}#{DEVICE_ID}"))
                .unwrap(),
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: Some(arkret_canonical::base64url_encode([0u8; 64])),
            jws: None,
        });
        event
    }

    #[test]
    fn accepts_exact_holder_and_session_device_binding() {
        let cursor = validate_caller_signed_read_cursor(&actor(), DEVICE_ID, &signed_shape())
            .expect("valid caller-signed cursor");
        assert_eq!(cursor.actor_id.signing_principal_id().unwrap().as_str(), ACTOR_ID);
        assert_eq!(cursor.device_id.as_str(), DEVICE_ID);
        assert_eq!(cursor.realm_id.as_str(), REALM_ID);
    }

    #[test]
    fn rejects_cross_device_signed_cursor() {
        let error = validate_caller_signed_read_cursor(
            &actor(),
            "ak:device:01964137-0000-7000-8000-000000000002",
            &signed_shape(),
        )
        .expect_err("cross-device cursor must fail closed");
        assert!(error.message.contains("session device"));
    }

    #[test]
    fn rejects_payload_updated_at() {
        // read-receipts.md §6.1: the cursor is never updated in place, so the
        // object has no `updated_at` and the update time is the envelope
        // `created_at`. A payload restating it is a closed-shape violation, not
        // a value the service compares against the envelope.
        let mut event = signed_shape();
        event.payload.insert(
            "updated_at".to_owned(),
            serde_json::Value::String("2026-08-08T00:00:00.000Z".to_owned()),
        );
        let error = validate_caller_signed_read_cursor(&actor(), DEVICE_ID, &event)
            .expect_err("payload updated_at must fail closed");
        assert!(error.message.contains("updated_at"), "{}", error.message);
    }

    #[test]
    fn rejects_payload_id() {
        // private-objects.md §2.3: the cursor has no typed id. Identity is the
        // (actor_id, realm_id, read_scope) tuple, so a payload `id` is a
        // closed-shape violation exactly like `updated_at`.
        let mut event = signed_shape();
        event.payload.insert(
            "id".to_owned(),
            serde_json::Value::String("unstructured-read-cursor-object-id".to_owned()),
        );
        let error = validate_caller_signed_read_cursor(&actor(), DEVICE_ID, &event)
            .expect_err("payload id must fail closed");
        assert!(error.message.contains("id"), "{}", error.message);
    }

    #[test]
    fn rejects_same_principal_cursor_from_another_station() {
        let remote = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(ACTOR_ID).unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
        ));
        validate_caller_signed_read_cursor(&remote, DEVICE_ID, &signed_shape())
            .expect_err("a different Station is a different cursor owner");
    }
}
