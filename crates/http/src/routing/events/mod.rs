use coland_services::identity::SessionIdentityState as SessionRecord;
use salvo::prelude::*;

mod account_authority_private;
#[cfg(test)]
mod agent_fixture;
pub(crate) mod event_log;
pub(crate) mod pcr_history;
pub(crate) mod peer;
mod peer_device_revocations;
// Strand + projection helpers are `pub(crate)` so the MIMI interop
// facade can reuse the canonical space→strand mapping + projection-event
// JSON shape when ingesting MIMI traffic into the Arkret timeline.
pub(crate) mod notify;
pub(crate) mod operations;
pub(crate) mod projection;
pub(super) mod projection_query;
#[cfg(test)]
pub(crate) use projection_query::structural_navigation_available;
pub(crate) mod strand;
pub(crate) mod sync;

use strand::{
    discussion_track_for_projection_event, message_id_from_event_id, strand_id_for_projection_event,
};

#[cfg(test)]
use super::realm_allows_plaintext_service_for_data_class;
#[cfg(test)]
use super::validate_space_id;
use super::{
    authenticated_session, is_realm_deleted, now, query_param, realm_discoverability,
    realm_event_visible_to_session, realm_id_accessible, realm_state_snapshot_manifest_for_realm,
    render_error, sha256_hex, validate_did,
};

pub fn router() -> Router {
    Router::new()
        .push(sync::protocol_router())
        .push(event_log::router())
        .push(projection_query::protocol_router())
}

pub(crate) async fn own_agent_operation(
    state: &crate::state::AppState,
    session: &SessionRecord,
    operation: &str,
) -> Result<coland_storage::AccountContentDeliveryInput, coland_http::error::AppError> {
    use coland_http::error::AppError;
    let agent = session
        .agent_session()
        .ok_or_else(|| AppError::capability_denied("requires an Agent runtime session"))?;
    require_agent_session_scope(session, operation)?;
    let account = &agent.metadata.account_id;
    if account.station_id != state.service_core_id()
        || account.principal_id.as_str() != session.actor
    {
        return Err(AppError::capability_denied(
            "requires the current Agent at its home Station",
        ));
    }
    let mut input = coland_storage::AccountContentDeliveryInput::default();
    sync::bind_agent_delivery_endpoint(
        state,
        session,
        &arkret_wire::ActorId::account(account.clone()),
        account,
        &mut input,
    )
    .await?;
    Ok(input)
}

pub(crate) fn require_agent_session_scope(
    session: &SessionRecord,
    required_scope: &str,
) -> Result<(), coland_http::error::AppError> {
    let Some(agent_session) = session.agent_session() else {
        return Ok(());
    };
    if agent_session
        .metadata
        .scopes
        .iter()
        .any(|scope| scope == required_scope)
    {
        return Ok(());
    }
    Err(coland_http::error::AppError::capability_denied(format!(
        "agent session scope {required_scope} is required"
    )))
}

/// Product-private (`/_coland/self/*`) projection read surface: single-Strand
/// object read with materialized `fields`, and the relation edge list. These
/// stay off the canonical `/_arkret/*` protocol root per
/// `service-http-binding.md` §2.1.3 (relation / object direct reads beyond the
/// declared Realm-scoped read binding belong to the implementation private
/// surface).
pub fn local_router() -> Router {
    projection_query::local_router()
}

/// Deployment-private Account Authority → Station admission boundary.
///
/// These routes deliberately live outside `/_arkret`, carry no
/// Arkret operation bindings and are excluded from protocol OpenAPI/Describe.
pub fn account_authority_private_router() -> Router {
    Router::with_path("account-authority")
        .push(
            Router::with_path("agent-runtime-key/read")
                .post(crate::routing::identity::agents::read_runtime_key),
        )
        .push(Router::with_path("webvh/admit").post(crate::routing::identity::did::admit_webvh))
        .push(Router::with_path("webvh/read").post(crate::routing::identity::did::read_webvh))
        .push(Router::with_path("account-status/admit").post(peer::admit_home_erasure))
        .push(Router::with_path("erasure-receipts/read").post(peer::read_home_receipt))
        .push(
            Router::with_path("agent-session-authority/read")
                .post(account_authority_private::read_agent_session_authority),
        )
        .push(
            Router::with_path("agent-participation/read")
                .post(account_authority_private::read_agent_participation),
        )
        .push(Router::with_path("events/admit").post(account_authority_private::admit_event))
        .push(
            Router::with_path("current-device/check")
                .post(peer_device_revocations::check_private_current_device),
        )
        .push(
            Router::with_path("principal-genesis/admit")
                .post(peer::admit_private_principal_genesis),
        )
}

pub fn peer_router() -> Router {
    peer::router()
}

#[cfg(test)]
mod tests {
    use arkret_wire::FreshnessState;
    use coland_services::identity::AgentSessionState as AgentSessionRecord;

    use super::*;

    fn session_with_agent_scopes(scopes: &[&str]) -> SessionRecord {
        SessionRecord {
            account_pk: None,
            token_hash: "grant".to_owned(),
            actor: "did:web:agent.example".to_owned(),
            audience: "did:webvh:z2dmjYwAPJzv5CZsnAzt8auVZRn1GfuxhpK2t3Q3K3rj4B1x:coland.local:webvh:service".to_owned(),
            session_public_key: Some("{}".to_owned()),
            endpoint: coland_services::identity::SessionEndpointState::AgentRuntime { state: Box::new(AgentSessionRecord {
                metadata: crate::routing::identity::auth_grant_dpop::tests::test_agent_metadata(scopes),
                freshness_state: FreshnessState::Fresh,
            }) },
            issuer_clock: None,
            session_grant: None,
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
            created_at: arkret_canonical::Timestamp::now(),
            revoked_at: None,
        }
    }

    fn human_session() -> SessionRecord {
        SessionRecord {
            account_pk: None,
            token_hash: "human".to_owned(),
            actor: "did:web:alice.example".to_owned(),
            endpoint: coland_services::identity::SessionEndpointState::HumanDevice { device_id: "ak:device:0196419b-0000-7000-8000-000000000001".to_owned() },
            audience: "did:webvh:z2dmjYwAPJzv5CZsnAzt8auVZRn1GfuxhpK2t3Q3K3rj4B1x:coland.local:webvh:service".to_owned(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
            created_at: arkret_canonical::Timestamp::now(),
            revoked_at: None,
        }
    }

    #[test]
    fn human_sessions_are_not_limited_by_agent_service_scopes() {
        assert!(
            require_agent_session_scope(
                &human_session(),
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
            )
            .is_ok()
        );
    }

    #[test]
    fn agent_session_requires_stream_subscribe_scope() {
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            )
            .is_err()
        );
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
            )
            .is_ok()
        );
    }

    #[test]
    fn agent_session_requires_query_scan_scope() {
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            )
            .is_err()
        );
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            )
            .is_ok()
        );
    }

    #[test]
    fn agent_session_requires_command_submit_scope() {
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            )
            .is_err()
        );
        assert!(
            require_agent_session_scope(
                &session_with_agent_scopes(&[
                    arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
                ]),
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            )
            .is_ok()
        );
    }
}
