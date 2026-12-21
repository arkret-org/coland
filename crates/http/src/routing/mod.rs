use crate::wire::now;

mod access;
mod account_data_encryption;
mod admin;
pub(crate) mod agent_participation;
mod authority_commit;
#[cfg(feature = "conformance-harness")]
pub(crate) use authority_commit::{submission_kind_class, trace_submission_refusal};
#[cfg(any(test, feature = "conformance-harness"))]
pub(crate) mod conformance;
pub(crate) mod events;
// Protocol Applet bridge.
pub mod extensions;
pub mod federation;
pub(crate) mod identity;
pub(crate) mod interop;
pub(crate) mod invites;
pub(crate) mod session_budget;
// G3.S1: MLS lifecycle (KeyPackage claim, Welcome to-device, commit_epoch).
mod collection_cursor;
mod frozen_self_list;
pub(crate) mod mls;
mod navigation_page;
pub(crate) mod organizations;
pub(crate) mod realms;
pub(crate) mod spaces;
pub(crate) mod system;
// SOL-ORG-06: realm organization-relationship read surface
pub(crate) mod call_admission;
pub(crate) mod consent_private;
pub(crate) mod media_service_binding;
pub(crate) mod message_authoring;
pub(crate) mod realm_join;
pub(crate) mod realm_organization;
mod self_current_reads;

use access::policy::policy_document_to_response;
pub(crate) use admin::audit::append_audit_log;
#[cfg(test)]
use coland_http::util::validate_space_id;
use coland_http::util::{
    bearer_token, dpop_token, is_valid_sha256_hex, query_param, render_error, sha256_hex,
    validate_device_id, validate_did,
};
#[cfg(any(test, feature = "conformance-harness"))]
use coland_http::util::{handle_for_did, normalize_localpart};
use events::operations::validate_canonical_json_value;
#[cfg(test)]
use events::operations::validate_operation_semantics;
use events::projection::projection_event_from_operation;
use events::strand::{
    discussion_track_for_projection_event, strand_id_for_projection_event, strand_id_from_realm_id,
    strand_projection_for_realm,
};
use events::sync::SyncCursorError;
use identity::auth::{auth_or_render, authenticated_session};
#[cfg(test)]
use spaces::space::realm_allows_plaintext_service_for_data_class;
use spaces::space::{
    is_realm_deleted, realm_discoverability, realm_event_visible_to_session, realm_has_member,
    realm_id_accessible,
};
use system::extract::AuthArgs;

// Router construction (router builders, CORS handler, root/preflight handlers).
mod router_build;
// Snapshot manifest builders + small inventory/token helpers.
mod realm_state_snapshot;

// Public router entry points (`crate::routing::router` and the rate-limiter /
// request-size variants stay reachable at the same paths for `lib.rs`).
pub(crate) use coland_http::route_dispatch::error_catcher;
use coland_http::route_dispatch::{api_not_found, wait_for_sync_token};
/// Boot-time worker re-export (`events` is crate-private; `main` only needs
/// this one entry point from it).
pub use events::sync::acquire_native_message_reply_cut;
pub use events::sync::{
    spawn_account_data_change_retention_sweeper, spawn_sync_cursor_ttl_sweeper,
};
pub(crate) use interop::MAX_BLOB_UPLOAD_BYTES;
pub use interop::{spawn_public_push_revoke_retry_worker, spawn_resumable_upload_ttl_sweeper};
// Snapshot manifest builder reachable from children and other crate modules
// via `crate::routing::*`.
pub(crate) use realm_state_snapshot::realm_state_snapshot_manifest_for_realm;
// CORS handler consumed by `crate::service`.
pub(crate) use router_build::{application_surface_router, cors_handler_for_origin_spec};
pub use router_build::{
    router, router_with_rate_limiter_and_request_size_config, router_with_rate_limiter_config,
};

#[cfg(test)]
mod operation_conformance_tests;

#[cfg(test)]
mod canonical_conformance_vectors;

pub use consent_private::spawn_effect_publication_worker;
pub use interop::webrtc::spawn_livekit_control_worker;

/// Account/Service routes are fixed; a Realm subject always uses its accepted current governor.
pub(crate) async fn actor_delivery_station(
    state: &crate::state::AppState,
    actor: &arkret_wire::ActorId,
) -> Result<arkret_wire::DidCoreId, coland_http::error::AppError> {
    if let Some(station) = actor.fixed_route_service_id() {
        return Ok(station.clone());
    }
    let subject = actor
        .as_realm_actor_id()
        .ok_or_else(|| coland_http::error::AppError::param_invalid("invalid Actor route"))?;
    let authority = state
        .authority_commits()
        .current_authority(&subject.realm_id)
        .await
        .map_err(|_| {
            crate::app_error!(TemporarilyUnavailable, "Realm governance route unavailable")
        })?
        .ok_or_else(|| {
            crate::app_error!(TemporarilyUnavailable, "Realm governance route unavailable")
        })?;
    Ok(authority.service_id)
}

/// A native WebVH Station with a verified inception and the same signing key
/// in the runtime, service document and PostgreSQL history.
#[cfg(test)]
pub(crate) fn webvh_test_station() -> crate::state::AppState {
    webvh_test_station_with_pool().0
}

#[cfg(test)]
pub(crate) fn webvh_test_station_with_pool()
-> (crate::state::AppState, coland_storage_postgres::PgPool) {
    use coland_test_support::AppStateTestExt as _;
    let mut external = coland_test_support::app_config();
    external.station_signing_key_seed = Some([83; 32]);
    external.seed_demo_data = false;
    external.development_mode = false;
    external.did_resolver_allow_methods.push("webvh".into());
    let (leased, pool) = coland_test_support::app_state_with_pool(external.clone());
    let config = crate::config::AppConfig {
        public_base_url: external.public_base_url.clone(),
        station_signing_key_seed: external.station_signing_key_seed,
        did_resolver_allow_methods: external.did_resolver_allow_methods.clone(),
        seed_demo_data: false,
        development_mode: false,
        object_storage: crate::config::ObjectStorageConfig::local(
            std::env::temp_dir().join("coland-webvh-test-blobs"),
        ),
        ..crate::config::AppConfig::test_default()
    };
    let state = crate::state::AppState::new_with_service_identity(
        config,
        coland_storage_postgres::Db { pool: pool.clone() },
        leased.test_persistence(),
        coland_test_support::fixture_service_identity(&external),
        leased.service_resolution_commitment().as_ref().clone(),
        [83; 32],
    );
    (state, pool)
}
