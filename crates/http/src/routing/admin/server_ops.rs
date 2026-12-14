//! Product-local coland operator endpoints.
//!
//! The public Arkret protocol namespace does not define admin operations.
//! coland serves operator-only controls under `/_coland/admin/*`
//! with local `org.arkret.coland.*` operation IDs and the `coland-admin`
//! OpenAPI tag. These endpoints share that
//! namespace with the coland operator infrastructure (seal DAG, bottom-cell
//! repair -- see [`super::seal`]) and the admin collection snapshot
//! (see [`super::collection`]); salvo router fallthrough keeps the three
//! sub-trees from colliding.

use arkret_identifiers::DidCoreId;
use coland_contracts::admin::{
    AdminServerInfo, AdminServerStats, AdminServerStatus, AdminServerStatusCounts,
};
use coland_http::result::{JsonResult, json_ok};
use salvo::prelude::*;

use super::{AdminAuth, require_admin_principal};
use crate::state::AppState;

pub(super) fn router() -> Router {
    Router::with_path("admin")
        .push(Router::with_path("server/status").get(get_server_status))
        .push(Router::with_path("server/info").get(get_server_info))
        .push(Router::with_path("server/stats").get(get_server_stats))
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.get_server_status", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.get_server_status"))]
async fn get_server_status(admin: AdminAuth, depot: &mut Depot) -> JsonResult<AdminServerStatus> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let session = require_admin_principal(state, session)?;
    let account_count = state
        .identities()
        .accounts()
        .await
        .map(|items| items.len())
        .ok();
    let device_count = state
        .identities()
        .devices()
        .await
        .map(|items| items.len())
        .ok();
    let realm_count = state
        .realm_directory()
        .snapshot()
        .search(Default::default())
        .len();
    json_ok(AdminServerStatus {
        status: AdminServerStatus::OK.to_owned(),
        service_id: DidCoreId::new(state.service_id().clone())
            .expect("AppState service_id must be a validated DID core id"),
        storage: state.jobs().storage_mode().to_owned(),
        development_mode: state.config().development_mode,
        checked_by: DidCoreId::new(session.actor)
            .expect("authenticated session actor must be a validated DID core id"),
        generated_at: arkret_canonical::format_timestamp_canonical(super::now()),
        counts: AdminServerStatusCounts {
            accounts: account_count,
            devices: device_count,
            realms: realm_count,
        },
    })
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.get_server_info", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.get_server_info"))]
async fn get_server_info(admin: AdminAuth, depot: &mut Depot) -> JsonResult<AdminServerInfo> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let _ = require_admin_principal(state, session)?;
    json_ok(AdminServerInfo {
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: Some(arkret_wire::constants::PROTOCOL_VERSION.to_owned()),
        server_name: Some(state.service_id().clone()),
        uptime: None,
        service_id: DidCoreId::new(state.service_id().clone())
            .expect("AppState service_id must be a validated DID core id"),
        trust_domain: state.config().trust_domain.to_string(),
        development_mode: state.config().development_mode,
        allow_public_registration: state.account_registration_policy().enabled,
    })
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.get_server_stats", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.get_server_stats"))]
async fn get_server_stats(admin: AdminAuth, depot: &mut Depot) -> JsonResult<AdminServerStats> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let _ = require_admin_principal(state, session)?;

    let accounts = state.identities().accounts().await.unwrap_or_default();
    let actor_count = accounts.len() as u64;
    let active_actor_count = accounts
        .iter()
        .filter(|account| state.account_lifecycle_state(&account.account_id) == "active")
        .count() as u64;
    let realm_count = state
        .realm_directory()
        .snapshot()
        .search(Default::default())
        .len() as u64;
    let device_count = state
        .identities()
        .devices()
        .await
        .map(|items| items.len() as u64)
        .unwrap_or(0);
    let federation_peer_count = state.settings().federation_peers.len() as u64;
    let applet_count = {
        let proj = state.projections().snapshot();
        proj.applets.len() as u64
    };
    let blobs = state.deliveries().blobs().await.unwrap_or_default();
    let blob_count = blobs.len() as u64;
    let blob_total_size = blobs.iter().map(|blob| blob.size_bytes as u64).sum();

    json_ok(AdminServerStats {
        actor_count,
        active_actor_count,
        realm_count,
        device_count,
        federation_peer_count,
        applet_count,
        blob_count,
        blob_total_size,
        generated_at: arkret_canonical::format_timestamp_canonical(super::now()),
    })
}
}
