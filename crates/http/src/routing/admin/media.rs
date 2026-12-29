//! Media admin aggregation endpoints.

use std::collections::BTreeMap;

use arkret_identifiers::RealmId;
use arkret_models_kernel::events_payloads::realm::RealmMediaServiceValue;
use coland_contracts::admin::{
    AdminMediaBucket, AdminMediaByActorList, AdminMediaStatistics, AdminMediaUsageView,
    AdminRealmMediaService,
};
use coland_http::error::AppError;
use salvo::extract::PathParam;
use salvo::prelude::*;
use serde_json::{Value, json};

use super::{AdminAuth, append_audit_log, require_admin_principal};
use crate::state::AppState;
use crate::{JsonResult, json_ok};

pub(super) fn router() -> Router {
    Router::new()
        .push(Router::with_path("media/statistics").get(get_media_statistics))
        .push(Router::with_path("media/by-actor").get(get_media_by_actor))
        .push(
            Router::with_path("realms/{realm_id}/media-service").get(admin_get_realm_media_service),
        )
}

/// Project the stored `ak.component.realm.media_service.v1` cell onto the
/// shared admin contract (`bindings/livekit.md` §2 /
/// `media-service-binding.md` §2).
///
/// A focus that does not satisfy the binding shape is a reducer bug, not an
/// operator condition: it is surfaced as an internal error instead of being
/// dropped, so a misconfigured Realm cannot look healthy in the console.
fn response_from_media_cell(
    realm_id: &str,
    value: Option<&Value>,
) -> Result<AdminRealmMediaService, AppError> {
    let Some(value) = value else {
        return Ok(AdminRealmMediaService {
            realm_id: realm_id.to_owned(),
            service_id: None,
            foci: Vec::new(),
        });
    };
    let payload =
        serde_json::from_value::<RealmMediaServiceValue>(value.clone()).map_err(|error| {
            AppError::internal(format!("invalid media_service projection: {error}"))
        })?;
    let descriptor = payload;
    descriptor.validate().map_err(|error| {
        AppError::internal(format!("invalid media_service projection: {error}"))
    })?;
    Ok(AdminRealmMediaService {
        realm_id: realm_id.to_owned(),
        service_id: Some(descriptor.service_id.to_string()),
        foci: descriptor.foci,
    })
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.realms.media_service.get", tags("coland_admin")];
#[tracing::instrument(
    skip_all,
    fields(op = "org.arkret.coland.admin.realms.media_service.get")
)]
async fn admin_get_realm_media_service(
    admin: AdminAuth,
    depot: &mut Depot,
    realm_id: PathParam<String>,
) -> JsonResult<AdminRealmMediaService> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let session = require_admin_principal(state, session)?;
    let realm_id = realm_id.into_inner();
    if RealmId::new(realm_id.clone()).is_err() {
        return Err(AppError::param_invalid(format!(
            "invalid realm_id `{realm_id}`: must be a typed ak:realm: id"
        )));
    }
    let value = state.projections().read(|proj| {
        proj.realm_facet_value(
            &realm_id,
            coland_domain::reducer::facet::REALM_MEDIA_SERVICE,
        )
        .cloned()
    });

    append_audit_log(
        state,
        Some(&session.actor),
        "admin.media.realm_media_service",
        json!({
            "realm_id": realm_id,
            "present": value.is_some(),
            "device_id": session.require_human_device_id(),
        }),
        "accepted",
    )
    .await;

    json_ok(response_from_media_cell(&realm_id, value.as_ref())?)
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.media.statistics", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.media.statistics"))]
async fn get_media_statistics(
    admin: AdminAuth,
    depot: &mut Depot,
) -> JsonResult<AdminMediaStatistics> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let session = require_admin_principal(state, session)?;
    let usage = state.persistence().media_usage(&state.service_core_id(), false).await.map_err(statistics_error)?;
    append_audit_log(
        state,
        Some(&session.actor),
        "admin.media.statistics",
        json!({
            "count": usage.total.count,
            "device_id": session.require_human_device_id(),
        }),
        "accepted",
    )
    .await;

    json_ok(AdminMediaStatistics {
        total_blobs: usage.total.count,
        total_size: usage.total.bytes,
        encrypted_count: usage.encrypted,
        quarantined_count: 0,
        by_media_type: buckets(usage.by_media_type),
        by_realm: buckets(usage.by_realm),
        by_actor: media_by_actor_rows(usage.by_actor),
    })
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.media.by_actor", tags("coland_admin")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.admin.media.by_actor"))]
async fn get_media_by_actor(
    admin: AdminAuth,
    depot: &mut Depot,
) -> JsonResult<AdminMediaByActorList> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = admin.session()?;
    let session = require_admin_principal(state, session)?;
    let usage = state.persistence().media_usage(&state.service_core_id(), true).await.map_err(statistics_error)?;
    let rows = media_by_actor_rows(usage.by_actor);
    append_audit_log(
        state,
        Some(&session.actor),
        "admin.media.by_actor",
        json!({
            "actor_count": rows.len(),
            "device_id": session.require_human_device_id(),
        }),
        "accepted",
    )
    .await;

    let total = rows.len();
    json_ok(AdminMediaByActorList {
        data: rows,
        total,
        next_cursor: None,
    })
}
}

pub(super) fn statistics_error(error: coland_storage::PersistenceError) -> AppError {
    tracing::error!(%error, "operator statistics query failed");
    crate::app_error!(TemporarilyUnavailable, "statistics unavailable")
}

fn media_by_actor_rows(
    rows: Vec<(String, Option<String>, coland_storage::MediaTotals)>,
) -> Vec<AdminMediaUsageView> {
    rows.into_iter()
        .map(|(actor_id, display_name, totals)| AdminMediaUsageView {
            actor_id,
            display_name,
            blob_count: totals.count,
            total_size: totals.bytes,
        })
        .collect()
}

fn buckets(rows: Vec<(String, coland_storage::MediaTotals)>) -> BTreeMap<String, AdminMediaBucket> {
    rows.into_iter()
        .map(|(key, totals)| {
            (
                key,
                AdminMediaBucket {
                    count: totals.count,
                    total_size: totals.bytes,
                },
            )
        })
        .collect()
}
