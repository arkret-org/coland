//! SOL-ORG-06 — Realm organization-relationship read surface.
//!
//! `GET /_arkret/self/realms/{realm_id}/organizations`
//! (`ak.self.realm_organization.read.list.v1`) projects the accepted
//! `ak.realm.organization` relationship statements (active / revoked / expired,
//! latest-per-`(organization_id, relationship)`) plus the declared
//! `owning_organization_ids` hints (SOL-ORG-05) that carry no verified statement.
//!
//! A relationship is only verified when `lifecycle_phase=verified_active`;
//! `declared_organization_hint_ids` are unverified claims. This is the protocol
//! read path referenced by `realm-and-space.md` §2.3.0 — coland never invents a
//! private endpoint for it.
//!
//! Spec: `arkret/spec/v1/zh/models/realm-and-space.md` §2.3.0; response
//! schema `realm-organization-operations.schema.json`.

use arkret_identifiers::RealmId;
use arkret_models_collaboration::governance::realm_governance::{
    RealmOrganizationRelationshipList, RealmOrganizationRelationshipPage,
    RealmOrganizationRelationshipView,
};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::PathParam;
use salvo::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::AuthArgs;
use crate::state::AppState;

pub(crate) fn router() -> Router {
    Router::with_path("realms")
        .push(Router::with_path("{realm_id}/organizations").get(list_realm_organizations))
}

/// Deserialize a validated projection string into a wire newtype / enum. The
/// projection only stores values the reducer already accepted, so a parse
/// failure is an internal invariant violation.
fn de_str<T: DeserializeOwned>(field: &str, value: &str) -> Result<T, AppError> {
    serde_json::from_value(json!(value))
        .map_err(|e| AppError::internal(format!("invalid projected {field} '{value}': {e}")))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.realm_organization.read.list",
        summary = "List a realm's organization relationships",
        tags("realm_organizations")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.realm_organization.read.list.v1"))]
pub(crate) async fn list_realm_organizations(
    aa: AuthArgs,
    realm_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<RealmOrganizationRelationshipPage> {
    let session = {
        let state = depot.get_typed::<AppState>().expect("state injected");
        aa.authenticated_session(state, req).await?
    };
    let state = depot.get_typed::<AppState>().expect("state injected");
    let realm_id = de_str::<RealmId>("realm_id", &realm_id.into_inner())?;
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let limit = req
        .query::<String>("limit")
        .map(|raw| {
            raw.parse::<u16>()
                .ok()
                .filter(|value| value.to_string() == raw)
                .ok_or_else(|| {
                    crate::app_error!(QueryInvalid, "limit must be a decimal integer in 1..=500")
                })
        })
        .transpose()?;
    let page = super::navigation_page::NavigationPage::resolve(
        state, &session, &actor,
        &serde_json::json!({"operation":"ak.self.realm_organization.read.list.v1","realm_id":realm_id}),
        req.query::<String>("cursor").as_deref(), limit,
    ).await?;
    let outcome = read_organizations(state, &realm_id, &actor).await?;
    enum Row {
        Statement(RealmOrganizationRelationshipView),
        Hint(arkret_wire::DidCoreId),
    }
    let rows = outcome
        .relationships
        .into_iter()
        .map(Row::Statement)
        .chain(
            outcome
                .declared_organization_hint_ids
                .into_iter()
                .map(Row::Hint),
        )
        .collect();
    let (rows, next) = page
        .select(state, &session, rows, |row| match row {
            Row::Statement(statement) => vec![
                statement.organization_id.to_string(),
                statement.relationship.as_str().to_owned(),
            ],
            Row::Hint(id) => vec![id.to_string(), "hint".to_owned()],
        })
        .await?;
    let mut output = RealmOrganizationRelationshipPage {
        realm_id: outcome.realm_id,
        relationships: Vec::new(),
        declared_organization_hint_ids: Vec::new(),
        has_more: next.is_some(),
        next_cursor: next,
    };
    for row in rows {
        match row {
            Row::Statement(statement) => output.relationships.push(statement),
            Row::Hint(id) => output.declared_organization_hint_ids.push(id),
        }
    }
    output
        .validate()
        .map_err(|error| AppError::internal(error.to_string()))?;
    json_ok(output)
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.realm_organization.query.list", summary = "List a realm's organization relationships for administration",
    tags("admin", "realm_organizations")];
#[tracing::instrument(
    skip_all,
    fields(op = "org.arkret.coland.admin.realm_organization.query.list")
)]
pub(crate) async fn admin_list_realm_organizations(
    admin: super::admin::AdminAuth,
    realm_id: PathParam<String>,
    depot: &mut Depot,
) -> JsonResult<RealmOrganizationRelationshipList> {
    let session = admin.session()?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let realm_id = de_str::<RealmId>("realm_id", &realm_id.into_inner())?;
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    json_ok(read_organizations(state, &realm_id, &actor).await?)
}
}

async fn read_organizations(
    state: &AppState,
    realm_id: &RealmId,
    actor: &arkret_wire::ActorId,
) -> Result<RealmOrganizationRelationshipList, AppError> {
    state
        .persistence()
        .accepted_realm_organization_read(realm_id, actor, chrono::Utc::now())
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| AppError::not_found("realm not found"))
}
