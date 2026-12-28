//! Read accepted Realm organization statements at a single authorized cut.
//! Only verified_active relationships carry verified status.

use arkret_identifiers::RealmId;
use arkret_models_kernel::governance::realm_governance::{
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
    let account = if let Some(agent) = session.agent_session() {
        &agent.metadata.account_id
    } else {
        actor
            .as_account_id()
            .ok_or_else(|| AppError::not_found("realm not found"))?
    };
    let holder = session.agent_session().map(|agent| {
        json!({
            "key": agent.metadata.holder_binding,
            "scope": agent.metadata.scope_details,
        })
    });
    let (output, _) = super::frozen_self_list::filtered_page(
        state,
        req,
        &session,
        account,
        arkret_wire::ServiceOperationId::SELF_REALM_ORGANIZATION_READ_LIST_V1,
        &(&realm_id, &actor, holder),
        500,
        500,
        &[],
        || async {
            let mut rows = read_organizations(state, &realm_id, &actor)
                .await?
                .relationships;
            rows.sort_by(|a, b| a.ordering_key().cmp(&b.ordering_key()));
            Ok(rows)
        },
        |rows: Vec<RealmOrganizationRelationshipView>| async {
            // Authorization is Realm-wide. Never substitute a new evaluation time.
            read_organizations(state, &realm_id, &actor).await?;
            Ok(rows.into_iter().map(Some).collect())
        },
        |relationships: Vec<RealmOrganizationRelationshipView>, next, has_more| {
            RealmOrganizationRelationshipPage {
                relationships,
                next_cursor: next.and_then(|value| arkret_wire::Cursor::new(value).ok()),
                has_more,
            }
        },
    )
    .await?;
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
        .content_authority()
        .accepted_realm_organization_read(realm_id, actor, arkret_canonical::Timestamp::now())
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| AppError::not_found("realm not found"))
}
