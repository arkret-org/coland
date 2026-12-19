//! Authorization HTTP surface.
//!
//! Surfaces:
//! - `GET  /_arkret/self/authz/effective-grants/resolve`  — direct grants visible to a subject
//!
//! Read the visible grants from their durable typed current results at one cut.

use arkret_identifiers::RealmId;
use arkret_models_kernel::governance::authorization::{
    EffectiveCapabilityGrantView, EffectiveGrantSnapshot,
};
#[cfg(test)]
use arkret_wire::AccountId;
use arkret_wire::ActorId;
use coland_http::error::AppError;
use salvo::prelude::*;

use super::now;
use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;

pub(super) fn protocol_router() -> Router {
    Router::new().push(Router::with_path("authz/effective-grants/resolve").post(effective_grants))
}

#[cfg(test)]
mod tests {

    #[test]
    fn effective_grants_body_preserves_explicit_actor_id_variant_and_credential_default() {
        let principal = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let account =
            super::ActorId::account(super::AccountId::new(principal.clone(), station.clone()));
        let foreign = super::ActorId::account(super::AccountId::new(
            principal.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        ));
        let service = super::ActorId::service(principal);
        for actor in [&account, &foreign, &service] {
            let parsed = super::effective_grants_subject(Some(actor.clone()), &account).unwrap();
            assert_eq!(&parsed, actor);
            assert_eq!(
                super::effective_grants_subject(None, actor).unwrap(),
                *actor
            );
        }
        assert!(!super::effective_grants_subject_allowed(
            &foreign, &account, false
        ));
        assert!(!super::effective_grants_subject_allowed(
            &service, &account, false
        ));
        assert!(
            serde_json::from_value::<super::ActorId>(serde_json::json!(
                account.signing_principal_id().unwrap()
            ))
            .is_err()
        );
    }

    #[test]
    fn effective_grants_body_rejects_same_principal_foreign_station_without_owner_scope() {
        let principal = arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let other = arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap();
        for principal in [
            principal,
            arkret_wire::DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        ] {
            let local =
                super::ActorId::account(super::AccountId::new(principal.clone(), station.clone()));
            let foreign = super::ActorId::account(super::AccountId::new(principal, other.clone()));
            let parsed = super::effective_grants_subject(Some(foreign.clone()), &local).unwrap();
            assert_eq!(parsed, foreign);
            assert!(!super::effective_grants_subject_allowed(
                &parsed, &local, false
            ));
            assert!(super::effective_grants_subject_allowed(
                &parsed, &local, true
            ));
            assert!(super::effective_grants_subject_allowed(
                &local, &local, false
            ));
        }
    }

    #[test]
    fn authorization_body_rejects_null_unknown_and_string_actors() {
        let realm = "ak:realm:ATdMSXE70ijF1u9M9PvT4WFuWRgKpqVf-tiHDAD-_stf";
        let mut body = serde_json::json!({"realm_id":realm});
        let decode = |v| serde_json::from_value::<arkret_wire::EffectiveGrantsRequestBody>(v);
        assert!(decode(body.clone()).is_ok());
        for value in [
            serde_json::Value::Null,
            serde_json::json!(""),
            serde_json::json!({"unknown":true}),
        ] {
            body["subject_actor_id"] = value;
            assert!(decode(body.clone()).is_err());
        }
        assert!(decode(serde_json::json!({"realm_id":realm,"unknown":true})).is_err());
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.authz.effective_grant.read.resolve",
        tags("access")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.authz.effective_grant.read.resolve.v1"))]
async fn effective_grants(
    aa: AuthArgs,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::JsonResult<EffectiveGrantSnapshot> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let service_read = req.headers().contains_key("source-service-id");
    let session_actor = if service_read {
        let service =
            crate::routing::extensions::applet_bridge::verify_self_service_grant_read(state, req)
                .await?;
        ActorId::service(service.service_id)
    } else {
        let session = aa.authenticated_session(state, req).await?;
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?
    };
    if req.uri().query().is_some() {
        return Err(AppError::param_invalid(
            "authorization selectors belong in the body",
        ));
    }
    let body: arkret_wire::EffectiveGrantsRequestBody = req
        .parse_json()
        .await
        .map_err(|_| AppError::param_invalid("invalid effective grant selection"))?;
    let realm_id = body.realm_id;
    let subject_actor = effective_grants_subject(body.subject_actor_id, &session_actor)?;
    let evaluated_at = body.evaluation_at.unwrap_or_else(now);
    let caller_can_query_subject = effective_grants_subject_allowed(
        &subject_actor,
        &session_actor,
        !service_read && session_owns_realm(state, &session_actor, &realm_id).await?,
    );
    if !caller_can_query_subject {
        return Err(AppError::capability_denied(
            "effective-grants subject requires self or realm owner scope",
        ));
    }
    let authorization =
        crate::authz::actor_realm_authorization(state, &realm_id, &subject_actor, evaluated_at)
            .await?;
    let grants = authorization
        .grants
        .into_iter()
        .map(EffectiveCapabilityGrantView::from)
        .collect::<Vec<_>>();
    let state_digest = coland_storage::effective_capability_grant_state_digest(&grants)
        .map_err(|error| AppError::internal(format!("effective grant digest failed: {error}")))?;
    coland_http::result::json_ok(EffectiveGrantSnapshot {
        grants,
        state_digest,
        evaluated_at,
    })
}

fn effective_grants_subject(
    subject: Option<ActorId>,
    session: &ActorId,
) -> Result<ActorId, AppError> {
    let actor = subject.unwrap_or_else(|| session.clone());
    actor
        .validate()
        .map_err(|_| AppError::param_invalid("invalid subject_actor_id"))?;
    Ok(actor)
}
fn effective_grants_subject_allowed(
    subject: &ActorId,
    session_actor: &ActorId,
    session_owns_realm: bool,
) -> bool {
    subject == session_actor || session_owns_realm
}

/// Whether `actor` holds the effective `ak.realm.owner` aggregate of
/// `realm_id` at this instant, read from the durable authorization cut.
async fn session_owns_realm(
    state: &AppState,
    actor: &ActorId,
    realm_id: &RealmId,
) -> Result<bool, AppError> {
    Ok(
        crate::authz::actor_realm_authorization(state, realm_id, actor, now())
            .await?
            .holds_realm_owner(),
    )
}
