//! Authorization HTTP surface.
//!
//! Surfaces:
//! - `GET  /_arkret/self/authz/effective-grants`  — direct grants visible to a subject
//!
//! Read the visible grants from their durable typed current results at one cut.

use arkret_identifiers::RealmId;
use arkret_models_collaboration::governance::authorization::{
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
    Router::new().push(Router::with_path("authz/effective-grants").get(effective_grants))
}

#[cfg(test)]
mod tests {

    #[test]
    fn effective_grants_query_preserves_explicit_actor_id_variant_and_credential_default() {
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
            let parsed =
                super::effective_grants_subject(Some(&actor.to_string()), &account).unwrap();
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
            super::effective_grants_subject(
                Some(account.signing_principal_id().as_str()),
                &account
            )
            .is_err()
        );
    }

    #[test]
    fn effective_grants_query_rejects_same_principal_foreign_station_without_owner_scope() {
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
            let parsed =
                super::effective_grants_subject(Some(&foreign.to_string()), &local).unwrap();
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
    fn authorization_identity_selectors_reject_empty_unknown_and_noncanonical_values() {
        let account = super::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let actor = super::ActorId::account(account.clone());
        assert!(super::effective_grants_subject_allowed(
            &actor, &actor, false
        ));
        let name = "subject_actor_id";
        let identity = actor.to_string();
        let query = |value: &str| {
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair(name, value)
                .finish()
        };
        let valid = query(&identity);
        let empty = query("");
        let mut unknown: serde_json::Value = serde_json::from_str(&identity).unwrap();
        unknown["unknown"] = serde_json::json!(true);
        for value in [
            String::new(),
            unknown.to_string(),
            format!(" {identity}"),
            "null".to_owned(),
            account.principal_id.to_string(),
        ] {
            let parsed = super::effective_grants_subject(Some(&value), &actor);
            assert!(parsed.is_err(), "accepted invalid identity: {value}");
        }
        for invalid in [
            format!("{valid}&{valid}"),
            format!("{valid}&{empty}"),
            format!("{empty}&{valid}"),
            format!("{valid}&{}=", name.replace('_', "%5F")),
        ] {
            assert!(super::authorization_query(&invalid, &[name]).is_err());
        }
    }

    #[test]
    fn authorization_queries_reject_retired_names_and_duplicate_selectors() {
        for query in [
            "subject=x",
            "subject_station_id=x",
            "at=2026-01-01T00%3A00%3A00.000Z",
            "realm_id=a&realm_id=b",
            "subject_actor_id=a&subject_actor_id=b",
            "subject_account_id=a&subject_account_id=b",
        ] {
            assert!(
                super::authorization_query(
                    query,
                    &[
                        "realm_id",
                        "subject_actor_id",
                        "subject_account_id",
                        "evaluation_at"
                    ]
                )
                .is_err()
            );
        }
        assert!(
            super::authorization_query(
                "evaluation_at=2026-01-01T00%3A00%3A00.000Z",
                &["evaluation_at"]
            )
            .is_ok()
        );
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.authz.grants.read.effective", tags("access"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.authz.grants.read.effective.v1"))]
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
    let query = authorization_query(
        req.uri().query().unwrap_or_default(),
        &["realm_id", "subject_actor_id", "evaluation_at"],
    )?;
    let subject_actor = effective_grants_subject(
        query.get("subject_actor_id").map(String::as_str),
        &session_actor,
    )?;
    let realm_id = query
        .get("realm_id")
        .ok_or_else(|| AppError::param_invalid("realm_id is required"))
        .and_then(|value| {
            RealmId::new(value).map_err(|_| AppError::param_invalid("realm_id is invalid"))
        })?;
    let evaluated_at = query
        .get("evaluation_at")
        .map(|value| {
            arkret_canonical::parse_timestamp_canonical(value)
                .map_err(|_| AppError::param_invalid("evaluation_at is not a canonical timestamp"))
        })
        .transpose()?
        .unwrap_or_else(now);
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

fn authorization_query(
    query: &str,
    allowed: &[&str],
) -> Result<std::collections::BTreeMap<String, String>, AppError> {
    let mut selected = std::collections::BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if !allowed.contains(&name.as_ref())
            || selected
                .insert(name.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(AppError::param_invalid(
                "unknown or duplicate authorization query parameter",
            ));
        }
    }
    Ok(selected)
}

fn effective_grants_subject(
    subject_actor_id: Option<&str>,
    session_actor: &ActorId,
) -> Result<ActorId, AppError> {
    match subject_actor_id {
        Some(value) => {
            let actor: ActorId = serde_json::from_str(value).map_err(|_| {
                AppError::param_invalid("subject_actor_id must be a complete ActorId")
            })?;
            actor
                .validate()
                .map_err(|_| AppError::param_invalid("subject_actor_id is invalid"))?;
            if actor.to_string() != value {
                return Err(AppError::param_invalid(
                    "subject_actor_id must use canonical JCS",
                ));
            }
            Ok(actor)
        }
        None => Ok(session_actor.clone()),
    }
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
