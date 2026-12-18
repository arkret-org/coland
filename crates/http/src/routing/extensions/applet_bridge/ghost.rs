//! Applet installation revocation.
use coland_http::error::AppError;
use serde_json::json;

use super::record::{applet_record, fence_applet_record};
use crate::state::AppState;

pub(super) async fn revoke_applet_record_after_admin_gate(
    state: &AppState,
    actor: &str,
    applet_id: &str,
    service_id: &str,
    effective_scope: &arkret_wire::ScopeRef,
) -> Result<(), AppError> {
    revoke_applet_record_inner(state, actor, applet_id, service_id, effective_scope).await
}

async fn revoke_applet_record_inner(
    state: &AppState,
    actor: &str,
    applet_id: &str,
    service_id: &str,
    effective_scope: &arkret_wire::ScopeRef,
) -> Result<(), AppError> {
    let mut attempts = 0_u8;
    let (record, globally_fenced) = loop {
        let current = applet_record(state, applet_id, service_id, effective_scope)
            .await?
            .ok_or_else(|| AppError::not_found("applet is not registered"))?;
        if current.status == "revoked" {
            break (
                current.clone(),
                current.identity.globally_fenced_at.is_some(),
            );
        }
        let mut replacement = current.clone();
        let fenced_at = arkret_canonical::Timestamp::now();
        replacement.status = "revoked".to_owned();
        replacement.revoked_at = Some(fenced_at);
        let outcome = fence_applet_record(state, &current, &replacement, fenced_at).await?;
        if outcome.updated {
            break (replacement, outcome.globally_fenced);
        }
        attempts += 1;
        if attempts >= 8 {
            return Err(
                AppError::conflict("Applet record changed repeatedly during revoke")
                    .with_wire_code("cas_conflict"),
            );
        }
    };
    if record.revoked_at.is_none() {
        return Err(AppError::internal("revoked Applet has no revoked_at"));
    }
    crate::routing::append_audit_log(
        state,
        Some(actor),
        "extensions.applet.revoke",
        json!({
            "applet_id": record.applet_id.clone(),
            "bot_actor_ids": record.bots.iter().map(|bot| &bot.bot_actor_id).collect::<Vec<_>>(),
            "ghost_count": record.ghosts.len(),
            "globally_fenced": globally_fenced,
        }),
        "accepted",
    )
    .await;
    Ok(())
}
