//! Freeze Bot authoring material under the original configuration intent.
use arkret_models_applet::{
    AppletBotAuthoringRequestBasis, AppletManagedActorAuthoringRequest, AppletManagedActorPurpose,
};
use arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload;
use arkret_wire::CapabilityActionId;
use coland_http::error::AppError;

use super::endpoints::issue_applet_authoring_preview;
use super::install::registration_epoch_evidence_from_event;
use crate::state::AppState;

fn authorization(record: &super::types::AppletRecord) -> Result<arkret_wire::GrantId, AppError> {
    for event in &record.capability_grant_events {
        let payload: CapabilityGrantPayload = serde_json::from_value(
            serde_json::to_value(&event.payload).map_err(|e| AppError::internal(e.to_string()))?,
        )
        .map_err(|e| AppError::internal(e.to_string()))?;
        if payload
            .grant
            .actions
            .iter()
            .any(|a| a == CapabilityActionId::APPLET_BOT_PROVISION)
        {
            return Ok(arkret_wire::GrantId::from_event_id(&event.event_id));
        }
    }
    Err(AppError::capability_denied(
        "installation does not grant Bot creation",
    ))
}

pub(super) async fn inline_request(
    state: &AppState,
    record: &super::types::AppletRecord,
    intent: &arkret_models_applet::AppletConfigurationExecutionIntent,
) -> Result<AppletManagedActorAuthoringRequest, AppError> {
    let arkret_models_applet::AppletConfigurationSelection::NewBot { display_name } =
        &intent.selection
    else {
        return Err(AppError::param_invalid("expected new Bot selection"));
    };
    if intent.service_id != record.package.service_id
        || intent.effective_scope != record.effective_scope
        || intent.registration_ref.event_id != record.registration_event.event_id
        || intent.registration_epoch != record.package.registration_epoch
        || intent.applet_id != record.applet_id
    {
        return Err(AppError::capability_denied(
            "Bot intent differs from active installation",
        ));
    }
    let basis = AppletBotAuthoringRequestBasis {
        schema: AppletBotAuthoringRequestBasis::SCHEMA.to_owned(),
        purpose: AppletManagedActorPurpose::ProvisionBot,
        target_station_id: state.service_core_id(),
        applet_id: record.applet_id.clone(),
        service_id: record.package.service_id.clone(),
        display_name: display_name.clone(),
        registration_event_ref: record.registration_event.event_id.clone(),
        authorization_ref: authorization(record)?,
        registration_epoch_evidence: registration_epoch_evidence_from_event(
            &record.registration_event,
        )?,
        package_digest: record
            .package
            .package_digest
            .clone()
            .ok_or_else(|| AppError::internal("package digest absent"))?,
        effective_scope: intent.effective_scope.clone(),
        request_id: intent.request_id.clone(),
    };
    let issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let signer = arkret_signatures::Ed25519PayloadSigner::new(
        state.station_signing_key().as_ref().clone(),
        state.service_did(),
        state
            .service_verification_method("station-signing")
            .map_err(AppError::internal)?,
    );
    let authoring_request = AppletManagedActorAuthoringRequest::sign_bot(
        basis,
        state.service_core_id(),
        issued_at,
        issued_at + jiff::SignedDuration::from_mins(5),
        &signer,
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    issue_applet_authoring_preview(state, authoring_request).await
}
