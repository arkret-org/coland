//! Service-authenticated preview for independent Realm Bot creation.
use arkret_models_collaboration::events_payloads::CapabilityGrantPayload;
use arkret_models_integration::{
    AppletBotAuthoringRequestBasis, AppletBotPreviewRequestBody, AppletBotPreviewResponseBody,
    AppletManagedActorAuthoringRequest, AppletManagedActorPurpose,
};
use arkret_wire::CapabilityActionId;
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::oapi::extract::JsonBody;
use salvo::prelude::*;

use super::endpoints::{
    bot_preview_subject_key, issue_applet_authoring_preview, verified_preview_record,
};
use super::install::registration_epoch_evidence_from_event;
use super::record::{applet_id_param, applet_record, ensure_not_revoked};
use super::signature::VerifiedAppletProvisionService;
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

#[salvo::oapi::endpoint(
    operation_id = "ak.self.applet.bot.command.preview",
    tags("extensions")
)]
pub(super) async fn preview(
    body: JsonBody<AppletBotPreviewRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<AppletBotPreviewResponseBody> {
    let verified = depot
        .remove_typed::<VerifiedAppletProvisionService>()
        .map_err(|_| AppError::unauthenticated("Applet Service signature missing"))?;
    let state = depot.get_typed::<AppState>().expect("state injected");
    let body = body.into_inner();
    if body.request_id.is_empty() || body.request_id.len() > 128 {
        return Err(AppError::param_invalid(
            "Bot request_id must contain 1..128 bytes",
        ));
    }
    let path = applet_id_param(req)?;
    let record = applet_record(
        state,
        &path,
        body.service_id.as_str(),
        &body.effective_scope,
    )
    .await?
    .ok_or_else(|| AppError::not_found("Applet installation absent"))?;
    ensure_not_revoked(&record)?;
    if verified.install.effective_scope != record.effective_scope
        || verified.install.package.service_id != record.package.service_id
    {
        return Err(AppError::capability_denied(
            "Service installation binding differs",
        ));
    }
    let basis = AppletBotAuthoringRequestBasis {
        schema: AppletBotAuthoringRequestBasis::SCHEMA.to_owned(),
        purpose: AppletManagedActorPurpose::ProvisionBot,
        target_station_id: state.service_core_id(),
        applet_id: record.applet_id.clone(),
        service_id: record.package.service_id.clone(),
        display_name: body.display_name,
        registration_event_ref: record.registration_event.event_id.clone(),
        authorization_ref: authorization(&record)?,
        registration_epoch_evidence: registration_epoch_evidence_from_event(
            &record.registration_event,
        )?,
        package_digest: record
            .package
            .package_digest
            .clone()
            .ok_or_else(|| AppError::internal("package digest absent"))?,
        effective_scope: body.effective_scope,
        request_id: body.request_id,
    };
    if basis.request_id.parse::<arkret_wire::RequestId>().is_err() {
        let authoring_request = historical_bot_preview(state, &basis).await?;
        return json_ok(AppletBotPreviewResponseBody { authoring_request });
    }
    let issued_at = arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now());
    let signer = arkret_signatures::Ed25519PayloadSigner::new(
        state.notary_signing_key().as_ref().clone(),
        state.service_did(),
        state
            .service_verification_method("notary-key")
            .map_err(AppError::internal)?,
    );
    let authoring_request = AppletManagedActorAuthoringRequest::sign_bot(
        basis,
        state.service_core_id(),
        issued_at,
        issued_at + chrono::Duration::minutes(5),
        &signer,
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    let authoring_request = issue_applet_authoring_preview(state, authoring_request).await?;
    json_ok(AppletBotPreviewResponseBody { authoring_request })
}

/// Pre-UUIDv7 callers may recover an existing signed response with the exact
/// same business input. This branch never calls the signer or the issuance ledger.
async fn historical_bot_preview(
    state: &AppState,
    basis: &AppletBotAuthoringRequestBasis,
) -> Result<AppletManagedActorAuthoringRequest, AppError> {
    let subject = bot_preview_subject_key(basis)?;
    let stored = state
        .event_queries()
        .current_applet_authoring_preview(&subject)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| {
            AppError::param_invalid("a new Bot preview requires a canonical RequestId")
        })?;
    let request = matching_bot_original(&stored, basis)?;
    let station = &request.governance_station_id;
    let history =
        crate::routing::identity::agents::evidence::fetch_service_resolution(state, station, None)
            .await
            .map_err(|_| {
                AppError::internal("original Bot preview Station key history unavailable")
            })?;
    let document = arkret_identity::authenticated_service_document_at(
        &history,
        station,
        request.proof.created_at,
    )
    .map_err(|error| AppError::internal(error.to_string()))?;
    let method = &request.proof.verification_method;
    arkret_identity::validate_verification_method_relationship(
        &document,
        method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|error| AppError::internal(error.to_string()))?;
    let key = arkret_identity::public_key_material_from_document(&document, method)
        .map_err(|error| AppError::internal(error.to_string()))?;
    verify_bot_original_signature(&request, &key)?;
    Ok(request)
}

fn matching_bot_original(
    stored: &coland_services::events::AppletAuthoringPreviewState,
    basis: &AppletBotAuthoringRequestBasis,
) -> Result<AppletManagedActorAuthoringRequest, AppError> {
    let request = verified_preview_record(stored)?;
    let stored_basis = request
        .basis
        .bot()
        .ok_or_else(|| AppError::internal("stored Bot preview has a different purpose"))?;
    if crate::util::canonical_digest(stored_basis)? != crate::util::canonical_digest(basis)? {
        return Err(
            AppError::conflict("Bot preview input differs from its signed original")
                .with_wire_code("duplicate_conflict"),
        );
    }
    Ok(request)
}

fn verify_bot_original_signature(
    request: &AppletManagedActorAuthoringRequest,
    key: &arkret_signatures::PublicKeyMaterial,
) -> Result<(), AppError> {
    let bytes = request
        .proof_binding_bytes()
        .map_err(|error| AppError::internal(error.to_string()))?;
    arkret_signatures::Ed25519DetachedJwsVerifier::new()
        .verify_detached_jws(&request.proof.jws, &bytes, key)
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use arkret::{AppletDidMethodVersionEvidence, AppletRegistrationEpochEvidence, DidDocument};
    use arkret_wire::{Did, DidUrl, EventId, RealmId, ScopeRef, project_did_to_core_id};

    use super::*;

    #[test]
    fn historical_bot_preview_reads_the_exact_signed_original() {
        let service = Did::new("did:webvh:zservicescid:applet.example").unwrap();
        let station = Did::new("did:webvh:zstationscid:station.example").unwrap();
        let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
            [0x11; 32],
            station.clone(),
            DidUrl::new(format!("{station}#notary-key")).unwrap(),
        );
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x21; 32]);
        let document = DidDocument::new(
            service.clone(),
            "key-1",
            "z6MkrJVnaZkeF7EsnJQ9xQY4bqG9tbeFqTzL7uTVs11FwUjT",
        );
        let basis = AppletBotAuthoringRequestBasis {
            schema: AppletBotAuthoringRequestBasis::SCHEMA.into(),
            purpose: AppletManagedActorPurpose::ProvisionBot,
            target_station_id: project_did_to_core_id(&station).unwrap(),
            applet_id: "ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb"
                .parse()
                .unwrap(),
            service_id: project_did_to_core_id(&service).unwrap(),
            display_name: Some("Configured Bot".into()),
            registration_event_ref: event.clone(),
            authorization_ref: arkret_wire::GrantId::from_event_id(&event),
            registration_epoch_evidence: AppletRegistrationEpochEvidence::from_did_document(
                &document,
                AppletDidMethodVersionEvidence::versioned(
                    "did:webvh",
                    Some("1-applet-service-registration".into()),
                    None,
                )
                .unwrap(),
            )
            .unwrap(),
            package_digest: format!("sha256:{}", "77".repeat(32)).parse().unwrap(),
            effective_scope: ScopeRef::Realm {
                realm_id: RealmId::from_event_id(&event),
            },
            request_id: "9a".repeat(32),
        };
        assert!(basis.request_id.parse::<arkret_wire::RequestId>().is_err());
        let issued = arkret_canonical::normalize_timestamp_canonical(
            chrono::Utc::now() - chrono::Duration::days(1),
        );
        let original = AppletManagedActorAuthoringRequest::sign_bot(
            basis.clone(),
            basis.target_station_id.clone(),
            issued,
            issued + chrono::Duration::minutes(5),
            &signer,
        )
        .unwrap();
        let signed = serde_json::to_value(&original).unwrap();
        let record = coland_services::events::AppletAuthoringPreviewState {
            subject_key: bot_preview_subject_key(&basis).unwrap(),
            basis_digest: super::super::endpoints::applet_authoring_preview_basis_digest(&original)
                .unwrap(),
            request_digest: original.canonical_digest().unwrap().to_string(),
            signed_request: signed.clone(),
            issued_at: original.issued_at,
            expires_at: original.expires_at,
        };
        let stored = matching_bot_original(&record, &basis).unwrap();
        verify_bot_original_signature(
            &stored,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: signer.verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        assert_eq!(serde_json::to_value(stored).unwrap(), signed);
    }
}
