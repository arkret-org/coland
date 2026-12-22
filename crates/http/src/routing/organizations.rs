//! Verify accepted organization statements and their moderation authority.

use arkret_wire::DidCoreId;

use crate::state::AppState;

/// Resolve organization consent at its signed historical DID state before the
/// authority transaction. PostgreSQL binds and verifies this internal evidence
/// again against the exact accepted Event; it is never a caller-side sidecar.
pub(crate) async fn prepare_realm_organization_proof(
    state: &AppState,
    event: &arkret_wire::Event,
) -> Result<Option<coland_storage::RealmOrganizationProofCommit>, &'static str> {
    if event.kind != arkret_wire::EventKind::RealmOrganization {
        return Ok(None);
    }
    let payload: arkret_models_kernel::events_payloads::RealmOrganizationPayload =
        serde_json::from_value(
            serde_json::to_value(&event.payload)
                .map_err(|_| arkret_wire::ErrorCode::SCHEMA_VIOLATION)?,
        )
        .map_err(|_| arkret_wire::ErrorCode::SCHEMA_VIOLATION)?;
    arkret_policy::verify_realm_organization_statement(
        &payload,
        &event.require_realm_id().map_err(|_| "realm_required")?,
        event.created_at,
        &arkret_policy::NoDelegationResolver,
    )
    .map_err(|_| "organization_statement_unverified")?;
    if payload.authorization.issuer_role
        != arkret_models_kernel::events_payloads::RealmOrganizationIssuerRole::Organization
        || payload.authorization.issuer_id != payload.organization_id
        || payload.authorization.signed_at > event.created_at
    {
        return Err("organization_statement_unverified");
    }
    let did = arkret_identity::verification_method_did(
        payload.authorization.verification_method.as_str(),
    )
    .map_err(|_| "organization_statement_unverified")?;
    if arkret_wire::project_did_to_core_id(&did).map_err(|_| "organization_statement_unverified")?
        != payload.organization_id
    {
        return Err("organization_statement_unverified");
    }
    let key = crate::jws_verify::resolve_ed25519_pubkey_at(
        state,
        payload.authorization.verification_method.as_str(),
        payload.authorization.signed_at,
    )
    .await
    .map_err(|_| "organization_statement_unverified")?;
    use base64::Engine as _;
    let arkret_models_kernel::events_payloads::SignatureMaterial::NonEmptyString(encoded) =
        &payload.authorization.proof
    else {
        return Err("organization_statement_unverified");
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded.as_str())
        .map_err(|_| "organization_statement_unverified")?;
    let signature = ed25519_dalek::Signature::from_slice(&bytes)
        .map_err(|_| "organization_statement_unverified")?;
    let transcript =
        arkret_models_kernel::events_payloads::realm_organization_statement_signing_bytes(
            &event.require_realm_id().map_err(|_| "realm_required")?,
            &payload,
        )
        .map_err(|_| "organization_statement_unverified")?;
    key.verify_strict(&transcript, &signature)
        .map_err(|_| "organization_statement_unverified")?;
    Ok(Some(coland_storage::RealmOrganizationProofCommit {
        event_id: event.event_id.clone(),
        verification_method: payload.authorization.verification_method,
        signed_at: payload.authorization.signed_at,
        public_key: key.to_bytes(),
    }))
}

pub(crate) async fn organization_policy_blocks_federation(
    state: &AppState,
    realm_id: &str,
    _peer_service_id: &DidCoreId,
) -> bool {
    let Ok(realm_id) = arkret_wire::RealmId::new(realm_id.to_owned()) else {
        return true;
    };
    state
        .content_authority()
        .require_organization_moderation_authority(&realm_id, arkret_canonical::Timestamp::now())
        .await
        .is_err()
}
