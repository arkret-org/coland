use std::collections::BTreeMap;

use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use salvo::extract::JsonBody;
use salvo::prelude::*;
use serde_json::json;

use crate::routing::system::extract::AuthArgs;
use crate::state::AppState;
use crate::wire::{
    DeviceKeyView, DeviceStatus, KeysQueryRequestBody, KeysQueryResponseBody, PeerDeviceKeyView,
};

mod owner_transfer;

pub(crate) async fn owner_transfer_successor_evidence(
    state: &AppState,
    component: &arkret_models_crypto::realm_owner_transfer::RealmOwnerTransferAcceptance,
) -> coland_services::ServiceResult<arkret_models_identity::AccountDeviceSignerEvidence> {
    owner_transfer::successor_evidence(state, component).await
}

pub(crate) fn peer_router() -> Router {
    Router::with_path("keys/lookup").post(peer_keys_query)
}

pub(super) fn router() -> Router {
    Router::new().push(Router::with_path("keys/lookup").post(keys_query))
}

fn directory_evidence_service_error(error: coland_services::ServiceError) -> AppError {
    if error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable) {
        crate::app_error!(
            TemporarilyUnavailable,
            "current account-device evidence is temporarily unavailable",
        )
    } else {
        AppError::internal(error.to_string())
    }
}

/// Build one complete, origin-Station-attested device row when its current
/// signer-evidence provider is available.
///
/// This is the **origin** shape of `device-lifecycle.md` §8.2: the signed
/// `endpoint_liveness_attestation` plus the `signer_evidence_ref` that locates
/// the immutable `account_device` evidence retaining it. It is what the
/// Station-to-Station surface (§8.2.1) returns verbatim; it is **never**
/// handed to a client. The client-facing row is produced from a *verified*
/// attestation by [`PeerDeviceKeyView::project_verified_row`].
///
/// Returns `None` when the device is not currently usable. §8.2 makes that the
/// only two outcomes: the surface returns a fully attested row, or it returns
/// nothing for that `(principal_id, device_id)` — which is also the
/// anti-enumeration shape, since an omission is indistinguishable from "no
/// relationship" and from "no such device".
pub(crate) async fn attested_device_record(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    device_id: &arkret_wire::DeviceId,
    facet: crate::routing::identity::device_signing::DeviceSigningDirectoryFacet,
) -> Result<Option<PeerDeviceKeyView>, AppError> {
    use arkret_wire::NonEmptyString;

    let Some((evidence, signer_evidence_ref)) =
        issue_current_account_device_signer_evidence(state, account_id, device_id, &facet)
            .await
            .map_err(directory_evidence_service_error)?
    else {
        return Ok(None);
    };
    let trust_algorithms = facet
        .trust_algorithms
        .unwrap_or_default()
        .into_iter()
        .map(NonEmptyString::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(Some(PeerDeviceKeyView {
        endpoint_bundle_id: evidence
            .endpoint_liveness_attestation
            .endpoint_bundle_id
            .clone(),
        signer_evidence_ref,
        trust_algorithms,
        endpoint_liveness_attestation: evidence.endpoint_liveness_attestation,
    }))
}

/// Sign a fresh `account_device_signer_evidence` for one local device and
/// retain the complete object and its ref before returning either.
///
/// The attestation is signed from the current accepted authorization, and the
/// retention transaction re-proves the same PCR status and authority cut at
/// `attested_at`, refusing with the device's registered code when it is no
/// longer active. The keys/query row and the `producer_device_evidence` of
/// every `authority_forward` attempt (device-lifecycle §8.2.2) are issued
/// here; neither reuses an earlier object. `None` means the current device
/// material is not available at all.
pub(crate) async fn issue_current_account_device_signer_evidence(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    device_id: &arkret_wire::DeviceId,
    facet: &crate::routing::identity::device_signing::DeviceSigningDirectoryFacet,
) -> coland_services::ServiceResult<
    Option<(
        arkret_models_identity::AccountDeviceSignerEvidence,
        arkret_wire::SignerEvidenceRef,
    )>,
> {
    let Some((evidence, authorization_ref)) =
        prepare_current_account_device_signer_evidence(state, account_id, device_id, facet).await?
    else {
        return Ok(None);
    };
    let reference = state
        .device_credentials()
        .retain_current_account_device_signer_evidence(&evidence, &authorization_ref)
        .await?;
    Ok(Some((evidence, reference)))
}

/// Prepare the original root without a pre-admission durable side effect.
/// Local Event acceptance retains it with its Commit under the same PCR cut;
/// explicit keys/query and forwarded evidence issuance use the wrapper above.
pub(crate) async fn prepare_current_account_device_signer_evidence(
    state: &AppState,
    account_id: &arkret_wire::AccountId,
    device_id: &arkret_wire::DeviceId,
    facet: &crate::routing::identity::device_signing::DeviceSigningDirectoryFacet,
) -> coland_services::ServiceResult<
    Option<(
        arkret_models_identity::AccountDeviceSignerEvidence,
        arkret_wire::CommittedEventRef,
    )>,
> {
    use arkret_models_identity::AccountDeviceSignerEvidence;
    use arkret_wire::ActorId;
    use coland_services::ServiceError;

    if account_id.station_id != state.service_core_id() || facet.status != DeviceStatus::Active {
        return Ok(None);
    }
    let actor = ActorId::account(account_id.clone());
    let Some(authorization) =
        super::device_signing::current_device_authorization(state, &actor, device_id, facet)
            .await?
    else {
        return Ok(None);
    };
    let selector = super::device_generation::active_device_revocation_gate_selector(
        state,
        account_id.principal_id.as_str(),
        device_id.as_str(),
    )
    .await?;
    let (Some(facet_event), Some(facet_generation)) = (
        facet.device_authorize_event_id.as_ref(),
        facet.authorized_device_generation,
    ) else {
        return Ok(None);
    };
    if &selector.authorization_ref.event_id != facet_event
        || authorization.authorized_device_generation != facet_generation
        || facet.signing_key_did.as_deref() != Some(authorization.device_public_key_did.as_str())
        || facet.hpke_key.as_deref() != Some(authorization.hpke_key.as_str())
    {
        return Ok(None);
    }
    let attested_at =
        arkret_canonical::Timestamp::from_millisecond(crate::wire::now().as_millisecond())
            .ok()
            .ok_or_else(|| ServiceError::internal("current attestation time is invalid"))?;
    let service_resolution = Box::pin(
        crate::routing::system::service_resolution::current_authenticated_service_resolution(state),
    )
    .await
    .map_err(|error| {
        ServiceError::Conflict(format!(
            "{}: current Service resolution is unavailable: {}",
            coland_storage::ConflictCode::TemporarilyUnavailable,
            error.message
        ))
    })?;
    let bundle = state
        .endpoint_authority()
        .endpoint_auth_bundle(
            account_id,
            &selector.authorization_ref.event_id,
            attested_at,
        )
        .await
        .map_err(|error| {
            ServiceError::Conflict(format!(
                "current user endpoint authorization unavailable: {error}"
            ))
        })?;
    let min_chain_cert_expires_at = bundle
        .bundle
        .capability_certificates
        .iter()
        .map(|cert| cert.expires_at)
        .min();
    let expires_at = (attested_at
        + jiff::SignedDuration::from_millis(
            arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
                .rule()
                .max_lifetime_ms
                .expect("endpoint liveness lifetime"),
        ))
    .min(
        authorization
            .expires_at
            .unwrap_or(arkret_canonical::Timestamp::MAX),
    )
    .min(min_chain_cert_expires_at.unwrap_or(arkret_canonical::Timestamp::MAX));
    if expires_at <= attested_at {
        return Ok(None);
    }
    if !device_endpoint_matches(
        &bundle,
        account_id,
        device_id,
        authorization.device_public_key_did.as_str(),
        authorization.hpke_key.as_str(),
        facet
            .trust_algorithms
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|value| value.as_str()),
        authorization.authorized_device_generation,
    ) {
        return Ok(None);
    }
    let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
        bundle.endpoint_bundle_id,
        selector.authorization_ref.event_id.clone(),
        attested_at,
        expires_at,
        min_chain_cert_expires_at,
        None,
        state
            .service_verification_method("station-signing")
            .map_err(|error| ServiceError::internal(error.to_string()))?,
        state.station_signing_key().as_ref(),
    )
    .map_err(|error| ServiceError::internal(error.to_string()))?;
    let evidence = AccountDeviceSignerEvidence {
        endpoint_liveness_attestation: attestation,
        service_resolution,
    };
    Ok(Some((evidence, selector.authorization_ref)))
}

/// `device-lifecycle.md` §8.2 check 3 / check 4 applied to one attested row
/// against the `device_generations` entry that travels in the same response.
///
/// Kept separate from the proof check so both the local-origin and the remote
/// path run byte-identical generation and status rules.
fn attested_row_is_current(
    record: &PeerDeviceKeyView,
    entry: &arkret_wire::EndpointAuthBundleEntry,
    generation: &arkret_models_crypto::AccountDeviceGenerationEntry,
) -> bool {
    record.is_usable_in_generation(entry, Some(&generation.generation_state))
}

/// Compare every locally projected byte with the leaf authenticated by the
/// user, including the anchor case which has no delegation certificate.
#[allow(clippy::too_many_arguments)]
fn device_endpoint_matches<'a>(
    entry: &arkret_wire::EndpointAuthBundleEntry,
    account: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
    signing_did: &str,
    hpke: &str,
    algorithms: impl Iterator<Item = &'a str>,
    generation: u64,
) -> bool {
    if entry.validate_content_address().is_err() || &entry.bundle.account_id != account {
        return false;
    }
    let Some(anchor) = entry
        .bundle
        .generation_entries
        .last()
        .map(|last| &last.certificate)
    else {
        return false;
    };
    if anchor.device_generation != generation {
        return false;
    }
    let Some(raw) = signing_did
        .strip_prefix("did:key:")
        .and_then(|key| arkret_canonical::decode_ed25519_multibase(key).ok())
    else {
        return false;
    };
    let (id, key, encryption, expected) = match entry
        .bundle
        .capability_certificates
        .last()
        .map(|cert| &cert.endpoint_subject)
    {
        Some(arkret_wire::EndpointSubject::HumanDevice {
            device_id,
            signing_key,
            hpke_key,
            algorithms,
        }) => (device_id, signing_key, hpke_key, algorithms),
        None => (
            &anchor.anchor_device_id,
            &anchor.anchor_signing_key,
            &anchor.anchor_hpke_key,
            &anchor.anchor_algorithms,
        ),
        _ => return false,
    };
    id == device
        && arkret_canonical::base64url_encode(raw) == key.as_str()
        && arkret_canonical::decode_multibase_base58btc(hpke).is_ok_and(|value| {
            value.len() == 34
                && value[..2] == [0xec, 1]
                && arkret_canonical::base64url_encode(&value[2..]) == encryption.as_str()
        })
        && algorithms.eq(expected.iter().map(|alg| alg.as_str()))
}

async fn device_dictionary<'a>(
    state: &AppState,
    ids: std::collections::BTreeSet<&'a arkret_wire::EndpointAuthBundleId>,
) -> Result<Vec<arkret_wire::EndpointAuthBundleEntry>, AppError> {
    let mut rows = Vec::new();
    for id in ids {
        let entry = state
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(id)
            .await
            .map_err(|_| AppError::not_found("endpoint authority unavailable"))?;
        if &entry.endpoint_bundle_id != id || entry.validate_content_address().is_err() {
            return Err(AppError::not_found("endpoint authority unavailable"));
        }
        rows.push(entry);
    }
    Ok(rows)
}

/// Verify one **remote** origin row, then project it onto the client-facing
/// shape.
///
/// `device-lifecycle.md` §8.2: this Station MUST verify the origin
/// attestation's proof, its issuer/assertion authority, the complete AccountId
/// and device map key, the generation and the validity window *before* the row
/// may become a client result, and it MUST NOT turn an unverified peer row into
/// a verified one by dropping its proof. Only after all of that does
/// `project_verified_row` copy the already-signed values verbatim — `expires_at`
/// included, never extended — and forward the very same `signer_evidence_ref`.
async fn verified_remote_device_projection(
    state: &AppState,
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    account_id: &arkret_wire::AccountId,
    device_id: &arkret_wire::DeviceId,
    record: &PeerDeviceKeyView,
    generation: &arkret_models_crypto::AccountDeviceGenerationEntry,
) -> Option<DeviceKeyView> {
    if record
        .validate_attestation_binding(account_id, device_id)
        .is_err()
    {
        return None;
    }
    let attestation = &record.endpoint_liveness_attestation;
    if attestation.endpoint_bundle_id != record.endpoint_bundle_id {
        return None;
    }
    let entry = bundles
        .iter()
        .find(|entry| entry.endpoint_bundle_id == attestation.endpoint_bundle_id)?;
    let recovered = record
        .validate_bundle_binding(entry, account_id, device_id)
        .ok()?;
    if !attested_row_is_current(record, entry, generation) {
        return None;
    }
    let document = super::current_signer_evidence::current_device_projection_document(
        state,
        attestation,
        &account_id.station_id,
    )
    .await
    .ok()?;
    super::current_signer_evidence::verify_current_device_projection(
        attestation,
        &account_id.station_id,
        recovered.min_chain_cert_expires_at,
        &document,
        arkret_canonical::Timestamp::now(),
    )
    .ok()?;
    let projection = &recovered.projection;
    if !device_endpoint_matches(
        entry,
        account_id,
        device_id,
        projection.device_signing_key_did.as_str(),
        projection.hpke_key.as_str(),
        record.trust_algorithms.iter().map(|v| v.as_str()),
        projection.authorized_device_generation,
    ) {
        return None;
    }
    state
        .endpoint_authority()
        .verify_and_store_remote_endpoint_bundle(
            entry,
            account_id,
            device_id,
            &attestation.device_authorize_event_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .ok()?;
    record
        .project_verified_row(entry, account_id, device_id)
        .ok()
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.keys.read.lookup", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.keys.read.lookup.v1"))]
async fn keys_query(
    aa: AuthArgs,
    body: JsonBody<KeysQueryRequestBody>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<KeysQueryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let body = body.into_inner();
    let mut result = Vec::new();
    let mut device_generations = Vec::new();
    let mut failures = Vec::new();
    let requester = super::session_actor::validated_session_actor(state, &session).await?;
    let requester_account = requester
        .as_account_id()
        .ok_or_else(|| AppError::capability_denied("keys query requires an Account requester"))?
        .clone();
    let mut local = Vec::new();
    let mut remote = BTreeMap::<arkret_wire::DidCoreId, Vec<_>>::new();
    for selector in body.device_key_selectors {
        if selector.account_id.station_id == state.service_core_id() {
            local.push(selector);
        } else {
            remote
                .entry(selector.account_id.station_id.clone())
                .or_default()
                .push(selector);
        }
    }
    for selector in local {
        let account_id = selector.account_id;
        // This directory only attests accounts owned by this Station. A foreign
        // selector must never borrow the local account's same-principal devices.
        if account_id.station_id != state.service_core_id() {
            continue;
        }
        let actor_core = &account_id.principal_id;
        let devices = selector.device_ids;
        if state
            .identities()
            .account(&account_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .is_none()
        {
            continue;
        }
        let target = arkret_wire::ActorId::account(account_id.clone());
        if !keys_query_actor_visible_to_requester(state, &requester, &target).await? {
            continue;
        }
        let generation_entry =
            crate::routing::identity::device_generation::current_device_generation(
                state,
                actor_core.as_str(),
            )
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .map(
                |generation| arkret_models_crypto::AccountDeviceGenerationEntry {
                    account_id: account_id.clone(),
                    generation_state: arkret_models_crypto::keys::DeviceGenerationState {
                        current_device_generation: generation.current_ref,
                    },
                },
            );
        if let Some(entry) = generation_entry.clone() {
            device_generations.push(entry);
        }
        let mut actor_keys = BTreeMap::new();
        for device_id in devices {
            let facet =
                crate::routing::identity::device_signing::resolve_device_signing_directory_facet(
                    state,
                    actor_core.as_str(),
                    device_id.as_str(),
                )
                .await;
            let Some(record) =
                attested_device_record(state, &account_id, &device_id, facet).await?
            else {
                continue;
            };
            // Local accounts take the same "verified, then projected" path as
            // remote ones, so the self surface has exactly one row type. Here
            // this Station *is* the origin: the attested values were derived
            // from its own durable device projection inside this request and
            // signed above, so the verification step is the origin derivation
            // itself plus the §8.2 generation / status rules — it deliberately
            // does not re-resolve its own DID Document to check a signature it
            // just produced. The projection itself is the same verbatim copy
            // the remote path performs; the attestation and its proof stay on
            // the origin side and never reach the client.
            let Some(generation) = generation_entry.as_ref() else {
                continue;
            };
            let Ok(bundle_entry) = state
                .endpoint_authority()
                .endpoint_auth_bundle_by_id(&record.endpoint_bundle_id)
                .await
            else {
                continue;
            };
            if !attested_row_is_current(&record, &bundle_entry, generation) {
                continue;
            }
            let Ok(projected) = record.project_verified_row(&bundle_entry, &account_id, &device_id)
            else {
                continue;
            };
            actor_keys.insert(device_id, projected);
        }
        result.push(arkret_models_crypto::QueryAccountDeviceEntry {
            account_id,
            device_keys: actor_keys,
        });
    }
    for (destination, selectors) in remote {
        let mut by_basis =
            BTreeMap::<String, (arkret_models_crypto::PeerKeysRelationshipBasis, Vec<_>)>::new();
        for selector in selectors {
            let target = arkret_wire::ActorId::account(selector.account_id.clone());
            if let Some(basis) =
                peer_relationship_basis_for_target(state, &requester, &target).await?
            {
                let key = serde_json::to_string(&basis)
                    .map_err(|error| AppError::internal(error.to_string()))?;
                by_basis
                    .entry(key)
                    .or_insert_with(|| (basis, Vec::new()))
                    .1
                    .push(selector);
            }
        }
        for (_, (relationship_basis, selectors)) in by_basis {
            let peer_request = arkret_models_crypto::PeerKeysQueryRequestBody {
                request_id: arkret_wire::RequestId::new(format!(
                    "ak:request:{}",
                    uuid::Uuid::now_v7()
                ))
                .map_err(|error| AppError::internal(error.to_string()))?,
                requester_account_id: Some(requester_account.clone()),
                requester_actor_id: None,
                purpose: arkret_models_crypto::PeerKeysQueryPurpose::E2eeMessageEncryption,
                relationship_basis,
                device_key_selectors: selectors.clone(),
                owner_transfer_acceptance: None,
            };
            match proxy_peer_keys_query(state, &peer_request, &destination).await {
                Ok(outcome) => {
                    let arkret_models_crypto::PeerKeysQueryResponseBody {
                        endpoint_auth_bundles,
                        device_keys: peer_entries,
                        device_generations: peer_generations,
                        failures: peer_failures,
                        ..
                    } = outcome;
                    failures.extend(peer_failures);
                    for entry in peer_entries {
                        let generation = peer_generations
                            .iter()
                            .find(|generation| generation.account_id == entry.account_id);
                        let Some(generation) = generation else {
                            failures.extend(entry.device_keys.keys().cloned().map(|device_id| {
                                arkret_models_crypto::QueryFailure {
                                    account_id: Some(entry.account_id.clone()),
                                    device_id: Some(device_id),
                                    reason_code: arkret_models_crypto::QueryFailureReason::DeviceDirectoryUnavailable,
                                    retry_after_ms: None,
                                }
                            }));
                            continue;
                        };
                        let mut verified = BTreeMap::new();
                        for (device_id, record) in entry.device_keys {
                            // §8.2: verify the origin attestation first, then
                            // hand the client the pruned projection. The peer
                            // row — attestation and proof included — stops here.
                            let projected = verified_remote_device_projection(
                                state,
                                &endpoint_auth_bundles,
                                &entry.account_id,
                                &device_id,
                                &record,
                                generation,
                            )
                            .await;
                            if let Some(projected) = projected {
                                verified.insert(device_id, projected);
                            } else {
                                failures.push(arkret_models_crypto::QueryFailure {
                                    account_id: Some(entry.account_id.clone()),
                                    device_id: Some(device_id),
                                    reason_code: arkret_models_crypto::QueryFailureReason::DeviceDirectoryUnavailable,
                                    retry_after_ms: None,
                                });
                            }
                        }
                        if !verified.is_empty() {
                            result.push(arkret_models_crypto::QueryAccountDeviceEntry {
                                account_id: entry.account_id,
                                device_keys: verified,
                            });
                            device_generations.push(generation.clone());
                        }
                    }
                }
                Err(_) => {
                    for selector in selectors {
                        for device_id in selector.device_ids {
                            failures.push(arkret_models_crypto::QueryFailure {
                                account_id: Some(selector.account_id.clone()),
                                device_id: Some(device_id),
                                reason_code: arkret_models_crypto::QueryFailureReason::DeviceDirectoryUnavailable,
                                retry_after_ms: None,
                            });
                        }
                    }
                }
            }
        }
    }
    json_ok(KeysQueryResponseBody {
        endpoint_auth_bundles: device_dictionary(
            state,
            result
                .iter()
                .flat_map(|entry| {
                    entry
                        .device_keys
                        .values()
                        .map(|key| &key.endpoint_bundle_id)
                })
                .collect(),
        )
        .await?,
        device_keys: result,
        failures: failures.into(),
        device_generations: device_generations.into(),
    })
}

async fn peer_relationship_basis_for_target(
    state: &AppState,
    requester: &arkret_wire::ActorId,
    target: &arkret_wire::ActorId,
) -> Result<Option<arkret_models_crypto::PeerKeysRelationshipBasis>, AppError> {
    if let Some(realm_id) = state
        .authority_commits()
        .device_directory_shared_realm(requester, target)
        .await
        .map_err(directory_evidence_service_error)?
    {
        return Ok(Some(
            arkret_models_crypto::PeerKeysRelationshipBasis::RealmMembership { realm_id },
        ));
    }
    let contact = state
        .contacts()
        .contact_any(requester, target)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    Ok(contact
        .filter(|contact| contact.status == "accepted")
        .map(|_| arkret_models_crypto::PeerKeysRelationshipBasis::Contact {}))
}

pub(crate) async fn proxy_peer_keys_query(
    state: &AppState,
    request: &arkret_models_crypto::PeerKeysQueryRequestBody,
    destination: &arkret_wire::DidCoreId,
) -> Result<arkret_models_crypto::PeerKeysQueryResponseBody, AppError> {
    request
        .validate()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let route = crate::routing::federation::resolved_peer_target(
        state,
        destination.as_str(),
        "station",
        false,
    )
    .await
    .map_err(|_| AppError::not_found("peer device directory is unavailable"))?;
    let path = arkret_wire::ServiceOperationId::PeerKeysReadLookupV1
        .descriptor()
        .http_path;
    let target = format!("{}{path}", route.base_url.trim_end_matches('/'));
    let body = arkret_canonical::canonical_json_bytes(request)
        .map_err(|error| AppError::internal(format!("canonical peer keys request: {error}")))?;
    let (url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        &target,
        "peer keys query",
        state.config().development_mode,
        std::time::Duration::from_secs(10),
    )
    .map_err(|_| AppError::not_found("peer device directory is unavailable"))?;
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::CONTENT_TYPE,
        reqwest::header::HeaderValue::from_static("application/json"),
    );
    for (name, value) in [
        (
            "content-digest",
            crate::routing::federation::outbox::content_digest_header_value(&body),
        ),
        ("source-service-id", state.service_id().to_owned()),
        ("destination-service-id", destination.to_string()),
        (
            "source-trust-domain",
            state.config().trust_domain.to_string(),
        ),
        ("destination-trust-domain", route.trust_domain),
    ] {
        crate::routing::federation::outbox::insert_header_if_valid(&mut headers, name, &value);
    }
    let headers = crate::routing::federation::outbox::rfc9421_sign(state, headers, "POST", &url);
    let mut response = client
        .post(url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|_| AppError::not_found("peer device directory is unavailable"))?;
    if !response.status().is_success() {
        return Err(AppError::not_found("peer device directory is unavailable"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| AppError::not_found("peer device directory is unavailable"))?
    {
        if bytes.len().saturating_add(chunk.len()) > 512 * 1024 {
            return Err(AppError::from_rejection(
                arkret_wire::ErrorCode::LimitExceeded,
                "peer device directory response exceeds budget",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    let outcome: arkret_models_crypto::PeerKeysQueryResponseBody =
        serde_json::from_slice(&bytes)
            .map_err(|_| AppError::not_found("peer device directory is unavailable"))?;
    outcome
        .validate_for_request(request)
        .map_err(|_| AppError::not_found("peer device directory is unavailable"))?;
    Ok(outcome)
}

pub(crate) async fn realm_mls_device_projection(
    state: &AppState,
    requester: &arkret_wire::ActorId,
    account: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
) -> Result<(DeviceKeyView, coland_storage::MlsClaimRemoteDeviceEvidence), AppError> {
    let realm = requester
        .as_realm_actor_id()
        .ok_or_else(|| AppError::param_invalid("MLS requester must be a Realm actor"))?;
    let request = arkret_models_crypto::PeerKeysQueryRequestBody {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),
        requester_account_id: None,
        requester_actor_id: Some(requester.clone()),
        purpose: arkret_models_crypto::PeerKeysQueryPurpose::MlsGroupAdmission,
        relationship_basis: arkret_models_crypto::PeerKeysRelationshipBasis::RealmMembership {
            realm_id: realm.realm_id.clone(),
        },
        device_key_selectors: vec![arkret_models_crypto::QueryAccountDeviceSelector {
            account_id: account.clone(),
            device_ids: vec![device.clone()],
        }],
        owner_transfer_acceptance: None,
    };
    let outcome = proxy_peer_keys_query(state, &request, &account.station_id).await?;
    let unavailable =
        || crate::app_error!(TemporarilyUnavailable, "MLS device authority unavailable");
    let generation = outcome
        .device_generations
        .iter()
        .find(|entry| entry.account_id == *account)
        .ok_or_else(unavailable)?;
    let record = outcome
        .device_keys
        .iter()
        .find(|entry| entry.account_id == *account)
        .and_then(|entry| entry.device_keys.get(device))
        .ok_or_else(unavailable)?;
    let projection = verified_remote_device_projection(
        state,
        &outcome.endpoint_auth_bundles,
        account,
        device,
        record,
        generation,
    )
    .await
    .ok_or_else(unavailable)?;
    let issuer_resolution =
        super::agents::evidence::fetch_service_resolution(state, &account.station_id, None)
            .await
            .map_err(|_| unavailable())?;
    Ok((
        projection,
        coland_storage::MlsClaimRemoteDeviceEvidence {
            account_id: account.clone(),
            device_id: device.clone(),
            generation: generation.clone(),
            record: record.clone(),
            issuer_resolution,
        },
    ))
}

/// Reuse the exact-device directory gate for the query-local signer surface.
pub(crate) async fn current_device_projection_for_signer(
    state: &AppState,
    recipient: &arkret_wire::AccountId,
    realm: &arkret_wire::RealmId,
    account: &arkret_wire::AccountId,
    device: &arkret_wire::DeviceId,
) -> Option<DeviceKeyView> {
    if account.station_id == state.service_core_id() {
        let facet = super::device_signing::resolve_device_signing_directory_facet(
            state,
            account.principal_id.as_str(),
            device.as_str(),
        )
        .await;
        let record = attested_device_record(state, account, device, facet)
            .await
            .ok()??;
        let generation = super::device_generation::current_device_generation(
            state,
            account.principal_id.as_str(),
        )
        .await
        .ok()??;
        let generation = arkret_models_crypto::AccountDeviceGenerationEntry {
            account_id: account.clone(),
            generation_state: arkret_models_crypto::keys::DeviceGenerationState {
                current_device_generation: generation.current_ref,
            },
        };
        let bundle_entry = state
            .endpoint_authority()
            .endpoint_auth_bundle_by_id(&record.endpoint_bundle_id)
            .await
            .ok()?;
        if !attested_row_is_current(&record, &bundle_entry, &generation) {
            return None;
        }
        return record
            .project_verified_row(&bundle_entry, account, device)
            .ok();
    }
    let request = arkret_models_crypto::PeerKeysQueryRequestBody {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),
        requester_account_id: Some(recipient.clone()),
        requester_actor_id: None,
        purpose: arkret_models_crypto::PeerKeysQueryPurpose::E2eeMessageEncryption,
        relationship_basis: arkret_models_crypto::PeerKeysRelationshipBasis::RealmMembership {
            realm_id: realm.clone(),
        },
        device_key_selectors: vec![arkret_models_crypto::QueryAccountDeviceSelector {
            account_id: account.clone(),
            device_ids: vec![device.clone()],
        }],
        owner_transfer_acceptance: None,
    };
    let outcome = proxy_peer_keys_query(state, &request, &account.station_id)
        .await
        .ok()?;
    let generation = outcome
        .device_generations
        .iter()
        .find(|entry| entry.account_id == *account)?;
    let entry = outcome
        .device_keys
        .iter()
        .find(|entry| entry.account_id == *account)?;
    let record = entry.device_keys.get(device)?;
    verified_remote_device_projection(
        state,
        &outcome.endpoint_auth_bundles,
        account,
        device,
        record,
        generation,
    )
    .await
}

/// `device-lifecycle.md` §8.2.1 — the Station-to-Station surface. It returns
/// the origin-signed `peer_device_key_view`, never the client-facing
/// projection: the requesting Station is the party that verifies the
/// attestation, and it is the one that prunes the row afterwards.
#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.peer.keys.read.lookup", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.peer.keys.read.lookup.v1"))]
async fn peer_keys_query(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<arkret_models_crypto::PeerKeysQueryResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    crate::routing::federation::verify_inbound_peer_http_signature(state, req, true).await?;
    let source_service_id = req
        .headers()
        .get("source-service-id")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| AppError::unauthenticated("peer keys query source is missing"))?
        .to_owned();
    let body = req
        .parse_json::<arkret_models_crypto::PeerKeysQueryRequestBody>()
        .await
        .map_err(|_| AppError::json_invalid("invalid peer keys query body"))?;
    body.validate()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let destination = body
        .destination_station_id()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let requester = body
        .requester()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let mut rate_keys = vec![
        arkret_canonical::canonical_sha256(&("requester", &source_service_id, &requester))
            .map_err(|error| AppError::internal(error.to_string()))?,
    ];
    for selector in &body.device_key_selectors {
        rate_keys.push(
            arkret_canonical::canonical_sha256(&(
                "target",
                &source_service_id,
                &selector.account_id,
            ))
            .map_err(|error| AppError::internal(error.to_string()))?,
        );
    }
    if state.peer_device_lookup_rate_limited(&rate_keys) {
        return Err(crate::app_error!(
            RateLimited,
            "peer device lookup rate limited"
        ));
    }
    if destination != &state.service_core_id() {
        return Err(AppError::unauthenticated(
            "peer keys query service binding is invalid",
        ));
    }
    match &requester {
        arkret_wire::ActorId::Account { account_id }
            if account_id.station_id.as_str() == source_service_id => {}
        arkret_wire::ActorId::Realm { realm_actor_id } => {
            let source = arkret_wire::DidCoreId::new(source_service_id.clone())
                .map_err(|_| AppError::unauthenticated("invalid peer keys source"))?;
            crate::routing::realm_join::resolve_verified_authority_of_service(
                state,
                &realm_actor_id.realm_id,
                &source,
            )
            .await
            .map_err(|_| AppError::unauthenticated("peer keys source is not current authority"))?;
        }
        _ => {
            return Err(AppError::unauthenticated(
                "peer keys query service binding is invalid",
            ));
        }
    }
    if let arkret_models_crypto::PeerKeysRelationshipBasis::MlsJoinReservation { reservation } =
        &body.relationship_basis
    {
        let check = crate::routing::mls::post_join::device_check(state, &body, reservation).await?;
        return json_ok(arkret_models_crypto::PeerKeysQueryResponseBody {
            endpoint_auth_bundles: Vec::new(),
            request_id: body.request_id,
            requester_account_id: body.requester_account_id,
            requester_actor_id: None,
            device_keys: Vec::new(),
            device_generations: Default::default(),
            failures: Default::default(),
            reservation_check: Some(check),
        });
    }
    let mut device_keys = Vec::new();
    let mut device_generations = Vec::new();
    for selector in &body.device_key_selectors {
        let target = arkret_wire::ActorId::account(selector.account_id.clone());
        if !peer_keys_relationship_authorized(state, &body, &requester, &target).await? {
            continue;
        }
        if let Some(component) = &body.owner_transfer_acceptance {
            if let Some((evidence, reference, trust_algorithms, bundle_entry)) =
                owner_transfer::issue_current(state, component)
                    .await
                    .map_err(directory_evidence_service_error)?
            {
                let recovered = evidence
                    .endpoint_liveness_attestation
                    .recover_device_projection(&bundle_entry)
                    .map_err(|error| AppError::internal(error.to_string()))?;
                device_generations.push(arkret_models_crypto::AccountDeviceGenerationEntry {
                    account_id: recovered.account_id.clone(),
                    generation_state: arkret_models_crypto::keys::DeviceGenerationState {
                        current_device_generation: recovered
                            .projection
                            .authorized_device_generation,
                    },
                });
                device_keys.push(arkret_models_crypto::PeerQueryAccountDeviceEntry {
                    account_id: recovered.account_id,
                    device_keys: BTreeMap::from([(
                        recovered.device_id,
                        PeerDeviceKeyView {
                            endpoint_bundle_id: evidence
                                .endpoint_liveness_attestation
                                .endpoint_bundle_id
                                .clone(),
                            signer_evidence_ref: reference,
                            trust_algorithms,
                            endpoint_liveness_attestation: evidence.endpoint_liveness_attestation,
                        },
                    )]),
                });
            }
            continue;
        }
        if state
            .identities()
            .account(&selector.account_id)
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
            .is_none()
        {
            continue;
        }
        if let Some(generation) =
            crate::routing::identity::device_generation::current_device_generation(
                state,
                selector.account_id.principal_id.as_str(),
            )
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
        {
            device_generations.push(arkret_models_crypto::AccountDeviceGenerationEntry {
                account_id: selector.account_id.clone(),
                generation_state: arkret_models_crypto::keys::DeviceGenerationState {
                    current_device_generation: generation.current_ref,
                },
            });
        }
        let mut rows = BTreeMap::new();
        for device_id in &selector.device_ids {
            let facet =
                crate::routing::identity::device_signing::resolve_device_signing_directory_facet(
                    state,
                    selector.account_id.principal_id.as_str(),
                    device_id.as_str(),
                )
                .await;
            if let Some(record) =
                attested_device_record(state, &selector.account_id, device_id, facet).await?
            {
                rows.insert(device_id.clone(), record);
            }
        }
        if !rows.is_empty() {
            device_keys.push(arkret_models_crypto::PeerQueryAccountDeviceEntry {
                account_id: selector.account_id.clone(),
                device_keys: rows,
            });
        }
    }
    let outcome = arkret_models_crypto::PeerKeysQueryResponseBody {
        endpoint_auth_bundles: device_dictionary(
            state,
            device_keys
                .iter()
                .flat_map(|entry| {
                    entry
                        .device_keys
                        .values()
                        .map(|key| &key.endpoint_bundle_id)
                })
                .collect(),
        )
        .await?,
        reservation_check: None,
        request_id: body.request_id.clone(),
        requester_account_id: body.requester_account_id.clone(),
        requester_actor_id: body.requester_actor_id.clone(),
        device_keys,
        device_generations: device_generations.into(),
        failures: Default::default(),
    };
    outcome
        .validate_for_request(&body)
        .map_err(|error| AppError::internal(error.to_string()))?;
    json_ok(outcome)
}

async fn peer_keys_relationship_authorized(
    state: &AppState,
    request: &arkret_models_crypto::PeerKeysQueryRequestBody,
    requester: &arkret_wire::ActorId,
    target: &arkret_wire::ActorId,
) -> Result<bool, AppError> {
    match &request.relationship_basis {
        arkret_models_crypto::PeerKeysRelationshipBasis::RealmMembership { realm_id } => {
            let current = state.authority_commits();
            let requester_joined = current
                .accepted_current_member_joined(realm_id, requester)
                .await
                .map_err(|error| AppError::internal(error.to_string()))?;
            let target_joined = current
                .accepted_current_member_joined(realm_id, target)
                .await
                .map_err(|error| AppError::internal(error.to_string()))?;
            Ok(requester_joined && target_joined)
        }
        arkret_models_crypto::PeerKeysRelationshipBasis::MlsJoinReservation { .. } => Ok(false),
        arkret_models_crypto::PeerKeysRelationshipBasis::Contact {} => {
            let Some(contact) = state
                .contacts()
                .contact_any(requester, target)
                .await
                .map_err(|error| AppError::internal(error.to_string()))?
            else {
                return Ok(false);
            };
            if contact.status != "accepted" {
                return Ok(false);
            }
            let scopes = if contact.requester_id == *requester {
                &contact.granted_to_requester_scopes
            } else if contact.target_id == *requester {
                &contact.granted_to_target_scopes
            } else {
                return Ok(false);
            };
            Ok(match request.purpose {
                arkret_models_crypto::PeerKeysQueryPurpose::E2eeMessageEncryption => {
                    scopes.iter().any(|scope| scope == "direct_message")
                }
                arkret_models_crypto::PeerKeysQueryPurpose::MlsGroupAdmission => {
                    scopes.iter().any(|scope| scope == "invite")
                }
                arkret_models_crypto::PeerKeysQueryPurpose::CallMedia => scopes
                    .iter()
                    .any(|scope| matches!(scope.as_str(), "voice_call" | "video_call")),
                arkret_models_crypto::PeerKeysQueryPurpose::RealmOwnerTransferAcceptance => false,
            })
        }
    }
}

async fn keys_query_actor_visible_to_requester(
    state: &AppState,
    requester: &arkret_wire::ActorId,
    actor: &arkret_wire::ActorId,
) -> Result<bool, AppError> {
    if requester == actor {
        return Ok(true);
    }
    Ok(peer_relationship_basis_for_target(state, requester, actor)
        .await?
        .is_some())
}

fn verification_method_controller(verification_method: &str) -> &str {
    let no_query = verification_method
        .split_once('?')
        .map(|(head, _)| head)
        .unwrap_or(verification_method);
    no_query
        .split_once('#')
        .map(|(head, _)| head)
        .unwrap_or(no_query)
}

pub(crate) fn device_signature_kid_points_to_device_key(
    kid: &str,
    actor: &str,
    device_public_key: &str,
) -> bool {
    let expected_principal_id_key = if device_public_key.starts_with("did:key:") {
        device_public_key.to_owned()
    } else {
        format!("did:key:{device_public_key}")
    };
    kid == expected_principal_id_key
        || kid
            .strip_prefix(&expected_principal_id_key)
            .is_some_and(|rest| rest.starts_with('#') || rest.starts_with('?'))
        || verification_method_controller(kid) == actor
        || arkret_wire::Did::new(verification_method_controller(kid).to_owned())
            .and_then(|controller| arkret_wire::project_did_to_core_id(&controller))
            .is_ok_and(|controller| controller.as_str() == actor)
}

#[cfg(test)]
mod tests {
    use super::device_signature_kid_points_to_device_key;

    #[test]
    fn directory_evidence_cut_race_preserves_registered_retryable_error() {
        let error =
            super::directory_evidence_service_error(coland_services::ServiceError::Conflict(
                "temporarily_unavailable: current evidence retention lost its cut".into(),
            ));
        assert_eq!(error.code, arkret_wire::ErrorCode::TemporarilyUnavailable);
        assert_eq!(
            error.http_status(),
            salvo::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let database = super::directory_evidence_service_error(
            coland_services::ServiceError::Database("connection failure".into()),
        );
        assert_eq!(database.code, arkret_wire::ErrorCode::InternalError);
    }
    #[test]
    fn device_signature_kid_projects_did_controller_to_core_actor() {
        for key in ["z6MkAuthorizedDeviceKey", "did:key:z6MkAuthorizedDeviceKey"] {
            assert!(device_signature_kid_points_to_device_key(
                "did:key:z6MkAuthorizedDeviceKey#z6MkAuthorizedDeviceKey",
                "ak:did_core:web:alice.example",
                key,
            ));
            assert!(!device_signature_kid_points_to_device_key(
                "did:key:z6MkAnotherDeviceKey#z6MkAnotherDeviceKey",
                "ak:did_core:web:alice.example",
                key,
            ));
        }
        assert!(device_signature_kid_points_to_device_key(
            "did:web:alice.example#ak:device:primary",
            "ak:did_core:web:alice.example",
            "z6MkAuthorizedDeviceKey",
        ));
        assert!(!device_signature_kid_points_to_device_key(
            "did:web:mallory.example#ak:device:primary",
            "ak:did_core:web:alice.example",
            "z6MkAuthorizedDeviceKey",
        ));
    }

    #[test]
    fn endpoint_liveness_attestation_is_closed_6_plus_1_and_enforces_parent_cert_ceiling() {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let station_id = arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap();
        let method = arkret_wire::DidUrl::new("did:web:station.example#station-signing").unwrap();
        let bundle_id = arkret_wire::EndpointAuthBundleId::new(format!(
            "ak:endpoint_bundle:sha256:{}",
            "e".repeat(64)
        ))
        .unwrap();
        let auth_event_id =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x33; 32]);
        let attested_at =
            arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 25, 10, 0, 0).unwrap();
        let expires_at = attested_at
            + jiff::SignedDuration::from_millis(
                arkret_wire::ProtocolTimeToleranceScenario::EndpointAttestation
                    .rule()
                    .max_lifetime_ms
                    .expect("endpoint liveness lifetime"),
            );

        let attestation = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
            bundle_id.clone(),
            auth_event_id.clone(),
            attested_at,
            expires_at,
            None,
            None,
            method.clone(),
            &signing_key,
        )
        .unwrap();

        let encoded = serde_json::to_value(&attestation).unwrap();
        let keys = encoded.as_object().unwrap();
        assert!(keys.len() <= 7);
        assert_eq!(keys.len(), 6);
        for forbidden in [
            "account_id",
            "device_id",
            "device_signing_key_did",
            "hpke_key",
            "authorized_device_generation",
            "device_status",
            "authorization_window",
            "proof",
            "attestation",
        ] {
            assert!(
                !keys.contains_key(forbidden),
                "EndpointLivenessAttestation must not carry redundant field `{forbidden}`"
            );
        }

        let digest = arkret_wire::Hash::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        let with_intent = arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
            bundle_id.clone(),
            auth_event_id.clone(),
            attested_at,
            expires_at,
            None,
            Some(digest),
            method.clone(),
            &signing_key,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&with_intent)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            7
        );

        // A signature-valid <= 30s EndpointLivenessAttestation whose expires_at
        // exceeds a parent/leaf EndpointCapabilityCert.expires_at MUST fail closed.
        let earlier_chain_cap = attested_at + jiff::SignedDuration::from_secs(20);
        assert!(
            arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
                bundle_id,
                auth_event_id,
                attested_at,
                expires_at,
                Some(earlier_chain_cap),
                None,
                method,
                &signing_key,
            )
            .is_err()
        );
        assert!(
            arkret_signatures::device_projection::verify_endpoint_liveness_attestation(
                &attestation,
                &station_id,
                Some(earlier_chain_cap),
                &signing_key.verifying_key(),
                attested_at,
            )
            .is_err()
        );
    }
}
