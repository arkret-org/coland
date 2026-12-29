mod completion;
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::contact_operations::*;
use arkret_models_collaboration::events_payloads::contact::{
    ContactAcceptedPayload, ContactRejectedPayload, ContactRequestedPayload,
    ContactTombstonedPayload,
};
use arkret_models_collaboration::governance::peer_contact::{
    ContactIntroductionEvidence, PeerContactAddress,
};
use arkret_models_identity::ServiceResolutionCarrier;
#[cfg(test)]
use arkret_wire::Base64UrlString;
use arkret_wire::{DetachedObjectSignature, DidUrl, Event, IdempotencyKey, ServiceOperationId};
#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
pub(crate) use completion::materialize_contact_completions;
use serde::de::DeserializeOwned;

use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation_kind", rename_all = "snake_case", deny_unknown_fields)]
enum ContactAction {
    Request {
        peer: ContactPeer,
        granted_to_peer_scopes: Vec<ContactScope>,
        initial_contact_round_digest: Option<Hash>,
        introduction_evidence: Box<ContactIntroductionEvidence>,
    },
    Response {
        request_receipt: RequestAcceptanceReceipt,
        peer: ContactPeer,
        contact_round_digest: Hash,
        granted_to_peer_scopes: Vec<ContactScope>,
    },
    Reject {
        request_receipt: RequestAcceptanceReceipt,
        peer: ContactPeer,
    },
    ScopeUpdate {
        peer: ContactPeer,
        contact_round_digest: Hash,
        version: u64,
        predecessor_event_ref: EventId,
        granted_to_peer_scopes: Vec<ContactScope>,
    },
    Tombstone {
        peer: ContactPeer,
        contact_round_digest: Hash,
        version: u64,
        predecessor_event_ref: EventId,
    },
}

impl ContactAction {
    fn peer(&self) -> &ContactPeer {
        match self {
            Self::Request { peer, .. }
            | Self::Response { peer, .. }
            | Self::Reject { peer, .. }
            | Self::ScopeUpdate { peer, .. }
            | Self::Tombstone { peer, .. } => peer,
        }
    }
}

struct ContactCommand {
    operation: ServiceOperationId,
    holder: ContactPeer,
    branch: ContactAction,
}
#[derive(Serialize)]
struct SignedCommand {
    signed_event: Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    introduction_evidence: Option<ContactIntroductionEvidence>,
    #[serde(skip)]
    idempotency_key: IdempotencyKey,
}
fn contact_hash<T: Serialize>(label: &str, value: &T) -> Result<Hash, AppError> {
    let canonical = arkret_canonical::canonical_json_bytes(value)
        .map_err(|error| AppError::internal(format!("Contact digest canonicalize: {error}")))?;
    let mut transcript = Vec::with_capacity(label.len() + 1 + canonical.len());
    transcript.extend_from_slice(label.as_bytes());
    transcript.push(b'\n');
    transcript.extend_from_slice(&canonical);
    Hash::new(arkret_canonical::sha256_digest(&transcript))
        .map_err(|error| AppError::internal(format!("Contact digest invalid: {error}")))
}

pub(crate) fn canonical_contact_digest<T: Serialize>(value: &T) -> Result<Hash, AppError> {
    Hash::new(
        arkret_canonical::canonical_sha256(value)
            .map_err(|error| AppError::internal(format!("Contact digest canonicalize: {error}")))?,
    )
    .map_err(|error| AppError::internal(format!("Contact digest invalid: {error}")))
}

pub(crate) fn verify_contact_service_signature_bytes(
    state: &AppState,
    expected_service_id: &str,
    signature: &DetachedObjectSignature,
    signature_bytes: &[u8],
    evidence_field: &str,
) -> Result<(), AppError> {
    verify_contact_service_signature_bytes_at(
        state,
        expected_service_id,
        signature,
        signature.created_at,
        signature_bytes,
        evidence_field,
    )
}
pub(crate) fn verify_contact_service_signature_bytes_at(
    state: &AppState,
    expected_service_id: &str,
    signature: &DetachedObjectSignature,
    authority_at: arkret_canonical::Timestamp,
    signature_bytes: &[u8],
    evidence_field: &str,
) -> Result<(), AppError> {
    let (controller, fragment) = signature
        .verification_method
        .as_str()
        .rsplit_once('#')
        .ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                format!("{evidence_field}.signature.verification_method is not a DID URL"),
            )
        })?;
    let controller = arkret_wire::Did::new(controller.to_owned()).map_err(|_| {
        crate::app_error!(
            FailedPrecondition,
            format!("{evidence_field}.signature.verification_method controller is invalid"),
        )
    })?;
    let controller_core = arkret_wire::project_did_to_core_id(&controller).map_err(|_| {
        crate::app_error!(
            FailedPrecondition,
            format!("{evidence_field}.signature.verification_method controller is invalid"),
        )
    })?;
    // Every Contact source assertion names the issuer Station as controller.
    // Callers must also establish this method as a historical assertionMethod
    // at the evidence-specific authority cut before accepting this key.
    if controller_core.as_str() != expected_service_id || fragment.is_empty() {
        return Err(crate::app_error!(
            FailedPrecondition,
            format!(
                "{evidence_field}.signature.verification_method is not the issuer's trusted service method"
            ),
        ));
    }
    let verifying_key = state
        .historical_contact_assertion_key(signature.verification_method.as_str(), authority_at)
        .or_else(|| {
            (expected_service_id == state.service_id()).then(|| state.station_verifying_key())
        })
        .ok_or_else(|| {
            crate::app_error!(
                FailedPrecondition,
                format!("{evidence_field}.signature historical verification key is unavailable"),
            )
        })?;
    arkret_signatures::proof::verify_ed25519_raw_transcript_signature(
        signature_bytes,
        signature.signature.as_str(),
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: verifying_key.to_bytes().to_vec(),
        },
    )
    .map_err(|_| {
        crate::app_error!(
            FailedPrecondition,
            format!("{evidence_field}.signature verification failed"),
        )
    })
}

/// Sign SDK-produced, domain-separated Contact transcript bytes directly.
pub(crate) fn contact_transcript_signature(
    key: &ed25519_dalek::SigningKey,
    signing_bytes: &[u8],
) -> Result<arkret_wire::Base64UrlString, AppError> {
    use ed25519_dalek::Signer as _;
    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        key.sign(signing_bytes).to_bytes(),
    ))
    .map_err(|error| AppError::internal(format!("Contact transcript signing failed: {error}")))
}

pub(crate) fn validate_request_receipt_cryptography(
    state: &AppState,
    receipt: &RequestAcceptanceReceipt,
    evidence_field: &str,
) -> Result<(), AppError> {
    receipt.core.validate().map_err(|error| {
        crate::app_error!(
            FailedPrecondition,
            format!("{evidence_field}.core is invalid: {error}"),
        )
    })?;
    verify_contact_service_signature_bytes_at(
        state,
        receipt.core.issuer_id.as_str(),
        &receipt.signature,
        receipt.core.accepted_at,
        &receipt
            .canonical_signing_bytes()
            .map_err(|e| AppError::internal(e.to_string()))?,
        evidence_field,
    )
}

/// Recheck durable Contact evidence when a cold reader uses it for a list,
/// bounded current or Direct Conversation authority. Ingress validation
/// does not populate the in-memory historical-key cache after a restart.
pub(crate) async fn verify_stored_contact_evidence_for_read(
    state: &AppState,
    record: &ContactRecord,
) -> Result<(), AppError> {
    for receipt in &record.request_receipts {
        verify_stored_request_receipt(state, record, receipt).await?;
    }
    if let Some(bundle) = &record.contact_round_evidence {
        verify_stored_contact_round_with_root(state, record, bundle).await?;
    }
    Ok(())
}

async fn verify_stored_contact_round_with_root(
    state: &AppState,
    record: &ContactRecord,
    bundle: &ContactRoundEvidenceBundle,
) -> Result<(), AppError> {
    bundle
        .validate_shape()
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    verify_stored_contact_round(state, record, bundle).await
}

async fn verify_stored_request_receipt(
    state: &AppState,
    record: &ContactRecord,
    receipt: &RequestAcceptanceReceipt,
) -> Result<(), AppError> {
    let holder = receipt.core.holder.contact_actor_id();
    let peer = receipt.core.peer.contact_actor_id();
    if !((holder == record.requester_id && peer == record.target_id)
        || (holder == record.target_id && peer == record.requester_id))
        || &receipt.core.issuer_id != receipt.core.holder.delivery_station_id()
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "stored Contact request receipt has wrong participant or source Station",
        ));
    }
    crate::routing::identity::contact_federation::cache_assertion_at(
        state,
        &receipt.signature,
        receipt.core.accepted_at,
    )
    .await?;
    validate_request_receipt_cryptography(state, receipt, "stored_contact.request_receipt")
}

async fn verify_stored_contact_round(
    state: &AppState,
    record: &ContactRecord,
    bundle: &ContactRoundEvidenceBundle,
) -> Result<(), AppError> {
    let pair = [record.requester_id.clone(), record.target_id.clone()];
    if bundle.current_proofs.iter().any(|p| {
        !pair.contains(&p.holder.contact_actor_id()) || !pair.contains(&p.peer.contact_actor_id())
    }) {
        return Err(AppError::param_invalid(
            "stored Contact evidence changes complete pair",
        ));
    }
    crate::routing::identity::contact_federation::verify_contact_bundle(state, bundle).await
}

async fn validate_request_acceptance_receipt(
    state: &AppState,
    record: &ContactRecord,
    responder: &ContactPeer,
    receipt: &RequestAcceptanceReceipt,
) -> Result<(), AppError> {
    receipt.core.validate().map_err(|error| {
        AppError::param_invalid(format!("invalid Contact request receipt: {error}"))
    })?;
    if &receipt.core.peer != responder {
        return Err(AppError::capability_denied(
            "Contact request receipt does not name the responder",
        ));
    }
    if record.status != "pending"
        || !record.pending_incoming_admitted
        || record.requester_id != receipt.core.holder.contact_actor_id()
        || record.target_id != receipt.core.peer.contact_actor_id()
        || record.request_event_ref.as_ref() != Some(&receipt.core.request_event_ref)
    {
        return Err(lineage_conflict(
            "Contact request receipt differs from the durable pending slot",
        ));
    }

    crate::routing::identity::contact_federation::cache_assertion_at(
        state,
        &receipt.signature,
        receipt.core.accepted_at,
    )
    .await?;
    validate_request_receipt_cryptography(state, receipt, "request_receipt")?;

    // The exact request holder determines source authority. The pair row's
    // A peer route is a delivery hint only.
    let expected_issuer = receipt.core.holder.delivery_station_id().as_str();
    if receipt.core.issuer_id.as_str() != expected_issuer {
        return Err(crate::app_error!(
            FailedPrecondition,
            "request_receipt.core.issuer does not match the durable request source service",
        ));
    }
    let (request_event, digest_suite) = if expected_issuer == state.service_id() {
        let stored = state
            .event_queries()
            .accepted_event(receipt.core.request_event_ref.as_str())
            .await
            .map_err(|error| AppError::internal(format!("Contact request Event lookup: {error}")))?
            .ok_or_else(|| revision_unavailable("Contact accepted source Event is unavailable"))?;
        let event = serde_json::from_value::<Event>(stored.envelope).map_err(|error| {
            AppError::internal(format!("stored Contact request Event: {error}"))
        })?;
        (event, stored.digest_suite)
    } else {
        // The bounded private direction retains the exact peer original.
        // Revalidate both holder and source after cold recovery instead of
        // requiring a separate mirror cache populated by an obsolete path.
        let original = &record
            .current_state
            .direction(&receipt.core.holder)
            .ok_or_else(|| revision_unavailable("Contact request original unavailable"))?
            .head_operation;
        let ContactOperationEvidence::Request {
            signed_event,
            request_receipt,
        } = original
        else {
            return Err(crate::app_error!(
                FailedPrecondition,
                "Contact pending head is not its original request"
            ));
        };
        if request_receipt != receipt || signed_event.event_id != receipt.core.request_event_ref {
            return Err(crate::app_error!(
                FailedPrecondition,
                "Contact pending original differs from source receipt"
            ));
        }
        Box::pin(
            crate::routing::identity::contact_federation::verify_original_contact_operation(
                state, original,
            ),
        )
        .await?;
        let event = signed_event.clone();
        let suite = receipt
            .core
            .request_digest()
            .digest_suite()
            .map_err(|error| {
                AppError::internal(format!("Contact request mirror digest suite: {error}"))
            })?;
        (event, suite)
    };
    let request_digest = Hash::new(
        request_event
            .event_digest_with_digest_suite(digest_suite)
            .map_err(|error| {
                AppError::internal(format!("stored Contact request Event digest: {error}"))
            })?,
    )
    .map_err(|error| AppError::internal(format!("stored Contact request digest: {error}")))?;
    let requested_payload = serde_json::from_value::<ContactRequestedPayload>(
        serde_json::to_value(&request_event.payload)
            .map_err(|error| AppError::internal(format!("Contact request payload: {error}")))?,
    )
    .map_err(|error| AppError::internal(format!("stored Contact request payload: {error}")))?;
    if request_event.kind != arkret_wire::EventKind::ContactRequested
        || request_event.event_id != receipt.core.request_event_ref
        || request_event.actor_id != receipt.core.holder.contact_actor_id()
        || requested_payload.peer != receipt.core.peer
        || request_digest != receipt.core.request_digest()
        || !arkret_wire::ProtocolTimeToleranceScenario::ContactOperation
            .accepts_at(request_event.created_at, receipt.core.accepted_at)
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "request_receipt.core coordinates do not match the durable accepted Contact request",
        ));
    }
    Ok(())
}

async fn holder_peer(state: &AppState, session: &SessionRecord) -> Result<ContactPeer, AppError> {
    let holder_principal_id = arkret_identifiers::DidCoreId::new(session.actor.clone())
        .map_err(|error| AppError::internal(format!("holder DID invalid: {error}")))?;
    if let Some(agent) = state
        .agent_principals()
        .agent(holder_principal_id.as_str())
        .await
        .map_err(|error| AppError::internal(format!("holder Agent lookup: {error}")))?
    {
        if session.agent_session().is_none() {
            return Err(AppError::unauthenticated(
                "Contact Agent holder requires an Agent runtime endpoint",
            ));
        }
        let controller_account_id =
            crate::routing::identity::agent_pcr::agent_controller_account(state, &agent).await?;
        let station_id = arkret_wire::DidCoreId::new(session.audience.clone())
            .map_err(|error| AppError::internal(format!("session audience invalid: {error}")))?;
        if station_id != controller_account_id.station_id {
            return Err(AppError::unauthenticated(
                "Contact Agent holder belongs to another Station",
            ));
        }
        crate::routing::identity::agent_pcr::validate_agent_controller_binding(
            state,
            &agent,
            now(),
        )
        .await?;
        return Ok(ContactPeer::Agent {
            actor_id: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                holder_principal_id,
                station_id,
            )),
            controller_account_id,
        });
    }
    if session.agent_session().is_some() {
        return Err(AppError::unauthenticated(
            "Contact Agent holder has no accepted identity",
        ));
    }
    let account_pk = session
        .account_pk
        .ok_or_else(|| AppError::unauthenticated("session has no account binding"))?;
    let account = state
        .identities()
        .account_by_id(account_pk)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| AppError::unauthenticated("session account no longer exists"))?;
    Ok(ContactPeer::Human {
        account_id: account.account_id,
    })
}

fn validate_distinct_peer(holder: &ContactPeer, peer: &ContactPeer) -> Result<(), AppError> {
    if holder.contact_actor_id() == peer.contact_actor_id() {
        return Err(AppError::param_invalid(
            "Contact peer must differ from holder",
        ));
    }
    Ok(())
}

fn contact_scope_strings(scopes: &[ContactScope]) -> Vec<String> {
    scopes
        .iter()
        .map(|scope| {
            serde_json::to_value(scope)
                .ok()
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .expect("ContactScope serializes as a string")
        })
        .collect()
}

async fn replay<
    T: DeserializeOwned + TryFrom<ContactCommandOutcome, Error = arkret_wire::WireError>,
>(
    state: &AppState,
    binding: &coland_storage::ContactCompletionBinding,
    event: &Event,
) -> Result<Option<T>, AppError> {
    if let Some(persisted) = state
        .consent_requests()
        .contact_completion_for_request(
            &binding.authenticated_actor,
            &binding.idempotency_key,
            &binding.request_hash,
        )
        .await
        .map_err(contact_admission_error)?
    {
        if persisted.event != *event {
            return Err(crate::app_error!(
                DuplicateConflict,
                "Contact key is bound to another Event"
            ));
        }
        let outcome = match persisted.result {
            Some(result) => completion::frozen_result(result)?,
            None => Box::pin(completion::resolve_completion(state, binding)).await?,
        };
        return T::try_from(outcome)
            .map(Some)
            .map_err(|error| AppError::internal(error.to_string()));
    }
    let Some(record) = state
        .jobs()
        .scoped_idempotency_record(
            &binding.authenticated_actor,
            "org.arkret.coland.contact.commit.v1",
            &binding.idempotency_key,
        )
        .await
        .map_err(contact_admission_error)?
    else {
        return Ok(None);
    };
    if record.request_hash != binding.request_hash {
        return Err(crate::app_error!(
            DuplicateConflict,
            "Contact idempotency key was used for different canonical bytes"
        ));
    }
    if record.response_status != 200 {
        return Err(crate::app_error!(
            TemporarilyUnavailable,
            "Contact command is awaiting confirmed completion"
        ));
    }
    serde_json::from_value(record.response_body)
        .map(Some)
        .map_err(|error| AppError::internal(format!("stored Contact outcome: {error}")))
}

fn revision_unavailable(message: &str) -> AppError {
    crate::app_error!(TemporarilyUnavailable, message).with_reason_code("revision_unavailable")
}

fn lineage_conflict(message: &str) -> AppError {
    crate::app_error!(FailedPrecondition, message).with_reason_code("contact_lineage_conflict")
}

fn missing_target() -> AppError {
    AppError::not_found("Contact target not found")
}

fn device_authorization_matches_contact_account(
    authorize_actor: &str,
    account_id: &arkret_wire::AccountId,
) -> bool {
    arkret_wire::ActorId::account(account_id.clone())
        .canonical_key()
        .is_ok_and(|expected| authorize_actor == expected)
}

async fn contact_authority_realm(
    state: &AppState,
    session: &SessionRecord,
    holder: &ContactPeer,
) -> Result<RealmId, AppError> {
    let realm_id = match holder {
        ContactPeer::Human { account_id } => {
            if account_id.station_id.as_str() != state.service_id() {
                return Err(crate::app_error!(
                    FailedPrecondition,
                    "Contact holder account does not belong to this Station",
                ));
            }
            let device = crate::routing::identity::device_signing::current_device_identity(
                state,
                account_id.principal_id.as_str(),
                session.require_human_device_id(),
            )
            .await
            .map_err(|error| AppError::internal(format!("Contact holder device lookup: {error}")))?
            .ok_or_else(|| revision_unavailable("Contact holder device is unavailable"))?;
            if device.revoked_at.is_some() || device.verification_state != "verified" {
                return Err(crate::app_error!(
                    FailedPrecondition,
                    "Contact holder device is not active",
                ));
            }
            let payload = serde_json::from_value::<
                crate::routing::identity::device_signing::ProjectedDevicePayload,
            >(device.payload)
            .map_err(|error| {
                AppError::internal(format!("Contact holder device evidence: {error}"))
            })?;
            let authorize_event_id = payload.device_authorize_event_id.ok_or_else(|| {
                crate::app_error!(
                    FailedPrecondition,
                    "Contact holder device has no accepted authorization Event",
                )
            })?;
            let authorize_event = state
                .event_queries()
                .canonical_event(authorize_event_id.as_str())
                .await
                .map_err(|error| {
                    AppError::internal(format!("Contact device authorization lookup: {error}"))
                })?
                .ok_or_else(|| {
                    revision_unavailable("Contact holder device authorization Event is unavailable")
                })?;
            if !device_authorization_matches_contact_account(&authorize_event.actor_id, account_id)
                || authorize_event.kind != arkret_wire::event_kind_str::DEVICE_AUTHORIZE
            {
                return Err(crate::app_error!(
                    FailedPrecondition,
                    "Contact holder device authorization is invalid",
                ));
            }
            authorize_event.realm_id.ok_or_else(|| {
                crate::app_error!(
                    FailedPrecondition,
                    "Contact holder device authorization has no PCR realm",
                )
            })?
        }
        ContactPeer::Agent { actor_id, .. } => {
            state
                .agent_principals()
                .agent(actor_id.require_signing_principal_id()?.as_str())
                .await
                .map_err(|error| {
                    AppError::internal(format!("Contact holder Agent lookup: {error}"))
                })?
                .ok_or_else(|| {
                    revision_unavailable("Contact holder Agent allocation is unavailable")
                })?
                .principal_control_realm_id
        }
    };
    let realm_id = RealmId::new(realm_id).map_err(|error| {
        AppError::internal(format!("Contact authority PCR id is invalid: {error}"))
    })?;
    let authority = state
        .principal_directory()
        .principal_resolution_for_realm(&realm_id)
        .await
        .map_err(|error| AppError::internal(format!("Contact authority lookup: {error}")))?
        .ok_or_else(|| revision_unavailable("Contact account authority pair is unavailable"))?;
    let holder_actor_id = holder.contact_actor_id();
    let holder_account_id = holder_actor_id.as_account_id().ok_or_else(|| {
        crate::app_error!(
            FailedPrecondition,
            "Contact holder is not a complete Account"
        )
    })?;
    if authority.account_id != *holder_account_id
        || authority.pcr_realm_id != realm_id
        || authority.account_id.station_id.as_str() != state.service_id()
    {
        return Err(crate::app_error!(
            FailedPrecondition,
            "Contact account authority pair does not match the authenticated holder",
        ));
    }
    Ok(realm_id)
}

fn sorted_pair(
    left: &arkret_wire::ActorId,
    right: &arkret_wire::ActorId,
) -> Result<[arkret_wire::ActorId; 2], AppError> {
    let left_bytes = arkret_canonical::canonical_json_bytes(left)
        .map_err(|error| AppError::internal(format!("Contact pair encoding: {error}")))?;
    let right_bytes = arkret_canonical::canonical_json_bytes(right)
        .map_err(|error| AppError::internal(format!("Contact pair encoding: {error}")))?;
    if left_bytes == right_bytes {
        return Err(AppError::param_invalid(
            "Contact pair must contain distinct actors",
        ));
    }
    Ok(if left_bytes < right_bytes {
        [left.clone(), right.clone()]
    } else {
        [right.clone(), left.clone()]
    })
}

fn normal_basis(receipt: &RequestAcceptanceReceipt) -> Result<(ContactRound, Hash), AppError> {
    let contact_round = ContactRound::Normal {
        sorted_pair_member_ids: sorted_pair(
            &receipt.core.holder.contact_actor_id(),
            &receipt.core.peer.contact_actor_id(),
        )?,
        request_event_ref: receipt.core.request_event_ref.clone(),
        request_acceptance_receipt_digest: canonical_contact_digest(receipt)?,
    };
    contact_round
        .validate_canonical_order()
        .map_err(|error| AppError::internal(format!("Contact round order: {error}")))?;
    let contact_round_digest = contact_hash(
        arkret_wire::DomainSeparationId::CONTACT_ROUND_V1,
        &contact_round,
    )?;
    Ok((contact_round, contact_round_digest))
}

fn next_request_slot_coordinates(
    states: &[coland_services::identity::ContactRequestSlotState],
    owner_id: &arkret_wire::ActorId,
    peer_id: &arkret_wire::ActorId,
) -> Result<(u64, Option<EventId>), AppError> {
    let mut matches = states
        .iter()
        .filter(|s| &s.owner_id == owner_id && &s.peer_id == peer_id);
    let Some(current) = matches.next() else {
        return Ok((1, None));
    };
    if matches.next().is_some() || current.version == 0 {
        return Err(AppError::internal(
            "invalid durable Contact operation cursor",
        ));
    }
    Ok((
        current
            .version
            .checked_add(1)
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or_else(|| AppError::conflict("Contact version exhausted"))?,
        Some(current.head_event_ref.clone()),
    ))
}
fn advance_contact_operation_cursor(
    record: &mut ContactRecord,
    event: &Event,
) -> Result<(), AppError> {
    use coland_domain::identity::{ContactRequestChoice as Choice, ContactRequestSlotState};
    let peer: ContactPeer = serde_json::from_value(
        event
            .payload
            .get("peer")
            .cloned()
            .ok_or_else(|| AppError::param_invalid("Contact peer missing"))?,
    )
    .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let expected = next_request_slot_coordinates(
        &record.request_slot_states,
        &event.actor_id,
        &peer.contact_actor_id(),
    )?;
    let version = contact_direction_version(event)?;
    let predecessor = event
        .payload
        .get("predecessor_event_id")
        .cloned()
        .map(serde_json::from_value::<EventId>)
        .transpose()
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    if expected != (version, predecessor) {
        return Err(AppError::conflict("Contact operation cursor changed")
            .with_rejection_code("contact_lineage_conflict"));
    }
    let index = record
        .request_slot_states
        .iter()
        .position(|s| s.owner_id == event.actor_id && s.peer_id == peer.contact_actor_id());
    let prior_choice = index.and_then(|i| record.request_slot_states[i].request_choice.clone());
    let request_ref = || {
        event
            .payload
            .get("request_event_id")
            .cloned()
            .map(serde_json::from_value::<EventId>)
            .transpose()
            .map_err(|e| AppError::param_invalid(e.to_string()))?
            .ok_or_else(|| AppError::param_invalid("Contact consumed request missing"))
    };
    let choice = match event.kind {
        arkret_wire::EventKind::ContactRequested => Some(Choice::Open {
            request_event_ref: event.event_id.clone(),
        }),
        arkret_wire::EventKind::ContactAccepted => {
            if record.conflicting_contact_request_choice(&event.actor_id, &request_ref()?) {
                return Err(lineage_conflict(
                    "Contact response candidate is not current",
                ));
            }
            Some(Choice::Normal {
                request_event_ref: request_ref()?,
            })
        }
        arkret_wire::EventKind::ContactRejected => Some(Choice::Rejected {
            request_event_ref: request_ref()?,
        }),
        _ => prior_choice,
    };
    let next = ContactRequestSlotState {
        owner_id: event.actor_id.clone(),
        peer_id: peer.contact_actor_id(),
        version,
        head_event_ref: event.event_id.clone(),
        operation_digest: None,
        request_choice: choice,
    };
    if let Some(i) = index {
        record.request_slot_states[i] = next;
    } else {
        record.request_slot_states.push(next);
        record
            .request_slot_states
            .sort_by_key(|s| s.owner_id.clone());
    }
    Ok(())
}

pub(super) async fn signed_current_proof(
    state: &AppState,
    contact_round_digest: Hash,
    holder: ContactPeer,
    peer: ContactPeer,
    closure: Option<ContactRoundClosure>,
    event: &Event,
    digest_suite: arkret_canonical::DigestSuite,
) -> Result<ContactCurrentProof, AppError> {
    let head_digest = Hash::new(
        event
            .event_digest_with_digest_suite(digest_suite)
            .map_err(|e| AppError::internal(e.to_string()))?,
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    if head_digest != event.event_id.event_digest() || event.actor_id != holder.contact_actor_id() {
        return Err(AppError::param_invalid(
            "Contact head identity differs from original Event",
        ));
    }
    let record = state
        .contacts()
        .contact_any(&event.actor_id, &peer.contact_actor_id())
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::not_found("Contact current missing"))?;
    if record
        .request_slot_states
        .iter()
        .find(|slot| slot.owner_id == event.actor_id)
        .is_none_or(|slot| {
            slot.peer_id != peer.contact_actor_id()
                || slot.head_event_ref != event.event_id
                || slot.version != contact_direction_version(event).unwrap_or(0)
        })
    {
        return Err(crate::app_error!(
            TemporarilyUnavailable,
            "source proof head differs from durable current cursor"
        ));
    }
    let payload_scopes: Vec<ContactScope> = event
        .payload
        .get("granted_to_peer_scopes")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| AppError::internal(e.to_string()))?
        .unwrap_or_default();
    let previous = record.current_state.direction(&holder);
    let mut instances = previous
        .map(|d| d.scope_instances.clone())
        .unwrap_or_default();
    instances.retain(|i| payload_scopes.contains(&i.contact_scope));
    for scope in payload_scopes {
        if !instances.iter().any(|i| i.contact_scope == scope) {
            instances.push(ContactScopeInstance {
                contact_scope: scope,
                grant_event_ref: event.event_id.clone(),
            });
        }
    }
    instances.sort_by_key(|i| i.contact_scope);
    let initial = record
        .current_state
        .initial_identity
        .as_ref()
        .map(|i| i.round.contact_round_digest.clone())
        .unwrap_or_else(|| contact_round_digest.clone());
    let closure = closure
        .or_else(|| previous.and_then(|d| d.closed_round.clone()))
        .map(Box::new);
    if record.status == "tombstoned" || event.kind == arkret_wire::EventKind::ContactTombstone {
        instances.clear();
    }
    let signed_at = now();
    let (method, key) = completion::receipt_key_at_acceptance(state, signed_at).await?;
    ContactCurrentProof::sign_with(
        state.config().trust_domain.clone(),
        holder,
        peer,
        Some(initial),
        Some(contact_round_digest),
        state.service_core_id(),
        event.event_id.clone(),
        contact_direction_version(event)?,
        instances,
        closure,
        signed_at,
        signed_at + jiff::SignedDuration::from_mins(10),
        |bytes| {
            Ok(DetachedObjectSignature {
                verification_method: method,
                created_at: signed_at,
                signature: contact_transcript_signature(&key, bytes)
                    .map_err(|e| arkret_wire::WireError::Protocol(e.to_string()))?,
            })
        },
    )
    .map_err(|e| AppError::internal(e.to_string()))
}
fn contact_direction_version(event: &Event) -> Result<u64, AppError> {
    event
        .payload
        .get("revision")
        .and_then(Value::as_u64)
        .filter(|v| *v > 0 && *v <= 9_007_199_254_740_991)
        .ok_or_else(|| AppError::param_invalid("Contact lifetime operation version missing"))
}

#[cfg(test)]
fn sign_contact_transcript(
    state: &AppState,
    bytes: &[u8],
) -> Result<DetachedObjectSignature, AppError> {
    Ok(DetachedObjectSignature {
        verification_method: DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                state.service_did().as_str(),
            ),
        )
        .map_err(|error| AppError::internal(error.to_string()))?,
        created_at: now(),
        signature: contact_transcript_signature(&state.station_signing_key(), bytes)?,
    })
}

#[cfg(test)]
fn signed_lineage(
    state: &AppState,
    holder: ContactPeer,
    peer: ContactPeer,
    contact_round_digest: Hash,
    version: u64,
    predecessor_event_ref: Option<EventId>,
    event_ref: EventId,
    scopes: Vec<ContactScope>,
    _terminal: bool,
) -> Result<ContactLineage, AppError> {
    let producer = arkret_models_collaboration::contact_operations::ContactProducerSigner::Direct(
        arkret_models_collaboration::contact_operations::ContactDirectProducerSigner {
            verification_method: DidUrl::new(
                crate::routing::federation::federation_service_signature_key_id(
                    state.service_did().as_str(),
                ),
            )
            .map_err(|error| AppError::internal(error.to_string()))?,
            public_key_base64url: Base64UrlString::new(
                URL_SAFE_NO_PAD.encode(state.station_signing_key().verifying_key().as_bytes()),
            )
            .map_err(|error| AppError::internal(error.to_string()))?,
        },
    );
    let accepted_at = now();
    ContactLineage::sign_with(
        state.config().trust_domain.clone(),
        Some(contact_round_digest.clone()),
        Some(contact_round_digest),
        holder,
        peer,
        version,
        predecessor_event_ref,
        event_ref,
        producer,
        scopes,
        accepted_at,
        |bytes| {
            sign_contact_transcript(state, bytes)
                .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))
        },
    )
    .map_err(|error| AppError::internal(error.to_string()))
}

/// The exact current reader of one local issuer direction
/// `(contact_round_digest, holder, peer)`: its committed head Event on this
/// Station and that head's confirmed direction version
/// (contact-and-direct-conversation.md section 3). A request head is the
/// founding edge at version 1. `None` when the head is not a Commit of this
/// Station authored by `holder`.
pub(crate) async fn local_direction_current(
    state: &AppState,
    record: &ContactRecord,
    holder: &arkret_wire::ActorId,
) -> Result<Option<(EventId, u64)>, AppError> {
    let Some(head) = record
        .request_slot_states
        .iter()
        .find(|s| &s.owner_id == holder)
        .map(|s| &s.head_event_ref)
    else {
        return Ok(None);
    };
    let Some(committed) = state
        .authority_commits()
        .committed_event(head)
        .await
        .map_err(|error| AppError::internal(format!("Contact direction head lookup: {error}")))?
    else {
        return Ok(None);
    };
    if &committed.event.event_id != head
        || committed.commit.event_ref != *head
        || &committed.event.actor_id != holder
    {
        return Ok(None);
    }
    Ok(Some((
        head.clone(),
        contact_direction_version(&committed.event)?,
    )))
}

pub(crate) async fn local_requester_current_proof(
    state: &AppState,
    contact_round_digest: &Hash,
    request_receipt: &RequestAcceptanceReceipt,
) -> Result<Option<ContactCurrentProof>, AppError> {
    let Some(committed) = state
        .authority_commits()
        .committed_event(&request_receipt.core.request_event_ref)
        .await
        .map_err(|error| AppError::internal(format!("Contact request Commit lookup: {error}")))?
    else {
        return Ok(None);
    };
    let request_event = committed.event;
    if committed.commit.event_ref != request_event.event_id {
        return Err(AppError::internal(
            "Contact request Commit does not bind its Event",
        ));
    }
    let request_digest_suite = request_receipt
        .core
        .request_digest()
        .digest_suite()
        .map_err(|error| AppError::internal(format!("Contact request digest suite: {error}")))?;
    if request_event.kind != arkret_wire::EventKind::ContactRequested
        || request_event.actor_id != request_receipt.core.holder.contact_actor_id()
        || Hash::new(
            request_event
                .event_digest_with_digest_suite(request_digest_suite)
                .map_err(|error| {
                    AppError::internal(format!("accepted Contact request digest: {error}"))
                })?,
        )
        .map_err(|error| AppError::internal(format!("Contact request digest invalid: {error}")))?
            != request_receipt.core.request_digest()
    {
        return Err(AppError::internal(
            "accepted Contact request does not match its signed receipt",
        ));
    }
    let Some(resolution) = state
        .principal_directory()
        .principal_resolution_for_realm(
            &request_event
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?,
        )
        .await
        .map_err(|error| {
            AppError::internal(format!("Contact requester_id authority lookup: {error}"))
        })?
    else {
        return Ok(None);
    };
    if resolution.account_id.principal_id
        != *request_event.actor_id.require_signing_principal_id()?
        || resolution.pcr_realm_id
            != request_event
                .require_realm_id()
                .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
        || resolution.account_id.station_id.as_str() != state.service_id()
    {
        return Ok(None);
    }
    signed_current_proof(
        state,
        contact_round_digest.clone(),
        request_receipt.core.holder.clone(),
        request_receipt.core.peer.clone(),
        None,
        &request_event,
        request_digest_suite,
    )
    .await
    .map(Some)
}

pub(crate) async fn contact_assertion_signer(
    state: &AppState,
    at: arkret_canonical::Timestamp,
) -> Result<(DidUrl, ed25519_dalek::SigningKey), AppError> {
    completion::receipt_key_at_acceptance(state, at).await
}

fn route_result<R: TryFrom<ContactCommandOutcome, Error = arkret_wire::WireError>>(
    value: ContactCommandOutcome,
) -> JsonResult<R> {
    json_ok(R::try_from(value).map_err(|error| AppError::internal(error.to_string()))?)
}

fn commit<'a, R>(
    state: &'a AppState,
    session: &'a SessionRecord,
    body: SignedCommand,
) -> impl std::future::Future<Output = JsonResult<R>> + Send + 'a
where
    R: DeserializeOwned
        + TryFrom<ContactCommandOutcome, Error = arkret_wire::WireError>
        + Send
        + 'a,
{
    // Keep construction of this large state machine out of its caller's poll frame.
    Box::pin(async move {
        let request_hash = arkret_canonical::canonical_sha256(&body)
            .map_err(|error| AppError::internal(format!("Contact commit digest: {error}")))?;
        let holder = holder_peer(state, session).await?;
        let authenticated_actor = holder.contact_actor_id();
        let response_binding = coland_storage::ContactCompletionBinding {
            authenticated_actor,
            idempotency_key: format!(
                "contact:{}:{}",
                body.signed_event.kind.as_str(),
                body.idempotency_key.as_str()
            ),
            request_hash,
        };
        if let Some(outcome) = replay::<R>(state, &response_binding, &body.signed_event).await? {
            return json_ok(outcome);
        }
        let command = validate_command(state, session, &body, holder).await?;
        match &command.branch {
            ContactAction::Response {
                request_receipt,
                peer,
                ..
            }
            | ContactAction::Reject {
                request_receipt,
                peer,
            } => {
                let record = state
                    .contacts()
                    .contact_any(&peer.contact_actor_id(), &command.holder.contact_actor_id())
                    .await
                    .map_err(|error| AppError::internal(error.to_string()))?
                    .ok_or_else(missing_target)?;
                validate_request_acceptance_receipt(
                    state,
                    &record,
                    &command.holder,
                    request_receipt,
                )
                .await?;
            }
            _ => {}
        }
        // The holder's producer is verified before planning: its exact key is
        // frozen into every source carrier of this Event, and the accepting
        // transaction rechecks the same guard.
        let producer = crate::state::verify_contact_producer(state, session, &body.signed_event)
            .await
            .map_err(contact_admission_error)?;
        // One linearization instant: the slot CAS observation, every receipt's
        // `accepted_at` and the covering Commit.
        let accepted_at = arkret_canonical::normalize_timestamp_canonical(now());
        let (mut contact_projection, action, local_mirror_target) =
            match plan_contact_commit(state, &command, &body.signed_event, accepted_at).await? {
                ContactCommitPlan::Failed(reason_code, expected) => {
                    if let Err(error) = state
                        .consent_requests()
                        .record_contact_failure(
                            &response_binding,
                            &command.branch.peer().contact_actor_id(),
                            expected,
                            reason_code,
                        )
                        .await
                    {
                        if let Some(outcome) =
                            replay::<R>(state, &response_binding, &body.signed_event).await?
                        {
                            return json_ok(outcome);
                        }
                        return Err(contact_admission_error(error));
                    }
                    return route_result(ContactCommandOutcome::Failed { reason_code });
                }
                ContactCommitPlan::Ready {
                    projection,
                    action,
                    local_mirror_target,
                } => (*projection, *action, local_mirror_target),
            };
        let mut intent = Box::pin(prepare_contact_completion_draft(
            state,
            &command,
            &body.signed_event,
            action,
            response_binding.clone(),
            local_mirror_target,
        ))
        .await?
        .bind_producer(producer.signer)
        .map_err(|error| AppError::internal(error.to_string()))?;
        if intent.plan.local_mirror_target.is_some() {
            let target = contact_projection
                .record
                .target_id
                .as_account_id()
                .ok_or_else(|| {
                    AppError::internal("same-service Contact target is not an Account")
                })?;
            intent.local_request_quota = Some(crate::routing::invites::effective_new_source_quota(
                state, target,
            )?);
        }
        intent
            .freeze_acceptance_time(accepted_at)
            .map_err(|error| AppError::internal(error.to_string()))?;
        contact_projection.completion_intent = Some(intent);
        if let Err(error) = Box::pin(crate::state::commit_contact_event_unit(
            state,
            &arkret_wire::EventAdmissionSubmission::new(body.signed_event.clone()),
            producer.guard,
            contact_projection,
            accepted_at,
        ))
        .await
        {
            if let Some(outcome) = replay::<R>(state, &response_binding, &body.signed_event).await?
            {
                return json_ok(outcome);
            }
            return Err(contact_admission_error(error));
        }
        route_result(Box::pin(completion::resolve_completion(state, &response_binding)).await?)
    })
}

/// Map a refused Contact admission onto its registered wire code. A lost
/// row or slot CAS keeps the Contact code the planner named; producer and
/// authority-cut refusals keep their registered code.
fn contact_admission_error(error: coland_services::ServiceError) -> AppError {
    use coland_services::ServiceError;
    match &error {
        ServiceError::Conflict(detail) => {
            let (code, message) = detail.split_once(": ").unwrap_or((detail.as_str(), ""));
            if let Some(mapped) = coland_http::error::ErrorCode::from_wire(code) {
                return AppError::from_rejection(mapped, message.to_owned());
            }
            if matches!(
                code,
                "contact_lineage_conflict" | "contact_scope_stale" | "revision_unavailable"
            ) {
                return AppError::conflict(message.to_owned()).with_rejection_code(code);
            }
            AppError::capability_denied(detail.clone())
        }
        ServiceError::SchemaViolation(detail) => AppError::schema_violation(detail.clone()),
        ServiceError::NotFound(detail) => AppError::not_found(detail.clone()),
        _ => AppError::internal(error.to_string()),
    }
}

enum ContactCommitPlan {
    Failed(ContactOperationRejectReason, arkret_canonical::Timestamp),
    Ready {
        projection: Box<coland_services::events::CommitContactProjection>,
        action: Box<coland_storage::ContactCompletionAction>,
        local_mirror_target: Option<String>,
    },
}
fn plan_contact_commit<'a>(
    state: &'a AppState,
    command: &'a ContactCommand,
    event: &'a Event,
    accepted_at: arkret_canonical::Timestamp,
) -> impl std::future::Future<Output = Result<ContactCommitPlan, AppError>> + Send + 'a {
    Box::pin(async move {
        use coland_storage::ContactCompletionAction;
        let holder = command.holder.contact_actor_id().clone();
        let peer = command.branch.peer().contact_actor_id().clone();
        let contacts = state.contacts();
        let projection;
        let mut local_mirror_target = None;
        let outcome = match &command.branch {
            ContactAction::Request {
                granted_to_peer_scopes,
                initial_contact_round_digest,
                ..
            } => {
                let same_service_target = if let Some(peer_account_id) = peer.as_account_id() {
                    state
                        .identities()
                        .account(peer_account_id)
                        .await
                        .map_err(|error| {
                            AppError::internal(format!("Contact target account lookup: {error}"))
                        })?
                        .is_some()
                } else {
                    false
                };
                let peer_id = Some(command.branch.peer().delivery_station_id().clone());
                let existing = contacts
                    .contact_any(&holder, &peer)
                    .await
                    .map_err(|error| AppError::internal(error.to_string()))?;
                let (version, predecessor_event_ref) = next_request_slot_coordinates(
                    existing
                        .as_ref()
                        .map(|r| r.request_slot_states.as_slice())
                        .unwrap_or_default(),
                    &holder,
                    &peer,
                )?;
                if existing.as_ref().is_some_and(|r| {
                    r.status == "accepted"
                        || (r.status == "pending"
                            && r.request_receipts
                                .iter()
                                .any(|q| q.core.holder.contact_actor_id() == holder))
                }) {
                    return Err(crate::app_error!(
                        FailedPrecondition,
                        "Contact already has an active round or outgoing request"
                    ));
                }
                let (
                    mut private_state,
                    expected_updated_at,
                    created_at,
                    request_slot_states,
                    prior_receipts,
                    prior_mirrors,
                ) = existing
                    .map(|r| {
                        (
                            r.current_state,
                            Some(r.updated_at),
                            r.created_at,
                            r.request_slot_states,
                            if r.status == "pending" {
                                r.request_receipts
                            } else {
                                Vec::new()
                            },
                            if r.status == "pending" {
                                r.request_mirror_receipts
                            } else {
                                Vec::new()
                            },
                        )
                    })
                    .unwrap_or((
                        ContactPrivateState::default(),
                        None,
                        event.created_at,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ));
                let expected_initial = private_state
                    .initial_identity
                    .as_ref()
                    .map(|i| i.round.contact_round_digest.clone());
                if initial_contact_round_digest != &expected_initial {
                    return Err(lineage_conflict(
                        "Contact request changes fixed first identity",
                    ));
                }
                private_state.round_basis = None;
                private_state.round_events.clear();
                for direction in &mut private_state.directions {
                    direction.scope_instances.clear();
                    direction.scope_grants.clear();
                    direction.current_proof = None;
                }
                // The accepting transaction charges the target's source ledger
                // and sets both the admitted bit and final mirror destination.
                let pending_incoming_admitted = false;
                // Same-service delivery is a fact about the target account's
                // current host, not about the requester_id's introduction-evidence
                // trust tier. A DID without URL components legitimately uses `explicit_address`,
                // but its local recipient still needs the exact privately
                // resolvable request Event required to author a response.
                local_mirror_target = same_service_target
                    .then(|| contact_mirror_target_holder_key(&peer))
                    .flatten();
                projection = Some(coland_services::events::CommitContactProjection {
                    completion_intent: None,
                    record: Box::new(ContactRecord {
                        requester_id: holder.clone(),
                        target_id: peer.clone(),
                        contact_round_digest: None,
                        granted_to_target_scopes: contact_scope_strings(granted_to_peer_scopes),
                        granted_to_requester_scopes: Vec::new(),
                        status: "pending".to_owned(),
                        pending_incoming_admitted,
                        request_event_ref: Some(event.event_id.clone()),
                        request_slot_states,
                        request_receipts: prior_receipts,
                        request_mirror_receipts: prior_mirrors,
                        contact_round_evidence: None,
                        current_state: private_state,

                        response_event_ref: None,
                        tombstone_event_ref: None,
                        message: event
                            .payload
                            .get("message")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        peer_host_id: peer_id,
                        peer_service_resolution: contact_service_resolution(state, &command.branch)
                            .await?,
                        created_at,
                        updated_at: expected_updated_at
                            .map(|expected| contact_revision_after(expected, event.created_at))
                            .unwrap_or(event.created_at),
                    }),
                    expected_updated_at,
                    conflict_code: "contact_lineage_conflict".to_owned(),
                    verified_mirror: None,
                    invite_policy: None,
                });
                ContactCompletionAction::Request {
                    version,
                    predecessor_event_ref,
                }
            }
            ContactAction::Response {
                request_receipt,
                contact_round_digest,
                granted_to_peer_scopes,
                ..
            } => {
                let Some(mut record) = contacts
                    .contact_any(&peer, &holder)
                    .await
                    .map_err(|error| AppError::internal(error.to_string()))?
                else {
                    return Err(missing_target());
                };
                validate_request_acceptance_receipt(
                    state,
                    &record,
                    &command.holder,
                    request_receipt,
                )
                .await?;
                validate_normal_response_slot(&record, &command.holder, request_receipt)?;
                let (_, expected_contact_round_digest) = normal_basis(request_receipt)?;
                if &expected_contact_round_digest != contact_round_digest {
                    return Ok(ContactCommitPlan::Failed(
                        ContactOperationRejectReason::ContactRoundConflict,
                        record.updated_at,
                    ));
                }
                let expected_updated_at = record.updated_at;
                require_request_current(state, &record, &command.holder, request_receipt).await?;
                record.status = "accepted".to_owned();
                record.request_receipts.clear();
                record.request_mirror_receipts.clear();
                record.contact_round_digest = Some(contact_round_digest.clone());
                record.granted_to_requester_scopes = contact_scope_strings(granted_to_peer_scopes);
                record.response_event_ref = Some(event.event_id.clone());
                record.contact_round_evidence = None;
                record.updated_at = contact_revision_after(expected_updated_at, event.created_at);
                projection = Some(coland_services::events::CommitContactProjection {
                    completion_intent: None,
                    record: Box::new(record),
                    expected_updated_at: Some(expected_updated_at),
                    conflict_code: "contact_lineage_conflict".to_owned(),
                    verified_mirror: None,
                    invite_policy: None,
                });
                ContactCompletionAction::Response {
                    request_receipt: Box::new(request_receipt.clone()),
                }
            }
            ContactAction::Reject {
                request_receipt, ..
            } => {
                let Some(mut record) = contacts
                    .contact_any(&peer, &holder)
                    .await
                    .map_err(|error| AppError::internal(error.to_string()))?
                else {
                    return Err(missing_target());
                };
                validate_request_acceptance_receipt(
                    state,
                    &record,
                    &command.holder,
                    request_receipt,
                )
                .await?;
                if record.status != "pending" {
                    return Err(lineage_conflict("Contact request slot is already consumed"));
                }
                let expected_updated_at = record.updated_at;
                record.status = "rejected".to_owned();
                record.request_receipts.clear();
                record.request_mirror_receipts.clear();
                record.response_event_ref = Some(event.event_id.clone());
                record.updated_at = contact_revision_after(expected_updated_at, event.created_at);
                projection = Some(coland_services::events::CommitContactProjection {
                    completion_intent: None,
                    record: Box::new(record),
                    expected_updated_at: Some(expected_updated_at),
                    conflict_code: "contact_lineage_conflict".to_owned(),
                    verified_mirror: None,
                    invite_policy: None,
                });
                ContactCompletionAction::Reject {
                    request_receipt: Box::new(request_receipt.clone()),
                }
            }
            ContactAction::ScopeUpdate {
                contact_round_digest,
                version,
                predecessor_event_ref,
                granted_to_peer_scopes,
                ..
            } => {
                let Some(mut record) = contact_record_for_lineage(state, &holder, &peer).await?
                else {
                    return Err(missing_target());
                };
                if let Some(reason) = validate_lineage_head(
                    state,
                    &record,
                    &holder,
                    contact_round_digest,
                    *version,
                    predecessor_event_ref,
                    Some(granted_to_peer_scopes),
                )
                .await?
                {
                    return Ok(ContactCommitPlan::Failed(reason, record.updated_at));
                }
                require_widening_current(state, &record, &command.holder, granted_to_peer_scopes)
                    .await?;
                let expected_updated_at = record.updated_at;
                set_holder_scopes(
                    &mut record,
                    &holder,
                    contact_scope_strings(granted_to_peer_scopes),
                );
                record.updated_at = contact_revision_after(expected_updated_at, event.created_at);
                // The accepted contact_round remains accepted even when its directional
                // intersection is empty. Authorization reads the exact full-set
                // heads, so an empty intersection grants nothing.
                record.status = "accepted".to_owned();
                set_holder_head(&mut record, &holder, event.event_id.clone());
                projection = Some(coland_services::events::CommitContactProjection {
                    completion_intent: None,
                    record: Box::new(record),
                    expected_updated_at: Some(expected_updated_at),
                    conflict_code: "contact_lineage_conflict".to_owned(),
                    verified_mirror: None,
                    invite_policy: None,
                });
                ContactCompletionAction::ScopeUpdate
            }
            ContactAction::Tombstone {
                contact_round_digest,
                version,
                predecessor_event_ref,
                ..
            } => {
                let Some(mut record) = contact_record_for_lineage(state, &holder, &peer).await?
                else {
                    return Err(missing_target());
                };
                if let Some(reason) = validate_lineage_head(
                    state,
                    &record,
                    &holder,
                    contact_round_digest,
                    *version,
                    predecessor_event_ref,
                    None,
                )
                .await?
                {
                    return Ok(ContactCommitPlan::Failed(reason, record.updated_at));
                }
                let expected_updated_at = record.updated_at;
                record.status = "tombstoned".to_owned();
                record.request_receipts.clear();
                record.request_mirror_receipts.clear();
                record.tombstone_event_ref = Some(event.event_id.clone());
                set_holder_head(&mut record, &holder, event.event_id.clone());
                record.updated_at = contact_revision_after(expected_updated_at, event.created_at);
                let invite_policy = None;
                projection = Some(coland_services::events::CommitContactProjection {
                    completion_intent: None,
                    record: Box::new(record),
                    expected_updated_at: Some(expected_updated_at),
                    conflict_code: "contact_lineage_conflict".to_owned(),
                    verified_mirror: None,
                    invite_policy,
                });
                ContactCompletionAction::Tombstone
            }
        };
        let mut projection =
            projection.ok_or_else(|| AppError::internal("Contact plan omits projection"))?;
        advance_contact_operation_cursor(&mut projection.record, event)?;
        Ok(ContactCommitPlan::Ready {
            projection: Box::new(projection),
            action: Box::new(outcome),
            local_mirror_target,
        })
    })
}

async fn prepare_contact_completion_draft(
    state: &AppState,
    command: &ContactCommand,
    event: &Event,
    action: coland_storage::ContactCompletionAction,
    response_binding: coland_storage::ContactCompletionBinding,
    local_mirror_target: Option<String>,
) -> Result<coland_storage::ContactCompletionDraft, AppError> {
    let introduction_evidence = match &command.branch {
        ContactAction::Request {
            introduction_evidence,
            ..
        } => Some((**introduction_evidence).clone()),
        _ => None,
    };
    let contact_address =
        contact_delivery_address(state, command.branch.peer(), introduction_evidence.as_ref())
            .await?
            .unwrap_or_else(|| PeerContactAddress {
                recipient: command.branch.peer().clone(),
                service_resolution: ServiceResolutionCarrier::ResolutionUrl {
                    resolution_url: format!(
                        "{}{}",
                        state.config().public_base_url.trim_end_matches('/'),
                        arkret_models_identity::canonical_service_resolution_path(
                            &state.service_core_id()
                        )
                    ),
                },
                route_assistance: None,
            });
    Ok(coland_storage::ContactCompletionDraft {
        event: event.clone(),
        operation: command.operation.clone(),
        holder: command.holder.clone(),
        action,
        response_binding,
        target: coland_storage::ContactDeliveryTarget {
            contact_address,
            introduction_evidence,
            idempotency_key: IdempotencyKey::new(format!("peer-contact:{}", event.event_id))
                .map_err(|error| AppError::internal(error.to_string()))?,
        },
        local_mirror_target,
    })
}

pub(crate) async fn contact_delivery_address(
    state: &AppState,
    peer: &ContactPeer,
    introduction: Option<&ContactIntroductionEvidence>,
) -> Result<Option<PeerContactAddress>, AppError> {
    let station_id = peer.delivery_station_id();
    if station_id.as_str() == state.service_id() {
        return Ok(None);
    }
    // The signed participant fixes the destination. Locator and discovery
    // records supply transport coordinates only; the shared resolver verifies
    // their service identity, method history, freshness and Describe binding.
    let address = if let Some(ContactIntroductionEvidence::LocatorRef { principal_locator }) =
        introduction
    {
        if !matches!(peer, ContactPeer::Human { account_id } if account_id == &principal_locator.account_id)
        {
            return Err(AppError::param_invalid(
                "Contact locator does not address the exact recipient AccountId",
            ));
        }
        PeerContactAddress {
            recipient: peer.clone(),
            service_resolution: principal_locator.service_resolution.clone(),
            route_assistance: principal_locator.route_assistance.clone(),
        }
    } else {
        let route = crate::routing::federation::resolved_peer_route(
            state,
            station_id.as_str(),
            PeerContactAddress::RECIPIENT_SERVICE_KIND,
            false,
        )
        .await
        .map_err(|error| {
            crate::app_error!(
                FailedPrecondition,
                format!("Contact recipient route: {error}")
            )
        })?;
        PeerContactAddress::for_recipient(
            peer.clone(),
            ServiceResolutionCarrier::ResolutionUrl {
                resolution_url: format!(
                    "{}{}",
                    route.base_url(),
                    arkret_models_identity::canonical_service_resolution_path(route.service_id())
                        .trim_start_matches('/')
                ),
            },
        )
    };
    address.validate_shape().map_err(|error| {
        AppError::param_invalid(format!("invalid Contact recipient route: {error}"))
    })?;
    Ok(Some(address))
}

async fn contact_introduction_service_resolution(
    state: &AppState,
    introduction_evidence: &ContactIntroductionEvidence,
) -> Result<Option<ServiceResolutionCarrier>, AppError> {
    let carrier = match introduction_evidence {
        ContactIntroductionEvidence::LocatorRef { principal_locator } => {
            Some(principal_locator.service_resolution.clone())
        }
        // Realm membership proves social context, not transport routing. The
        // removed membership delivery binding must not be resurrected here.
        ContactIntroductionEvidence::SharedRealm { .. } => None,
        ContactIntroductionEvidence::SameStation => Some(ServiceResolutionCarrier::Inline{inline:crate::routing::system::service_resolution::current_authenticated_service_resolution(state).await?}),
        ContactIntroductionEvidence::HandleClaim { .. }
        | ContactIntroductionEvidence::ExplicitAddress => None,
    };
    Ok(carrier)
}

async fn contact_service_resolution(
    state: &AppState,
    branch: &ContactAction,
) -> Result<Option<Value>, AppError> {
    let ContactAction::Request {
        introduction_evidence,
        ..
    } = branch
    else {
        return Ok(None);
    };
    contact_introduction_service_resolution(state, introduction_evidence)
        .await?
        .map(|carrier| {
            serde_json::to_value(carrier).map_err(|error| {
                AppError::internal(format!("Contact service resolution encode failed: {error}"))
            })
        })
        .transpose()
}

async fn contact_record_for_lineage(
    state: &AppState,
    holder: &arkret_wire::ActorId,
    peer: &arkret_wire::ActorId,
) -> Result<Option<ContactRecord>, AppError> {
    let forward = state
        .contacts()
        .contact_any(holder, peer)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    if forward.is_some() {
        return Ok(forward);
    }
    // A Contact round has one durable row, oriented by the original
    // requester. Scope/tombstone lineage commands are holder-symmetric, so a
    // holder who was the original target must resolve the reverse key before
    // validating its local lineage head.
    state
        .contacts()
        .contact_any(peer, holder)
        .await
        .map_err(|error| AppError::internal(error.to_string()))
}

fn holder_head<'a>(
    record: &'a ContactRecord,
    holder: &arkret_wire::ActorId,
) -> Option<&'a EventId> {
    record
        .current_state
        .directions
        .iter()
        .find(|direction| direction.head_operation.holder().contact_actor_id() == *holder)
        .map(|direction| &direction.head_operation.event().event_id)
}

fn set_holder_head(record: &mut ContactRecord, holder: &arkret_wire::ActorId, event_ref: EventId) {
    if &record.requester_id == holder {
        record.request_event_ref = Some(event_ref);
    } else {
        record.response_event_ref = Some(event_ref);
    }
}

fn set_holder_scopes(
    record: &mut ContactRecord,
    holder: &arkret_wire::ActorId,
    scopes: Vec<String>,
) {
    if &record.requester_id == holder {
        record.granted_to_target_scopes = scopes;
    } else {
        record.granted_to_requester_scopes = scopes;
    }
}

async fn validate_lineage_head(
    state: &AppState,
    record: &ContactRecord,
    holder: &arkret_wire::ActorId,
    contact_round_digest: &Hash,
    version: u64,
    predecessor: &EventId,
    requested_scopes: Option<&[ContactScope]>,
) -> Result<Option<ContactOperationRejectReason>, AppError> {
    let (head, current) = local_direction_current(state, record, holder)
        .await?
        .ok_or_else(|| revision_unavailable("Contact accepted direction is unavailable"))?;
    if current.checked_add(1) != Some(version)
        || &head != predecessor
        || holder_head(record, holder) != Some(predecessor)
    {
        return Err(lineage_conflict("Contact lineage CAS mismatch"));
    }
    classify_round(record, holder, contact_round_digest, requested_scopes)
}

fn classify_round(
    record: &ContactRecord,
    holder: &arkret_wire::ActorId,
    contact_round_digest: &Hash,
    requested_scopes: Option<&[ContactScope]>,
) -> Result<Option<ContactOperationRejectReason>, AppError> {
    // A peer closing the round is distinct from this holder reusing its
    // own tombstone or attempting to widen an already closed grant.
    if record.status == "tombstoned" || record.status == "rejected" {
        let close = if record.status == "tombstoned" {
            record.tombstone_event_ref.as_ref()
        } else {
            record.response_event_ref.as_ref()
        };
        let closed_by = record
            .request_slot_states
            .iter()
            .find(|slot| Some(&slot.head_event_ref) == close)
            .ok_or_else(|| revision_unavailable("Contact closure is unconfirmed"))?;
        let own_scopes = if holder == &record.requester_id {
            &record.granted_to_target_scopes
        } else {
            &record.granted_to_requester_scopes
        };
        let widening = requested_scopes.is_some_and(|scopes| {
            contact_scope_strings(scopes)
                .iter()
                .any(|scope| !own_scopes.contains(scope))
        });
        if &closed_by.owner_id == holder || (record.status == "tombstoned" && widening) {
            return Err(lineage_conflict(
                "Contact operation revives a closed direction",
            ));
        }
        return Ok(Some(ContactOperationRejectReason::ContactTerminal));
    }
    if record.status != "accepted" {
        return Err(missing_target());
    }
    let active = record
        .contact_round_digest
        .as_ref()
        .ok_or_else(|| revision_unavailable("Contact active round is unavailable"))?;
    if record.current_state.initial_identity.is_none()
        || record
            .current_state
            .round_basis
            .as_ref()
            .map(|r| &r.contact_round_digest)
            != Some(active)
    {
        return Err(revision_unavailable("Contact round is unconfirmed"));
    }
    Ok((active != contact_round_digest)
        .then_some(ContactOperationRejectReason::ContactRoundConflict))
}

async fn require_widening_current(
    state: &AppState,
    record: &ContactRecord,
    holder: &ContactPeer,
    scopes: &[ContactScope],
) -> Result<(), AppError> {
    let own = record
        .current_state
        .direction(holder)
        .ok_or_else(|| revision_unavailable("Contact original direction missing"))?;
    if scopes.iter().all(|scope| {
        own.scope_instances
            .iter()
            .any(|i| i.contact_scope == *scope)
    }) {
        return Ok(());
    }
    for direction in &record.current_state.directions {
        if direction
            .head_operation
            .holder()
            .delivery_station_id()
            .as_str()
            != state.service_id()
            && direction.current_proof.as_ref().is_none_or(|proof| {
                proof.cache_expires_at <= now()
                    || proof.contact_round_digest.as_ref() != record.contact_round_digest.as_ref()
            })
        {
            crate::routing::identity::contact_federation::request_remote_contact_current(
                state,
                holder,
                direction.head_operation.holder(),
                &record.current_state,
            )
            .await?;
            return Err(
                AppError::conflict("Contact widening requires current remote evidence")
                    .with_rejection_code("contact_scope_stale"),
            );
        }
    }
    Ok(())
}
async fn require_request_current(
    state: &AppState,
    record: &ContactRecord,
    holder: &ContactPeer,
    receipt: &RequestAcceptanceReceipt,
) -> Result<(), AppError> {
    if receipt.core.holder.delivery_station_id().as_str() == state.service_id() {
        return Ok(());
    }
    let current = record.current_state.direction(&receipt.core.holder);
    if current
        .and_then(|d| d.current_proof.as_ref())
        .is_some_and(|proof| {
            proof.head_event_ref == receipt.core.request_event_ref
                && proof.cache_expires_at > now()
                && proof.scope_instances.is_empty()
        })
    {
        return Ok(());
    }
    crate::routing::identity::contact_federation::request_remote_contact_current(
        state,
        holder,
        &receipt.core.holder,
        &record.current_state,
    )
    .await?;
    Err(revision_unavailable(
        "Contact acceptance requires current exact request",
    ))
}

fn contact_revision_after(
    expected_updated_at: arkret_canonical::Timestamp,
    preferred: arkret_canonical::Timestamp,
) -> arkret_canonical::Timestamp {
    preferred.max(expected_updated_at + jiff::SignedDuration::from_micros(1))
}

fn fixed_initial(record: &ContactRecord) -> Result<Hash, AppError> {
    record
        .current_state
        .initial_identity
        .as_ref()
        .map(|i| i.round.contact_round_digest.clone())
        .ok_or_else(|| revision_unavailable("Contact fixed first identity is unavailable"))
}
fn validate_normal_response_slot(
    record: &coland_services::identity::ContactRecord,
    responder: &ContactPeer,
    request_receipt: &RequestAcceptanceReceipt,
) -> Result<(), AppError> {
    if record.status != "pending"
        || record.request_event_ref.as_ref() != Some(&request_receipt.core.request_event_ref)
    {
        return Err(lineage_conflict("Contact request slot is already consumed"));
    }
    if record.requester_id != request_receipt.core.holder.contact_actor_id()
        || record.target_id != responder.contact_actor_id()
        || request_receipt.core.peer != *responder
        || record.request_receipts.len() != 1
    {
        return Err(lineage_conflict(
            "Contact response requires one verified incoming candidate",
        ));
    }
    if canonical_contact_digest(&record.request_receipts[0])?
        != canonical_contact_digest(request_receipt)?
    {
        return Err(lineage_conflict(
            "Contact response does not match the retained request receipt",
        ));
    }
    Ok(())
}

fn retained_incoming_receipt(
    record: &ContactRecord,
    holder: &ContactPeer,
    peer: &ContactPeer,
    request_event_ref: &EventId,
) -> Result<RequestAcceptanceReceipt, AppError> {
    if !record.pending_incoming_admitted
        || record.status != "pending"
        || record.target_id != holder.contact_actor_id()
        || record.requester_id != peer.contact_actor_id()
        || record.request_event_ref.as_ref() != Some(request_event_ref)
        || record.request_receipts.len() != 1
    {
        return Err(lineage_conflict(
            "Contact proposal is not currently respondable",
        ));
    }
    let receipt = &record.request_receipts[0];
    if receipt.core.request_event_ref != *request_event_ref
        || receipt.core.holder != *peer
        || receipt.core.peer != *holder
    {
        return Err(lineage_conflict(
            "Contact proposal does not match retained evidence",
        ));
    }
    Ok(receipt.clone())
}

fn contact_mirror_target_holder_key(holder: &arkret_wire::ActorId) -> Option<String> {
    holder.signing_principal_id().map(ToString::to_string)
}

#[cfg(test)]
mod device_authorization_account_tests {
    use arkret_models_collaboration::contact_operations::{ContactLineage, ContactScope};
    use arkret_wire::{AccountId, ActorId, DidCoreId, EventId, Hash};

    use super::{
        ContactPeer, contact_delivery_address, contact_mirror_target_holder_key,
        device_authorization_matches_contact_account, next_request_slot_coordinates,
    };

    fn account(principal: &str, station: &str) -> ActorId {
        ActorId::account(AccountId::new(
            DidCoreId::new(principal).unwrap(),
            DidCoreId::new(station).unwrap(),
        ))
    }

    fn hash(marker: char) -> Hash {
        Hash::new(format!("sha256:{}", marker.to_string().repeat(64))).unwrap()
    }

    #[test]
    fn historical_contact_assertions_keep_two_keys_for_one_rotated_method() {
        use arkret_wire::{DetachedObjectSignature, DidUrl};

        let state = crate::state::AppState::new(crate::config::AppConfig::test_default(), None);
        let source = "ak:did_core:web:contact-peer.example";
        let method =
            DidUrl::new("did:web:contact-peer.example#station-signing".to_owned()).unwrap();
        let old_at = arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 10, 0, 0, 0).unwrap();
        let new_at = arkret_canonical::Timestamp::from_utc_calendar(2026, 9, 11, 0, 0, 0).unwrap();
        let old_key = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
        let new_key = ed25519_dalek::SigningKey::from_bytes(&[24; 32]);
        let transcript = b"exact Contact assertion transcript";
        let signed = |key: &ed25519_dalek::SigningKey, created_at| DetachedObjectSignature {
            verification_method: method.clone(),
            created_at,
            signature: super::contact_transcript_signature(key, transcript).unwrap(),
        };
        let old_signature = signed(&old_key, old_at);
        let new_signature = signed(&new_key, new_at);
        assert!(state.install_historical_contact_assertion_key(
            method.as_str(),
            old_at,
            old_key.verifying_key(),
        ));
        assert!(state.install_historical_contact_assertion_key(
            method.as_str(),
            new_at,
            new_key.verifying_key(),
        ));
        state.install_federation_peer_verification_method_key(
            None,
            method.as_str(),
            new_key.verifying_key(),
        );
        for signature in [&old_signature, &new_signature] {
            super::verify_contact_service_signature_bytes(
                &state,
                source,
                signature,
                transcript,
                "test.rotated_contact",
            )
            .unwrap();
        }
        let mut wrong_time = old_signature.clone();
        wrong_time.created_at = new_at;
        assert!(
            super::verify_contact_service_signature_bytes(
                &state,
                source,
                &wrong_time,
                transcript,
                "test.rotated_contact",
            )
            .is_err()
        );
        let mut missing_history = old_signature.clone();
        missing_history.created_at += jiff::SignedDuration::from_secs(1);
        assert!(
            super::verify_contact_service_signature_bytes(
                &state,
                source,
                &missing_history,
                transcript,
                "test.rotated_contact",
            )
            .is_err()
        );
        assert!(!state.install_historical_contact_assertion_key(
            method.as_str(),
            old_at,
            new_key.verifying_key(),
        ));
        assert!(
            super::verify_contact_service_signature_bytes(
                &state,
                source,
                &old_signature,
                b"altered transcript",
                "test.rotated_contact",
            )
            .is_err()
        );
    }

    #[test]
    fn normal_response_requires_the_exact_unconsumed_incoming_receipt() {
        use arkret_wire::{DetachedObjectSignature, DidUrl};
        use coland_services::identity::ContactRecord;

        use super::{
            RequestAcceptanceReceipt, retained_incoming_receipt, validate_normal_response_slot,
        };

        for peer_station in [
            "ak:did_core:web:station.example",
            "ak:did_core:web:remote.example",
        ] {
            use arkret_models_collaboration::contact_operations::{
                ContactProducerSigner, RequestAcceptanceReceiptCore,
            };

            let source_key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
            let holder_key = ed25519_dalek::SigningKey::from_bytes(&[29; 32]);
            let accepted_at = "2026-09-09T00:00:00.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap();
            let core = RequestAcceptanceReceiptCore {
                trust_domain_id: arkret_wire::TrustDomainId::new("ak:trust_domain:contact.test")
                    .unwrap(),
                holder: ContactPeer::Human {
                    account_id: AccountId::new(
                        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                        DidCoreId::new(peer_station).unwrap(),
                    ),
                },
                peer: ContactPeer::Human {
                    account_id: AccountId::new(
                        DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
                        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
                    ),
                },
                revision: 1,
                predecessor_event_ref: None,
                initial_contact_round_digest: None,
                request_event_ref: EventId::new(
                    "ak:event:AQ0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )
                .unwrap(),
                producer_signer: ContactProducerSigner::direct(
                    DidUrl::new("did:web:alice.example#device").unwrap(),
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        holder_key.verifying_key().to_bytes(),
                    ))
                    .unwrap(),
                )
                .unwrap(),
                accepted_at,
                issuer_id: DidCoreId::new(peer_station).unwrap(),
            };
            let receipt = RequestAcceptanceReceipt::sign_with(core, |bytes| {
                Ok(DetachedObjectSignature {
                    verification_method: DidUrl::new(format!(
                        "did:web:{}#signing",
                        peer_station.strip_prefix("ak:did_core:web:").unwrap()
                    ))
                    .unwrap(),
                    created_at: accepted_at,
                    signature: super::contact_transcript_signature(&source_key, bytes).unwrap(),
                })
            })
            .unwrap();
            arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
                &receipt,
                &receipt.core.request_event_ref,
                &source_key.verifying_key(),
            )
            .unwrap();
            let record = ContactRecord {
                requester_id: receipt.core.holder.contact_actor_id(),
                target_id: receipt.core.peer.contact_actor_id(),
                contact_round_digest: None,
                granted_to_target_scopes: Vec::new(),
                granted_to_requester_scopes: Vec::new(),
                status: "pending".to_owned(),
                pending_incoming_admitted: true,
                request_event_ref: Some(receipt.core.request_event_ref.clone()),
                request_slot_states: Vec::new(),
                request_receipts: vec![receipt.clone()],
                request_mirror_receipts: Vec::new(),
                contact_round_evidence: None,
                current_state: Default::default(),

                response_event_ref: None,
                tombstone_event_ref: None,
                message: None,
                peer_host_id: Some(receipt.core.issuer_id.clone()),
                peer_service_resolution: None,
                created_at: receipt.core.accepted_at,
                updated_at: receipt.core.accepted_at,
            };
            let responder = &receipt.core.peer;
            assert_eq!(
                retained_incoming_receipt(
                    &record,
                    responder,
                    &receipt.core.holder,
                    &receipt.core.request_event_ref
                )
                .unwrap(),
                receipt
            );
            assert!(
                retained_incoming_receipt(
                    &record,
                    &receipt.core.holder,
                    responder,
                    &receipt.core.request_event_ref
                )
                .is_err()
            );
            let mut unadmitted = record.clone();
            unadmitted.pending_incoming_admitted = false;
            assert!(
                retained_incoming_receipt(
                    &unadmitted,
                    responder,
                    &receipt.core.holder,
                    &receipt.core.request_event_ref
                )
                .is_err()
            );
            validate_normal_response_slot(&record, responder, &receipt).unwrap();
            assert!(
                validate_normal_response_slot(&record, &receipt.core.holder, &receipt).is_err()
            );

            let mut reverse = receipt.clone();
            std::mem::swap(&mut reverse.core.holder, &mut reverse.core.peer);
            reverse.core.request_event_ref = arkret_wire::EventId::new(
                "ak:event:AQYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            )
            .unwrap();
            let mut ambiguous = record.clone();
            assert!(
                retained_incoming_receipt(
                    &record,
                    responder,
                    &receipt.core.holder,
                    &reverse.core.request_event_ref
                )
                .is_err()
            );
            ambiguous.request_receipts.push(reverse);
            assert!(
                retained_incoming_receipt(
                    &ambiguous,
                    responder,
                    &receipt.core.holder,
                    &receipt.core.request_event_ref
                )
                .is_err()
            );
            assert!(validate_normal_response_slot(&ambiguous, responder, &receipt).is_err());

            let mut changed = record.clone();
            changed.request_receipts[0].signature.signature =
                arkret_wire::Base64UrlString::new("ZGVm").unwrap();
            assert!(validate_normal_response_slot(&changed, responder, &receipt).is_err());
            changed.request_receipts.clear();
            assert!(validate_normal_response_slot(&changed, responder, &receipt).is_err());

            for status in ["accepted", "rejected", "tombstoned"] {
                let mut consumed = record.clone();
                consumed.status = status.to_owned();
                assert!(
                    retained_incoming_receipt(
                        &consumed,
                        responder,
                        &receipt.core.holder,
                        &receipt.core.request_event_ref
                    )
                    .is_err()
                );
                assert!(validate_normal_response_slot(&consumed, responder, &receipt).is_err());
            }
        }
    }

    #[tokio::test]
    async fn contact_locator_route_requires_the_exact_recipient_account() {
        use arkret_models_collaboration::contact_operations::ContactPeer;
        use arkret_models_collaboration::governance::peer_contact::ContactIntroductionEvidence;

        let state = crate::state::AppState::new(crate::config::AppConfig::test_default(), None);
        let account_id = AccountId::new(
            DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
            DidCoreId::new("ak:did_core:web:remote.example").unwrap(),
        );
        let evidence: ContactIntroductionEvidence = serde_json::from_value(serde_json::json!({
            "kind": "locator_ref",
            "principal_locator": {
                "schema": "ak.schema.principal_locator.v1",
                "account_id": account_id,
                "service_resolution": {
                    "resolution_url": "https://remote.example/_arkret/open/services/ak%3Adid_core%3Aweb%3Aremote.example/resolution"
                },
                "issued_at": "2026-09-08T00:00:00.000Z",
                "expires_at": "2026-09-08T00:15:00.000Z",
                "locator_ref_digest": hash('a'),
                "proofs": []
            }
        })).unwrap();
        let peer = ContactPeer::Human {
            account_id: account_id.clone(),
        };
        let address = contact_delivery_address(&state, &peer, Some(&evidence))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(address.recipient, peer);
        assert_eq!(address.delivery_station_id(), &account_id.station_id);

        for wrong_account in [
            AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                account_id.station_id.clone(),
            ),
            AccountId::new(
                account_id.principal_id.clone(),
                DidCoreId::new("ak:did_core:web:other.example").unwrap(),
            ),
        ] {
            assert!(
                contact_delivery_address(
                    &state,
                    &ContactPeer::Human {
                        account_id: wrong_account
                    },
                    Some(&evidence),
                )
                .await
                .is_err()
            );
        }
    }

    #[test]
    fn same_service_contact_mirror_uses_the_session_principal_lookup_key() {
        let holder = account(
            "ak:did_core:web:bob.example",
            "ak:did_core:web:station.example",
        );
        assert_eq!(
            contact_mirror_target_holder_key(&holder).as_deref(),
            Some("ak:did_core:web:bob.example")
        );
        assert_ne!(
            contact_mirror_target_holder_key(&holder),
            Some(holder.to_string())
        );
    }

    #[test]
    fn contact_device_authorization_preserves_the_exact_account_and_actor_branch() {
        let principal = DidCoreId::new("ak:did_core:web:alice.example").unwrap();
        let station = DidCoreId::new("ak:did_core:web:station-a.example").unwrap();
        let account = AccountId::new(principal.clone(), station.clone());
        assert!(device_authorization_matches_contact_account(
            &ActorId::account(account.clone()).canonical_key().unwrap(),
            &account,
        ));
        let foreign = AccountId::new(
            principal.clone(),
            DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
        );
        for actor in [
            ActorId::account(foreign),
            ActorId::service(principal.clone()),
        ] {
            assert!(!device_authorization_matches_contact_account(
                &actor.canonical_key().unwrap(),
                &account,
            ));
        }
        assert!(!device_authorization_matches_contact_account(
            principal.as_str(),
            &account,
        ));
    }

    fn cursor_event(
        version: u64,
        predecessor: Option<EventId>,
        peer: &ActorId,
    ) -> arkret_wire::Event {
        let holder = account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:station.example",
        );
        let mut payload = serde_json::json!({"peer":ContactPeer::Human{account_id:peer.as_account_id().unwrap().clone()},"revision":version});
        if let Some(pred) = predecessor {
            payload["predecessor_event_id"] = serde_json::json!(pred);
        }
        serde_json::from_value(serde_json::json!({"event_id":EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[version as u8;32]),"kind":"ak.contact.requested","actor_id":holder,"created_at":"2026-10-21T00:00:00.000Z","scope_ref":{"kind":"realm","realm_id":"ak:realm:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"},"payload":payload})).unwrap()
    }
    #[test]
    fn request_slot_coordinates_preserve_each_full_direction_and_lifetime_version() {
        let alice = account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:station.example",
        );
        let bob = account(
            "ak:did_core:web:bob.example",
            "ak:did_core:web:station.example",
        );
        let head = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]);
        let slots = vec![coland_services::identity::ContactRequestSlotState {
            owner_id: alice.clone(),
            peer_id: bob.clone(),
            version: 73,
            head_event_ref: head.clone(),
            operation_digest: None,
            request_choice: None,
        }];
        assert_eq!(
            next_request_slot_coordinates(&slots, &alice, &bob).unwrap(),
            (74, Some(head))
        );
        assert_eq!(
            next_request_slot_coordinates(&slots, &bob, &alice).unwrap(),
            (1, None)
        );
        let another = account(
            "ak:did_core:web:bob.example",
            "ak:did_core:web:elsewhere.example",
        );
        assert_eq!(
            next_request_slot_coordinates(&slots, &alice, &another).unwrap(),
            (1, None)
        );
    }
    #[test]
    fn operation_cursor_rejects_stale_or_wrong_predecessor_before_mutation() {
        use coland_services::identity::ContactRecord;
        let alice = account(
            "ak:did_core:web:alice.example",
            "ak:did_core:web:station.example",
        );
        let bob = account(
            "ak:did_core:web:bob.example",
            "ak:did_core:web:station.example",
        );
        let at = arkret_canonical::Timestamp::now();
        let mut record = ContactRecord {
            requester_id: alice.clone(),
            target_id: bob.clone(),
            contact_round_digest: None,
            granted_to_target_scopes: vec![],
            granted_to_requester_scopes: vec![],
            status: "tombstoned".into(),
            pending_incoming_admitted: false,
            request_event_ref: None,
            request_slot_states: vec![coland_services::identity::ContactRequestSlotState {
                owner_id: alice,
                peer_id: bob.clone(),
                version: 7,
                head_event_ref: EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [7; 32],
                ),
                operation_digest: None,
                request_choice: None,
            }],
            request_receipts: vec![],
            request_mirror_receipts: vec![],
            contact_round_evidence: None,
            current_state: Default::default(),

            response_event_ref: None,
            tombstone_event_ref: None,
            message: None,
            peer_host_id: None,
            peer_service_resolution: None,
            created_at: at,
            updated_at: at,
        };
        let original = record.request_slot_states.clone();
        let holder = &original[0].owner_id;
        let round = hash('a');
        assert_eq!(
            super::classify_round(&record, holder, &round, None)
                .unwrap_err()
                .reason_code
                .as_deref(),
            Some("revision_unavailable")
        );
        record.tombstone_event_ref = Some(original[0].head_event_ref.clone());
        assert_eq!(
            super::classify_round(&record, holder, &round, None)
                .unwrap_err()
                .reason_code
                .as_deref(),
            Some("contact_lineage_conflict")
        );
        assert_eq!(
            super::classify_round(&record, &bob, &round, None).unwrap(),
            Some(super::ContactOperationRejectReason::ContactTerminal)
        );
        assert_eq!(
            super::classify_round(&record, &bob, &round, Some(&[ContactScope::Presence]))
                .unwrap_err()
                .reason_code
                .as_deref(),
            Some("contact_lineage_conflict")
        );
        for event in [
            cursor_event(7, Some(original[0].head_event_ref.clone()), &bob),
            cursor_event(
                8,
                Some(EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [4; 32],
                )),
                &bob,
            ),
        ] {
            let error = super::advance_contact_operation_cursor(&mut record, &event).unwrap_err();
            assert_eq!(error.wire_code(), "failed_precondition");
            assert_eq!(
                error.reason_code.as_deref(),
                Some("contact_lineage_conflict")
            );
            assert_eq!(record.request_slot_states, original);
        }
        super::advance_contact_operation_cursor(
            &mut record,
            &cursor_event(8, Some(original[0].head_event_ref.clone()), &bob),
        )
        .unwrap();
        assert_eq!(record.request_slot_states[0].version, 8);
    }
    #[test]
    fn lineage_signatures_cover_exact_wire_presence_for_initial_successor_and_terminal() {
        let state = crate::state::AppState::new(crate::config::AppConfig::test_default(), None);
        let holder = ContactPeer::Human {
            account_id: AccountId::new(
                DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                state.service_core_id(),
            ),
        };
        let peer = ContactPeer::Human {
            account_id: AccountId::new(
                DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
                DidCoreId::new("ak:did_core:web:remote.example").unwrap(),
            ),
        };
        let predecessor = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [1; 32]);
        let event = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [2; 32]);
        for (version, previous, terminal) in [
            (1, None, false),
            (2, Some(predecessor.clone()), false),
            (2, Some(predecessor), true),
        ] {
            let lineage = super::signed_lineage(
                &state,
                holder.clone(),
                peer.clone(),
                hash('a'),
                version,
                previous.clone(),
                event.clone(),
                if terminal {
                    Vec::new()
                } else {
                    vec![ContactScope::DirectMessage]
                },
                terminal,
            )
            .unwrap();
            let wire = serde_json::to_value(&lineage).unwrap();
            assert_eq!(
                wire.get("predecessor_event_id").is_some(),
                previous.is_some()
            );
            assert!(wire.get("terminal").is_none());
            let roundtrip: ContactLineage = serde_json::from_value(wire).unwrap();
            super::verify_contact_service_signature_bytes(
                &state,
                state.service_id(),
                &roundtrip.signature,
                &roundtrip.canonical_signing_bytes().unwrap(),
                "test.lineage",
            )
            .unwrap();
            let mut tampered = roundtrip;
            tampered.granted_to_peer_scopes.push(ContactScope::Presence);
            assert!(
                super::verify_contact_service_signature_bytes(
                    &state,
                    state.service_id(),
                    &tampered.signature,
                    &tampered.canonical_signing_bytes().unwrap(),
                    "test.lineage",
                )
                .is_err()
            );
        }
    }

    /// PostgreSQL must preserve raw Ed25519 receipts and reject invalid signature lengths.
    #[tokio::test]
    async fn production_contact_receipt_signature_is_raw_ed25519_through_postgres() {
        use arkret_models_collaboration::contact_operations::{
            ContactProducerSigner, RequestAcceptanceReceiptCore,
        };
        #[cfg(test)]
        use arkret_wire::Base64UrlString;
        use arkret_wire::DidUrl;
        use coland_storage::ContactStore as _;
        use coland_storage_postgres::PgContactStore;
        use coland_storage_postgres::test_database::TestDatabase;

        use super::{RequestAcceptanceReceipt, validate_request_receipt_cryptography};

        let state = crate::state::AppState::new(crate::config::AppConfig::test_default(), None);
        let holder_key = ed25519_dalek::SigningKey::from_bytes(&[29; 32]);
        let accepted_at = "2026-09-09T00:00:00.000Z"
            .parse::<arkret_canonical::Timestamp>()
            .unwrap();
        let core = RequestAcceptanceReceiptCore {
            trust_domain_id: arkret_wire::TrustDomainId::new("ak:trust_domain:contact.test")
                .unwrap(),
            holder: ContactPeer::Human {
                account_id: AccountId::new(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    state.service_core_id(),
                ),
            },
            peer: ContactPeer::Human {
                account_id: AccountId::new(
                    DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
                    DidCoreId::new("ak:did_core:web:remote.example").unwrap(),
                ),
            },
            revision: 1,
            predecessor_event_ref: None,
            initial_contact_round_digest: None,
            request_event_ref: EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [9; 32]),
            producer_signer: ContactProducerSigner::direct(
                DidUrl::new("did:web:alice.example#device").unwrap(),
                Base64UrlString::new(arkret_canonical::base64url_encode(
                    holder_key.verifying_key().to_bytes(),
                ))
                .unwrap(),
            )
            .unwrap(),
            accepted_at,
            issuer_id: state.service_core_id(),
        };
        let receipt = RequestAcceptanceReceipt::sign_with(core, |bytes| {
            super::sign_contact_transcript(&state, bytes)
                .map_err(|error| arkret_wire::WireError::Protocol(error.to_string()))
        })
        .unwrap();
        assert_eq!(
            arkret_canonical::base64url_decode(receipt.signature.signature.as_str())
                .unwrap()
                .len(),
            64
        );
        arkret_signatures::contact_receipt::verify_contact_request_acceptance_receipt(
            &receipt,
            &receipt.core.request_event_ref,
            &state.station_verifying_key(),
        )
        .unwrap();

        let record = |receipt: RequestAcceptanceReceipt| coland_storage::ContactRecord {
            requester_id: receipt.core.holder.contact_actor_id(),
            target_id: receipt.core.peer.contact_actor_id(),
            contact_round_digest: None,
            granted_to_target_scopes: Vec::new(),
            granted_to_requester_scopes: Vec::new(),
            status: "pending".to_owned(),
            pending_incoming_admitted: false,
            request_event_ref: Some(receipt.core.request_event_ref.clone()),
            request_slot_states: Vec::new(),
            request_receipts: vec![receipt.clone()],
            request_mirror_receipts: Vec::new(),
            contact_round_evidence: None,
            current_state: Default::default(),

            response_event_ref: None,
            tombstone_event_ref: None,
            message: None,
            peer_host_id: None,
            peer_service_resolution: None,
            created_at: receipt.core.accepted_at,
            updated_at: receipt.core.accepted_at,
        };
        let database = TestDatabase::lease().await;
        let contacts = PgContactStore {
            pool: database.pool(),
        };
        let holder = receipt.core.holder.contact_actor_id();
        let peer = receipt.core.peer.contact_actor_id();

        contacts.put(&record(receipt.clone())).await.unwrap();
        let stored = contacts.get(&holder, &peer).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&stored.request_receipts).unwrap(),
            serde_json::to_value([&receipt]).unwrap()
        );
        validate_request_receipt_cryptography(&state, &stored.request_receipts[0], "test.receipt")
            .unwrap();

        let mut malformed = receipt;
        malformed.signature.signature = Base64UrlString::new("ZGVm").unwrap();
        assert!(validate_request_receipt_cryptography(&state, &malformed, "test.receipt").is_err());
        contacts.put(&record(malformed)).await.unwrap();
        assert!(contacts.get(&holder, &peer).await.is_err());
    }
}

#[cfg(test)]
#[path = "contact_write/preparation_pg_tests.rs"]
mod preparation_pg_tests;

pub(super) async fn request(
    state: &AppState,
    session: &SessionRecord,
    body: ContactOperationRequestBody,
    idempotency_key: IdempotencyKey,
) -> JsonResult<ContactRequestResponseBody> {
    if body.signed_event.kind != arkret_wire::EventKind::ContactRequested {
        return Err(AppError::schema_violation(
            "Contact operation differs from signed Event kind",
        ));
    }
    commit(
        state,
        session,
        SignedCommand {
            signed_event: body.signed_event,
            introduction_evidence: body.introduction_evidence,
            idempotency_key,
        },
    )
    .await
}

pub(super) async fn respond(
    state: &AppState,
    session: &SessionRecord,
    body: ContactAcceptRequestBody,
    idempotency_key: IdempotencyKey,
) -> JsonResult<ContactRespondResponseBody> {
    if body.signed_event.kind != arkret_wire::EventKind::ContactAccepted {
        return Err(AppError::schema_violation(
            "Contact operation differs from signed Event kind",
        ));
    }
    commit(
        state,
        session,
        SignedCommand {
            signed_event: body.signed_event,
            introduction_evidence: None,
            idempotency_key,
        },
    )
    .await
}

pub(super) async fn reject(
    state: &AppState,
    session: &SessionRecord,
    body: ContactRejectRequestBody,
    idempotency_key: IdempotencyKey,
) -> JsonResult<ContactRejectResponseBody> {
    if body.signed_event.kind != arkret_wire::EventKind::ContactRejected {
        return Err(AppError::schema_violation(
            "Contact operation differs from signed Event kind",
        ));
    }
    commit(
        state,
        session,
        SignedCommand {
            signed_event: body.signed_event,
            introduction_evidence: None,
            idempotency_key,
        },
    )
    .await
}

pub(super) async fn scope_update(
    state: &AppState,
    session: &SessionRecord,
    body: ContactScopeUpdateRequestBody,
    idempotency_key: IdempotencyKey,
) -> JsonResult<ContactScopeUpdateResponseBody> {
    if body.signed_event.kind != arkret_wire::EventKind::ContactScopeUpdate {
        return Err(AppError::schema_violation(
            "Contact operation differs from signed Event kind",
        ));
    }
    commit(
        state,
        session,
        SignedCommand {
            signed_event: body.signed_event,
            introduction_evidence: None,
            idempotency_key,
        },
    )
    .await
}

pub(super) async fn tombstone(
    state: &AppState,
    session: &SessionRecord,
    body: ContactTombstoneRequestBody,
    idempotency_key: IdempotencyKey,
) -> JsonResult<ContactTombstoneResponseBody> {
    if body.signed_event.kind != arkret_wire::EventKind::ContactTombstone {
        return Err(AppError::schema_violation(
            "Contact operation differs from signed Event kind",
        ));
    }
    commit(
        state,
        session,
        SignedCommand {
            signed_event: body.signed_event,
            introduction_evidence: None,
            idempotency_key,
        },
    )
    .await
}

async fn validate_command(
    state: &AppState,
    session: &SessionRecord,
    body: &SignedCommand,
    holder: ContactPeer,
) -> Result<ContactCommand, AppError> {
    use arkret_wire::{EventKind, event_spec as spec};
    let event = &body.signed_event;
    let holder_actor = holder.contact_actor_id();
    let realm = contact_authority_realm(state, session, &holder).await?;
    if event.actor_id != holder_actor
        || event.scope_ref != (arkret_wire::ScopeRef::Realm { realm_id: realm })
        || event.producer_proof.is_none()
    {
        return Err(AppError::capability_denied(
            "Contact signer or PCR differs from the authenticated holder",
        ));
    }
    let invalid = |err: arkret_wire::WireError| AppError::schema_violation(err.to_string());
    let peer: ContactPeer = serde_json::from_value(
        event
            .payload
            .get("peer")
            .cloned()
            .ok_or_else(|| AppError::schema_violation("Contact peer is required"))?,
    )
    .map_err(|e| AppError::schema_violation(e.to_string()))?;
    validate_distinct_peer(&holder, &peer)?;
    materialize_contact_completions(state).await?;
    let record = contact_record_for_lineage(state, &holder_actor, &peer.contact_actor_id()).await?;
    let prior = record.as_ref();
    if event.kind != EventKind::ContactRequested {
        let record = prior.ok_or_else(missing_target)?;
        if matches!(
            event.kind,
            EventKind::ContactAccepted | EventKind::ContactRejected
        ) {
            if !record.pending_incoming_admitted
                || record.target_id != holder_actor
                || record.requester_id != peer.contact_actor_id()
            {
                return Err(missing_target());
            }
        } else if record.current_state.initial_identity.is_none()
            && record.current_state.initial_root_floor.is_none()
        {
            return Err(missing_target());
        }
    }
    if let Some(record) = prior {
        check_confirmed(record, &holder)?;
    }
    let (version, predecessor) = next_request_slot_coordinates(
        prior
            .map(|r| r.request_slot_states.as_slice())
            .unwrap_or_default(),
        &holder_actor,
        &peer.contact_actor_id(),
    )?;
    let initial = prior
        .and_then(|r| r.current_state.initial_identity.as_ref())
        .map(|i| i.round.contact_round_digest.clone());
    let stale = || {
        AppError::conflict("Contact prestate differs from the signed command")
            .with_rejection_code("contact_lineage_conflict")
    };
    let binding = |trust: &arkret_wire::TrustDomainId, v: u64, head: Option<&EventId>| {
        if trust != &state.config().trust_domain || v != version || head != predecessor.as_ref() {
            return Err(stale());
        }
        Ok(())
    };
    let branch = match event.kind {
        EventKind::ContactRequested => {
            let p = event
                .typed_payload::<spec::ContactRequested>()
                .map_err(invalid)?;
            binding(
                &p.trust_domain_id,
                p.revision,
                p.predecessor_event_ref.as_ref(),
            )?;
            if p.initial_contact_round_digest != initial {
                return Err(stale());
            }
            let intro = match &body.introduction_evidence {
                Some(v) => v.clone(),
                None if peer.delivery_station_id() == &state.service_core_id() => {
                    ContactIntroductionEvidence::SameStation
                }
                None => {
                    return Err(AppError::schema_violation(
                        "missing Contact introduction evidence",
                    ));
                }
            };
            if contact_hash(
                arkret_wire::DomainSeparationId::CONTACT_INTRODUCTION_EVIDENCE_V1,
                &intro,
            )? != p.introduction_evidence_digest
            {
                return Err(AppError::schema_violation(
                    "Contact introduction digest mismatch",
                ));
            }
            ContactAction::Request {
                peer,
                granted_to_peer_scopes: p.granted_to_peer_scopes,
                initial_contact_round_digest: initial,
                introduction_evidence: Box::new(intro),
            }
        }
        EventKind::ContactAccepted => {
            let p = event
                .typed_payload::<spec::ContactAccepted>()
                .map_err(invalid)?;
            binding(
                &p.trust_domain_id,
                p.revision,
                p.predecessor_event_ref.as_ref(),
            )?;
            let request_receipt = retained_incoming_receipt(
                prior.ok_or_else(missing_target)?,
                &holder,
                &peer,
                &p.request_event_ref,
            )?;
            if p.initial_contact_round_digest != request_receipt.core.initial_contact_round_digest
                || p.request_acceptance_receipt_digest
                    != canonical_contact_digest(&request_receipt)?
            {
                return Err(stale());
            }
            ContactAction::Response {
                peer,
                request_receipt,
                contact_round_digest: p.contact_round_digest,
                granted_to_peer_scopes: p.granted_to_peer_scopes,
            }
        }
        EventKind::ContactRejected => {
            let p = event
                .typed_payload::<spec::ContactRejected>()
                .map_err(invalid)?;
            binding(
                &p.trust_domain_id,
                p.revision,
                p.predecessor_event_ref.as_ref(),
            )?;
            let request_receipt = retained_incoming_receipt(
                prior.ok_or_else(missing_target)?,
                &holder,
                &peer,
                &p.request_event_ref,
            )?;
            if p.initial_contact_round_digest != request_receipt.core.initial_contact_round_digest
                || p.request_acceptance_receipt_digest
                    != canonical_contact_digest(&request_receipt)?
            {
                return Err(stale());
            }
            ContactAction::Reject {
                peer,
                request_receipt,
            }
        }
        EventKind::ContactScopeUpdate => {
            let p = event
                .typed_payload::<spec::ContactScopeUpdate>()
                .map_err(invalid)?;
            binding(
                &p.trust_domain_id,
                p.revision,
                Some(&p.predecessor_event_ref),
            )?;
            if p.initial_contact_round_digest != fixed_initial(prior.ok_or_else(missing_target)?)? {
                return Err(stale());
            }
            ContactAction::ScopeUpdate {
                peer,
                contact_round_digest: p.contact_round_digest,
                version,
                predecessor_event_ref: p.predecessor_event_ref,
                granted_to_peer_scopes: p.granted_to_peer_scopes,
            }
        }
        EventKind::ContactTombstone => {
            let p = event
                .typed_payload::<spec::ContactTombstone>()
                .map_err(invalid)?;
            binding(
                &p.trust_domain_id,
                p.revision,
                Some(&p.predecessor_event_ref),
            )?;
            if p.initial_contact_round_digest != fixed_initial(prior.ok_or_else(missing_target)?)? {
                return Err(stale());
            }
            ContactAction::Tombstone {
                peer,
                contact_round_digest: p.contact_round_digest,
                version,
                predecessor_event_ref: p.predecessor_event_ref,
            }
        }
        _ => return Err(AppError::schema_violation("unsupported Contact Event")),
    };
    let operation = match &branch {
        ContactAction::Request { .. } => ServiceOperationId::SelfContactCommandRequestV1,
        ContactAction::Response { .. } => ServiceOperationId::SelfContactCommandRespondV1,
        ContactAction::Reject { .. } => ServiceOperationId::SelfContactCommandRejectV1,
        ContactAction::ScopeUpdate { .. } => ServiceOperationId::SelfContactScopeCommandUpdateV1,
        ContactAction::Tombstone { .. } => ServiceOperationId::SelfContactCommandTombstoneV1,
    };
    Ok(ContactCommand {
        holder,
        branch,
        operation,
    })
}
fn check_confirmed(record: &ContactRecord, holder: &ContactPeer) -> Result<(), AppError> {
    if (record.current_state.initial_root_floor.is_some()
        && record.current_state.initial_identity.is_none())
        || record
            .request_slot_states
            .iter()
            .find(|s| s.owner_id == holder.contact_actor_id())
            .is_some_and(|slot| {
                record
                    .current_state
                    .direction(holder)
                    .is_none_or(|d| d.head_operation.event().event_id != slot.head_event_ref)
            })
    {
        return Err(revision_unavailable(
            "Contact source confirmation is incomplete",
        ));
    }
    Ok(())
}

pub(super) async fn prestate(
    state: &AppState,
    session: &SessionRecord,
    request: ContactPrestateRequestBody,
) -> Result<ContactPrestateResponseBody, AppError> {
    let holder = holder_peer(state, session).await?;
    validate_distinct_peer(&holder, &request.peer)?;
    if request.trust_domain != state.config().trust_domain {
        return Err(AppError::capability_denied("Contact trust domain mismatch"));
    }
    materialize_contact_completions(state).await?;
    let actor = holder.contact_actor_id();
    let peer = request.peer.contact_actor_id();
    let mut response = ContactPrestateResponseBody {
        trust_domain: request.trust_domain.clone(),
        peer: request.peer.clone(),
        state: ContactPrestateState::NeverWritten,
        own_direction_head: None,
        inbound_pending_request: None,
        active_relationship: None,
        closed_fact: None,
    };
    let unavailable = || {
        crate::app_error!(
            TemporarilyUnavailable,
            "Contact prestate evidence is incomplete"
        )
    };
    if let Some(record) = contact_record_for_lineage(state, &actor, &peer).await? {
        check_confirmed(&record, &holder)?;
        verify_stored_contact_evidence_for_read(state, &record).await?;
        let first = record
            .current_state
            .initial_identity
            .as_ref()
            .map(|i| i.round.contact_round_digest.clone());
        if record.status == "pending"
            && record.pending_incoming_admitted
            && record.target_id == actor
        {
            let request_event_id = record.request_event_ref.clone().ok_or_else(unavailable)?;
            let receipt =
                retained_incoming_receipt(&record, &holder, &request.peer, &request_event_id)?;
            validate_request_acceptance_receipt(state, &record, &holder, &receipt).await?;
            response.inbound_pending_request = Some(ContactInboundPendingRequest {
                request_event_id,
                acceptance_receipt_digest: canonical_contact_digest(&receipt)?,
                peer_contact_round_digest: record.contact_round_digest.clone(),
            });
        }
        if let Some(slot) = record
            .request_slot_states
            .iter()
            .find(|slot| slot.owner_id == actor && slot.peer_id == peer)
        {
            response.own_direction_head = Some(ContactOwnDirectionHead {
                revision: slot.version,
                head_event_id: slot.head_event_ref.clone(),
                first_contact_round_digest: first.clone(),
                current_contact_round_digest: record.contact_round_digest.clone(),
            });
            response.state = match record.status.as_str() {
                "pending" => ContactPrestateState::WrittenPending,
                "accepted" => {
                    let scopes = |items: &[String]| {
                        items
                            .iter()
                            .map(|s| contact_scope_model(s).ok_or_else(unavailable))
                            .collect::<Result<Vec<_>, _>>()
                    };
                    let (outgoing, incoming) = if actor == record.requester_id {
                        (
                            &record.granted_to_target_scopes,
                            &record.granted_to_requester_scopes,
                        )
                    } else {
                        (
                            &record.granted_to_requester_scopes,
                            &record.granted_to_target_scopes,
                        )
                    };
                    response.active_relationship = Some(ContactActiveRelationship {
                        first_contact_round_digest: first.ok_or_else(unavailable)?,
                        current_contact_round_digest: record
                            .contact_round_digest
                            .clone()
                            .ok_or_else(unavailable)?,
                        granted_to_peer_scopes: scopes(outgoing)?,
                        granted_by_peer_scopes: scopes(incoming)?,
                    });
                    ContactPrestateState::Active
                }
                "rejected" | "tombstoned" => {
                    let closed = if record.status == "rejected" {
                        record.response_event_ref.as_ref()
                    } else {
                        record.tombstone_event_ref.as_ref()
                    }
                    .ok_or_else(unavailable)?;
                    let closed_at_revision = record
                        .request_slot_states
                        .iter()
                        .find(|s| &s.head_event_ref == closed)
                        .ok_or_else(unavailable)?
                        .version;
                    response.closed_fact = Some(ContactClosedFact {
                        closed_at_revision,
                        closed_event_id: closed.clone(),
                        first_contact_round_digest: first,
                    });
                    ContactPrestateState::Closed
                }
                _ => return Err(unavailable()),
            };
        } else if record.status != "pending" {
            return Err(unavailable());
        }
    }
    response
        .validate_for_request(&request)
        .map_err(|_| unavailable())?;
    Ok(response)
}
