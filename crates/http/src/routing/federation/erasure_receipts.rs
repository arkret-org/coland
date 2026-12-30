mod audit;

use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::{
    ErasureAttemptOutcome, ErasureAuthorizationRef, ErasureReceipt, ErasureReceiptAcceptance,
    ErasureReceiptAcceptanceStatus, ErasureReceiptPackage, ErasureReceiptRejection,
    ErasureReceiptRejectionReason, ErasureReceiptRejectionStatus, ErasureReceiptSubmitResponseBody,
    ErasureStorageBoundary, ErasureSubjectKind,
};
use arkret_wire::{DidCoreId, ReceiptId};
use coland_http::error::AppError;
use coland_http::result::{JsonResult, json_ok};
use coland_services::jobs::IdempotencyState;
use salvo::extract::PathParam;
use salvo::prelude::*;

use super::signature::verify_inbound_peer_http_signature;
use crate::state::AppState;

pub(crate) fn router() -> Router {
    Router::with_path("erasure-receipts")
        .post(submit)
        .push(Router::with_path("{receipt_id}").get(get))
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.erasure_receipt.command.submit",
        tags("federation")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn submit(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ErasureReceiptSubmitResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    verify_inbound_peer_http_signature(state, req, true).await?;
    let source = required_header(req, "source-service-id")?;
    let source_id = DidCoreId::new(source)
        .map_err(|error| AppError::param_invalid(format!("Source-Service-ID invalid: {error}")))?;
    let key = required_header(req, "idempotency-key")?;
    let raw = req
        .payload()
        .await
        .map_err(|error| AppError::json_invalid(error.to_string()))?;
    let body: ErasureReceiptPackage = serde_json::from_slice(raw)
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    body.receipt
        .validate_schema()
        .map_err(|error| AppError::schema_violation(error.to_string()))?;
    if body
        .receipt
        .proofs
        .iter()
        .any(|p| !arkret_wire::is_raw_ed25519_signature(&p.signature))
    {
        return Err(AppError::schema_violation(
            "invalid erasure receipt proof encoding",
        ));
    }
    let request_hash = arkret_canonical::canonical_sha256(&body)
        .map_err(|error| AppError::internal(format!("erasure receipt request digest: {error}")))?;
    // An event feedback replay, including a previously rejected request, must
    // cross the same tenure lock as admission. Account receipts have no tenure.
    if !matches!(&body.receipt.trigger, ErasureTrigger::Event { .. })
        && let Some(stored) = state
            .jobs()
            .scoped_idempotency_record(
                &arkret_wire::ActorId::service(source_id.clone()),
                arkret_wire::ServiceOperationId::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1,
                &key,
            )
            .await
            .map_err(|error| AppError::internal(error.to_string()))?
    {
        if stored.request_hash != request_hash {
            return Err(
                AppError::conflict("Idempotency-Key reused with another receipt package")
                    .with_wire_code("duplicate_conflict"),
            );
        }
        let outcome = serde_json::from_value(stored.response_body)
            .map_err(|error| AppError::internal(format!("stored erasure outcome: {error}")))?;
        return json_ok(outcome);
    }

    let receipt = &body.receipt;
    let governor = if let ErasureTrigger::Event { event_id } = &receipt.trigger {
        let realm = state
            .authority_commits()
            .committed_event(event_id)
            .await
            .map_err(|_| tenure_unavailable())?
            .and_then(|item| item.event.require_realm_id().ok());
        if let Some(realm) = realm {
            Some(
                state
                    .authority_commits()
                    .current_authority(&realm)
                    .await
                    .map_err(|_| tenure_unavailable())?
                    .ok_or_else(tenure_unavailable)?,
            )
        } else {
            None
        }
    } else {
        None
    };
    let (authority, proof) = if receipt.issuer_id == source_id {
        verify_issuer(state, receipt, governor.as_ref()).await?
    } else {
        (false, false)
    };
    let acceptance = ErasureReceiptAcceptance {
        status: ErasureReceiptAcceptanceStatus::Accepted,
        receipt_id: receipt.receipt_id.clone(),
    };
    // Signed inventory order, membership and predecessor identity are
    // evidence. Resource replay/conflict still takes precedence in storage.
    let outcome = if authority && proof && receipt.validate_minimal().is_ok() {
        ErasureReceiptSubmitResponseBody::Accepted(acceptance.clone())
    } else {
        ErasureReceiptSubmitResponseBody::Rejected(ErasureReceiptRejection {
            status: ErasureReceiptRejectionStatus::Rejected,
            receipt_id: receipt.receipt_id.clone(),
            reason_code: if authority {
                ErasureReceiptRejectionReason::ErasureReceiptProofInvalid
            } else {
                ErasureReceiptRejectionReason::ErasureReceiptAuthorityInvalid
            },
        })
    };
    let now = arkret_canonical::Timestamp::now();
    let response_record = IdempotencyState {
        authenticated_actor: arkret_wire::ActorId::service(source_id.clone()),
        operation: arkret_wire::ServiceOperationId::PEER_ERASURE_RECEIPT_COMMAND_SUBMIT_V1
            .to_owned(),
        idempotency_key: key,
        request_hash,
        response_status: StatusCode::OK.as_u16() as i32,
        response_body: serde_json::to_value(&outcome)
            .map_err(|error| AppError::internal(error.to_string()))?,
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_hours((3650) * 24),
    };
    // The receipt partition is never consulted for an unauthorized sender.
    // Within the lock an existing resource takes precedence over proof errors.
    let lookup = if authority || (governor.is_some() && receipt.issuer_id == source_id) {
        Some(lookup_record(state, &body, acceptance, None)?)
    } else {
        None
    };
    let tenure = governor.map(|current| coland_storage::ErasureReceiptTenure {
        current,
        local: state.service_core_id(),
        issuer: receipt.issuer_id.clone(),
        replay: lookup.clone(),
    });
    let landed = state
        .request_receipts()
        .record_erasure_submission(
            &response_record,
            lookup.as_ref().filter(|_| authority),
            tenure.as_ref(),
        )
        .await
        .map_err(|error| {
            if error.conflict_code() == Some(coland_storage::ConflictCode::RevisionUnavailable) {
                tenure_unavailable()
            } else if tenure.is_some()
                && error.conflict_code() == Some(coland_storage::ConflictCode::FailedPrecondition)
            {
                AppError::conflict("erasure feedback requires the current governor")
                    .with_rejection_code(
                        arkret_wire::ReasonCode::ERASURE_FEEDBACK_ORIGIN_SUPERSEDED,
                    )
            } else if error.conflict_code() == Some(coland_storage::ConflictCode::DuplicateConflict)
            {
                AppError::conflict(error.to_string()).with_wire_code("duplicate_conflict")
            } else {
                AppError::internal(error.to_string())
            }
        })?;
    json_ok(
        serde_json::from_value(landed.response_body).map_err(|error| {
            AppError::internal(format!("landed erasure acknowledgement: {error}"))
        })?,
    )
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.peer.erasure_receipt.resource.get",
        tags("federation")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
async fn get(
    receipt_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<ErasureReceiptPackage> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    verify_inbound_peer_http_signature(state, req, false).await?;
    let source = required_header(req, "source-service-id")?;
    let id = ReceiptId::new(receipt_id.into_inner())
        .map_err(|_| AppError::param_invalid("invalid receipt_id"))?;
    let mut params = url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes());
    let Some((name, value)) = params.next() else {
        return Err(
            AppError::param_missing("issuer_id is required").with_rejection_code("param_missing")
        );
    };
    if name != "issuer_id" || params.next().is_some() {
        return Err(AppError::param_invalid("expected exactly one issuer_id")
            .with_rejection_code("query_invalid"));
    }
    let issuer = DidCoreId::new(value.into_owned())
        .map_err(|_| AppError::param_invalid("invalid issuer_id"))?;
    let lookup_key = receipt_key(&issuer, id.as_str());
    let stored = state
        .jobs()
        .idempotency_record(&state.service_core_id(), &lookup_key)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(hidden_receipt)?;
    let digest = stored.request_hash;
    let stored: StoredReceipt =
        serde_json::from_value(stored.response_body).map_err(|_| hidden_receipt())?;
    let receipt = &stored.package.receipt;
    if receipt.issuer_id != issuer
        || receipt.receipt_id != id.as_str()
        || stored.acceptance.receipt_id != receipt.receipt_id
        || stored.acceptance.status != ErasureReceiptAcceptanceStatus::Accepted
        || stored.package.validate_bindings().is_err()
        || !stored
            .package
            .computed_receipt_digest()
            .is_ok_and(|hash| hash.as_str() == digest.as_str())
        || (source != issuer.as_str()
            && source != state.service_id().as_str()
            && !authorized_reader(state, &stored, &source).await?
            && !audit::allows(state, &source, receipt).await)
    {
        return Err(hidden_receipt());
    }
    json_ok(stored.package)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct StoredReceipt {
    package: ErasureReceiptPackage,
    acceptance: ErasureReceiptAcceptance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorized_requester_id: Option<arkret_wire::DidCoreId>,
}

async fn authorized_reader(
    state: &AppState,
    stored: &StoredReceipt,
    source: &str,
) -> Result<bool, AppError> {
    let receipt = &stored.package.receipt;
    match &receipt.trigger {
        ErasureTrigger::AccountStatusRecord {
            account_status_record_id,
        } => {
            let record = state
                .account_lifecycle()
                .erasure_account_record(account_status_record_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            Ok(record.is_some_and(|r| {
                r.account_authority_id.as_str() == source
                    && r.account_id.principal_id.as_str() == receipt.subject.subject_ref
            }) || (receipt.issuer_id == state.service_core_id()
                && stored
                    .authorized_requester_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == source)))
        }
        ErasureTrigger::Event { event_id } => {
            let Some(realm) = state
                .authority_commits()
                .committed_event(event_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?
                .and_then(|original| original.event.require_realm_id().ok())
            else {
                return Ok(false);
            };
            Ok(state
                .authority_commits()
                .current_authority(&realm)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?
                .is_some_and(|authority| authority.service_id.as_str() == source))
        }
    }
}

/// Resolve the issuer's historical assertion methods once for the complete
/// proof set. Transport authentication and a bare verificationMethod entry
/// cannot authorize an issuer assertion.
async fn verify_receipt_signatures(
    state: &AppState,
    receipt: &ErasureReceipt,
) -> Result<(bool, bool), AppError> {
    let at = receipt.issued_at.unwrap_or(receipt.completed_at);
    let Ok(resolution) = crate::routing::identity::agents::evidence::fetch_service_resolution(
        state,
        &receipt.issuer_id,
        None,
    )
    .await
    else {
        return Ok((false, false));
    };
    let Ok(document) =
        arkret_identity::authenticated_service_document_at(&resolution, &receipt.issuer_id, at)
    else {
        return Ok((false, false));
    };
    let input = receipt
        .canonical_proof_input()
        .map_err(|e| AppError::internal(e.to_string()))?;
    let mut authorized_method = false;
    let mut verified = true;
    for proof in &receipt.proofs {
        let method = proof.verification_method.as_str();
        let key = if crate::jws_verify::validate_verification_method_controller(
            receipt.issuer_id.as_str(),
            method,
        )
        .is_ok()
        {
            let Ok(key) =
                arkret_identity::jws::resolve_ed25519_pubkey_from_document(&document, method)
            else {
                verified = false;
                continue;
            };
            if crate::test_material_admission::enforce_ed25519_admission(
                &key,
                &document.id,
                &proof.verification_method,
                Some(&state.config().trust_domain),
            )
            .is_err()
            {
                verified = false;
                continue;
            }
            authorized_method |= arkret_identity::validate_verification_method_relationship(
                &document,
                &proof.verification_method,
                &document.id,
                arkret_identity::DidVerificationRelationship::AssertionMethod,
            )
            .is_ok();
            key
        } else {
            let Ok(key) = crate::jws_verify::resolve_ed25519_pubkey_at(state, method, at).await
            else {
                verified = false;
                continue;
            };
            key
        };
        verified &= arkret_signatures::verify_ed25519_raw_transcript_signature(
            &input,
            &proof.signature,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_bytes().to_vec(),
            },
        )
        .is_ok();
    }
    Ok((authorized_method, verified))
}

fn tenure_unavailable() -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        "erasure feedback tenure is not active"
    )
    .with_rejection_code(arkret_wire::ReasonCode::REVISION_UNAVAILABLE)
}

async fn verify_issuer(
    state: &AppState,
    receipt: &ErasureReceipt,
    governor: Option<&coland_storage::CurrentRealmAuthority>,
) -> Result<(bool, bool), AppError> {
    let (authorized_method, mut verified) = verify_receipt_signatures(state, receipt).await?;
    if !authorized_method {
        return Ok((false, false));
    }

    // Unverifiable evidence never certifies deletion. The signed trigger
    // itself must be an accepted local original, not a caller-supplied ID.
    verified &= receipt
        .verification_linkage
        .as_ref()
        .is_none_or(|link| link.retained_digests.as_ref().is_none_or(Vec::is_empty));
    verified &=
        receipt.outcome != ErasureAttemptOutcome::Completed || receipt.legal_hold_ref.is_none();
    match &receipt.trigger {
        ErasureTrigger::AccountStatusRecord {
            account_status_record_id,
        } => {
            let Some(record) = state
                .account_lifecycle()
                .erasure_account_record(account_status_record_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?
            else {
                return Ok((false, false));
            };
            let issuer = &receipt.issuer_id;
            // The authenticated frozen roster is independent of the lifetime
            // and ordering of individual outbound scheduling rows.
            let authority = if record.account_id.station_id == state.service_core_id() {
                let Some(seal) = state
                    .account_lifecycle()
                    .erasure_home_seal(&record)
                    .await
                    .map_err(|_| tenure_unavailable())?
                else {
                    return Ok((false, false));
                };
                let Some(peer) = seal.peers.iter().find(|peer| &peer.service_id == issuer) else {
                    return Ok((false, false));
                };
                // A rostered sender remains authenticated even when its
                // signed inventory omits a mandatory boundary. Reject that
                // proof without admitting it into the immutable history.
                verified &= covers_floor(
                    &peer.mandatory_storage_boundaries,
                    &receipt.applicable_storage_boundaries,
                );
                true
            } else {
                issuer == &record.account_authority_id || issuer == &record.account_id.station_id
            };
            verified &= receipt.subject.kind == ErasureSubjectKind::Principal
                && receipt.subject.subject_ref == record.account_id.principal_id.as_str()
                && receipt.scope.as_ref().map_or(
                    issuer != &record.account_authority_id
                        && issuer != &record.account_id.station_id,
                    |scope| scope.realm_id.is_none() && scope.target_refs.is_none(),
                )
                && receipt
                    .verification_linkage
                    .as_ref()
                    .is_none_or(|link| link.commit_inclusion.is_none() && link.redaction_authorization_ref.as_ref().is_none_or(|reference| matches!(reference,ErasureAuthorizationRef::AccountStatusRecord(id) if id == account_status_record_id)));
            Ok((authority, verified))
        }
        ErasureTrigger::Event { event_id } => {
            let original = state
                .authority_commits()
                .committed_event(event_id)
                .await
                .map_err(|e| AppError::internal(e.to_string()))?;
            let Some(realm) = original
                .as_ref()
                .and_then(|original| original.event.require_realm_id().ok())
            else {
                return Ok((false, false));
            };
            let Some(governor) = governor.filter(|g| g.realm_id == realm) else {
                return Ok((false, false));
            };
            let authority = governor.service_id == receipt.issuer_id
                || (governor.service_id == state.service_core_id()
                    && state
                        .content_authority()
                        .erasure_feedback_target(&governor.service_id, receipt)
                        .await
                        .map_err(|e| AppError::internal(e.to_string()))?);
            if !authority {
                return Ok((false, false));
            }
            let Some(original) = original else {
                return Ok((false, false));
            };
            verified &= matches_event_trigger(
                state,
                receipt,
                &original,
                &realm,
                receipt.issuer_id == governor.service_id,
            )
            .await?;
            Ok((authority, verified))
        }
    }
}

async fn matches_event_trigger(
    state: &AppState,
    receipt: &ErasureReceipt,
    original: &coland_storage::CommittedEventRecord,
    realm: &arkret_wire::RealmId,
    is_origin: bool,
) -> Result<bool, AppError> {
    let event = &original.event;
    // An inline inclusion is a pointer, not an assertion of acceptance.
    // Bind all four coordinates to the retained trigger or exact subject.
    if let Some(reference) = receipt
        .verification_linkage
        .as_ref()
        .and_then(|l| l.commit_inclusion.as_ref())
    {
        let target;
        let admitted = if reference.event_id == event.event_id {
            original
        } else if receipt.subject.kind == ErasureSubjectKind::Event
            && receipt.subject.subject_ref == reference.event_id.as_str()
        {
            target = state
                .authority_commits()
                .committed_event(&reference.event_id)
                .await
                .map_err(|_| tenure_unavailable())?;
            let Some(target) = target.as_ref() else {
                return Ok(false);
            };
            target
        } else {
            return Ok(false);
        };
        if admitted.event.event_id != reference.event_id
            || admitted.event.require_realm_id().as_ref().ok() != Some(realm)
            || admitted.commit.event_ref != reference.event_id
            || admitted.commit.commit_id != reference.commit_id
            || admitted.commit.stream_ref != reference.stream_ref
            || admitted.commit.stream_position != reference.stream_position
        {
            return Ok(false);
        }
    }
    Ok(matches_erasure_subject(receipt, event, realm, is_origin))
}

fn covers_floor(floor: &[ErasureStorageBoundary], inventory: &[ErasureStorageBoundary]) -> bool {
    floor.iter().all(|boundary| inventory.contains(boundary))
}

#[cfg(test)]
#[test]
fn empty_proofs_and_partial_inventories_must_cover_the_sealed_peer_floor() {
    use ErasureStorageBoundary::{BlobStore, SearchIndex};
    assert!(covers_floor(&[], &[]));
    assert!(covers_floor(&[], &[SearchIndex]));
    assert!(!covers_floor(&[BlobStore], &[]));
    assert!(!covers_floor(&[BlobStore, SearchIndex], &[SearchIndex]));
    assert!(covers_floor(&[BlobStore], &[BlobStore, SearchIndex]));
}

fn matches_erasure_subject(
    receipt: &ErasureReceipt,
    event: &arkret_wire::Event,
    realm: &arkret_wire::RealmId,
    is_origin: bool,
) -> bool {
    if !matches!(&receipt.trigger, ErasureTrigger::Event { event_id } if event_id == &event.event_id)
    {
        return false;
    }
    if receipt.scope.as_ref().map_or(is_origin, |scope| {
        scope.realm_id.as_ref() != Some(realm)
            || scope.target_refs.as_ref().is_some_and(|refs| {
                refs.iter()
                    .any(|target| target != &receipt.subject.subject_ref)
            })
    }) || receipt
        .verification_linkage
        .as_ref()
        .and_then(|link| link.redaction_authorization_ref.as_ref())
        .is_some_and(|reference| !matches!(reference,ErasureAuthorizationRef::Event(id) if id==&event.event_id))
    {
        return false;
    }
    let subject = receipt.subject.subject_ref.as_str();
    match (&event.kind, receipt.subject.kind) {
        (arkret_wire::EventKind::MessageRedact, ErasureSubjectKind::Event) => {
            arkret_wire::EventId::new(subject).is_ok_and(|target| {
                event
                    .payload
                    .get("message_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(arkret_wire::MessageId::from_event_id(&target).as_str())
            })
        }
        (
            arkret_wire::EventKind::Redaction,
            ErasureSubjectKind::Event | ErasureSubjectKind::Blob,
        ) => {
            event
                .payload
                .get("target_ref")
                .and_then(serde_json::Value::as_str)
                == Some(subject)
        }
        (arkret_wire::EventKind::RealmTombstone, ErasureSubjectKind::Realm) => {
            subject == realm.as_str()
        }
        _ => false,
    }
}

fn hidden_receipt() -> AppError {
    AppError::indistinguishable_not_found("erasure receipt not found")
}

fn receipt_key(issuer: &DidCoreId, id: &str) -> String {
    format!("erasure-receipt:lookup:{issuer}:{id}")
}

pub(crate) fn lookup_record(
    state: &AppState,
    package: &ErasureReceiptPackage,
    acceptance: ErasureReceiptAcceptance,
    authorized_requester_id: Option<DidCoreId>,
) -> Result<IdempotencyState, AppError> {
    let receipt = &package.receipt;
    let now = arkret_canonical::Timestamp::now();
    Ok(IdempotencyState {
        authenticated_actor: arkret_wire::ActorId::service(state.service_core_id()),
        operation: coland_services::jobs::INTERNAL_IDEMPOTENCY_OPERATION.to_owned(),
        idempotency_key: receipt_key(&receipt.issuer_id, &receipt.receipt_id),
        request_hash: package
            .computed_receipt_digest()
            .map_err(|e| AppError::internal(e.to_string()))?
            .to_string(),
        response_status: StatusCode::OK.as_u16() as i32,
        response_body: serde_json::to_value(StoredReceipt {
            package: package.clone(),
            acceptance,
            authorized_requester_id,
        })
        .map_err(|e| AppError::internal(e.to_string()))?,
        created_at: now,
        expires_at: now + jiff::SignedDuration::from_hours(3650 * 24),
    })
}

/// A feedback retry must use the exact signed local original, including
/// after an authority handoff. Never sign the material again on delivery.
pub(crate) async fn local_erasure_receipt(
    state: &AppState,
    receipt_id: &str,
) -> Result<Option<ErasureReceipt>, AppError> {
    let local = state.service_core_id();
    let Some(row) = state
        .jobs()
        .idempotency_record(&local, &receipt_key(&local, receipt_id))
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
    else {
        return Ok(None);
    };
    let stored: StoredReceipt =
        serde_json::from_value(row.response_body).map_err(|e| AppError::internal(e.to_string()))?;
    let receipt = &stored.package.receipt;
    if receipt.issuer_id != local
        || receipt.receipt_id != receipt_id
        || stored.acceptance.status != ErasureReceiptAcceptanceStatus::Accepted
        || stored.acceptance.receipt_id != receipt_id
        || stored.package.validate_bindings().is_err()
        || stored
            .package
            .computed_receipt_digest()
            .map_err(|e| AppError::internal(e.to_string()))?
            .as_str()
            != row.request_hash
        || verify_receipt_signatures(state, receipt).await? != (true, true)
    {
        return Err(AppError::internal(
            "local erasure evidence failed verification",
        ));
    }
    Ok(Some(stored.package.receipt))
}

pub(crate) async fn persist_issued_package(
    state: &AppState,
    package: &ErasureReceiptPackage,
    authorized_requester_id: &arkret_wire::DidCoreId,
) -> Result<(), AppError> {
    if package.receipt.issuer_id != state.service_core_id() {
        return Err(AppError::capability_denied(
            "issued erasure receipt belongs to another Station",
        ));
    }
    package
        .validate_bindings()
        .map_err(|error| AppError::internal(format!("issued erasure package invalid: {error}")))?;
    if verify_receipt_signatures(state, &package.receipt).await? != (true, true) {
        return Err(AppError::internal(
            "issued erasure receipt signature or authorization invalid",
        ));
    }
    let acceptance = ErasureReceiptAcceptance {
        status: ErasureReceiptAcceptanceStatus::Accepted,
        receipt_id: package.receipt.receipt_id.clone(),
    };
    let lookup = lookup_record(
        state,
        package,
        acceptance,
        Some(authorized_requester_id.clone()),
    )?;
    if let ErasureTrigger::Event { event_id } = &package.receipt.trigger {
        let original = state
            .authority_commits()
            .committed_event(event_id)
            .await
            .map_err(|_| tenure_unavailable())?
            .ok_or_else(tenure_unavailable)?;
        let realm = original
            .event
            .require_realm_id()
            .map_err(|_| tenure_unavailable())?;
        if !matches_event_trigger(state, &package.receipt, &original, &realm, false).await? {
            return Err(AppError::internal(
                "issued erasure trigger does not bind its subject",
            ));
        }
        return state
            .content_authority()
            .seal_event_erasure(&realm, &lookup)
            .await
            .map_err(|error| AppError::internal(error.to_string()));
    }
    state
        .request_receipts()
        .record_idempotency(&lookup)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?;
    let frozen = state
        .request_receipts()
        .idempotency_record(&state.service_core_id(), &lookup.idempotency_key)
        .await
        .map_err(|error| AppError::internal(error.to_string()))?
        .ok_or_else(|| AppError::internal("issued erasure receipt was not retained"))?;
    if frozen.request_hash != lookup.request_hash || frozen.response_body != lookup.response_body {
        return Err(AppError::conflict("issued erasure receipt changed")
            .with_wire_code("duplicate_conflict"));
    }
    Ok(())
}

/// A delivery acknowledgement is scoped to the authenticated outbound request.
/// It is never proof of erasure or an independent authority statement.
/// Only a typed response bound to this exact delivery can close or quarantine it.
pub(crate) fn verify_acknowledgement(
    state: &AppState,
    package: &ErasureReceiptPackage,
    destination: &arkret_wire::DidCoreId,
    response: &str,
) -> Result<ErasureReceiptSubmitResponseBody, String> {
    let outcome: ErasureReceiptSubmitResponseBody = serde_json::from_str(response)
        .map_err(|error| format!("erasure acknowledgement shape: {error}"))?;
    let receipt_id = match &outcome {
        ErasureReceiptSubmitResponseBody::Accepted(ack) => &ack.receipt_id,
        ErasureReceiptSubmitResponseBody::Rejected(rejection) => &rejection.receipt_id,
    };
    if receipt_id != &package.receipt.receipt_id
        || package.receipt.issuer_id != state.service_core_id()
        || destination == &package.receipt.issuer_id
    {
        return Err("erasure acknowledgement differs from the frozen delivery".into());
    }
    package.validate_bindings().map_err(|e| e.to_string())?;
    Ok(outcome)
}

fn required_header(req: &Request, name: &str) -> Result<String, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| AppError::param_invalid(format!("missing {name} header")))
}
