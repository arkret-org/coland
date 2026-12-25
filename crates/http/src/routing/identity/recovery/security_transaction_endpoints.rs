use arkret_models_crypto::RecoveryTransactionCreateRequestBody;
use arkret_wire::{ActorId, DidCoreId, SchemaId};
use ed25519_dalek::Signer as _;

use super::*;

fn transaction_account(request: &SecurityTransactionCreateRequestBody) -> &arkret_wire::AccountId {
    match request {
        SecurityTransactionCreateRequestBody::Recovery(request) => {
            &request.recovery_receipt.account_id
        }
    }
}

fn recovery_transaction_session_id(
    request: &SecurityTransactionCreateRequestBody,
) -> Option<&arkret_identifiers::RecoverySessionId> {
    match request {
        SecurityTransactionCreateRequestBody::Recovery(request) => {
            Some(&request.recovery_receipt.recovery_session_id)
        }
    }
}

async fn enforce_recovery_grant_transaction_binding(
    state: &AppState,
    session: &SessionRecord,
    recovery_session_id: Option<&arkret_identifiers::RecoverySessionId>,
) -> Result<(), AppError> {
    let Some(grant) = session.session_grant.as_ref().filter(|grant| {
        grant.credential_class
            == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
    }) else {
        return Ok(());
    };
    let recovery_session_id = recovery_session_id
        .ok_or_else(|| AppError::capability_denied("missing recovery session binding"))?;
    let recovery = state
        .recovery_sessions()
        .session(recovery_session_id.as_str())
        .await
        .map_err(recovery_service_error)?
        .ok_or_else(|| AppError::not_found("recovery session not found"))?;
    if recovery.principal_id.as_str() != session.actor
        || recovery.station_id.as_str() != session.audience
        || recovery.requesting_device_id.as_str() != session.require_human_device_id()
        || recovery.session_grant_ref.issuer_id != grant.issuer_id
        || recovery.session_grant_ref.id != grant.id
        || recovery.session_grant_cnf_jkt != grant.cnf_jkt
    {
        return Err(AppError::capability_denied(
            "security transaction recovery session does not match the presented recovery grant",
        ));
    }
    Ok(())
}

async fn load_owned_security_transaction(
    state: &AppState,
    session: &SessionRecord,
    transaction_id: &str,
) -> Result<SecurityTransactionRecord, AppError> {
    TransactionId::new(transaction_id.to_owned())
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let record = state
        .security_transactions()
        .transaction(transaction_id)
        .await
        .map_err(recovery_service_error)?
        .ok_or_else(|| AppError::not_found("security transaction not found"))?;
    let transaction_actor =
        transaction_account_actor(record.resource.account_id(), &state.service_core_id())?;
    let session_actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, session)?;
    if transaction_actor != session_actor {
        // The standard read contract deliberately makes an invisible
        // transaction indistinguishable from a missing one.
        return Err(AppError::not_found("security transaction not found"));
    }
    let recovery_session_id = match &record.resource {
        SecurityTransaction::Recovery(completion) => {
            Some(&completion.recovery_receipt.recovery_session_id)
        }
    };
    enforce_recovery_grant_transaction_binding(state, session, recovery_session_id).await?;
    if let SecurityTransaction::Recovery(completed) = &record.resource
        && session.require_human_device_id() != completed.recovery_receipt.new_device_id.as_str()
    {
        return Err(AppError::not_found("security transaction not found"));
    }
    Ok(record)
}

fn transaction_account_actor(
    account_id: &AccountId,
    local_station_id: &DidCoreId,
) -> Result<ActorId, AppError> {
    // The coordinator of a Station-local transaction is `account_id.station_id`
    // and nothing else. Never substitute the current Station for a foreign one.
    if &account_id.station_id != local_station_id {
        return Err(AppError::not_found("security transaction not found"));
    }
    Ok(ActorId::account(account_id.clone()))
}

pub(crate) async fn verify_device_revoke_approval(
    state: &AppState,
    approval: &arkret_models_crypto::DeviceRevokeApproval,
) -> Result<(), AppError> {
    approval
        .validate_structural()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    let issuer = crate::routing::events::peer::trusted_account_authority_id(state).await?;
    if approval.issuer_id != issuer || approval.station_id != state.service_core_id() {
        return Err(AppError::capability_denied(
            "Device revocation approval issuer or Station mismatch",
        ));
    }
    let bytes = approval
        .signing_bytes()
        .map_err(|e| AppError::schema_violation(e.to_string()))?;
    if !crate::routing::call_admission::verify_authority_signature(
        state,
        &issuer,
        approval.issued_at,
        &approval.verification_method,
        approval.signature.as_str(),
        &bytes,
    )
    .await?
    {
        return Err(crate::app_error!(
            SignatureInvalid,
            "invalid Account Authority device revocation signature"
        ));
    }
    Ok(())
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.security_transaction.command.create",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(
    skip_all,
    fields(op = "ak.self.security_transaction.command.create.v1")
)]
pub(super) async fn security_transaction_create(
    aa: AuthArgs,
    body: JsonBody<SecurityTransactionCreateRequestBody>,
    depot: &mut Depot,
    res: &mut Response,
    req: &mut Request,
) -> JsonResult<arkret_models_crypto::SecurityTransactionCreateResponseBody> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let session = aa.authenticated_session(state, req).await?;
    let request = body.into_inner();
    let session_actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    if ActorId::account(transaction_account(&request).clone()) != session_actor {
        return Err(crate::app_error!(
            CapabilityDenied,
            "security transaction account_id does not match the authenticated account",
        )
        .with_internal_reason("security_transaction_principal_isolation"));
    }
    enforce_recovery_grant_transaction_binding(
        state,
        &session,
        recovery_transaction_session_id(&request),
    )
    .await?;
    let SecurityTransactionCreateRequestBody::Recovery(recovery) = request;
    submit_recovery_unit(state, &session, recovery, res).await
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "ak.self.security_transaction.resource.get",
        tags("identity")
    )
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
#[tracing::instrument(skip_all, fields(op = "ak.self.security_transaction.resource.get.v1"))]
pub(super) async fn security_transaction_get(
    aa: AuthArgs,
    transaction_id: PathParam<String>,
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<SecurityTransaction> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let transaction_id = transaction_id.into_inner();
    if crate::routing::events::peer::authenticate_account_authority_private_request(state, req)
        .is_ok()
    {
        let issuer = crate::routing::events::peer::trusted_account_authority_id(state).await?;
        let record = state
            .security_transactions()
            .transaction(&transaction_id)
            .await
            .map_err(recovery_service_error)?
            .ok_or_else(|| AppError::not_found("security transaction not found"))?;
        let completed = record
            .recovery()
            .map_err(|_| AppError::not_found("security transaction not found"))?;
        completed
            .validate_structural()
            .map_err(|e| AppError::internal(e.to_string()))?;
        if completed.account_id.station_id != state.service_core_id()
            || completed.recovery_receipt.session_grant_ref.issuer_id != issuer
        {
            return Err(AppError::not_found("security transaction not found"));
        }
        // Only immutable Recovery evidence is available on this existing
        // registered channel. This does not activate an Account or authorize
        // an issuer outcome; the AA independently verifies fresh current PoP.
        return json_ok(record.resource);
    }
    let record = load_owned_security_transaction(
        state,
        &aa.authenticated_session(state, req).await?,
        &transaction_id,
    )
    .await?;
    json_ok(record.resource)
}
fn recovery_receipt_validation_error(error: arkret_wire::WireError) -> AppError {
    match error {
        arkret_wire::WireError::ProtocolReason {
            code: code @ arkret_wire::ErrorCode::FailedPrecondition,
            reason: reason @ arkret_wire::ReasonCode::DeviceReanchorAuthorityMismatch,
            message,
        } => AppError::from_rejection(code, message).with_reason_code(reason.as_str()),
        error => AppError::schema_violation(error.to_string()),
    }
}

/// The replacement device submits the signed recovery receipt. The Station
/// signs consecutive PCR StreamCommits for the prepared Events, then stores
/// both Commits, session consumption and terminal result in one transaction.
/// One signed R is the complete Recovery request. A first successful write
/// publishes both native Events, their consecutive Commits and C atomically.
async fn submit_recovery_unit(
    state: &AppState,
    session: &SessionRecord,
    request: RecoveryTransactionCreateRequestBody,
    res: &mut Response,
) -> JsonResult<arkret_models_crypto::SecurityTransactionCreateResponseBody> {
    request
        .validate()
        .map_err(recovery_receipt_validation_error)?;
    let receipt = &request.recovery_receipt;
    let canonical_request = arkret_canonical::canonical_json_bytes(
        &SecurityTransactionCreateRequestBody::Recovery(request.clone()),
    )
    .map_err(|e| AppError::param_invalid(e.to_string()))?;
    if let Some(existing) = state
        .security_transactions()
        .transaction(receipt.transaction_id.as_str())
        .await
        .map_err(recovery_service_error)?
    {
        // The authenticated current reader is checked before disclosing the
        // immutable first result; accepted history does not renew a grant.
        let existing = load_owned_security_transaction(
            state,
            session,
            existing.resource.transaction_id().as_str(),
        )
        .await?;
        if existing.canonical_request != canonical_request {
            return Err(AppError::conflict(
                "Recovery transaction already accepted different full signed R bytes",
            )
            .with_wire_code("duplicate_conflict"));
        }
        let completion = existing
            .recovery()
            .map_err(|e| AppError::conflict(e.to_string()))?;
        res.status_code(StatusCode::OK);
        return json_ok(
            arkret_models_crypto::SecurityTransactionCreateResponseBody::Recovery(Box::new(
                arkret_models_crypto::RecoveryCreateResponseBody::from_completion(completion),
            )),
        );
    }
    let grant = session
        .session_grant
        .as_ref()
        .filter(|g| {
            g.credential_class
                == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
        })
        .ok_or_else(|| {
            AppError::capability_denied(
                "first Recovery admission requires its original recovery_session grant",
            )
        })?;
    if receipt.session_grant_ref.issuer_id != grant.issuer_id
        || receipt.session_grant_ref.id != grant.id
        || receipt.session_grant_cnf_jkt.as_str() != grant.cnf_jkt
        || receipt.new_device_id.as_str() != session.require_human_device_id()
    {
        return Err(AppError::capability_denied(
            "Recovery R differs from its authenticated grant/holder/candidate",
        ));
    }
    let recovery_session = state
        .recovery_sessions()
        .session(receipt.recovery_session_id.as_str())
        .await
        .map_err(recovery_service_error)?
        .ok_or_else(|| AppError::not_found("recovery session not found"))?;
    // A completed session can only recover an existing immutable outcome.
    if recovery_session.state != coland_storage::RecoverySessionLifecycle::Verified {
        return Err(AppError::capability_denied(
            "Recovery session has no fresh admission authority",
        ));
    }
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    receipt
        .validate_for_session(
            &super::session_endpoints::typed_recovery_session_state(state, &recovery_session)
                .await?,
            now,
        )
        .map_err(recovery_receipt_validation_error)?;
    let summary = recovery_proof_summary(&recovery_session)
        .ok_or_else(|| AppError::conflict("verified proof summary unavailable"))?;
    if receipt.started_at != recovery_session.created_at || summary != receipt.proof_summary {
        return Err(AppError::conflict(
            "Recovery R changed the verified proof summary or Session start",
        ));
    }
    validate_frozen_session_policy(state, &recovery_session, None).await?;
    let principal = state
        .principal_directory()
        .principal_resolution_by_account_id(&receipt.account_id)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::conflict("accepted principal resolution unavailable"))?;
    let expected_method = recovery_device_verification_method(
        &principal.projection.did,
        &receipt.account_id,
        &receipt.new_device_id,
    )?;
    let multibase = recovery_session
        .requesting_device_public_key_did
        .strip_prefix("did:key:")
        .ok_or_else(|| AppError::schema_violation("verified candidate key is not did:key"))?;
    arkret_signatures::recovery::verify_recovery_receipt(
        receipt,
        &expected_method,
        &arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        },
    )
    .map_err(|e| AppError::capability_denied(e.to_string()))?;
    super::validation::validate_recovery_receipt_completed_at(receipt.completed_at, now)?;
    let authority = state
        .authority_commits()
        .current_authority(&recovery_session.authority_context.realm_id)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::conflict("PCR authority missing"))?;
    if authority.service_id != state.service_core_id()
        || authority.generation != recovery_session.authority_context.authority_generation
        || authority.authority_ref != recovery_session.authority_context.authority_ref
    {
        return Err(AppError::conflict(
            "PCR authority changed after the Session was frozen",
        ));
    }
    let (predecessor, predecessor_at) = state
        .authority_commits()
        .stream_head_with_committed_at(&recovery_session.accepted_stream_head.stream_ref)
        .await
        .map_err(|e| AppError::internal(e.to_string()))?
        .ok_or_else(|| AppError::conflict("PCR accepted predecessor missing"))?;
    let now = coland_storage::clamp_monotonic_committed_at(now, Some(predecessor_at))
        .map_err(|e| AppError::conflict(e.to_string()))?;
    if predecessor != recovery_session.accepted_stream_head
        || predecessor.commit_id != receipt.recovery_unit.predecessor_ref
    {
        return Err(AppError::conflict(
            "PCR accepted predecessor changed after the Session was frozen",
        ));
    }
    let method = arkret_wire::DidUrl::new(
        crate::routing::federation::federation_service_signature_key_id(
            state.service_did().as_str(),
        ),
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    let commits = state
        .authority_commits()
        .prepare_recovery_unit_commits(
            &receipt.recovery_unit.events,
            &authority,
            &predecessor,
            method.clone(),
            state.station_signing_key().as_ref(),
            now,
        )
        .map_err(|e| AppError::internal(e.to_string()))?;
    let committed_ref =
        |item: &coland_storage::AuthorityCommitTransaction| arkret_wire::CommittedEventRef {
            event_id: item.event.event_id.clone(),
            commit_id: item.commit.commit_id.clone(),
            stream_ref: item.commit.stream_ref.clone(),
            stream_position: item.commit.stream_position,
        };
    let unsigned = arkret_wire::UnsignedRecoveryCompletionAttestation::new(
        arkret_wire::UnsignedRecoveryCompletionAttestationBody {
            transaction_id: receipt.transaction_id.clone(),
            account_id: receipt.account_id.clone(),
            recovery_session_id: receipt.recovery_session_id.clone(),
            terminal_receipt_id: receipt.receipt_id.clone(),
            terminal_receipt_digest: receipt
                .receipt_digest()
                .map_err(|e| AppError::internal(e.to_string()))?,
            replacement_device_id: receipt.new_device_id.clone(),
            new_device_generation: receipt.new_device_generation,
            completed_at: now,
            reanchor_event_ref: committed_ref(&commits[0]),
            device_authorization_event_ref: committed_ref(&commits[1]),
        },
        method,
    )
    .map_err(|e| AppError::internal(e.to_string()))?;
    let signature = state.station_signing_key().sign(
        &unsigned
            .signing_bytes()
            .map_err(|e| AppError::internal(e.to_string()))?,
    );
    let completion_attestation = unsigned
        .attach_signature(
            arkret_wire::Base64UrlString::new(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
                .map_err(|e| AppError::internal(e.to_string()))?,
        )
        .map_err(|e| AppError::internal(e.to_string()))?;
    let resource =
        SecurityTransaction::Recovery(arkret_models_crypto::RecoveryTransactionCompletion {
            transaction_id: receipt.transaction_id.clone(),
            kind: arkret_models_crypto::SecurityTransactionKind::Recovery,
            account_id: receipt.account_id.clone(),
            created_at: now,
            recovery_receipt: receipt.clone(),
            completion_attestation,
        });
    let lock = crate::routing::identity::device_generation::device_generation_admission_lock(
        receipt.account_id.principal_id.as_str(),
    );
    let _guard = lock.lock().await;
    let accepted = state
        .security_transactions()
        .commit_recovery_unit(coland_services::identity::RecoveryUnitCommitWrite {
            transaction: SecurityTransactionRecord {
                canonical_request,
                resource,
            },
            verified_session: recovery_session,
            predecessor,
            commits,
            queued_at: now,
        })
        .await
        .map_err(recovery_service_error)?;
    let completion = accepted
        .recovery()
        .map_err(|e| AppError::internal(e.to_string()))?;
    res.status_code(StatusCode::OK);
    json_ok(
        arkret_models_crypto::SecurityTransactionCreateResponseBody::Recovery(Box::new(
            arkret_models_crypto::RecoveryCreateResponseBody::from_completion(completion),
        )),
    )
}

/// The accepted Account DID identifies the candidate method; the session's
/// frozen replacement key supplies its unit-local verification material.
fn recovery_device_verification_method(
    accepted_did: &arkret_wire::Did,
    account: &AccountId,
    device_id: &DeviceId,
) -> Result<DidUrl, AppError> {
    if arkret_wire::project_did_to_core_id(accepted_did)
        .map_err(|error| AppError::internal(error.to_string()))?
        != account.principal_id
    {
        return Err(AppError::conflict(
            "accepted recovery DID differs from the Account principal",
        ));
    }
    DidUrl::new(format!("{accepted_did}#{device_id}"))
        .map_err(|error| AppError::internal(error.to_string()))
}

#[cfg(test)]
fn verify_recovery_event_proof(
    event: &arkret_wire::Event,
    account: &AccountId,
    verification_method: &DidUrl,
    frozen_key: &ed25519_dalek::VerifyingKey,
) -> Result<(), AppError> {
    if event.actor_id != ActorId::account(account.clone()) || event.executed_by.is_some() {
        return Err(AppError::conflict(
            "recovery Event is not authored by the exact Account",
        ));
    }
    let digest_suite = arkret_canonical::DigestSuite::Sha256;
    event
        .verify_event_id_matches_content_with_digest_suite(digest_suite)
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    let proof = event
        .producer_proof
        .as_ref()
        .ok_or_else(|| AppError::param_invalid("recovery Event has no producer proof"))?;
    proof
        .validate_production()
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    if &proof.verification_method != verification_method {
        return Err(AppError::conflict(
            "recovery Event signer differs from the accepted Account device method",
        ));
    }
    let envelope = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(event)
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &envelope,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: frozen_key.to_bytes().to_vec(),
        },
        digest_suite,
    )
    .map_err(|error| {
        AppError::conflict(format!(
            "replacement device Event proof is invalid: {error}"
        ))
    })
}

fn security_transaction_service_error(error: coland_services::ServiceError) -> AppError {
    if error.kind() == coland_services::ServiceErrorKind::Conflict
        && error.detail().contains("different canonical bytes")
    {
        AppError::conflict(error.detail()).with_wire_code("duplicate_conflict")
    } else {
        recovery_service_error(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core(name: &str) -> DidCoreId {
        DidCoreId::new(format!("ak:did_core:web:{name}.example")).unwrap()
    }

    #[test]
    fn recovery_event_method_is_bound_to_the_accepted_account_and_frozen_key() {
        let account = AccountId::new(core("alice"), core("station-a"));
        let accepted_did = arkret_wire::Did::new("did:web:alice.example").unwrap();
        let device = DeviceId::new("ak:device:01964137-0000-7000-8000-000000000001").unwrap();
        let expected =
            recovery_device_verification_method(&accepted_did, &account, &device).unwrap();
        let seed = [73; 32];
        let key = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x52; 32],
        ));
        let signed = |method: DidUrl, author: &AccountId, signing_seed| {
            coland_test_support::device_authorization_history::sign_event(
                arkret_wire::test_support::raw_event(
                    arkret_wire::EventKind::MessageCreate.as_str(),
                    arkret_wire::ScopeRef::Realm {
                        realm_id: realm.clone(),
                    },
                    author.principal_id.clone(),
                    author.station_id.clone(),
                    json!({}),
                )
                .unwrap(),
                method,
                signing_seed,
            )
        };
        let event = signed(expected.clone(), &account, seed);
        verify_recovery_event_proof(&event, &account, &expected, &key).unwrap();
        let another_key = ed25519_dalek::SigningKey::from_bytes(&[74; 32]).verifying_key();
        assert!(verify_recovery_event_proof(&event, &account, &expected, &another_key).is_err());
        for method in [
            "did:web:alice.example#ak:device:01964137-0000-7000-8000-000000000003",
            "did:web:bob.example#ak:device:01964137-0000-7000-8000-000000000001",
            "did:key:z6MkrJVnaZkeFzdQyMZuW7Lh1UmCXySXy3yw8DabJVmVZdtv#z6MkrJVnaZkeFzdQyMZuW7Lh1UmCXySXy3yw8DabJVmVZdtv",
        ] {
            let event = signed(DidUrl::new(method).unwrap(), &account, seed);
            assert!(verify_recovery_event_proof(&event, &account, &expected, &key).is_err());
        }
        let other_station = AccountId::new(account.principal_id.clone(), core("station-b"));
        let event = signed(expected.clone(), &other_station, seed);
        assert!(verify_recovery_event_proof(&event, &account, &expected, &key).is_err());
        assert!(
            recovery_device_verification_method(
                &arkret_wire::Did::new("did:web:bob.example").unwrap(),
                &account,
                &device,
            )
            .is_err()
        );
    }

    #[test]
    fn transaction_account_binding_rejects_a_foreign_coordinator() {
        let principal = core("alice");
        let local = core("station-a");
        let foreign = core("station-b");
        let local_account = AccountId::new(principal.clone(), local.clone());
        let actor = transaction_account_actor(&local_account, &local).unwrap();
        assert_eq!(
            actor,
            ActorId::account(AccountId::new(principal.clone(), local.clone()))
        );
        // The coordinator is `account_id.station_id` and nothing else, so an
        // account at another Station is invisible here rather than adopted.
        let foreign_account = AccountId::new(principal.clone(), foreign.clone());
        assert!(transaction_account_actor(&foreign_account, &local).is_err());
        assert_ne!(
            actor,
            transaction_account_actor(&foreign_account, &foreign).unwrap()
        );
    }
}
