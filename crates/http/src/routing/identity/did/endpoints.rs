use super::*;

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.identity.webvh.document.get", tags("identity")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.identity.webvh.document.get"))]
pub(crate) async fn embedded_webvh_document(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let Some(record) = embedded_webvh_record_for_request(state, req, res).await else {
        return;
    };
    render_json_bytes(
        res,
        "application/did+json; charset=utf-8",
        &record.did_document,
    );
}
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.identity.webvh.witness.get", tags("identity")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.identity.webvh.witness.get"))]
pub(crate) async fn embedded_webvh_witness(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    serve_witness(depot,req,res).await
}
}

async fn serve_witness(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let Some(record) = embedded_webvh_record_for_request(state, req, res).await else {
        return;
    };
    // Publish the proof originals from the same durable record as the document.
    let empty = json!([]);
    let records = record
        .method_evidence
        .get("witness_records")
        .or_else(|| record.method_evidence.get("did_witness_json"))
        .unwrap_or(&empty);
    if !records.is_array() {
        render_error(
            res,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "invalid WebVH witness records",
        );
        return;
    }
    render_json_bytes(res, "application/json; charset=utf-8", records);
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.identity.webvh.log.get", tags("identity")];
#[tracing::instrument(skip_all, fields(op = "org.arkret.coland.identity.webvh.log.get"))]
pub(crate) async fn embedded_webvh_log(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    serve_log(depot,req,res).await
}
}

async fn serve_log(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    let Some(record) = embedded_webvh_record_for_request(state, req, res).await else {
        return;
    };
    let events = match state.dids().log_events(&record.did).await {
        Ok(events) => events,
        Err(error) => {
            tracing::error!(%error, "failed to read hosted WebVH history");
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to read did log",
            );
            return;
        }
    };
    if events.is_empty() {
        render_error(res, StatusCode::NOT_FOUND, "not_found", "did log not found");
        return;
    }
    let mut body = Vec::new();
    for event in events {
        let Ok(entry) = arkret_canonical::canonical_json_bytes(&event.operation) else {
            render_error(
                res,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "failed to encode did log",
            );
            return;
        };
        body.extend(entry);
        body.push(b'\n');
    }
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/jsonl; charset=utf-8".parse().unwrap(),
    );
    res.headers_mut().insert(
        header::CONTENT_LENGTH,
        body.len().to_string().parse().unwrap(),
    );
    res.write_body(body).ok();
}

// Native locator aliases carry the same bytes. Separate handlers keep the
// documented product operation IDs unique in OpenAPI.
#[handler]
pub(in crate::routing::identity) async fn native_log(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) {
    serve_log(depot, req, res).await
}

#[handler]
pub(in crate::routing::identity) async fn native_witness(
    depot: &mut Depot,
    req: &mut Request,
    res: &mut Response,
) {
    serve_witness(depot, req, res).await
}

fn unavailable() -> AppError {
    crate::app_error!(TemporarilyUnavailable, "hosted registration unavailable")
}

async fn original(
    state: &AppState,
    did: &arkret_wire::Did,
    status: IdentityCreationOperationStatus,
) -> Result<WebvhReceipt, AppError> {
    let (anchor, accepted_at) = state
        .persistence()
        .station_directory()
        .hosted_registration(did.as_str())
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(|| AppError::not_found("registration not found"))?;
    if anchor.did() != did {
        return Err(unavailable());
    }
    arkret_identity::validate_principal_registration_anchor(&anchor).map_err(|_| unavailable())?;
    Ok(WebvhReceipt {
        status,
        accepted_at,
        anchor,
    })
}

#[handler]
pub(in crate::routing) async fn read_webvh(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<WebvhReceipt> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    authenticate_account_authority_private_request(state, req)?;
    let request = req
        .parse_json::<WebvhReadRequest>()
        .await
        .map_err(|_| AppError::json_invalid("invalid private WebVH read"))?;
    if request.account_authority_id != trusted_account_authority_id(state).await? {
        return Err(AppError::not_found("registration not found"));
    }
    let receipt = original(
        state,
        &request.did,
        IdentityCreationOperationStatus::Duplicate,
    )
    .await?;
    receipt
        .validate_for_read(&request)
        .map_err(|_| unavailable())?;
    json_ok(receipt)
}

#[handler]
pub(in crate::routing) async fn admit_webvh(
    depot: &mut Depot,
    req: &mut Request,
) -> JsonResult<WebvhReceipt> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    authenticate_account_authority_private_request(state, req)?;
    let request = req
        .parse_json::<WebvhAdmitRequest>()
        .await
        .map_err(|_| AppError::json_invalid("invalid private WebVH registration"))?;
    if request.account_authority_id != trusted_account_authority_id(state).await? {
        return Err(AppError::not_found("registration not found"));
    }
    let verified = arkret_identity::validate_principal_registration_anchor(&request.anchor)
        .map_err(|_| AppError::schema_violation("invalid WebVH registration evidence"))?;
    let PrincipalRegistrationAnchor::WebvhRegistration {
        log_entries,
        witness_records,
        ..
    } = &request.anchor;
    let [entry] = log_entries.as_slice() else {
        return Err(AppError::schema_violation(
            "registration requires the single inception entry",
        ));
    };
    let location = arkret_identity::DidWebvhResolver::log_url(&verified.did)
        .ok()
        .and_then(|raw| url::Url::parse(&raw).ok())
        .ok_or_else(|| AppError::schema_violation("invalid WebVH location"))?;
    let public = state
        .service_identity_state()
        .identity()
        .ok_or_else(unavailable)?
        .public_base_url
        .as_url();
    let local_id = location
        .path_segments()
        .and_then(|mut s| s.nth(1))
        .unwrap_or_default();
    if local_id == "service"
        || webvh::normalize_webvh_local_id(local_id).as_deref() != Some(local_id)
        || location.host_str() != public.host_str()
        || location.port() != public.port()
        || !location.path().starts_with("/webvh/")
        || location.path_segments().map(|s| s.count()) != Some(3)
        || verified.principal_id == state.service_core_id()
    {
        return Err(AppError::capability_denied(
            "registration outside this Station's personal namespace",
        ));
    }
    let operation = serde_json::to_value(entry).map_err(|_| unavailable())?;
    let did = verified.did.to_string();
    let event_digest = verified.method_history_head.to_string();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let document = WebvhDocumentRecord {
        did: did.clone(),
        did_document: operation["state"].clone(),
        sequence: 1,
        key_log_head: Some(event_digest.clone()),
        method_evidence: json!({"mode":"self_hosted_personal","registration_anchor":request.anchor,"log_entries":log_entries,
            "witness_records":witness_records,"version_id":verified.did_version_id}),
        fetched_at: at,
        expires_at: at,
        updated_at: at,
    };
    let commit = state
        .dids()
        .commit_formal_log_operation(
            &state.config().trust_domain,
            None,
            document.clone(),
            WebvhLogRecord {
                did,
                event_digest,
                operation,
                sequence: 1,
                created_at: at,
            },
        )
        .await
        .map_err(|error| match error {
            coland_services::ServiceError::SchemaViolation(_) => {
                AppError::schema_violation("invalid WebVH document")
            }
            _ => unavailable(),
        })?;
    let conflict = || {
        crate::app_error!(
            CasConflict,
            "WebVH inception conflicts with an accepted original"
        )
    };
    let status = match commit {
        WebvhLogCommitOutcome::Accepted => IdentityCreationOperationStatus::Accepted,
        WebvhLogCommitOutcome::Duplicate => IdentityCreationOperationStatus::Duplicate,
        WebvhLogCommitOutcome::Conflict => return Err(conflict()),
    };
    let receipt = original(state, &verified.did, status).await?;
    receipt
        .validate_for_request(&request)
        .map_err(|_| conflict())?;
    if matches!(commit, WebvhLogCommitOutcome::Accepted) {
        state.dids().discard_cached_document(&verified.did);
        if let Err(error) = state.cache_resolved_did_document(document) {
            tracing::warn!(%error, "could not cache hosted WebVH inception");
        }
    }
    json_ok(receipt)
}
