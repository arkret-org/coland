use super::*;

/// Submit only the caller-signed Event effects listed in an Applet revoke
/// plan. The Applet endpoint has already bound each submission to the current
/// plan; the ordinary self authority port still verifies its producer and
/// commits the Event, covering StreamCommit, and current result together.
pub(in crate::routing) fn submit_applet_revoke_event_submission<'a>(
    state: &'a AppState,
    session: &'a SessionRecord,
    submission: arkret_wire::EventAdmissionSubmission,
) -> std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<SubmittedEventOutcome, SubmitOneError>> + Send + 'a,
    >,
> {
    Box::pin(async move {
        submission.validate().map_err(|error| {
            SubmitOneError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                format!("invalid Applet revoke Event submission: {error}"),
            )
        })?;
        let event = &submission.event;
        if !matches!(
            event.kind,
            arkret_wire::EventKind::CapabilityRevoke | arkret_wire::EventKind::MemberState
        ) || !matches!(&event.scope_ref, arkret_wire::ScopeRef::Realm { .. })
        {
            return Err(SubmitOneError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "schema_violation",
                "Applet revoke effects require an exact Realm-scope CapabilityRevoke or MemberState Event",
            ));
        }
        let request = arkret_wire::AuthoritySubmitRequestBody::Event(submission.clone());
        let event_id = event.event_id.to_string();
        let outcome = state
            .authority()
            .submit_self_event(session, submission)
            .await
            .map_err(guarded_unit_error)?;
        outcome.validate_for_request(&request).map_err(|error| {
            SubmitOneError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                format!("Applet revoke authority outcome is invalid: {error}"),
            )
        })?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted { status, .. } = outcome else {
            return Err(SubmitOneError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "guarded Applet revoke Event unit returned a non-accepted outcome",
            ));
        };
        Ok(SubmittedEventOutcome {
            event_id,
            duplicate: status == arkret_wire::AuthorityCommitStatus::Duplicate,
        })
    })
}

/// Map a guarded unit failure onto the registered top-level wire codes.
fn guarded_unit_error(error: coland_services::ServiceError) -> SubmitOneError {
    use coland_services::ServiceError;
    use coland_storage::ConflictCode;
    let message = error.to_string();
    let (status, code) = match &error {
        ServiceError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        ServiceError::SchemaViolation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "schema_violation"),
        ServiceError::MlsApprovalShortfall(_) => (
            crate::error::error_http_status(arkret_wire::ErrorCode::ClaimRequired),
            arkret_wire::ErrorCode::CLAIM_REQUIRED,
        ),
        ServiceError::UnsupportedEventKind(_) => (
            StatusCode::NOT_IMPLEMENTED,
            arkret_wire::ReasonCode::UNSUPPORTED_EVENT_KIND,
        ),
        ServiceError::Conflict(_) => match error.conflict_code() {
            Some(ConflictCode::CallAlreadyAnswered) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::CALL_ALREADY_ANSWERED,
            ),
            Some(ConflictCode::DuplicateConflict) => (StatusCode::CONFLICT, "duplicate_conflict"),
            Some(ConflictCode::StateEntryLimitExceeded) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::STATE_ENTRY_LIMIT_EXCEEDED,
            ),
            Some(ConflictCode::SnapshotCapacityExceeded) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::SNAPSHOT_CAPACITY_EXCEEDED,
            ),
            Some(ConflictCode::TemporarilyUnavailable) => {
                (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
            }
            // Producer, authority-cut and admission refusals: the caller has
            // no current authority to append this Event.
            _ => (StatusCode::FORBIDDEN, "capability_denied"),
        },
        ServiceError::Database(_) | ServiceError::Internal(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    SubmitOneError::new(status, code, message)
}
