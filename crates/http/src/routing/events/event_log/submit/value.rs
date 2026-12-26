use super::*;

/// Map a guarded unit failure onto the registered top-level wire codes.
pub(in crate::routing) fn guarded_unit_error(
    error: coland_services::ServiceError,
) -> SubmitOneError {
    use coland_services::ServiceError;
    use coland_storage::ConflictCode;
    let message = error.to_string();
    let (status, code) = match &error {
        ServiceError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        ServiceError::SchemaViolation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "schema_violation"),
        ServiceError::MlsApprovalShortfall(problem) => {
            return SubmitOneError::Rejected {
                error: Box::new(crate::error::AppError::from_frozen_problem(
                    (**problem).clone(),
                )),
                details: None,
            };
        }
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
            Some(ConflictCode::RedactionProfilePathLocked) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::REDACTION_PRESERVE_NOT_STRICT_SUBSET,
            ),
            Some(ConflictCode::RedactionPreserveInvalidPath) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                arkret_wire::ReasonCode::REDACTION_PRESERVE_INVALID_PATH,
            ),
            Some(ConflictCode::BackupRevisionStale) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::BACKUP_REVISION_STALE,
            ),
            Some(ConflictCode::SupersededSeriesLimitExceeded) => (
                StatusCode::CONFLICT,
                arkret_wire::ReasonCode::SUPERSEDED_SERIES_LIMIT_EXCEEDED,
            ),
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
