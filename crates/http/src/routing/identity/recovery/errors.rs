use super::*;

pub(super) fn stored_recovery_type_error(context: &str, error: impl std::fmt::Display) -> AppError {
    AppError::internal(format!("stored recovery {context} invalid: {error}"))
}

pub(super) fn recovery_session_store_error(error: PersistenceError) -> AppError {
    if error.conflict_code() == Some(coland_storage::ConflictCode::RecoverySessionAlreadyExists) {
        AppError::conflict(error.detail()).with_internal_reason("recovery_session_conflict")
    } else {
        recovery_store_error(error)
    }
}

pub(super) fn recovery_store_error(error: PersistenceError) -> AppError {
    match error.kind() {
        coland_services::ServiceErrorKind::Conflict => AppError::conflict(error.detail()),
        coland_services::ServiceErrorKind::NotFound => AppError::not_found(error.detail()),
        coland_services::ServiceErrorKind::Database => AppError::internal(format!(
            "recovery persistence database error: {}",
            error.detail()
        )),
        coland_services::ServiceErrorKind::SchemaViolation => {
            AppError::schema_violation(error.detail())
        }
        coland_services::ServiceErrorKind::Internal => AppError::internal(error.detail()),
        coland_services::ServiceErrorKind::UnsupportedEventKind => {
            crate::app_error!(UnsupportedEventKind, error.detail())
        }
    }
}

pub(super) fn recovery_service_error(error: coland_services::ServiceError) -> AppError {
    recovery_store_error(error)
}
