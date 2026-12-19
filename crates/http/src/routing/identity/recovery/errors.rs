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
    // Contention is a retryable observation, never a completed Recovery
    // refusal or an internal failure. Diesel currently exposes PostgreSQL's
    // lock timeout as an unclassified database error with its primary text.
    if error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable)
        || (error.kind() == coland_services::ServiceErrorKind::Database
            && error
                .detail()
                .contains("canceling statement due to lock timeout"))
    {
        return crate::app_error!(
            TemporarilyUnavailable,
            "Recovery authority is busy; retry the exact request"
        );
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_lock_contention_is_retryable() {
        for error in [
            PersistenceError::Database("canceling statement due to lock timeout".into()),
            PersistenceError::Conflict("temporarily_unavailable: concurrent writer".into()),
        ] {
            let response = recovery_store_error(error);
            assert_eq!(response.wire_code(), "temporarily_unavailable");
            assert_eq!(
                response.http_status(),
                salvo::http::StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let unexpected = recovery_store_error(PersistenceError::Database(
            "unexpected storage failure".into(),
        ));
        assert_eq!(unexpected.wire_code(), "internal_error");
    }
}
