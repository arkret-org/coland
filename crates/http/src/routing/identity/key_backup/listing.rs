//! Bounded current-pointer discovery and indexed metadata pages.
use arkret_models_crypto::{BackupActiveSeriesState, KeyBackupsListQuery};
use arkret_server::{CursorAuthority, CursorBindingContext};
use coland_services::identity::{KeyBackupListPosition, KeyBackupListQuery as StorageQuery};

use super::*;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PagePosition {
    revision: i64,
    after: KeyBackupListPosition,
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(operation_id = "ak.self.keys.backup.read.list", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn list_key_backups(
    aa: AuthArgs,
    _cursor: QueryParam<String, false>,
    _series_id: QueryParam<String, false>,
    _backup_kind: QueryParam<String, false>,
    _limit: QueryParam<u32, false>,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<arkret_models_applet::KeysBackupsListResponseBody> {
    let raw_query = req.uri().query().unwrap_or_default();
    let parameters = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
        url::form_urlencoded::parse(raw_query.as_bytes()),
    )
    .map_err(|error| classify_backup_list_query_error(raw_query, error))?;
    let account_query = match parameters {
        arkret_models_crypto::KeysBackupsListParameters::Sidecar(query) => {
            let state = depot.get_typed::<AppState>().expect("state injected");
            let session = aa.authenticated_session(state, req).await?;
            let input = super::sidecar::writer(state, &session).await?;
            let (result, guard) = state
                .private_backup()
                .prepare_sidecar_backup(&input, &query.realm_id)
                .await
                .map_err(super::storage_error)?;
            return coland_http::result::guarded_json_ok(
                arkret_models_applet::KeysBackupsListResponseBody::Sidecar(result),
                Some(guard),
            );
        }
        arkret_models_crypto::KeysBackupsListParameters::SidecarCapture(query) => {
            let state = depot.get_typed::<AppState>().expect("state injected");
            let session = aa.authenticated_session(state, req).await?;
            let input = super::sidecar::writer(state, &session).await?;
            let (result, guard) = state
                .private_backup()
                .prepare_sidecar_capture(&input, &query)
                .await
                .map_err(super::storage_error)?;
            return coland_http::result::guarded_json_ok(
                arkret_models_applet::KeysBackupsListResponseBody::SidecarCapture(result),
                Some(guard),
            );
        }
        arkret_models_crypto::KeysBackupsListParameters::Account(query) => query,
    };
    if depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .is_ok()
        || req.headers().contains_key("source-service-id")
    {
        return Err(AppError::capability_denied(
            "native backup role requires its exact native purpose",
        ));
    }
    let session = {
        let state = depot.get_typed::<AppState>().expect("state injected");
        aa.authenticated_session(state, req).await?
    };
    list(
        session,
        account_query,
        depot,
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
    )
    .await
    .and_then(|(page, guard)| {
        coland_http::result::guarded_json_ok(
            arkret_models_applet::KeysBackupsListResponseBody::Account(page),
            guard,
        )
    })
}

crate::extension_operations::extension_endpoint! { ["org.arkret.coland.admin.key_backups.query.list", tags("admin")];
pub(crate) async fn list_key_backups_admin(
    admin: crate::routing::admin::AdminAuth,
    cursor: QueryParam<String, false>,
    series_id: QueryParam<String, false>,
    backup_kind: QueryParam<String, false>,
    limit: QueryParam<u32, false>,
    depot: &mut Depot,
) -> JsonResult<KeysBackupsPage> {
    let session = admin.session()?;
    let limit_val = limit.into_inner();
    if let Some(n) = limit_val
        && !(1..=200).contains(&n)
    {
        return Err(AppError::param_invalid("backup page limit must be 1..200"));
    }
    let query = KeyBackupsListQuery {
        series_id: series_id
            .into_inner()
            .map(arkret_wire::BackupSeriesId::new)
            .transpose()
            .map_err(|error| AppError::param_invalid(error.to_string()))?,
        backup_kind: backup_kind
            .into_inner()
            .map(|kind| BackupKind::try_from(kind.as_str()))
            .transpose()
            .map_err(AppError::param_invalid)?,
        cursor: cursor
            .into_inner()
            .map(arkret_wire::Cursor::new)
            .transpose()
            .map_err(|error| {
                crate::app_error!(InvalidRequest, error.to_string())
                    .with_reason_code(arkret_wire::ReasonCode::CURSOR_INVALID)
            })?,
        limit: limit_val,
    };
    list(
        session,
        query,
        depot,
        "org.arkret.coland.admin.key_backups.query.list",
    )
    .await
    .and_then(|(page, _)| json_ok(page))
}
}

fn classify_backup_list_query_error(raw_query: &str, error: arkret_wire::WireError) -> AppError {
    let mut pairs = std::collections::BTreeMap::new();
    let mut duplicate = false;
    for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if pairs.insert(k.into_owned(), v.into_owned()).is_some() {
            duplicate = true;
        }
    }
    let cursor_only_syntax_error = !duplicate
        && pairs.contains_key("cursor")
        && !pairs.contains_key("realm_id")
        && !pairs.contains_key("start_event_id")
        && !pairs.contains_key("query_kind")
        && pairs
            .keys()
            .all(|k| matches!(k.as_str(), "series_id" | "backup_kind" | "cursor" | "limit"))
        && arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
            pairs.iter().filter(|(k, _)| k.as_str() != "cursor"),
        )
        .is_ok();
    let reason = if cursor_only_syntax_error {
        arkret_wire::ReasonCode::CURSOR_INVALID
    } else {
        arkret_wire::ReasonCode::QUERY_INVALID
    };
    crate::app_error!(InvalidRequest, error.to_string()).with_reason_code(reason)
}

/// `session` is the caller already authenticated by the wrapping endpoint
/// (the self bearer path or the `RequireAdmin` gate).
async fn list(
    session: coland_services::identity::SessionIdentityState,
    mut query: KeyBackupsListQuery,
    depot: &mut Depot,
    operation: &str,
) -> Result<
    (
        KeysBackupsPage,
        Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>,
    ),
    AppError,
> {
    let state = depot.get_typed::<AppState>().expect("state injected");
    crate::routing::events::require_agent_session_scope(
        &session,
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
    )?;
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let account = actor
        .as_account_id()
        .ok_or_else(|| AppError::not_found("account backups unavailable"))?;
    let limit = query.limit.unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(AppError::param_invalid("backup page limit must be 1..200"));
    }
    query.limit = Some(limit);
    let decoded = query
        .cursor
        .as_ref()
        .map(|token| CursorAuthority::decode_stream(token.as_str()).map_err(cursor_authority_error))
        .transpose()?;
    // Recovery authentication has already bound a verified, unexpired session
    // and policy to this exact Account, grant/JKT and candidate device. That
    // candidate must not be required to exist in the PCR before completion.
    let recovery = session.session_grant.as_ref().is_some_and(|grant| {
        grant.credential_class
            == arkret_models_identity::SessionGrantCredentialClass::RecoverySession
    });
    let missing = || AppError::not_found("account backup inventory unavailable");
    if session.agent_session().is_some() {
        return Err(missing());
    }
    let recovery_id = if recovery {
        let grant = session.session_grant.as_ref().ok_or_else(missing)?;
        let bound = state
            .recovery_sessions()
            .session_for_grant(&grant.grant_ref())
            .await
            .map_err(unavailable)?
            .ok_or_else(missing)?;
        if bound.session_grant_cnf_jkt != grant.cnf_jkt
            || bound.state != coland_storage::RecoverySessionLifecycle::Verified
        {
            return Err(missing());
        }
        let generation = crate::routing::identity::device_generation::current_device_generation(
            state,
            &session.actor,
        )
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
        if generation.current_ref != bound.current_device_generation {
            return Err(missing());
        }
        Some(bound.recovery_session_id)
    } else {
        None
    };
    let mut storage_query = StorageQuery {
        actor_id: actor.to_string(),
        backup_kind: query.backup_kind.map(|kind| kind.as_str().to_owned()),
        series_id: query.series_id.as_ref().map(ToString::to_string),
        after: None,
        limit: limit + 1,
    };
    let active_series = if recovery {
        active_pointers(state, account).await?
    } else {
        active_pointers_for_device(state, account, session.require_human_device_id()).await?
    };
    let mut filter = json!({
        "operation":operation, "series_id":query.series_id, "backup_kind":query.backup_kind,
        "order":"backup_kind,series_id,series_sequence,backup_id", "active_series":active_series,
    });
    if let Some(id) = &recovery_id {
        // The verified Session owns one immutable snapshot. A later change
        // to current pointers must not invalidate or redirect its cursor.
        let grant = session.session_grant.as_ref().ok_or_else(missing)?;
        filter["recovery"] = json!({
            "recovery_session_id": id,
            "session_grant_ref": grant.grant_ref(),
            "cnf_jkt": grant.cnf_jkt,
        });
        filter
            .as_object_mut()
            .expect("filter object")
            .remove("active_series");
    }
    let filter = arkret_server::cursor_filter_digest(&filter).map_err(invalid_cursor)?;
    let context = CursorBindingContext::for_account(
        account,
        session.require_human_device_id().clone(),
        filter,
    )
    .map_err(invalid_cursor)?;
    let previous = if let Some(decoded) = &decoded {
        let stored = state.sync().cursor(&decoded.h).await.map_err(internal)?;
        let record = stored
            .clone()
            .map(coland_http::util::cursor_binding_record_from_state)
            .transpose()
            .map_err(cursor_authority_error)?;
        let position = CursorAuthority::resolve_stream(decoded, &context, record.as_ref())
            .map_err(cursor_authority_error)?;
        if crate::routing::events::sync::cursor_authority_revoked(
            state,
            decoded,
            stored.as_ref().expect("validated cursor record"),
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .await
        .map_err(crate::routing::events::sync::cursor_revoke_error)?
        {
            return Err(
                crate::app_error!(StreamResyncRequired, "cursor has expired")
                    .with_reason_code(arkret_wire::ReasonCode::CURSOR_EXPIRED),
            );
        }
        Some(serde_json::from_value::<PagePosition>(position).map_err(invalid_cursor)?)
    } else {
        None
    };
    storage_query.after = previous.as_ref().map(|p| p.after.clone());
    let confirmed = if let Some(id) = &recovery_id {
        state
            .key_backups()
            .recovery_list_page(account, id, &storage_query)
            .await
            .map_err(unavailable)?
    } else {
        let device_id = arkret_wire::DeviceId::new(session.require_human_device_id().clone())
            .map_err(|error| AppError::param_invalid(error.to_string()))?;
        state
            .key_backups()
            .confirmed_list_page_for_device(
                account,
                &device_id,
                arkret_canonical::Timestamp::now(),
                &storage_query,
            )
            .await
            .map_err(unavailable)?
    };
    if confirmed.active_series != active_series {
        return Err(unavailable(
            "KeyBackup PCR cut changed while resolving page cursor",
        ));
    }
    let page = confirmed.page;
    if previous
        .as_ref()
        .is_some_and(|p| p.revision != page.revision)
    {
        return Err(invalid_cursor("backup listing changed"));
    }
    let has_more = page.byte_limited || page.payloads.len() > limit as usize;
    let backups = page
        .payloads
        .into_iter()
        .take(limit as usize)
        .map(serde_json::from_value::<arkret_models_crypto::KeyBackupSummary>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(internal)?;
    if backups.is_empty() && has_more {
        return Err(crate::app_error!(
            PayloadTooLarge,
            "one backup metadata row exceeds the page budget"
        ));
    }
    let next_cursor = if has_more {
        let last = backups.last().expect("nonempty continuation page");
        let position = PagePosition {
            revision: page.revision,
            after: KeyBackupListPosition {
                backup_kind: last.backup_kind.as_str().to_owned(),
                series_id: last.series_id.to_string(),
                series_sequence: i64::try_from(last.series_sequence).map_err(internal)?,
                backup_id: last.backup_id.to_string(),
            },
        };
        let (token, record) = CursorAuthority::mint_stream(
            context,
            serde_json::to_value(position).map_err(internal)?,
            60 * 60 * 1000,
        )
        .map_err(internal)?;
        state
            .sync()
            .upsert_cursor(&coland_services::sync::CursorState {
                handle: record.handle,
                binding_subject: Some(record.context.binding_subject),
                device_id: record.context.device_id,
                session_chain_handle: Some(session.token_hash.clone()),
                service_id: record.context.service_id,
                filter_digest: Some(record.context.filter_digest),
                purpose: "stream".to_owned(),
                positions: Some(record.positions),
                target: None,
                issued_at_ms: record.issued_at_ms,
                expires_at_ms: record.expires_at_ms,
            })
            .await
            .map_err(internal)?;
        Some(arkret_wire::Cursor::new(token).map_err(internal)?)
    } else {
        None
    };
    let result = KeysBackupsPage {
        backups,
        active_series,
        next_cursor,
        has_more,
    };
    Ok((result, None))
}

/// The account's confirmed `secret_storage` pointer and the PCR head that
/// covers it, read by one PostgreSQL statement from the durable typed current
/// result. A missing, lagging or unverifiable cut is unavailable, never
/// `Absent`; destructive callers freeze this basis and recheck it in their own
/// storage transaction.
pub(super) async fn active_pointers(
    state: &AppState,
    account: &arkret_wire::AccountId,
) -> Result<BackupActiveSeriesState, AppError> {
    state
        .key_backups()
        .confirmed_active_series(account)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("confirmed PCR pointer cut is absent"))
}

async fn active_pointers_for_device(
    state: &AppState,
    account: &arkret_wire::AccountId,
    device_id: &str,
) -> Result<BackupActiveSeriesState, AppError> {
    let device_id = arkret_wire::DeviceId::new(device_id.to_owned())
        .map_err(|error| AppError::param_invalid(error.to_string()))?;
    state
        .key_backups()
        .confirmed_active_series_for_device(account, &device_id, arkret_canonical::Timestamp::now())
        .await
        .map_err(unavailable)?
        .ok_or_else(|| unavailable("confirmed PCR pointer cut is absent"))
}

fn invalid_cursor(error: impl std::fmt::Display) -> AppError {
    crate::app_error!(
        StreamResyncRequired,
        format!("invalid backup cursor: {error}")
    )
    .with_reason_code(arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID)
}
pub(super) fn cursor_authority_error(error: arkret_server::CursorAuthorityError) -> AppError {
    match error {
        arkret_server::CursorAuthorityError::ParamInvalid(message) => {
            crate::app_error!(InvalidRequest, message)
                .with_reason_code(arkret_wire::ReasonCode::CURSOR_INVALID)
        }
        arkret_server::CursorAuthorityError::Expired => {
            crate::app_error!(StreamResyncRequired, "cursor has expired")
                .with_reason_code(arkret_wire::ReasonCode::CURSOR_EXPIRED)
        }
        arkret_server::CursorAuthorityError::IntegrityInvalid => {
            invalid_cursor("issuance or request binding mismatch")
        }
    }
}
fn unavailable(error: impl std::fmt::Display) -> AppError {
    crate::app_error!(
        TemporarilyUnavailable,
        format!("accepted backup state unavailable: {error}")
    )
}
fn internal(error: impl std::fmt::Display) -> AppError {
    AppError::internal(format!("backup listing: {error}"))
}

#[cfg(test)]
mod cursor_error_tests {
    use super::*;

    #[test]
    fn cursor_failure_stages_and_query_filters_use_registered_codes() {
        use arkret_server::CursorAuthorityError;
        let syntax =
            cursor_authority_error(CursorAuthorityError::ParamInvalid("invalid wire".into()));
        assert_eq!(syntax.code, arkret_wire::ErrorCode::InvalidRequest);
        assert_eq!(syntax.reason_code.as_deref(), Some("cursor_invalid"));
        assert_eq!(syntax.http_status(), salvo::http::StatusCode::BAD_REQUEST);

        let expired = cursor_authority_error(CursorAuthorityError::Expired);
        assert_eq!(expired.code, arkret_wire::ErrorCode::StreamResyncRequired);
        assert_eq!(expired.reason_code.as_deref(), Some("cursor_expired"));
        assert_eq!(expired.http_status(), salvo::http::StatusCode::CONFLICT);

        let integrity = cursor_authority_error(CursorAuthorityError::IntegrityInvalid);
        assert_eq!(integrity.code, arkret_wire::ErrorCode::StreamResyncRequired);
        assert_eq!(
            integrity.reason_code.as_deref(),
            Some("cursor_integrity_invalid")
        );
        assert_eq!(
            integrity.http_status(),
            salvo::http::StatusCode::BAD_REQUEST
        );

        let changed = invalid_cursor("changed revision");
        assert_eq!(changed.code, arkret_wire::ErrorCode::StreamResyncRequired);
        assert_eq!(
            changed.reason_code.as_deref(),
            Some("cursor_integrity_invalid")
        );

        for valid_raw in [
            "",
            "backup_kind=secret_storage&limit=50",
            "backup_kind=content_epoch_root_deposit&limit=200",
        ] {
            assert!(
                arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
                    url::form_urlencoded::parse(valid_raw.as_bytes()),
                )
                .is_ok(),
                "expected valid query: {valid_raw}"
            );
        }

        for invalid_raw in [
            "backup_kind=unsupported_kind",
            "realm_id=ak:realm:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS&backup_kind=content_epoch_root_deposit",
            "backup_kind=secret_storage&backup_kind=content_epoch_root_deposit",
            "limit=0",
        ] {
            let err = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
                url::form_urlencoded::parse(invalid_raw.as_bytes()),
            )
            .unwrap_err();
            let mapped = classify_backup_list_query_error(invalid_raw, err);
            assert_eq!(mapped.code, arkret_wire::ErrorCode::InvalidRequest);
            assert_eq!(mapped.reason_code.as_deref(), Some("query_invalid"));
        }

        let bad_cursor_raw = "backup_kind=content_epoch_root_deposit&cursor=bad";
        let bad_cursor_err = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
            url::form_urlencoded::parse(bad_cursor_raw.as_bytes()),
        )
        .unwrap_err();
        let mapped_cursor = classify_backup_list_query_error(bad_cursor_raw, bad_cursor_err);
        assert_eq!(mapped_cursor.code, arkret_wire::ErrorCode::InvalidRequest);
        assert_eq!(mapped_cursor.reason_code.as_deref(), Some("cursor_invalid"));

        // Switching backup_kind changes the canonical filter digest and invalidates cursor reuse.
        let account = arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        );
        let digest_deposit = arkret_server::cursor_filter_digest(&json!({
            "operation": arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
            "series_id": Option::<String>::None,
            "backup_kind": BackupKind::ContentEpochRootDeposit,
        }))
        .unwrap();
        let digest_secret = arkret_server::cursor_filter_digest(&json!({
            "operation": arkret_wire::ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
            "series_id": Option::<String>::None,
            "backup_kind": BackupKind::SecretStorage,
        }))
        .unwrap();
        assert_ne!(digest_deposit, digest_secret);
        let ctx_deposit = CursorBindingContext::for_account(
            &account,
            "ak:device:01964137-0000-7000-8000-000000000001".into(),
            digest_deposit,
        )
        .unwrap();
        let ctx_secret = CursorBindingContext::for_account(
            &account,
            "ak:device:01964137-0000-7000-8000-000000000001".into(),
            digest_secret,
        )
        .unwrap();
        let (token, record) = CursorAuthority::mint_stream(ctx_deposit, json!(1), 60_000).unwrap();
        let decoded = CursorAuthority::decode_stream(&token).unwrap();
        let mismatched =
            CursorAuthority::resolve_stream(&decoded, &ctx_secret, Some(&record)).unwrap_err();
        let app_err = cursor_authority_error(mismatched);
        assert_eq!(app_err.http_status(), salvo::http::StatusCode::BAD_REQUEST);
        assert_eq!(
            app_err.reason_code.as_deref(),
            Some("cursor_integrity_invalid")
        );
    }
}
