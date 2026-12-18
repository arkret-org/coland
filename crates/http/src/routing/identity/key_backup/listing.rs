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
    salvo::oapi::endpoint(operation_id = "ak.self.keys.backups.read.list", tags("identity"))
)]
#[cfg_attr(not(feature = "openapi"), salvo::handler)]
pub(crate) async fn list_key_backups(
    aa: AuthArgs,
    agent_id: QueryParam<String, false>,
    cursor: QueryParam<String, false>,
    series_id: QueryParam<String, false>,
    backup_kind: QueryParam<String, false>,
    limit: QueryParam<u32, false>,
    depot: &mut Depot,
    req: &mut Request,
) -> coland_http::result::GuardedJsonResult<arkret_models_applet::KeysBackupsListResponseBody> {
    let parameters = arkret_models_crypto::KeysBackupsListParameters::from_query_pairs(
        url::form_urlencoded::parse(req.uri().query().unwrap_or_default().as_bytes()),
    )
    .map_err(|error| crate::app_error!(QueryInvalid, error.to_string()))?;
    match parameters {
        arkret_models_crypto::KeysBackupsListParameters::Device(query) => {
            return super::native::head(depot, req, query).await;
        }
        arkret_models_crypto::KeysBackupsListParameters::Manager(query) => {
            return super::native::inventory(depot, req, query).await;
        }
        arkret_models_crypto::KeysBackupsListParameters::Sidecar(query) => {
            let state = depot.get_typed::<AppState>().expect("state injected");
            let session = aa.authenticated_session(state, req).await?;
            let input = super::sidecar::writer(state, &session).await?;
            let (result, guard) = state
                .persistence()
                .prepare_sidecar_backup(&input, &query.realm_id)
                .await
                .map_err(super::native::storage_error)?;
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
                .persistence()
                .prepare_sidecar_capture(&input, &query)
                .await
                .map_err(super::native::storage_error)?;
            return coland_http::result::guarded_json_ok(
                arkret_models_applet::KeysBackupsListResponseBody::SidecarCapture(result),
                Some(guard),
            );
        }
        arkret_models_crypto::KeysBackupsListParameters::Account(_) => {}
    }
    if depot
        .get_typed::<crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice>()
        .is_ok()
        || req.headers().contains_key("source-service-id")
    {
        return Err(AppError::capability_denied(
            "native backup role requires its exact native purpose",
        ));
    }
    let agent_id = agent_id
        .into_inner()
        .map(arkret_wire::DidCoreId::new)
        .transpose()
        .map_err(|e| AppError::param_invalid(e.to_string()))?;
    let session = {
        let state = depot.get_typed::<AppState>().expect("state injected");
        aa.authenticated_session(state, req).await?
    };
    list(
        session,
        agent_id,
        cursor,
        series_id,
        backup_kind,
        limit,
        depot,
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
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
    list(
        session,
        None,
        cursor,
        series_id,
        backup_kind,
        limit,
        depot,
        "org.arkret.coland.admin.key_backups.query.list",
    )
    .await
    .and_then(|(page, _)| json_ok(page))
}
}

#[allow(clippy::too_many_arguments)]
/// `session` is the caller already authenticated by the wrapping endpoint
/// (the self bearer path or the `RequireAdmin` gate).
async fn list(
    session: coland_services::identity::SessionIdentityState,
    agent_id: Option<arkret_wire::DidCoreId>,
    cursor: QueryParam<String, false>,
    series_id: QueryParam<String, false>,
    backup_kind: QueryParam<String, false>,
    limit: QueryParam<u32, false>,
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
        arkret_wire::ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
    )?;
    let actor =
        crate::routing::identity::session_actor::session_actor_from_credential(state, &session)?;
    let account = actor
        .as_account_id()
        .ok_or_else(|| AppError::not_found("account backups unavailable"))?;
    let limit = limit.into_inner().unwrap_or(50);
    if !(1..=200).contains(&limit) {
        return Err(AppError::param_invalid("backup page limit must be 1..200"));
    }
    let query = KeyBackupsListQuery {
        agent_id,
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
                AppError::param_invalid(error.to_string())
                    .with_reason_code(arkret_wire::ReasonCode::INVALID_CURSOR)
            })?,
        limit: Some(limit),
    };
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
    let recovery_id = if recovery {
        if query.agent_id.is_some() {
            return Err(missing());
        }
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
        if generation.current_ref != bound.current_device_generation_ref {
            return Err(missing());
        }
        Some(bound.recovery_session_id)
    } else {
        None
    };
    let runtime;
    let human;
    let custody = if session.agent_session().is_some() {
        if query
            .agent_id
            .as_ref()
            .is_some_and(|id| id != &account.principal_id)
        {
            return Err(missing());
        }
        runtime = crate::routing::events::own_agent_operation(
            state,
            &session,
            arkret_wire::ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1,
        )
        .await?;
        Some((
            coland_storage::AgentBackupListReader::Runtime(&runtime),
            account.clone(),
        ))
    } else if let Some(id) = &query.agent_id {
        human = crate::routing::events::pcr_history::current_reader(state, &session)
            .await
            .map_err(|_| missing())?;
        Some((
            coland_storage::AgentBackupListReader::Custodian(&human),
            arkret_wire::AccountId::new(id.clone(), account.station_id.clone()),
        ))
    } else {
        None
    };
    let mut storage_query = StorageQuery {
        actor_id: custody
            .as_ref()
            .map_or_else(
                || actor.clone(),
                |(_, agent)| arkret_wire::ActorId::account(agent.clone()),
            )
            .to_string(),
        backup_kind: query.backup_kind.map(|kind| kind.as_str().to_owned()),
        series_id: query.series_id.as_ref().map(ToString::to_string),
        after: None,
        limit: limit + 1,
    };
    let first = if let Some((reader, agent)) = &custody {
        Some(
            state
                .key_backups()
                .agent_list_page(*reader, agent, &storage_query)
                .await
                .map_err(|_| missing())?,
        )
    } else {
        None
    };
    let active_series = if let Some(page) = &first {
        page.confirmed.active_series.clone()
    } else if recovery {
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
    if let (Some((reader, agent)), Some(page)) = (&custody, &first) {
        filter["agent_custody"] = json!({"caller":account,"subject":agent,"selector":query.agent_id,"provision":page.provision});
        match reader {
            coland_storage::AgentBackupListReader::Custodian(reader) => {
                filter["device_binding"] = json!(reader.credential_device_binding)
            }
            coland_storage::AgentBackupListReader::Runtime(_) => {
                let metadata = &session.agent_session().ok_or_else(missing)?.metadata;
                filter["agent_holder"] =
                    json!({"holder":metadata.holder_binding,"scope":metadata.scope_details});
            }
        }
    }
    let filter = arkret_server::cursor_filter_digest(&filter).map_err(invalid_cursor)?;
    let context = if session.agent_session().is_some() {
        let subject = String::from_utf8(
            arkret_canonical::canonical_json_bytes(account).map_err(invalid_cursor)?,
        )
        .map_err(invalid_cursor)?;
        CursorBindingContext::new(subject, None, account.station_id.clone(), filter)
    } else {
        CursorBindingContext::for_account(
            account,
            session.require_human_device_id().clone(),
            filter,
        )
        .map_err(invalid_cursor)?
    };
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
            return Err(crate::app_error!(CursorExpired, "cursor has expired"));
        }
        Some(serde_json::from_value::<PagePosition>(position).map_err(invalid_cursor)?)
    } else {
        None
    };
    storage_query.after = previous.as_ref().map(|p| p.after.clone());
    let mut guard = None;
    let confirmed = if let (Some((reader, agent)), Some(first)) = (&custody, first) {
        let page = if storage_query.after.is_some() {
            first.guard.finish().await.map_err(|_| missing())?;
            let page = state
                .key_backups()
                .agent_list_page(*reader, agent, &storage_query)
                .await
                .map_err(|_| missing())?;
            if page.provision != first.provision {
                return Err(missing());
            }
            page
        } else {
            first
        };
        guard = Some(page.guard);
        page.confirmed
    } else if let Some(id) = &recovery_id {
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
            LimitExceeded,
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
                session_id: Some(session.token_hash.clone()),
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
    Ok((result, guard))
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
        CursorIntegrityInvalid,
        format!("invalid backup cursor: {error}")
    )
}
pub(super) fn cursor_authority_error(error: arkret_server::CursorAuthorityError) -> AppError {
    match error {
        arkret_server::CursorAuthorityError::ParamInvalid(message) => {
            AppError::param_invalid(message)
                .with_reason_code(arkret_wire::ReasonCode::INVALID_CURSOR)
        }
        arkret_server::CursorAuthorityError::Expired => {
            crate::app_error!(CursorExpired, "cursor has expired")
        }
        arkret_server::CursorAuthorityError::IntegrityInvalid => {
            invalid_cursor("issuance or request binding mismatch")
        }
    }
}
fn unavailable(error: impl std::fmt::Display) -> AppError {
    crate::app_error!(
        RevisionUnavailable,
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
    fn cursor_failure_stages_use_registered_codes() {
        use arkret_server::CursorAuthorityError;
        let syntax =
            cursor_authority_error(CursorAuthorityError::ParamInvalid("invalid wire".into()));
        assert_eq!(syntax.code, arkret_wire::ErrorCode::ParamInvalid);
        assert_eq!(
            syntax.reason_code.as_deref(),
            Some(arkret_wire::ReasonCode::INVALID_CURSOR)
        );
        assert_eq!(
            cursor_authority_error(CursorAuthorityError::Expired).code,
            arkret_wire::ErrorCode::CursorExpired
        );
        assert_eq!(
            cursor_authority_error(CursorAuthorityError::IntegrityInvalid).code,
            arkret_wire::ErrorCode::CursorIntegrityInvalid
        );
        assert_eq!(
            invalid_cursor("changed revision").code,
            arkret_wire::ErrorCode::CursorIntegrityInvalid
        );
    }
}
