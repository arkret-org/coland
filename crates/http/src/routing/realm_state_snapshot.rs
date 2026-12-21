use crate::state::AppState;

fn snapshot_unavailable(message: &'static str) -> coland_http::error::AppError {
    crate::app_error!(RealmStateSnapshotUnavailable, message,)
}

pub(crate) fn owner_by_ref_error(
    error: coland_services::ServiceError,
) -> coland_http::error::AppError {
    use coland_http::error::{AppError, ErrorCode};
    use coland_storage::ConflictCode;
    if let Some(code) = error.conflict_code() {
        return match code {
            ConflictCode::RevisionUnavailable
            | ConflictCode::CapabilityDenied
            | ConflictCode::DeviceUnauthorized
            | ConflictCode::DeviceRevoked
            | ConflictCode::DeviceGenerationFenced
            | ConflictCode::DeviceRevocationPending
            | ConflictCode::AccountDeactivated
            | ConflictCode::AccountErased => {
                AppError::capability_denied("the Realm snapshot is not readable by this caller")
            }
            other => ErrorCode::from_wire(other.as_str()).map_or_else(
                || AppError::internal(error.to_string()),
                |code| {
                    AppError::from_rejection(
                        code,
                        "the snapshot archive request could not be completed",
                    )
                },
            ),
        };
    }
    match error {
        coland_services::ServiceError::SchemaViolation(_) => {
            snapshot_unavailable("the signed original is no longer disclosable")
        }
        other => AppError::internal(other.to_string()),
    }
}

fn map_issue_error(
    realm_id: &arkret_wire::RealmId,
    error: coland_services::ServiceError,
) -> coland_http::error::AppError {
    if error.conflict_code() == Some(coland_storage::ConflictCode::SnapshotCapacityExceeded) {
        return crate::app_error!(
            PayloadTooLarge,
            "complete Realm State Snapshot exceeds the 8 MiB inline response limit",
        )
        .with_wire_code("payload_too_large");
    }
    if error.conflict_code() == Some(coland_storage::ConflictCode::TemporarilyUnavailable) {
        // The entire transaction rolled back. A signature may have been
        // computed, but no issuance was committed or returned. Serialization
        // alone cannot distinguish a handoff from an issuance-row race.
        tracing::warn!(
            operation_stage = "snapshot_issuance_transaction",
            conflict_code = "temporarily_unavailable",
            "snapshot issuance transaction unavailable",
        );
        return snapshot_unavailable("a concurrent write prevented snapshot issuance");
    }
    match error {
        coland_services::ServiceError::SchemaViolation(_) => {
            tracing::warn!(%error, realm_id=%realm_id, "snapshot disclosure gate rejected material");
            snapshot_unavailable("complete Account disclosure cannot be proved at this cut")
        }
        other => coland_http::error::AppError::internal(other.to_string()),
    }
}

fn native_delivery_error(error: coland_http::error::AppError) -> coland_http::error::AppError {
    if error.wire_code() == coland_storage::ConflictCode::TemporarilyUnavailable.as_str() {
        snapshot_unavailable("a concurrent write prevented snapshot delivery")
    } else if matches!(error.wire_code(), "not_found" | "capability_denied") {
        coland_http::error::AppError::capability_denied(
            "the Realm snapshot is not readable by this caller",
        )
    } else {
        error
    }
}

/// Whether `account` is a currently joined member of the Realm on the
/// governing Station's typed `member_state` current (the same membership the
/// Snapshot gate, the stream scan and the stream list prove), so a non-member
/// gets the non-enumerating refusal before any disclosure is attempted.
pub(crate) async fn account_is_joined_member(
    state: &AppState,
    realm_id: &str,
    account: &arkret_wire::AccountId,
) -> Result<bool, coland_http::error::AppError> {
    let Ok(realm_id) = arkret_wire::RealmId::new(realm_id.to_owned()) else {
        return Ok(false);
    };
    match state
        .authority_commits()
        .list_realm_streams_for_account(&realm_id, account, &state.service_core_id())
        .await
    {
        Ok(coland_storage::AccountRealmStreamList::Listed(streams)) => Ok(streams
            .iter()
            .any(|row| matches!(row.stream_kind, arkret_wire::RealmStreamKind::Realm))),
        Ok(coland_storage::AccountRealmStreamList::NotVisible) => Ok(false),
        Ok(coland_storage::AccountRealmStreamList::Unproved(reason)) => {
            Err(snapshot_unavailable(reason))
        }
        Err(error) => Err(coland_http::error::AppError::internal(error.to_string())),
    }
}

/// Issue the one closed, inline v1 snapshot from a single durable cut that
/// also proves this Station's current governing tenure and persists the exact
/// signed object for later by-ref reads. No chunk, cursor, or partial
/// fallback exists.
pub(crate) async fn realm_state_snapshot_manifest_for_realm(
    state: &AppState,
    realm_id: &str,
    account: &arkret_wire::AccountId,
) -> Result<arkret_wire::RealmStateSnapshot, coland_http::error::AppError> {
    let realm_id = arkret_wire::RealmId::new(realm_id.to_owned())
        .map_err(|_| coland_http::error::AppError::param_invalid("invalid realm_id"))?;
    if state
        .authority_commits()
        .current_authority(&realm_id)
        .await
        .map_err(|error| coland_http::error::AppError::internal(error.to_string()))?
        .is_some_and(|authority| authority.service_id != state.service_core_id())
    {
        return crate::state::refresh_account_snapshot(state, &realm_id, account)
            .await.map_err(|reason| {
                tracing::warn!(%reason, realm_id=%realm_id, "member Account Snapshot refresh unavailable");
                snapshot_unavailable("the complete governing Snapshot is not installed at the member cut")
            });
    }
    let verification_method = state
        .service_verification_method("station-signing")
        .map_err(coland_http::error::AppError::internal)?;
    let signing_key = state.station_signing_key();
    state
        .authority_commits()
        .issue_realm_state_snapshot_for_account(
            &realm_id,
            account,
            &state.service_core_id(),
            &verification_method,
            signing_key.as_ref(),
            crate::wire::now(),
        )
        .await
        .map_err(|error| map_issue_error(&realm_id, error))?
        .ok_or_else(|| coland_http::error::AppError::not_found("not found"))
}

/// Return exactly the original object previously issued to this Account,
/// after the store re-proves its disclosure at the read cut. A missing or no
/// longer disclosable reference is unavailable; `/head` never substitutes.
pub(crate) async fn issued_realm_state_snapshot_for_account(
    state: &AppState,
    realm_id: &str,
    snapshot_id: &arkret_wire::RealmSnapshotId,
    account: &arkret_wire::AccountId,
) -> Result<arkret_wire::RealmStateSnapshot, coland_http::error::AppError> {
    let realm_id = arkret_wire::RealmId::new(realm_id.to_owned())
        .map_err(|_| coland_http::error::AppError::param_invalid("invalid realm_id"))?;
    match state
        .authority_commits()
        .issued_realm_state_snapshot(&realm_id, account, snapshot_id, &state.service_core_id())
        .await
    {
        Ok(Some(snapshot)) => Ok(snapshot),
        Ok(None) => Err(snapshot_unavailable(
            "the exact snapshot was not issued to this Account",
        )),
        Err(coland_services::ServiceError::SchemaViolation(reason)) => {
            tracing::warn!(%reason, realm_id=%realm_id, "issued snapshot disclosure recheck failed");
            Err(snapshot_unavailable(
                "the exact snapshot is no longer safely disclosable",
            ))
        }
        Err(error) => Err(coland_http::error::AppError::internal(error.to_string())),
    }
}

/// Native snapshots use the existing closed object and Account archive. Only
/// a locally governed exact scope is signed; a foreign object is never clipped
/// and resigned by its receiving Account Station.
pub(crate) async fn native_snapshot(
    state: &AppState,
    device: &crate::routing::identity::applet_managed_device::VerifiedAppletManagedDevice,
    stream: &arkret_wire::StreamRef,
    reference: Option<&arkret_wire::RealmSnapshotId>,
    cursor: Option<&str>,
    signatures: bool,
) -> coland_http::result::GuardedJsonResult<serde_json::Value> {
    use crate::routing::identity::applet_managed_device;
    let denied = || {
        coland_http::error::AppError::capability_denied(
            "the Realm snapshot is not readable by this caller",
        )
    };
    // Both snapshot operations use the universal capability refusal.
    // Target-concealing 404s belong to Self stream scans.
    let realm_id = stream.require_realm_id().map_err(|_| denied())?.clone();
    let operation = if reference.is_some() {
        arkret_wire::CapabilityActionId::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1
    } else {
        arkret_wire::CapabilityActionId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1
    };
    if device.operation.as_str() != operation
        || device.authority.governance_service_id != state.service_core_id()
        || device
            .metadata
            .effective_scope
            .require_realm_id()
            .map_err(|e| crate::error::AppError::schema_violation(e.to_string()))?
            != &realm_id
        || crate::routing::spaces::space::is_realm_deleted(state, realm_id.as_str()).await
        || state
            .authority_commits()
            .is_private_snapshot_stream(stream)
            .await
            .map_err(|_| denied())?
    {
        return Err(denied());
    }
    let endpoint = applet_managed_device::scope_guard(state, device)
        .await
        .map_err(native_delivery_error)?;
    let issuer = state.service_core_id();
    let snapshot = if let Some(reference) = reference {
        state
            .authority_commits()
            .issued_realm_state_snapshot_for_actor(
                &realm_id,
                &device.authority.actor_id,
                reference,
                &issuer,
            )
            .await
            .map_err(|error| map_issue_error(&realm_id, error))?
            .ok_or_else(denied)?
    } else {
        let method = state
            .service_verification_method("station-signing")
            .map_err(coland_http::error::AppError::internal)?;
        let key = state.station_signing_key();
        state
            .authority_commits()
            .issue_realm_state_snapshot_for_applet_device(
                &endpoint,
                &issuer,
                device.transport_expires_at,
                &method,
                key.as_ref(),
                crate::wire::now(),
            )
            .await
            .map_err(|error| {
                if error.conflict_code() == Some(coland_storage::ConflictCode::CapabilityDenied) {
                    denied()
                } else {
                    map_issue_error(&realm_id, error)
                }
            })?
            .ok_or_else(denied)?
    };
    require_visible_stream(&snapshot, stream)?;
    let input = coland_storage::AccountContentDeliveryInput::snapshot(&snapshot);
    let guard = applet_managed_device::content_delivery_guard_for_input(state, device, input)
        .await
        .map_err(native_delivery_error)?;
    let body = page_response(
        state,
        &snapshot,
        cursor,
        signatures,
        serde_json::json!([
            "managed",
            device.authority.actor_id,
            device.authority.device_id,
            device.authority.authorization_ref,
            device.metadata.effective_scope
        ]),
    )
    .await?;
    coland_http::result::guarded_json_ok(body, Some(guard))
}

pub(crate) async fn private_snapshot(
    state: &AppState,
    session: &coland_services::identity::SessionIdentityState,
    account: &arkret_wire::AccountId,
    stream: &arkret_wire::StreamRef,
    reference: Option<&arkret_wire::RealmSnapshotId>,
    cursor: Option<&str>,
    signatures: bool,
) -> coland_http::result::GuardedJsonResult<serde_json::Value> {
    use coland_http::error::AppError;
    let hidden = || {
        if reference.is_some() {
            AppError::capability_denied("the snapshot is not readable by this caller")
        } else {
            AppError::not_found("not found")
        }
    };
    let (reader, pcr) =
        crate::routing::events::pcr_history::private_reader(state, session, account)
            .await?
            .ok_or_else(hidden)?;
    let commits = state.authority_commits();
    let delivery = if let Some(id) = reference {
        commits
            .owner_sidecar_history_by_ref(&reader, &pcr, stream, id, &state.service_core_id())
            .await
            .map_err(owner_by_ref_error)?
    } else {
        let method = state
            .service_verification_method("station-signing")
            .map_err(AppError::internal)?;
        let key = state.station_signing_key();
        commits
            .owner_sidecar_history_head(
                &reader,
                &pcr,
                stream,
                &method,
                key.as_ref(),
                crate::wire::now(),
            )
            .await
            .map_err(|error| match error {
                coland_services::ServiceError::SchemaViolation(_) => hidden(),
                other => map_issue_error(&pcr, other),
            })?
    };
    let (snapshot, guard) =
        delivery.ok_or_else(|| snapshot_unavailable("the private snapshot is unavailable"))?;
    require_visible_stream(&snapshot, stream)?;
    let body = page_response(
        state,
        &snapshot,
        cursor,
        signatures,
        serde_json::json!(["self", session.token_hash]),
    )
    .await?;
    coland_http::result::guarded_json_ok(body, Some(guard))
}

pub(crate) fn require_visible_stream(
    snapshot: &arkret_wire::RealmStateSnapshot,
    stream: &arkret_wire::StreamRef,
) -> Result<(), crate::error::AppError> {
    if Some(&snapshot.realm_id) != stream.realm_id()
        || snapshot
            .history_basis
            .as_ref()
            .is_some_and(|basis| &basis.stream_ref != stream)
        || snapshot.validate_purpose().is_err()
        || !snapshot
            .visible_stream_heads
            .iter()
            .any(|head| &head.stream_ref == stream)
    {
        return Err(crate::app_error!(
            RealmStateSnapshotUnavailable,
            "requested stream is not covered by the signed snapshot"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod issue_error_tests {
    use super::*;

    fn realm() -> arkret_wire::RealmId {
        arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x5a; 32],
        ))
    }

    #[test]
    fn owner_original_keeps_native_authorization_and_storage_errors_distinct() {
        use coland_services::ServiceError;
        assert_eq!(
            owner_by_ref_error(ServiceError::Conflict(
                "revision_unavailable: current owner device is not active".into()
            ))
            .wire_code(),
            "capability_denied"
        );
        assert_eq!(
            owner_by_ref_error(ServiceError::SchemaViolation(
                "archived row is no longer visible".into()
            ))
            .wire_code(),
            "realm_state_snapshot_unavailable"
        );
        assert_eq!(
            owner_by_ref_error(ServiceError::Conflict(
                "temporarily_unavailable: transaction".into()
            ))
            .wire_code(),
            "temporarily_unavailable"
        );
        assert_eq!(
            owner_by_ref_error(ServiceError::Database("read failed".into())).wire_code(),
            "internal_error"
        );
    }

    #[test]
    fn native_delivery_preserves_snapshot_busy_for_head_and_original_reads() {
        let busy = native_delivery_error(crate::app_error!(
            TemporarilyUnavailable,
            "native authority cut is changing"
        ));
        assert_eq!(busy.wire_code(), "realm_state_snapshot_unavailable");
        assert_eq!(busy.http_status().as_u16(), 503);
        let denied = native_delivery_error(coland_http::error::AppError::not_found(
            "native content is unavailable",
        ));
        assert_eq!(denied.wire_code(), "capability_denied");
        assert_eq!(denied.http_status().as_u16(), 403);
    }

    #[test]
    fn snapshot_transaction_race_is_the_registered_snapshot_unavailability() {
        let raced = map_issue_error(
            &realm(),
            coland_services::ServiceError::Conflict(format!(
                "{}: the snapshot transaction lost a concurrent write race: could not serialize access",
                coland_storage::ConflictCode::TemporarilyUnavailable.as_str(),
            )),
        );
        assert_eq!(raced.wire_code(), "realm_state_snapshot_unavailable");
        assert_eq!(raced.http_status().as_u16(), 503);

        // An unclassified storage fault stays internal rather than being
        // guessed into a caller-facing reason.
        let fault = map_issue_error(
            &realm(),
            coland_services::ServiceError::Database("connection reset".to_owned()),
        );
        assert_eq!(fault.http_status().as_u16(), 500);
    }
}

/// Recheck visibility in the caller before resolving any continuation.
pub(crate) async fn page_response(
    state: &AppState,
    snapshot: &arkret_wire::RealmStateSnapshot,
    cursor: Option<&str>,
    signatures: bool,
    reader: serde_json::Value,
) -> Result<serde_json::Value, crate::error::AppError> {
    use crate::routing::collection_cursor;
    let bad = || snapshot_unavailable("snapshot paging cut unavailable");
    let scope = serde_json::json!([
        "realm_snapshot",
        reader,
        snapshot.snapshot_id,
        snapshot.governance_generation
    ]);
    let context = arkret_server::CursorBindingContext::new(
        arkret_canonical::canonical_sha256(&reader).map_err(|_| bad())?,
        None,
        state.service_core_id(),
        arkret_server::cursor_filter_digest(&scope).map_err(collection_cursor::cursor_error)?,
    );
    let marker = collection_cursor::resolve::<usize>(state, cursor, &context).await?;
    let (index, expiry) = marker.map_or((0, None), |(i, t)| (i, Some(t)));
    let pages = snapshot.compact_pages().map_err(|_| bad())?;
    if index >= pages.len() {
        return Err(bad());
    }
    let next_cursor = if index + 1 < pages.len() {
        Some(collection_cursor::issue(state, context.clone(), index + 1, expiry, None).await?)
    } else {
        None
    };
    let page = arkret_wire::SnapshotPage {
        snapshot_id: snapshot.snapshot_id.clone(),
        page_index: index as u16,
        entries: pages.into_iter().nth(index).ok_or_else(bad)?,
        next_cursor,
    };
    if cursor.is_some() {
        return serde_json::to_value(page).map_err(|_| bad());
    }
    let manifest = serde_json::from_value(serde_json::to_value(snapshot).map_err(|_| bad())?)
        .map_err(|_| bad())?;
    let mut first = arkret_wire::SnapshotFirst {
        manifest,
        page: Some(page),
        next_cursor: None,
    };
    if serde_json::to_vec(&first).map_err(|_| bad())?.len() > 8 * 1024 * 1024 {
        first.page = None;
        first.next_cursor =
            Some(collection_cursor::issue(state, context, 0usize, expiry, None).await?);
        if serde_json::to_vec(&first).map_err(|_| bad())?.len() > 8 * 1024 * 1024 {
            return Err(bad());
        }
    }
    let mut body = serde_json::to_value(first).map_err(|_| bad())?;
    // Only the Self read projection may omit the authority proof.
    // Never alter the stored original or the peer response.
    if !signatures {
        body["manifest"]
            .as_object_mut()
            .ok_or_else(bad)?
            .remove("signature")
            .ok_or_else(bad)?;
    }
    Ok(body)
}
