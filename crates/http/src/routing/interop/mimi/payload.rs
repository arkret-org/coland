use super::*;

pub(super) fn typed_body_value<T: Serialize>(
    body: T,
    context: &'static str,
) -> Result<Value, AppError> {
    serde_json::to_value(body)
        .map_err(|error| AppError::internal(format!("{context} request body serialize: {error}")))
}

pub(super) async fn mimi_mapped_original(
    state: &AppState,
    event_id: &EventId,
    room: &MimiRoomUri,
    hash: &str,
) -> Result<Option<MimiContentMappingReceipt>, AppError> {
    let Some(receipt) = state
        .authority_commits()
        .mimi_mapping_receipt(event_id)
        .await
        .map_err(mimi_admission_error)?
    else {
        return Ok(None);
    };
    if &receipt.mimi_room_uri != room
        || receipt.original_envelope_digest.as_str() != hash
        || &receipt.arkret_event_id != event_id
    {
        return Err(AppError::from_rejection(
            arkret_wire::ErrorCode::DuplicateConflict,
            "MIMI Event already maps a different request",
        ));
    }
    Ok(Some(receipt))
}

pub(super) fn mimi_admission_error(error: coland_services::ServiceError) -> AppError {
    let detail = error.to_string();
    if detail.contains("mimi_observer_write_forbidden") {
        return AppError::capability_denied(detail)
            .with_reason_code(arkret_wire::ReasonCode::MIMI_OBSERVER_WRITE_FORBIDDEN);
    }
    if detail.contains("mimi_governance_binding_mismatch")
        || detail.contains("mimi_mls_group_id_mismatch")
    {
        return AppError::capability_denied(detail)
            .with_reason_code(arkret_wire::ReasonCode::MIMI_GOVERNANCE_BINDING_MISMATCH);
    }
    crate::routing::identity::consent::consent_error(error)
}

pub(super) fn decode_mimi_update_payload(body: &Value) -> Result<Option<Value>, AppError> {
    let Some(opaque) = body.get("update").and_then(|update| update.get("payload")) else {
        return Err(
            AppError::param_invalid("MIMI room update requires update.payload")
                .with_internal_reason("mimi_payload_invalid"),
        );
    };
    decode_optional_mimi_opaque_json(opaque, "payload_digest", "MIMI room update payload")
}

pub(super) fn mimi_room_binding_payload(update_payload: &Value) -> Option<&Value> {
    if update_payload.get("kind").and_then(Value::as_str)
        != Some(arkret_wire::event_kind_str::MIMI_ROOM_BINDING)
    {
        return None;
    }
    update_payload.get("payload")
}

pub(super) fn decode_mimi_associated_data(
    associated_data: Option<&MimiOpaquePayload>,
) -> Result<Option<Value>, AppError> {
    let Some(associated_data) = associated_data else {
        return Ok(None);
    };
    let Some(payload) = associated_data.payload.as_ref() else {
        return Ok(None);
    };
    let bytes = arkret_canonical::base64url_decode(payload.as_str()).map_err(|error| {
        AppError::param_invalid(format!("MIMI associated_data is not base64url: {error}"))
            .with_internal_reason("mimi_payload_invalid")
    })?;
    if arkret_canonical::sha256_digest(&bytes) != associated_data.payload_digest.as_str() {
        return Err(
            AppError::param_invalid("MIMI associated_data digest mismatch")
                .with_internal_reason("mimi_payload_digest_mismatch"),
        );
    }
    arkret_canonical::from_canonical_json_slice::<Value>(&bytes)
        .map(Some)
        .map_err(|error| {
            AppError::param_invalid(format!(
                "MIMI associated_data is not canonical JSON: {error}"
            ))
            .with_internal_reason("mimi_payload_invalid")
        })
}

pub(super) fn decode_optional_mimi_opaque_json(
    opaque: &Value,
    digest_field: &str,
    context: &'static str,
) -> Result<Option<Value>, AppError> {
    let Some(bytes) = decode_mimi_opaque_bytes(opaque, digest_field, context)? else {
        return Ok(None);
    };
    let value = arkret_canonical::from_canonical_json_slice::<Value>(&bytes).map_err(|error| {
        AppError::param_invalid(format!("{context} is not canonical JSON: {error}"))
            .with_internal_reason("mimi_payload_invalid")
    })?;
    Ok(Some(value))
}

pub(super) fn decode_mimi_opaque_bytes(
    opaque: &Value,
    digest_field: &str,
    context: &'static str,
) -> Result<Option<Vec<u8>>, AppError> {
    let digest = opaque
        .get(digest_field)
        .and_then(Value::as_str)
        .ok_or_else(|| {
            AppError::param_invalid(format!("{context} requires {digest_field}"))
                .with_internal_reason("mimi_payload_invalid")
        })?;
    let payload = match opaque.get("payload").and_then(Value::as_str) {
        Some(payload) if !payload.trim().is_empty() => payload,
        _ => return Ok(None),
    };
    let bytes = arkret_canonical::base64url_decode(payload).map_err(|error| {
        AppError::param_invalid(format!("{context} payload is not base64url: {error}"))
            .with_internal_reason("mimi_payload_invalid")
    })?;
    let observed = arkret_canonical::sha256_digest(&bytes);
    if observed != digest {
        return Err(
            AppError::param_invalid(format!("{context} digest mismatch"))
                .with_internal_reason("mimi_payload_digest_mismatch"),
        );
    }
    Ok(Some(bytes))
}

pub(super) fn mimi_provider_directory_value(
    state: &AppState,
) -> Result<arkret_models_collaboration::objects::interop::ProviderDirectory, AppError> {
    use arkret_models_collaboration::objects::interop::{
        ProviderDirectory, ProviderDirectoryMimi, ProviderDirectoryProof,
    };
    // Resolve the full controller from current accepted service material;
    // never reconstruct a DID from its stable core id.
    let service_did = state.service_resolution_commitment().did.clone();
    let service_id = arkret_wire::DidCoreId::new(state.service_id().clone())
        .map_err(|error| AppError::internal(format!("service core id invalid: {error}")))?;
    let verification_method = arkret_wire::DidUrl::new(format!("{}#station-signing", service_did))
        .map_err(|error| AppError::internal(format!("service signing key id invalid: {error}")))?;
    let placeholder =
        arkret_wire::PayloadProof {
            verification_method: verification_method.clone(),
            payload_digest: Some(Hash::new(format!("sha256:{}", "0".repeat(64))).map_err(
                |error| AppError::internal(format!("placeholder digest invalid: {error}")),
            )?),
            created_at: arkret_canonical::Timestamp::now(),
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: Some("eyJhbGciOiJFZDI1NTE5In0..AA".to_owned()),
        };
    let endpoints = mimi_provider_directory_endpoints(
        &state.config().public_base_url,
        &state.config().public_blob_refs,
    )?;
    let features = endpoints
        .iter()
        .map(|row| row.endpoint_id.clone())
        .collect();
    let mut directory = ProviderDirectory {
        schema: arkret_wire::SchemaId::MIMI_INTEROP_V1.to_owned(),
        service_id: service_id.clone(),
        service_kind: "mimi_provider_facade".to_owned(),
        supported_profiles: vec![arkret_wire::ProfileId::MIMI_INTEROP_V1.to_owned()],
        mimi: ProviderDirectoryMimi {
            protocol_draft: "draft-ietf-mimi-protocol-06".to_owned(),
            content_draft: "draft-ietf-mimi-content-08".to_owned(),
            room_policy_draft: "draft-ietf-mimi-room-policy-03".to_owned(),
            identifier_draft: "draft-kohbrok-mimi-identifiers-01".to_owned(),
            base_url: mimi_base_url(state),
            provider_id: MimiUri::new(mimi_provider_id(state)).map_err(|error| {
                AppError::internal(format!("derived MIMI provider id is invalid: {error}"))
            })?,
            endpoints,
            features,
            mls_cipher_suites: vec!["MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_owned()],
            content_profiles: [
                "application/mimi-content",
                "application/vnd.arkret.content+json",
                "text/markdown;variant=GFM-MIMI",
                "text/plain;charset=utf-8",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            room_policy_components: [
                "asset_privacy",
                "history_access",
                "join_rule",
                "membership",
                "message_expiration",
                "roles",
            ]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
            extra: Default::default(),
        },
        proof: ProviderDirectoryProof(placeholder),
        extra: Default::default(),
    };
    directory.proof.0.payload_digest = Some(
        directory
            .payload_digest()
            .map_err(|error| AppError::internal(format!("directory digest: {error}")))?,
    );
    let binding = directory
        .proof_binding_bytes()
        .map_err(|error| AppError::internal(format!("directory proof binding: {error}")))?;
    directory.proof.0.jws = Some(
        arkret_signatures::sign_ed25519_detached_jws(
            state.station_signing_key().as_ref(),
            &binding,
        )
        .map_err(|error| AppError::internal(format!("directory signing: {error}")))?,
    );
    directory.validate().map_err(|error| {
        AppError::internal(format!("directory capability declaration: {error}"))
    })?;
    Ok(directory)
}

fn mimi_provider_directory_endpoints(
    public_base: &str,
    public_blob_refs: &std::collections::BTreeSet<arkret_wire::BlobRef>,
) -> Result<Vec<arkret_models_collaboration::objects::interop::ProviderDirectoryEndpoint>, AppError>
{
    use arkret_models_collaboration::objects::interop::ProviderDirectoryEndpoint;
    use arkret_wire::ServiceOperationId as Op;
    let base = url::Url::parse(public_base)
        .map_err(|error| AppError::internal(format!("directory service base: {error}")))?;
    let prefix = base.path().trim_end_matches('/');
    let mut operations = vec![
        ("consent", Op::PeerMimiConsentCommandRequestV1),
        ("identifier_query", Op::OpenMimiIdentifierReadLookupV1),
        ("key_material", Op::PeerMimiKeyMaterialExchangeRequestV1),
        ("notify", Op::PeerMimiStrandCommandNotifyV1),
        ("room_update", Op::PeerMimiStrandCommandUpdateV1),
        ("submit_message", Op::PeerMimiMessageCommandSubmitV1),
    ];
    if !public_blob_refs.is_empty() {
        operations.insert(
            4,
            ("proxy_download", Op::PeerMimiMediaCommandProxyDownloadV1),
        );
    }
    Ok(operations
        .into_iter()
        .map(|(feature, operation)| {
            let descriptor = arkret_wire::SERVICE_OPERATION_DESCRIPTORS
                .iter()
                .find(|row| row.id == operation)
                .expect("registered MIMI operation");
            ProviderDirectoryEndpoint {
                endpoint_id: feature.to_owned(),
                relative_path: format!("{prefix}{}", descriptor.http_path),
            }
        })
        .collect())
}

pub(super) fn mimi_base_url(state: &AppState) -> String {
    format!(
        "{}/_arkret/open/mimi",
        state.config().public_base_url.trim_end_matches('/')
    )
}

pub(super) fn mimi_provider_id(state: &AppState) -> String {
    service_did_mimi_provider_id(state.service_did().as_str())
}

/// A `did:web` / `did:webvh` service id projected onto the MIMI provider id.
///
/// The DID form escapes an authority port as `%3A`, and a DID may be written
/// with a mixed-case host. Both are decoded/folded here so the derived value
/// meets the canonical `mimi://` authority rules of
/// `zh/extensions/mimi-interop.md` §4; every room URI built on top of it is the
/// `ak.component.mimi.room_binding.v1` cell subject, where two spellings would
/// address two cells.
pub(super) fn service_did_mimi_provider_id(service_did: &str) -> String {
    if let Some(domain) = service_did.strip_prefix("did:web:") {
        return format!("mimi://{}", canonical_mimi_authority(domain));
    }
    if let Some(rest) = service_did.strip_prefix("did:webvh:") {
        let mut parts = rest.splitn(2, ':');
        if parts.next().is_some_and(|scid| !scid.is_empty())
            && let Some(authority_and_path) = parts.next()
            && !authority_and_path.is_empty()
        {
            return format!("mimi://{}", canonical_mimi_authority(authority_and_path));
        }
    }
    format!("mimi://{}", service_did.replace(':', ".").to_lowercase())
}

/// DID authority (`host%3Aport:path:segments`) -> canonical `host[:port]/path`.
///
/// The two separators are decoded in this order on purpose: `:` is the DID path
/// separator and becomes `/`, while the escaped `%3A` is the authority port
/// separator and becomes `:`. Decoding the escape first would turn a port into
/// a path segment.
fn canonical_mimi_authority(authority: &str) -> String {
    authority
        .replace(':', "/")
        .replace("%3A", ":")
        .replace("%3a", ":")
        .to_lowercase()
}

/// Canonical room URI for a locally hosted MIMI room.
///
/// Validated through the SDK type rather than string-formatted, because a
/// non-canonical value would either be rejected downstream by the payload
/// schema or, worse, address a second cell for the same room.
pub(super) fn mimi_room_uri(state: &AppState, room_id: &str) -> Result<MimiRoomUri, AppError> {
    MimiRoomUri::new(format!("{}/rooms/{room_id}", mimi_provider_id(state))).map_err(|error| {
        AppError::param_invalid(format!(
            "room_id does not form a canonical MIMI room URI: {error}"
        ))
    })
}

pub(super) fn mimi_receipt(
    state: &AppState,
    operation_id: &str,
    body: &Value,
    extra: Value,
) -> Value {
    json!({
        "profile": arkret_wire::ProfileId::MIMI_INTEROP_V1,
        "operation_id": operation_id,
        "service_id": state.service_id(),
        "provider_id": mimi_provider_id(state),
        "request_hash": arkret_canonical::sha256_digest(body.to_string().as_bytes()),
        "accepted_at": now(),
        "drafts": {
            "protocol": "draft-ietf-mimi-protocol-06",
            "content": "draft-ietf-mimi-content-08",
            "room_policy": "draft-ietf-mimi-room-policy-03",
            "identifiers": "draft-kohbrok-mimi-identifiers-01"
        },
        "extra": extra
    })
}

#[cfg(test)]
mod directory_endpoint_tests {
    #[test]
    fn registered_root_relative_routes_preserve_the_service_mount_prefix() {
        for (base, prefix) in [
            ("https://station.example/", ""),
            ("https://station.example/tenant/", "/tenant"),
        ] {
            let rows = super::mimi_provider_directory_endpoints(base, &Default::default()).unwrap();
            assert_eq!(rows.len(), 6);
            assert_eq!(
                rows[0].relative_path,
                format!("{prefix}/_arkret/peer/mimi/consents/request")
            );
            assert_eq!(
                rows[2].relative_path,
                format!("{prefix}/_arkret/peer/mimi/key-material/request")
            );
            for row in rows {
                let url = url::Url::parse(base)
                    .unwrap()
                    .join(&row.relative_path)
                    .unwrap();
                assert_eq!(
                    url.origin().ascii_serialization(),
                    "https://station.example"
                );
                assert!(
                    url.path()
                        .starts_with(&format!("{prefix}/_arkret/open/mimi/"))
                );
            }
        }
    }

    #[test]
    fn exact_public_asset_configuration_adds_only_the_registered_proxy_capability() {
        let references = std::collections::BTreeSet::from([arkret_wire::BlobRef::from_bytes(
            b"deployment-public native fixture",
        )]);
        for base in [
            "https://station.example/",
            "https://station.example/tenant/",
        ] {
            let empty =
                super::mimi_provider_directory_endpoints(base, &Default::default()).unwrap();
            let configured = super::mimi_provider_directory_endpoints(base, &references).unwrap();
            assert_eq!(configured.len(), empty.len() + 1);
            let added = configured
                .iter()
                .filter(|row| row.endpoint_id == "proxy_download")
                .collect::<Vec<_>>();
            assert_eq!(added.len(), 1);
            assert_eq!(
                added[0].relative_path,
                format!(
                    "{}/_arkret/peer/mimi/media/proxy-download",
                    url::Url::parse(base).unwrap().path().trim_end_matches('/')
                )
            );
            assert_eq!(
                configured
                    .into_iter()
                    .filter(|row| row.endpoint_id != "proxy_download")
                    .collect::<Vec<_>>(),
                empty
            );
        }
    }
}
