//! Both signatures commit to closed wire objects independently.
use arkret_models_crypto::{
    ContentRecoveryScopeCleanupAuthorization as Authorization,
    ContentRecoveryScopeCleanupResponseBody as Response, ContentRecoveryScopeCleanupRetired,
    ContentRetiredScopeCleanup, ContentScopeRetirementDeliveryAttestation,
};
use arkret_wire::{CommittedEventRef, DidCoreId};
use coland_storage::{PersistenceResult, RecoveryScopeCleanupGovernor as Governor};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::unavailable;

fn signed<T: DeserializeOwned>(
    governor: &Governor<'_>,
    domain: &[u8],
    mut unsigned: Value,
) -> PersistenceResult<T> {
    let mut bytes = domain.to_vec();
    bytes.extend(arkret_canonical::canonical_json_bytes(&unsigned).map_err(unavailable)?);
    let signature = arkret_signatures::keypackages::keypackage_signature_from_bytes(
        governor.method.as_str(),
        &(governor.sign)(&bytes),
    )
    .map_err(unavailable)?;
    unsigned["signature"] = json!(signature);
    serde_json::from_value(unsigned).map_err(unavailable)
}

pub(super) fn retire(
    auth: &Authorization,
    governor: &Governor<'_>,
    scope_cut: &CommittedEventRef,
    group_state: &arkret_wire::EventId,
    epoch: u64,
    terminal: Option<&CommittedEventRef>,
) -> PersistenceResult<ContentRetiredScopeCleanup> {
    let cut = arkret_canonical::Timestamp::now();
    if !arkret_wire::ProtocolTimeToleranceScenario::ContentCleanupCommit.accepts_window(
        auth.attested_at,
        auth.expires_at,
        cut,
    ) {
        return Err(unavailable(
            "cleanup authorization expired before retirement",
        ));
    }
    let entry = &auth.inventory_entry;
    let state = if terminal.is_some() {
        "terminated"
    } else {
        "removed"
    };
    let mut body = json!({"state":state,"replacement":auth.replacement,"inventory_digest":auth.inventory_digest,
        "inventory_entry_digest":arkret_canonical::canonical_sha256(entry).map_err(unavailable)?,
        "request_digest":auth.intent_digest().map_err(unavailable)?,"effective_scope":entry.effective_scope,
        "genesis_event_id":entry.genesis_event_ref,"governance_station_id":governor.service,
        "governance_generation":governor.generation.to_string(),"scope_cut":scope_cut,"group_state_event_id":group_state,
        "epoch":epoch.to_string(),"nonce_base64url":auth.nonce_base64url,
        "attested_at":arkret_canonical::format_timestamp_canonical(cut),"verification_method":governor.method});
    if let Some(terminal_ref) = terminal {
        let mut bytes = b"ak.mls.scope_terminal_source.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&json!({"effective_scope":entry.effective_scope,
            "genesis_event_id":entry.genesis_event_ref,"terminal_event_ref":terminal_ref,"nonce_base64url":auth.nonce_base64url})).map_err(unavailable)?);
        body["terminal_source_digest"] = json!(arkret_canonical::sha256_digest(bytes));
    } else {
        body["remaining_old_leaf_count"] = json!(0);
    }
    let cleanup = ContentRetiredScopeCleanup {
        retirement_proof: signed(governor, b"ak.mls.scope_retirement.v1\n", body)?,
    };
    cleanup.validate_shape().map_err(unavailable)?;
    Ok(cleanup)
}

pub(super) fn deliver(
    auth: &Authorization,
    recipient: &DidCoreId,
    cleanup: ContentRetiredScopeCleanup,
    governor: &Governor<'_>,
) -> PersistenceResult<Response> {
    let cut = arkret_canonical::Timestamp::now();
    let expires_at = auth.expires_at.min(governor.assertion_expires_at).min(
        cut + jiff::SignedDuration::from_millis(
            arkret_wire::ProtocolTimeToleranceScenario::ContentDelivery
                .rule()
                .max_lifetime_ms
                .expect("delivery lifetime"),
        ),
    );
    if !arkret_wire::ProtocolTimeToleranceScenario::ContentDeliveryCommit
        .accepts_window(cut, expires_at, cut)
        || !arkret_wire::ProtocolTimeToleranceScenario::DeliverySource.accepts_window(
            auth.attested_at,
            auth.expires_at,
            cut,
        )
    {
        return Err(unavailable("cleanup delivery authorization expired"));
    }
    let delivery_attestation: ContentScopeRetirementDeliveryAttestation = signed(
        governor,
        b"ak.mls.scope_retirement_delivery.v1\n",
        json!({
            "request_digest": auth.intent_digest().map_err(unavailable)?,
            "authorization_digest": arkret_canonical::canonical_sha256(auth).map_err(unavailable)?,
            "proof_digest":arkret_canonical::canonical_sha256(&cleanup.retirement_proof).map_err(unavailable)?,
            "recipient_service_id":recipient,"governance_station_id":governor.service,"governance_generation":governor.generation.to_string(),
            "nonce_base64url":auth.nonce_base64url,"delivery_challenge_base64url":auth.delivery_challenge_base64url,
            "attested_at":arkret_canonical::format_timestamp_canonical(cut),
            "expires_at":arkret_canonical::format_timestamp_canonical(expires_at),
            "verification_method":governor.method
        }),
    )?;
    let response = Response::Retired(ContentRecoveryScopeCleanupRetired {
        cleanup,
        delivery_attestation,
    });
    response.validate_for_source(auth).map_err(unavailable)?;
    Ok(response)
}

/// Verify the original H source and G signature at acceptance, independent of
/// the current governor that authenticates a later delivery.
pub(crate) fn verify_original_retirement(
    cleanup: &ContentRetiredScopeCleanup,
    source: &coland_storage::RecoveryScopeCleanupSource,
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
) -> PersistenceResult<()> {
    use arkret_models_crypto::ContentScopeRetirementProof;
    let a = &source.attestation;
    let account = a
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing origin Station"))?;
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        source,
        &account.station_id,
        &a.destination_service_id,
        a.attested_at,
    )
    .map_err(unavailable)?;
    let encoded = serde_json::to_value(&cleanup.retirement_proof).map_err(unavailable)?;
    if encoded["effective_scope"] != json!(a.inventory_entry.effective_scope)
        || encoded["genesis_event_id"] != json!(a.inventory_entry.genesis_event_ref)
        || encoded["replacement"] != json!(a.replacement)
        || encoded["inventory_digest"] != json!(a.inventory_digest)
        || encoded["inventory_entry_digest"]
            != json!(arkret_canonical::canonical_sha256(&a.inventory_entry).map_err(unavailable)?)
        || encoded["nonce_base64url"] != json!(a.nonce_base64url)
    {
        return Err(unavailable(
            "retirement proof differs from its original source",
        ));
    }
    cleanup.validate_shape().map_err(unavailable)?;
    let proof = &cleanup.retirement_proof;
    let (ContentScopeRetirementProof::Removed {
        attested_at,
        verification_method,
        signature,
        governance_station_id,
        request_digest,
        ..
    }
    | ContentScopeRetirementProof::Terminated {
        attested_at,
        verification_method,
        signature,
        governance_station_id,
        request_digest,
        ..
    }) = proof;
    if request_digest != &source.attestation.intent_digest().map_err(unavailable)?
        || resolution.service_kind != "station"
        || resolution.service_id != *governance_station_id
        || source.attestation.destination_service_id != *governance_station_id
        || !arkret_wire::ProtocolTimeToleranceScenario::ContentCleanupReplay.accepts_window(
            source.attestation.attested_at,
            source.attestation.expires_at,
            *attested_at,
        )
    {
        return Err(unavailable(
            "incomplete original retirement source or method",
        ));
    }
    let doc = arkret_identity::authenticated_service_document_at(
        resolution,
        governance_station_id,
        *attested_at,
    )
    .map_err(unavailable)?;
    arkret_identity::validate_verification_method_relationship(
        &doc,
        verification_method,
        &doc.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(unavailable)?;
    let key = arkret_identity::public_key_material_from_document(&doc, verification_method)
        .map_err(unavailable)?;
    if !arkret_signatures::proof::verify_detached_ed25519_signature(
        &key,
        &proof.signing_bytes().map_err(unavailable)?,
        signature.signature.as_str(),
    ) {
        return Err(unavailable(
            "governor's archived retirement signature changed",
        ));
    }

    Ok(())
}

pub(super) async fn verify_held(
    conn: &mut crate::AsyncPgConnection,
    held: &Value,
) -> PersistenceResult<()> {
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_models_crypto::ContentScopeRetirementProof;
    use arkret_wire::EventKind;

    use super::super::content_recovery_source::original_in_scope;
    let cleanup: ContentRetiredScopeCleanup =
        serde_json::from_value(held["proof"].clone()).map_err(unavailable)?;
    let source = serde_json::from_value(held["source"].clone()).map_err(unavailable)?;
    let resolution = serde_json::from_value(held["method"].clone()).map_err(unavailable)?;
    verify_original_retirement(&cleanup, &source, &resolution)?;
    let (ContentScopeRetirementProof::Removed {
        scope_cut,
        group_state_ref,
        epoch,
        ..
    }
    | ContentScopeRetirementProof::Terminated {
        scope_cut,
        group_state_ref,
        epoch,
        ..
    }) = &cleanup.retirement_proof;
    let scope = &source.attestation.inventory_entry.effective_scope;
    let (_, cut) = original_in_scope(conn, &scope_cut.event_id, scope).await?;
    let (head, commit) = original_in_scope(conn, group_state_ref, scope).await?;
    let head_epoch = match head.kind {
        EventKind::MlsGenesis
            if head.event_id == source.attestation.inventory_entry.genesis_event_ref =>
        {
            0
        }
        EventKind::MlsCommit => head.as_mls_commit().map_err(unavailable)?.next_epoch(),
        _ => {
            return Err(unavailable(
                "retained group state has no original MLS Event",
            ));
        }
    };
    if head_epoch != *epoch
        || cut.commit_id != scope_cut.commit_id
        || cut.stream_ref != scope_cut.stream_ref
        || cut.stream_position != scope_cut.stream_position
        || commit.stream_ref != scope_cut.stream_ref
        || commit.stream_position > cut.stream_position
        || held["evidence"]["cut"] != json!(scope_cut)
        || held["evidence"]["history"]["head"] != json!(commit)
    {
        return Err(unavailable("original group or retirement cut changed"));
    }
    if let ContentScopeRetirementProof::Terminated {
        terminal_source_digest,
        ..
    } = &cleanup.retirement_proof
    {
        let terminal: CommittedEventRef =
            serde_json::from_value(held["evidence"]["terminal"].clone()).map_err(unavailable)?;
        let (upstream, event_cut) = original_in_scope(conn, &terminal.event_id, scope).await?;
        let mut bytes = b"ak.mls.scope_terminal_source.v1\n".to_vec();
        bytes.extend(arkret_canonical::canonical_json_bytes(&json!({"effective_scope":scope,
            "genesis_event_id":source.attestation.inventory_entry.genesis_event_ref,"terminal_event_ref":terminal,"nonce_base64url":source.attestation.nonce_base64url})).map_err(unavailable)?);
        if upstream.kind != EventKind::RealmTombstone
            || event_cut.commit_id != terminal.commit_id
            || event_cut.stream_ref != terminal.stream_ref
            || event_cut.stream_position != terminal.stream_position
            || arkret_canonical::sha256_digest(bytes) != terminal_source_digest.as_str()
        {
            return Err(unavailable(
                "native terminal Event or signed terminal digest changed",
            ));
        }
    }
    Ok(())
}
