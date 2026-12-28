//! Personal Sidecar admissions use the home Station's locked PCR and MLS state.
use arkret_models_crypto::{KeyPackagesClaimRequestBody, PeerKeyPackageRequesterAuthorization};
use arkret_wire::{AccountId, DeviceId, EndpointId, EventId};
use coland_storage::{MlsGroupCurrentRecord, PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::RunQueryDsl;
use serde_json::json;

use crate::AsyncPgConnection;
use crate::query_rows::ExistsRow;
use crate::sidecar_authority_cut::SidecarParticipantAuthorityCut;

fn changed(reason: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {reason}"))
}

async fn active(
    conn: &mut AsyncPgConnection,
    owner: &AccountId,
    device: &DeviceId,
    event: &EventId,
    generation: u64,
) -> PersistenceResult<bool> {
    let status = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        conn,
        owner,
        device,
        arkret_canonical::Timestamp::now(),
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?;
    Ok(status.is_some_and(|s| {
        s.lifecycle == crate::pcr_device_status_fold::PcrDeviceLifecycle::Active
            && s.authority.authorization.is_some_and(|a| {
                &a.event_id == event && a.payload.authorized_device_generation == generation
            })
    }))
}

async fn require_parties<'a>(
    conn: &mut AsyncPgConnection,
    request: &'a KeyPackagesClaimRequestBody,
    owner: &AccountId,
    state: &arkret_wire::MlsGroupValue,
) -> PersistenceResult<(&'a DeviceId, &'a DeviceId)> {
    let (
        Some(a),
        [target],
        PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id: requester,
            device_authorize_event_id: sender_auth,
            ..
        },
    ) = (
        request.sidecar_device_allocation.as_deref(),
        request.target_device_ids.as_slice(),
        &request.requester_authorization,
    )
    else {
        return Err(super::denied("missing Sidecar device allocation"));
    };
    request.validate_shape().map_err(super::denied)?;

    if request.requester_account_id.as_ref() != Some(owner)
        || request.target_account_id.as_ref() != Some(owner)
        || request.service_binding.source_id != owner.station_id
        || request.service_binding.destination_id != owner.station_id
        || request.intended_scope != state.effective_scope
        || request.mls_group_id
            != state
                .effective_scope
                .canonical_mls_group_id()
                .map_err(super::denied)?
        || !active(conn, owner, requester, sender_auth, a.device_generation).await?
        || !active(
            conn,
            owner,
            target,
            &a.device_authorize_event_id,
            a.device_generation,
        )
        .await?
    {
        return Err(super::denied("Sidecar device authorization changed"));
    }
    let matches=sql_query("SELECT
        count(*) > 0 AND count(*) = max(c.stream_position)+1 AND bool_and(e.state IS NOT DISTINCT FROM 'committed')
        AND (array_agg(c.commit_id ORDER BY c.stream_position DESC)
             FILTER (WHERE e.kind='ak.sidecar.permission.set'))[1] IS NOT DISTINCT FROM $2
        AS present FROM stream_commits c LEFT JOIN canonical_events e ON e.pk=c.event_pk
        WHERE c.stream_ref=$1")
        .bind::<Jsonb,_>(json!(request.intended_scope))
        .bind::<diesel::sql_types::Nullable<Text>,_>(a.permission_commit_id.as_ref().map(|id|id.as_str()))
        .get_result::<ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
    if !matches {
        return Err(changed("Sidecar reader set changed"));
    }
    Ok((requester, target))
}

/// Called with the Sidecar group locked, both at allocation and before Add.
/// The latest permission belongs to the entire stream, including former Agents.
pub(crate) async fn require_current(
    conn: &mut AsyncPgConnection,
    request: &KeyPackagesClaimRequestBody,
    cut: &SidecarParticipantAuthorityCut,
    group: &MlsGroupCurrentRecord,
) -> PersistenceResult<()> {
    let state = &group.value;
    let (requester, target) =
        require_parties(conn, request, &cut.controller_account_id, state).await?;
    let a = request
        .sidecar_device_allocation
        .as_ref()
        .ok_or_else(|| changed("missing Sidecar device allocation"))?;
    if a.epoch != state.epoch
        || a.base_group_state_event_id != state.current_mls_commit_event_ref
        || a.genesis_event_id != state.genesis_event_ref
        || state.current_key_access_revision != state.covered_key_access_revision
    {
        return Err(changed("Sidecar group advanced"));
    }
    if !crate::sidecar_mls_readiness::controller_device_ready_in_connection(
        conn, cut, state, requester,
    )
    .await?
        || !crate::sidecar_mls_readiness::tree_allows_device_add(
            conn,
            cut,
            state,
            &group.public_state,
            target,
        )
        .await?
    {
        return Err(super::denied(
            "Sidecar tree or controller endpoint does not allow Add",
        ));
    }
    Ok(())
}

/// The locked group serializes contenders. Only retained successful allocations
/// occupy a slot. An expired claim with a winning Add cannot be recycled.
pub(super) async fn slot_is_free(
    conn: &mut AsyncPgConnection,
    request: &KeyPackagesClaimRequestBody,
) -> PersistenceResult<bool> {
    let Some(a) = request.sidecar_device_allocation.as_deref() else {
        return Ok(false);
    };
    let occupied = sql_query(
        "SELECT EXISTS(
        SELECT FROM keypackage_claim_sources s JOIN peer_keypackage_claims p
          USING (source_id,claim_request_token,request_digest)
        WHERE s.source_id=$1 AND s.claim_request_token<>$2
          AND s.request_body->'intended_scope'=$3
          AND s.request_body#>>'{sidecar_device_allocation,base_group_state_event_id}'=$4
          AND s.request_body->'target_device_ids'=$5
          AND s.request_body#>>'{sidecar_device_allocation,device_authorize_event_id}'=$6
          AND (p.claim_expires_at_unix_ms IS NULL OR p.claim_expires_at_unix_ms>$7 OR EXISTS (
              SELECT FROM keypackage_claim_welcome_bindings w WHERE w.source_id=s.source_id
                AND w.claim_request_token=s.claim_request_token))) AS present",
    )
    .bind::<Text, _>(request.service_binding.source_id.as_str())
    .bind::<Text, _>(request.claim_request_token.as_str())
    .bind::<Jsonb, _>(json!(request.intended_scope))
    .bind::<Text, _>(a.base_group_state_event_id.as_str())
    .bind::<Jsonb, _>(json!(request.target_device_ids))
    .bind::<Text, _>(a.device_authorize_event_id.as_str())
    .bind::<BigInt, _>(arkret_canonical::Timestamp::now().as_millisecond())
    .get_result::<ExistsRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    Ok(!occupied)
}

pub(crate) async fn require_add(
    conn: &mut AsyncPgConnection,
    cut: &SidecarParticipantAuthorityCut,
    group: &MlsGroupCurrentRecord,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
    author: &DeviceId,
    authorization: &EventId,
) -> PersistenceResult<()> {
    for welcome in welcomes {
        let proof = &welcome
            .claim_source
            .as_ref()
            .ok_or_else(|| changed("missing Sidecar claim source"))?
            .claim_attestation;
        if proof.actor_id.as_account_id() != Some(&cut.controller_account_id) {
            continue;
        }
        let command = crate::realm_claim_history::original(
            conn,
            proof.claim_request_token.as_str(),
            proof.request_digest.as_str(),
        )
        .await?
        .ok_or_else(|| changed("missing original Sidecar allocation"))?;
        let EndpointId::Device { device_id } = &proof.endpoint else {
            return Err(super::denied("invalid Sidecar device"));
        };
        if welcomes.len() != 1
            || !matches!(&command.requester_authorization,PeerKeyPackageRequesterAuthorization::Device{
                requester_device_id,device_authorize_event_id,..
            } if requester_device_id==author && device_authorize_event_id==authorization)
            || proof.source_station_id != cut.controller_account_id.station_id
            || proof.issuer_station_id != cut.controller_account_id.station_id
            || command.target_device_ids.as_slice() != std::slice::from_ref(device_id)
            || command
                .sidecar_device_allocation
                .as_ref()
                .is_none_or(|a| a.device_authorize_event_id != proof.authorization_event_ref)
        {
            return Err(super::denied(
                "Sidecar Add does not match the allocated device",
            ));
        }
        require_current(conn, &command, cut, group).await?;
    }
    Ok(())
}

/// A winning owner Add is deliverable only on its immediate successor cut.
/// Discovery is read-only. Physical handoff and consume hold the authorities
/// and group through the caller's transaction, before locking any queue row.
pub(crate) async fn require_owner_welcome(
    conn: &mut AsyncPgConnection,
    delivery: &arkret_wire::MlsWelcomeDelivery,
    hold: bool,
    consumption: Option<&arkret_models_crypto::RecipientMlsDurableReceipt>,
) -> PersistenceResult<()> {
    use crate::{OptionalExtension, mls_group_current_states, sidecar_authority_cut};
    let stale = || changed("stale or unbound Sidecar owner Welcome");
    let owner = delivery
        .recipient_actor_id
        .as_account_id()
        .ok_or_else(stale)?;
    let scope = &delivery.effective_scope;
    let id = scope.realm_id().ok_or_else(stale)?;
    let project = sidecar_authority_cut::source_project(conn, id).await?;
    let cut = if hold {
        sidecar_authority_cut::locked_in_connection(conn, &project, id, owner).await?
    } else {
        sidecar_authority_cut::in_connection(conn, &project, id, owner).await?
    }
    .ok_or_else(stale)?;
    let key = mls_group_current_states::scope_key(scope)?;
    let query = if hold {
        "SELECT value AS payload FROM mls_group_current_states WHERE scope_key=$1 FOR SHARE"
    } else {
        "SELECT value AS payload FROM mls_group_current_states WHERE scope_key=$1"
    };
    let row = sql_query(query)
        .bind::<Text, _>(&key)
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(stale)?;
    let state: arkret_wire::MlsGroupValue =
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    let digest = delivery
        .durable_receipt_digest()
        .map_err(PersistenceError::database)?;
    let row = sql_query(
        "SELECT a.claim_attestation AS payload FROM mls_roster_add_claims a
        JOIN mls_welcome_provenance w USING(scope_key,commit_event_ref,claim_id)
        JOIN keypackage_claim_welcome_bindings b USING(commit_event_ref,claim_id,welcome_id)
        JOIN peer_keypackage_claims p USING(source_id,claim_request_token)
        WHERE a.scope_key=$1 AND a.commit_event_ref=$2 AND a.claim_id=$3 AND w.welcome_id=$4
          AND b.welcome_digest=$5 AND w.delivery_canonical_json=$6 AND b.source_id=$7
          AND b.claim_request_token=a.claim_attestation->>'claim_request_token'
          AND p.request_digest=a.claim_attestation->>'request_digest'
          AND p.key_package_use='single_use' AND p.state='claimed'",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(delivery.commit_event_ref.as_str())
    .bind::<Text, _>(delivery.keypackage_claim_ref.as_str())
    .bind::<Text, _>(delivery.welcome_id.as_str())
    .bind::<Text, _>(digest.as_str())
    .bind::<diesel::sql_types::Binary, _>(
        arkret_canonical::canonical_json_bytes(delivery).map_err(PersistenceError::database)?,
    )
    .bind::<Text, _>(owner.station_id.as_str())
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(stale)?;
    let proof: arkret_wire::KeyPackageClaimAttestation =
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    let request = crate::realm_claim_history::original(
        conn,
        proof.claim_request_token.as_str(),
        proof.request_digest.as_str(),
    )
    .await?
    .ok_or_else(stale)?;
    let a = request
        .sidecar_device_allocation
        .as_ref()
        .ok_or_else(stale)?;
    let (sender, target) = require_parties(conn, &request, owner, &state).await?;
    if &cut.controller_account_id != owner
        || state.effective_scope != *scope
        || state.current_mls_commit_event_ref != delivery.commit_event_ref
        || state.genesis_event_ref != a.genesis_event_id
        || a.epoch.checked_add(1) != Some(state.epoch)
        || state.current_key_access_revision != state.covered_key_access_revision
        || proof.claim_id != delivery.keypackage_claim_ref
        || proof.actor_id != delivery.recipient_actor_id
        || proof.requester_actor_id != delivery.recipient_actor_id
        || proof.intended_scope != *scope
        || proof.endpoint != delivery.recipient_endpoint
        || proof.authorization_event_ref != a.device_authorize_event_id
        || proof.endpoint
            != (EndpointId::Device {
                device_id: target.clone(),
            })
        || proof.source_station_id != owner.station_id
        || proof.issuer_station_id != owner.station_id
        || proof.expires_at <= arkret_canonical::Timestamp::now()
        || consumption.is_some_and(|c| {
            c.recipient_actor_id != proof.actor_id
                || c.recipient_endpoint != proof.endpoint
                || c.authorization_event_id != proof.authorization_event_ref
                || c.mls_epoch != state.epoch
                || c.claim_request_token != proof.claim_request_token
                || c.keypackage_ref != proof.keypackage_ref
                || c.effective_scope != *scope
                || c.welcome_digest != digest
                || c.claim_id != proof.claim_id
                || c.welcome_ref != delivery.welcome_id
        })
        || !crate::sidecar_mls_readiness::controller_device_ready_in_connection(
            conn, &cut, &state, sender,
        )
        .await?
    {
        return Err(stale());
    }
    Ok(())
}
