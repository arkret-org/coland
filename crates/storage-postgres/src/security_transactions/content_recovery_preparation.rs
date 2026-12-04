//! Native episode identity is frozen by the accepted replacement transaction.

use arkret_models_collaboration::events_payloads::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload,
};
use arkret_models_crypto::{
    ContentEndpoint, ContentRecoveryPreparation, ContentRecoveryPreparationState,
};
use arkret_wire::{ActorId, CommittedEventRef, EventId, MlsWelcomeRecipientEndpoint};
use coland_storage::{
    AccountContentDeliveryGuard as _, HumanPcrHistoryRead, HumanPcrHistoryReader, PersistenceError,
    PersistenceResult, RecoveryUnitCommitWrite,
};
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Nullable, Text, Timestamptz, Uuid};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::account_content_delivery::DeliveryGuard;
use crate::{AsyncPgConnection, JsonPayloadRow, PgPool};

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!(
        "revision_unavailable: recovery preparation {detail}"
    ))
}

pub(super) fn replacement(
    account: &arkret_wire::AccountId,
    event: &arkret_wire::Event,
) -> PersistenceResult<ContentEndpoint> {
    let payload: DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&event.payload).map_err(unavailable)?)
            .map_err(unavailable)?;
    arkret_signatures::verify_device_authorize_possession(&payload, account)
        .map_err(unavailable)?;
    if event.actor_id.as_account_id() != Some(account)
        || event.executed_by.is_some()
        || payload.authorization_binding_kind != DeviceAuthorizationBindingKind::PcrRecovery
    {
        return Err(unavailable("has no native Human replacement"));
    }
    let multibase = payload
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| unavailable("replacement key is not did:key"))?;
    let public = arkret_canonical::decode_ed25519_multibase(multibase).map_err(unavailable)?;
    let endpoint = ContentEndpoint {
        actor_id: ActorId::account(account.clone()),
        endpoint: MlsWelcomeRecipientEndpoint::Device {
            device_id: payload.device_id,
        },
        authorization_event_ref: event.event_id.clone(),
        signature_key_base64url: arkret_canonical::base64url_encode(public),
    };
    endpoint.validate().map_err(unavailable)?;
    Ok(endpoint)
}

/// Runs after both accepted originals and their real signatures, but before
/// terminal consumption, on the same PCR-locked connection. A later failure
/// rolls the episode and its active membership-fence intent back as well.
pub(super) async fn retain_in_connection(
    conn: &mut AsyncPgConnection,
    write: &RecoveryUnitCommitWrite,
) -> PersistenceResult<()> {
    write.validate()?;
    let authorize = &write.commits[1];
    let endpoint = replacement(write.transaction.resource.account_id(), &authorize.event)?;
    let transaction_id = crate::ids::typed_uuid_part_expect_internal(
        write.transaction.resource.transaction_id().as_str(),
    );
    retain_endpoint(conn, endpoint, &authorize.commit, Some(transaction_id)).await
}

pub(super) async fn retain_endpoint(
    conn: &mut AsyncPgConnection,
    endpoint: ContentEndpoint,
    commit: &arkret_wire::RealmCommit,
    transaction_id: Option<uuid::Uuid>,
) -> PersistenceResult<()> {
    let pcr_cut = CommittedEventRef {
        event_id: commit.event_ref.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };
    let value = ContentRecoveryPreparation {
        state: ContentRecoveryPreparationState::Pending,
        replacement: endpoint,
        pcr_cut,
        inventory_blob_ref: None,
        agent_delivery: None,
    };
    value
        .validate_for_authorization(&commit.event_ref)
        .map_err(unavailable)?;
    sql_query("INSERT INTO content_recovery_episodes(authorization_event_ref,transaction_id,actor_id,state,replacement,pcr_cut,inventory_blob_ref,security_completed_at,created_at) VALUES($1,$2,$3,'pending',$4,$5,NULL,NULL,$6)")
        .bind::<Text,_>(commit.event_ref.as_str())
        .bind::<Nullable<Uuid>,_>(transaction_id)
        .bind::<Jsonb,_>(serde_json::to_value(&value.replacement.actor_id).map_err(unavailable)?)
        .bind::<Jsonb,_>(serde_json::to_value(&value.replacement).map_err(unavailable)?)
        .bind::<Jsonb,_>(serde_json::to_value(&value.pcr_cut).map_err(unavailable)?)
        .bind::<Timestamptz,_>(commit.committed_at)
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    super::recovery_census_cut::retain(conn, &value).await
}

pub(super) struct QualifiedEpisode {
    pub(super) value: ContentRecoveryPreparation,
    pub(super) held: Box<DeliveryGuard>,
    pub(super) expires_at: chrono::DateTime<chrono::Utc>,
}

pub(super) enum EpisodeRead {
    NotApplicable,
    CurrentStatusRequired,
    Qualified(Box<QualifiedEpisode>),
}

pub(super) async fn stage_agent_manifest(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
    sealed_bytes: &[u8],
) -> PersistenceResult<Option<arkret_wire::BlobRef>> {
    let mut episode = match qualify(pool, reader, authorization).await? {
        EpisodeRead::Qualified(episode) => episode,
        EpisodeRead::NotApplicable => return Ok(None),
        EpisodeRead::CurrentStatusRequired => {
            return Err(unavailable("current device status required"));
        }
    };
    if !matches!(
        episode.value.replacement.endpoint,
        MlsWelcomeRecipientEndpoint::AgentRuntime { .. }
    ) || episode.value.state != ContentRecoveryPreparationState::Prepared
        || episode.expires_at <= chrono::Utc::now()
    {
        episode.held.finish().await?;
        return Ok(None);
    }
    let reference = arkret_wire::BlobRef::new(format!(
        "ak:blob:sha256:{}",
        arkret_canonical::sha256_hex(sealed_bytes)
    ))
    .map_err(unavailable)?;
    let affected = sql_query(
        "INSERT INTO agent_recovery_staged_manifests(authorization_event_ref,blob_ref,sealed_bytes)
         VALUES($1,$2,$3) ON CONFLICT (authorization_event_ref) DO UPDATE
         SET blob_ref=EXCLUDED.blob_ref,sealed_bytes=EXCLUDED.sealed_bytes
         WHERE agent_recovery_staged_manifests.custodian_commit_id IS NULL
           OR (agent_recovery_staged_manifests.blob_ref=EXCLUDED.blob_ref
               AND agent_recovery_staged_manifests.sealed_bytes=EXCLUDED.sealed_bytes)",
    )
    .bind::<Text, _>(authorization.as_str())
    .bind::<Text, _>(reference.as_str())
    .bind::<diesel::sql_types::Binary, _>(sealed_bytes)
    .execute(episode.held.connection())
    .await
    .map_err(PersistenceError::database)?;
    if affected != 1 {
        return Err(unavailable("custodian already fixed another manifest"));
    }
    episode.held.commit().await?;
    Ok(Some(reference))
}

pub(super) async fn read(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
) -> PersistenceResult<HumanPcrHistoryRead<ContentRecoveryPreparation>> {
    Ok(preparation_result(
        qualify(pool, reader, authorization).await?,
    ))
}

pub(super) fn preparation_result(
    read: EpisodeRead,
) -> HumanPcrHistoryRead<ContentRecoveryPreparation> {
    match read {
        EpisodeRead::NotApplicable => HumanPcrHistoryRead::NotApplicable,
        EpisodeRead::CurrentStatusRequired => HumanPcrHistoryRead::CurrentStatusRequired,
        EpisodeRead::Qualified(episode) => {
            crate::pcr_history_read::guarded(episode.held, episode.expires_at, episode.value)
        }
    }
}

pub(super) async fn qualify(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    authorization: &EventId,
) -> PersistenceResult<EpisodeRead> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let now = chrono::Utc::now();
    let current = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        held.connection(),
        &reader.account_id,
        &reader.device_id,
        now,
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?;
    let Some(current) = current else {
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    };
    let eligible = current.admission()
        == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
        && reader.credential_expires_at > now
        && current
            .authority
            .authorization
            .as_ref()
            .is_some_and(|native| {
                native.event_id == *authorization
                    && native.payload.authorization_binding_kind
                        == DeviceAuthorizationBindingKind::PcrRecovery
                    && reader
                        .credential_device_binding
                        .as_ref()
                        .is_some_and(|binding| {
                            binding.device_id == reader.device_id
                                && binding.authorization_event_id == native.event_id
                                && Some(binding.model_generation_ref)
                                    == current.authority.current_generation
                        })
            });
    if !eligible {
        let current_device = current.admission()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
            && reader.credential_expires_at > now
            && reader
                .credential_device_binding
                .as_ref()
                .is_some_and(|binding| {
                    binding.device_id == reader.device_id
                        && Some(binding.model_generation_ref)
                            == current.authority.current_generation
                        && current
                            .authority
                            .authorization
                            .as_ref()
                            .is_some_and(|a| binding.authorization_event_id == a.event_id)
                });
        if current_device {
            return super::agent_recovery_episode::custodian(
                held,
                reader,
                authorization,
                &current.authority.realm_id,
            )
            .await;
        }
        held.finish().await?;
        return Ok(EpisodeRead::NotApplicable);
    }
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(EpisodeRead::CurrentStatusRequired);
    }
    let realm = current.authority.realm_id;
    let expires_at = crate::pcr_history_read::qualify(
        held.connection(),
        reader,
        &realm,
        &reader.account_id.station_id,
    )
    .await?;
    let source = super::content_recovery_source::qualify_in_connection(held.connection(), reader)
        .await
        .map_err(unavailable)?;
    if source.device_authorization_event_ref.event_id != *authorization {
        return Err(unavailable(
            "native source differs from the requested episode",
        ));
    }
    let (event, _) =
        super::content_recovery_source::original(held.connection(), authorization, &realm).await?;
    let endpoint = replacement(&reader.account_id, &event)?;
    read_bound(
        held,
        expires_at,
        authorization,
        &endpoint,
        &source.device_authorization_event_ref,
        false,
    )
    .await
}

pub(super) async fn read_bound(
    mut held: Box<DeliveryGuard>,
    expires_at: chrono::DateTime<chrono::Utc>,
    authorization: &EventId,
    endpoint: &ContentEndpoint,
    cut: &CommittedEventRef,
    optional: bool,
) -> PersistenceResult<EpisodeRead> {
    let row = sql_query("SELECT jsonb_build_object('state',state,'replacement',replacement,'pcr_cut',pcr_cut) || CASE WHEN inventory_blob_ref IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('inventory_blob_ref',inventory_blob_ref) END || COALESCE((
        SELECT jsonb_build_object('agent_delivery', jsonb_build_object('sealed_manifest_ref',m.blob_ref,
          'custodian_commit', jsonb_build_object('event_id',c.commit_json->'event_ref','commit_id',c.commit_id,
            'stream_ref',c.stream_ref,'stream_position',c.stream_position)))
        FROM agent_recovery_staged_manifests m JOIN realm_commits c ON c.commit_id=m.custodian_commit_id
        WHERE m.authorization_event_ref=$1), '{}'::jsonb) AS payload
        FROM content_recovery_episodes WHERE authorization_event_ref=$1 AND actor_id=$2 FOR SHARE")
        .bind::<Text,_>(authorization.as_str())
        .bind::<Jsonb,_>(serde_json::to_value(&endpoint.actor_id).map_err(unavailable)?)
        .get_result::<JsonPayloadRow>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else {
        held.finish().await?;
        return if optional {
            Ok(EpisodeRead::NotApplicable)
        } else {
            Err(unavailable("accepted native episode is absent"))
        };
    };
    let value: ContentRecoveryPreparation =
        serde_json::from_value(row.payload).map_err(unavailable)?;
    value
        .validate_for_episode(authorization, endpoint, cut, None)
        .map_err(unavailable)?;
    held.probe().await?;
    Ok(EpisodeRead::Qualified(Box::new(QualifiedEpisode {
        held,
        expires_at,
        value,
    })))
}
