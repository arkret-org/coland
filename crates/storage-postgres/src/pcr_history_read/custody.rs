//! Subject-specific custody of originals in an Agent's registered control Realm.
use arkret_models_crypto::key_backup::BackupRecoveryRecipient;
use arkret_models_crypto::{RecoveryMethod, RecoveryPolicy, RecoveryPolicyRef};
use arkret_wire::{AccountId, ActorId, EventId, RealmId};
use chrono::{DateTime, Utc};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use super::unavailable;
use crate::{AsyncPgConnection, JsonPayloadRow, PgTransactionError};

pub(crate) async fn blob(
    pool: &crate::PgPool,
    reader: &coland_storage::HumanPcrHistoryReader,
    realm: Option<&RealmId>,
    reference: &arkret_wire::BlobRef,
) -> PersistenceResult<coland_storage::HumanPcrHistoryRead<()>> {
    use arkret_event_draft::EventContentEnvelopesExt as _;
    use coland_storage::{AccountContentDeliveryGuard as _, HumanPcrHistoryRead};
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let conn = held.connection();
    let route = match realm {
        Some(realm) => resolve(conn, &reader.account_id, realm)
            .await?
            .map(|c| (realm.clone(), c)),
        None => archive_for_blob(conn, &reader.account_id, reference).await?,
    };
    let Some((realm, custody)) = route else {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
    }
    let until = super::qualify(
        conn,
        reader,
        &custody.owner_pcr,
        &reader.account_id.station_id,
    )
    .await?
    .min(custody.expires);
    let row=sql_query("SELECT e.envelope AS payload FROM content_original_blobs b JOIN content_originals o ON o.event_id=b.event_id JOIN canonical_events e ON e.pk=o.event_pk JOIN stream_commits c ON c.event_pk=e.pk AND c.commit_id=o.commit_id WHERE b.blob_ref=$1 AND o.retain_full_history AND e.state='committed' AND c.realm_id=$2 AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$2::text) AND e.envelope->'actor_id'=$3 ORDER BY c.stream_position LIMIT 1 FOR SHARE OF b,o")
        .bind::<Text,_>(reference.as_str()).bind::<Text,_>(realm.as_str()).bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(ActorId::account(custody.agent)))
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        .ok_or_else(||unavailable("Agent history has no protected original for this Blob"))?;
    let event: arkret_wire::Event = serde_json::from_value(row.payload).map_err(unavailable)?;
    let carriers = event.event_content_envelopes().map_err(unavailable)?;
    let included = arkret_event_draft::pcr_public_blob_dependencies(&event)
        .map_err(unavailable)?
        .contains(reference)
        || carriers.iter().any(|c| {
            let arkret_models_crypto::EncryptedEnvelopeEncryptionContext::EpochContent {
                protection,
                ..
            } = &c.envelope.encryption_context;
            protection.blob_refs.contains(reference)
        });
    if !included {
        return Err(unavailable("Agent original differs from its Blob coverage"));
    }
    held.probe().await?;
    Ok(super::guarded(held, until, ()))
}

/// Upload metadata need not carry a Realm. Locate an original dependency in
/// one of this caller's Agent PCRs, then apply exactly the scoped custody cut.
async fn archive_for_blob(
    conn: &mut AsyncPgConnection,
    owner: &AccountId,
    reference: &arkret_wire::BlobRef,
) -> PersistenceResult<Option<(RealmId, Custody)>> {
    let mut after = String::new();
    loop {
        let next = sql_query(
            "SELECT to_jsonb(c.realm_id) AS payload
             FROM content_original_blobs b JOIN content_originals o USING(event_id)
             JOIN stream_commits c ON c.commit_id=o.commit_id AND c.event_pk=o.event_pk
             JOIN agent_pcr_genesis_declaration_current_states d ON d.principal_control_realm_id=c.realm_id
             JOIN principal_resolutions p ON p.pcr_realm_id=d.realm_id
             WHERE b.blob_ref=$1 AND o.retain_full_history AND p.principal_id=$2 AND p.station_id=$3
               AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',c.realm_id)
               AND c.realm_id>$4 ORDER BY c.realm_id LIMIT 1",
        )
        .bind::<Text,_>(reference.as_str()).bind::<Text,_>(owner.principal_id.as_str())
        .bind::<Text,_>(owner.station_id.as_str()).bind::<Text,_>(&after)
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let Some(next) = next else {
            return if after.is_empty() {
                Ok(None)
            } else {
                Err(unavailable("Agent Blob custody unavailable"))
            };
        };
        let realm: RealmId = serde_json::from_value(next.payload).map_err(unavailable)?;
        match resolve(conn, owner, &realm).await {
            Ok(Some(custody)) => return Ok(Some((realm, custody))),
            Ok(None) | Err(PersistenceError::Conflict(_)) => after = realm.to_string(),
            Err(error) => return Err(error),
        }
    }
}

pub(crate) struct Custody {
    pub agent: AccountId,
    pub owner_pcr: RealmId,
    pub provision: EventId,
    pub expires: DateTime<Utc>,
}

/// None denotes a Realm without an Agent provision. Once routed to an Agent
/// PCR, an unqualified requester cannot fall through to an ordinary scope read.
pub(crate) async fn resolve(
    _conn: &mut AsyncPgConnection,
    _owner: &AccountId,
    _realm: &RealmId,
) -> PersistenceResult<Option<Custody>> {
    // 1036 retired PCR full-history recovery and history_custody.
    Ok(None)
}
