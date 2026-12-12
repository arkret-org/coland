//! Own-Human PCR originals under the native current-device cut.

use arkret_wire::{CommittedEventView, GenesisGovernance, ScopeRef, StreamRef};
use coland_storage::{
    AccountContentDeliveryGuard, HumanPcrHistoryRead, HumanPcrHistoryReader, PersistenceError,
    PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::account_content_delivery::DeliveryGuard;
use crate::{AsyncPgConnection, PgPool};

pub(crate) mod custody;

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: {detail}"))
}

struct HistoryGuard {
    held: Box<DeliveryGuard>,
    checked_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
}

pub(crate) fn guarded<T>(
    held: Box<DeliveryGuard>,
    expires_at: chrono::DateTime<chrono::Utc>,
    value: T,
) -> HumanPcrHistoryRead<T> {
    HumanPcrHistoryRead::Ready {
        value,
        guard: delivery_guard(held, expires_at),
    }
}

pub(crate) fn delivery_guard(
    held: Box<DeliveryGuard>,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> Box<dyn AccountContentDeliveryGuard> {
    Box::new(HistoryGuard {
        held,
        checked_at: chrono::Utc::now(),
        expires_at,
    })
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for HistoryGuard {
    fn permits_handoff(&self) -> bool {
        let now = chrono::Utc::now();
        self.held.private_clock_permits() && self.checked_at <= now && now < self.expires_at
    }

    async fn prepare_handoff(&mut self) -> bool {
        self.held.probe().await.is_ok() && self.permits_handoff()
    }

    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

/// Potential ownership only routes the request. An unverified inception that
/// claims this Account never falls back to an ordinary membership/author read.
async fn own_control_origin(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<bool> {
    // The accepted Account binding still identifies a PCR whose inception
    // original is damaged. Route it into native qualification so a missing
    // original can never reopen the ordinary author/membership fallback.
    let bound = sql_query("SELECT to_jsonb(p) AS payload FROM principal_resolutions p WHERE p.pcr_realm_id=$1 AND p.principal_id=$2 AND p.station_id=$3 LIMIT 1")
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(reader.account_id.principal_id.as_str())
        .bind::<Text, _>(reader.account_id.station_id.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?;
    if bound.is_some() {
        return Ok(true);
    }
    let original = sql_query("SELECT e.envelope AS payload FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.realm_id=$1 AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$1::text) AND c.stream_position=0 AND e.kind='ak.realm.create' AND e.state='committed'")
        .bind::<Text,_>(realm.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?;
    let Some(original) = original else {
        return Ok(false);
    };
    let event: arkret_wire::Event =
        serde_json::from_value(original.payload).map_err(PersistenceError::database)?;
    let origin = GenesisGovernance::from_genesis(&event).map_err(unavailable)?;
    Ok(origin.is_principal_control() && event.actor_id.as_account_id() == Some(&reader.account_id))
}

pub(crate) async fn qualify(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    realm: &arkret_wire::RealmId,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<chrono::DateTime<chrono::Utc>> {
    let authority = crate::authority_commit::locked_authority(conn, realm)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
        .ok_or_else(|| unavailable("PCR archive authority is absent"))?;
    let origin = crate::pcr_private_authority::accepted_governance(conn, realm).await?;
    if !matches!(&origin, GenesisGovernance::Human(account) if account == &reader.account_id)
        || &reader.account_id.station_id != station
    {
        return Err(unavailable(
            "PCR archive has no exact accepted Human Account origin",
        ));
    }
    origin
        .validate_current(&authority.service_id, authority.generation)
        .map_err(unavailable)?;
    if &authority.service_id != station {
        return Err(unavailable(
            "PCR archive is not governed by the owning Station",
        ));
    }
    crate::human_account_identity::require_current_human_account(
        conn,
        &reader.account_id,
        realm,
        station,
        reader.account_status_observation.as_ref(),
    )
    .await?;
    let now = chrono::Utc::now();
    let cut = crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
        conn,
        &reader.account_id,
        &reader.device_id,
        now,
    )
    .await
    .map_err(crate::PgTransactionError::into_persistence)?
    .ok_or_else(|| unavailable("PCR archive reader has no native device status"))?;
    if cut.authority.realm_id != *realm
        || cut.admission() != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    {
        return Err(unavailable(
            "PCR archive reader is not a current accepted device",
        ));
    }
    let authorization = cut
        .authority
        .authorization
        .ok_or_else(|| unavailable("PCR archive reader authorization is absent"))?;
    let binding = reader
        .credential_device_binding
        .as_ref()
        .ok_or_else(|| unavailable("PCR archive credential has no original device binding"))?;
    if binding.device_id != reader.device_id
        || binding.authorization_event_id != authorization.event_id
        || Some(binding.model_generation_ref) != cut.authority.current_generation
    {
        return Err(unavailable(
            "PCR archive credential device binding is no longer current",
        ));
    }
    let mut expiry = authorization
        .payload
        .expires_at
        .flatten()
        .map_or(reader.credential_expires_at, |expiry| {
            expiry.min(reader.credential_expires_at)
        });
    if let Some(status_expiry) = reader
        .account_status_observation
        .as_ref()
        .and_then(|observation| observation.record().expires_at)
    {
        expiry = expiry.min(status_expiry);
    }
    if expiry <= now {
        return Err(unavailable("PCR archive reader credential expired"));
    }
    Ok(expiry)
}

pub(crate) async fn mls_material(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    request: &arkret_models_collaboration::mls_group_state_material::MlsGroupStateMaterialRequestBody,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<HumanPcrHistoryRead<coland_storage::MlsMemberGroupStateMaterialRead>> {
    request.validate().map_err(unavailable)?;
    if matches!(&request.effective_scope, ScopeRef::Sidecar { .. }) {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    let mut held = DeliveryGuard::begin(pool).await?;
    if !own_control_origin(
        held.connection(),
        reader,
        request
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?
    {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
    }
    let (value, expires_at) =
        crate::mls_group_state_material_read::read_current_human_pcr_in_connection(
            held.connection(),
            request,
            reader,
            station,
        )
        .await?;
    held.probe().await?;
    Ok(HumanPcrHistoryRead::Ready {
        value,
        guard: Box::new(HistoryGuard {
            held,
            checked_at: chrono::Utc::now(),
            expires_at,
        }),
    })
}

async fn archive_reader(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<Option<(arkret_wire::RealmId, chrono::DateTime<chrono::Utc>)>> {
    if own_control_origin(conn, reader, realm).await? {
        return Ok(Some((realm.clone(), reader.credential_expires_at)));
    }
    Ok(custody::resolve(conn, &reader.account_id, realm)
        .await?
        .map(|c| (c.owner_pcr, c.expires)))
}

pub(crate) async fn page(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    request: &arkret_wire::StreamScanRequestBody,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<HumanPcrHistoryRead<arkret_wire::StreamScanResponseBody>> {
    let request_realm_id = request
        .stream_ref
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .clone();
    request.validate().map_err(unavailable)?;
    if matches!(&request.stream_ref, StreamRef::Sidecar { .. }) {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }

    let mut held = DeliveryGuard::begin(pool).await?;
    let Some((owner_pcr, custody_expiry)) =
        archive_reader(held.connection(), reader, &request_realm_id).await?
    else {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if request.stream_ref
        != (StreamRef::Realm {
            realm_id: request_realm_id.clone(),
        })
    {
        return Err(unavailable(
            "PCR archive request is outside its original Realm stream",
        ));
    }
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
    }
    let expires_at = qualify(held.connection(), reader, &owner_pcr, station)
        .await?
        .min(custody_expiry);
    let value =
        crate::authority_commit::stream_page_in_connection(held.connection(), request).await?;
    if value
        .readable_floor
        .as_ref()
        .is_none_or(|floor| floor.oldest_position != 0)
        || value
            .committed_events
            .iter()
            .any(|row| !matches!(row, CommittedEventView::Full(_)))
    {
        return Err(unavailable("PCR archive original prefix is unavailable"));
    }
    held.probe().await?;
    Ok(HumanPcrHistoryRead::Ready {
        value,
        guard: Box::new(HistoryGuard {
            held,
            checked_at: chrono::Utc::now(),
            expires_at,
        }),
    })
}

pub(crate) async fn event(
    pool: &PgPool,
    reader: &HumanPcrHistoryReader,
    event_id: &arkret_wire::EventId,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<HumanPcrHistoryRead<CommittedEventView>> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let token = crate::ids::parse_event_id(event_id.as_str())
        .ok_or_else(|| unavailable("invalid PCR original identifier"))?;
    let location = sql_query("SELECT c.stream_ref AS payload FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE e.id=$1 AND e.state='committed'")
        .bind::<diesel::sql_types::Binary,_>(token.to_vec()).get_result::<crate::JsonPayloadRow>(held.connection())
        .await.optional().map_err(PersistenceError::database)?;
    let Some(location) = location else {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    let stream: StreamRef = serde_json::from_value(location.payload).map_err(unavailable)?;
    if matches!(stream, StreamRef::Sidecar { .. }) {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    let realm = stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some((owner_pcr, custody_expiry)) =
        archive_reader(held.connection(), reader, realm).await?
    else {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
    }
    let expires_at = qualify(held.connection(), reader, &owner_pcr, station)
        .await?
        .min(custody_expiry);
    let original =
        crate::committed_disclosure::accepted_full_event_in_connection(held.connection(), event_id)
            .await?
            .ok_or_else(|| unavailable("PCR original missing from its accepted location"))?;
    if original
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        != *realm
        || original.commit.stream_ref
            != (StreamRef::Realm {
                realm_id: realm.clone(),
            })
        || !matches!(
            original.event.scope_ref,
            ScopeRef::RealmGenesis | ScopeRef::Realm { .. }
        )
    {
        return Err(unavailable(
            "PCR archive original has an invalid control scope",
        ));
    }
    held.probe().await?;
    Ok(HumanPcrHistoryRead::Ready {
        value: CommittedEventView::Full(original),
        guard: Box::new(HistoryGuard {
            held,
            checked_at: chrono::Utc::now(),
            expires_at,
        }),
    })
}
