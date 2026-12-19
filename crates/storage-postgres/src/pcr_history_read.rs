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

pub(crate) mod agent_control;
pub(crate) mod custody;

fn unavailable(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("revision_unavailable: {detail}"))
}

struct HistoryGuard {
    held: Box<DeliveryGuard>,
    checked_at: arkret_canonical::Timestamp,
    expires_at: arkret_canonical::Timestamp,
}

pub(crate) fn guarded<T>(
    held: Box<DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
    value: T,
) -> HumanPcrHistoryRead<T> {
    HumanPcrHistoryRead::Ready {
        value,
        guard: delivery_guard(held, expires_at),
    }
}

pub(crate) fn delivery_guard(
    held: Box<DeliveryGuard>,
    expires_at: arkret_canonical::Timestamp,
) -> Box<dyn AccountContentDeliveryGuard> {
    Box::new(HistoryGuard {
        held,
        checked_at: arkret_canonical::Timestamp::now(),
        expires_at,
    })
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for HistoryGuard {
    fn permits_handoff(&self) -> bool {
        let now = arkret_canonical::Timestamp::now();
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
) -> PersistenceResult<arkret_canonical::Timestamp> {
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
    let now = arkret_canonical::Timestamp::now();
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

struct ArchiveReader {
    owner_pcr: arkret_wire::RealmId,
    agent: Option<arkret_wire::AccountId>,
}

async fn archive_reader(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    realm: &arkret_wire::RealmId,
) -> PersistenceResult<Option<ArchiveReader>> {
    if own_control_origin(conn, reader, realm).await? {
        return Ok(Some(ArchiveReader {
            owner_pcr: realm.clone(),
            agent: None,
        }));
    }
    agent_control::route(conn, &reader.account_id, realm)
        .await
        .map(|route| {
            route.map(|(owner_pcr, agent)| ArchiveReader {
                owner_pcr,
                agent: Some(agent),
            })
        })
}

async fn qualify_archive(
    conn: &mut AsyncPgConnection,
    reader: &HumanPcrHistoryReader,
    archive: &ArchiveReader,
    realm: &arkret_wire::RealmId,
    station: &arkret_wire::DidCoreId,
) -> PersistenceResult<(
    arkret_canonical::Timestamp,
    Option<arkret_wire::CommittedEventRef>,
)> {
    let expiry = qualify(conn, reader, &archive.owner_pcr, station).await?;
    let provision = match &archive.agent {
        Some(agent) => Some(
            agent_control::qualify(conn, &reader.account_id, &archive.owner_pcr, realm, agent)
                .await?,
        ),
        None => None,
    };
    Ok((expiry, provision))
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
    if matches!(&request.stream_ref, StreamRef::Realm { .. })
        && crate::sidecar_authority_cut::private_id(
            &mut *crate::pg_conn(pool).await?,
            &request.stream_ref.scope_ref(),
        )
        .await?
        .is_some()
    {
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }

    let mut held = DeliveryGuard::begin(pool).await?;
    let Some(archive) = archive_reader(held.connection(), reader, &request_realm_id).await? else {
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
    let (expires_at, provision) = qualify_archive(
        held.connection(),
        reader,
        &archive,
        &request_realm_id,
        station,
    )
    .await?;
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
    if let (Some(agent), Some(provision)) = (&archive.agent, &provision) {
        for row in &value.committed_events {
            let CommittedEventView::Full(original) = row else {
                return Err(unavailable("Agent control original unavailable"));
            };
            agent_control::validate_original(
                held.connection(),
                &archive.owner_pcr,
                provision,
                original,
                &reader.account_id,
                agent,
                &request_realm_id,
            )
            .await?;
        }
    }
    held.probe().await?;
    Ok(HumanPcrHistoryRead::Ready {
        value,
        guard: Box::new(HistoryGuard {
            held,
            checked_at: arkret_canonical::Timestamp::now(),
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
    if crate::sidecar_authority_cut::private_id(held.connection(), &stream.scope_ref())
        .await?
        .is_some()
    {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    }
    let realm = stream
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let Some(archive) = archive_reader(held.connection(), reader, realm).await? else {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::NotApplicable);
    };
    if reader.account_status_observation.is_none() {
        held.finish().await?;
        return Ok(HumanPcrHistoryRead::CurrentStatusRequired);
    }
    let (expires_at, provision) =
        qualify_archive(held.connection(), reader, &archive, realm, station).await?;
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
    if let (Some(agent), Some(provision)) = (&archive.agent, &provision) {
        agent_control::validate_original(
            held.connection(),
            &archive.owner_pcr,
            provision,
            &original,
            &reader.account_id,
            agent,
            realm,
        )
        .await?;
    }
    held.probe().await?;
    Ok(HumanPcrHistoryRead::Ready {
        value: CommittedEventView::Full(original),
        guard: Box::new(HistoryGuard {
            held,
            checked_at: arkret_canonical::Timestamp::now(),
            expires_at,
        }),
    })
}
