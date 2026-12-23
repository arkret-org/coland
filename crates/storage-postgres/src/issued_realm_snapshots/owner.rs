//! Native H issuance for the controller's private Sidecar stream.
use arkret_wire::{
    CommitStreamHead, DidCoreId, RealmId, RealmSnapshotId, RealmSnapshotPurpose,
    RealmStateSnapshot, StreamRef,
};
use coland_storage::{
    AccountContentDeliveryGuard as _, OwnerSidecarHistoryReader, RealmStateSnapshotMaterial,
};

use super::*;

/// An Agent's native Account writer fence must observe the committed state after
/// it acquires the lock. Its Realm authorization lock serializes subsequent reads.
pub(super) fn preparation_isolation(reader: Option<&OwnerSidecarHistoryReader>) -> &'static str {
    if reader.is_some_and(|reader| reader.agent_credentials().is_some()) {
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
    } else {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
    }
}

pub(crate) async fn qualify(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
) -> PersistenceResult<(
    arkret_canonical::Timestamp,
    Option<crate::account_content_delivery::DeliveryClockProof>,
)> {
    match &reader.holder {
        coland_storage::SidecarHistoryHolder::Controller(device) => {
            if device.account_status_observation.is_none() {
                return Err(undisclosable("current owner status is required"));
            }
            crate::pcr_history_read::qualify(conn, device, realm, issuer)
                .await
                .map(|expiry| (expiry, None))
        }
        coland_storage::SidecarHistoryHolder::Agent {
            account,
            controller,
            credentials,
        } => {
            let expiry = credentials
                .credential_expires_at
                .ok_or_else(|| undisclosable("no Agent session"))?;
            if account == controller
                || &account.station_id != issuer
                || &controller.station_id != issuer
                || expiry <= arkret_canonical::Timestamp::now()
                || !credentials
                    .agent_endpoint
                    .as_ref()
                    .is_some_and(|e| e.agent_id == account.principal_id)
                || !credentials
                    .qualified_agent_scope_evidence
                    .as_ref()
                    .is_some_and(|e| &e.accepted_binding().controller_account == controller)
                || crate::human_account_identity::human_realm_in_connection(conn, controller)
                    .await?
                    != *realm
            {
                return Err(undisclosable("invalid private history reader"));
            }
            crate::account_content_delivery::lock_scope_evidence_owner(conn, credentials).await?;
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            let proof = crate::account_content_delivery::private_agent_clock(
                conn,
                credentials
                    .agent_endpoint
                    .as_ref()
                    .ok_or_else(|| undisclosable("missing Agent endpoint"))?,
                account,
                issuer,
                credentials,
                arkret_wire::WireResourceSelector::realm(
                    crate::sidecar_access::session_project(credentials)?.clone(),
                ),
                Default::default(),
                arkret_wire::CapabilityActionId::EventRead,
                expiry,
            )
            .await?;
            if !proof.permits_at(arkret_canonical::Timestamp::now()) {
                return Err(undisclosable("Agent scope does not cover this history"));
            }
            Ok((expiry, Some(proof)))
        }
    }
}

async fn qualify_delivery(
    held: &mut crate::account_content_delivery::DeliveryGuard,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    sql_query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(held.connection())
        .await
        .map_err(PersistenceError::database)?;
    let (expiry, clock) = qualify(held.connection(), reader, realm, issuer).await?;
    held.set_private_clock(clock);
    Ok(expiry)
}

pub(crate) async fn agent_effective(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    stream: &StreamRef,
) -> PersistenceResult<bool> {
    Ok(agent_cut(conn, reader, stream).await?.is_some())
}

async fn agent_cut(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    stream: &StreamRef,
) -> PersistenceResult<
    Option<(
        crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
        arkret_canonical::Timestamp,
    )>,
> {
    let Some(endpoint) = reader
        .agent_credentials()
        .and_then(|i| i.agent_endpoint.as_ref())
    else {
        return Ok(None);
    };
    let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref()).await?
    else {
        return Ok(None);
    };
    let realm_id = &crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
    if reader
        .agent_credentials()
        .map(crate::sidecar_access::session_project)
        .transpose()?
        != Some(realm_id)
    {
        return Ok(None);
    }
    let (Some(cut), at) = crate::sidecar_authority_cut::locked_cut_with_time(
        conn,
        realm_id,
        sidecar_id,
        reader.controller(),
    )
    .await?
    else {
        return Ok(None);
    };
    let effective = cut
        .desired_agents
        .iter()
        .any(|a| a.agent_account_id.principal_id == endpoint.agent_id)
        && crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
            conn,
            &cut,
            Some((
                &endpoint.agent_id,
                &endpoint.verification_method,
                Some(&endpoint.authorization_ref.event_id),
            )),
        )
        .await?
        .contains(&endpoint.agent_id);
    Ok(effective.then_some((cut, at)))
}

pub(crate) async fn audience(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    stream: &StreamRef,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query(preparation_isolation(Some(reader)))
            .execute(&mut *conn)
            .await?;
        let pcr =
            crate::human_account_identity::human_realm_in_connection(conn, reader.controller())
                .await?;
        qualify(conn, reader, &pcr, issuer).await?;
        Ok(audience_in_connection(conn, reader, stream).await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// Caller has qualified the owner/Agent on this transaction's native PCR cut.
pub(super) async fn audience_in_connection(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    stream: &StreamRef,
) -> PersistenceResult<Option<arkret_models_collaboration::sidecar::SidecarAudienceUnsigned>> {
    let rejected = || undisclosable("private audience is not available");
    let StreamRef::Realm { realm_id } = stream else {
        return Err(rejected());
    };
    let (cut, at) = if reader.agent_credentials().is_some() {
        agent_cut(conn, reader, stream)
            .await?
            .ok_or_else(rejected)?
    } else {
        if crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref())
            .await?
            .as_ref()
            != Some(realm_id)
        {
            return Err(rejected());
        }
        let project = crate::sidecar_authority_cut::source_project(conn, realm_id).await?;
        match crate::sidecar_authority_cut::locked_cut_with_time(
            conn,
            &project,
            realm_id,
            reader.controller(),
        )
        .await
        {
            Ok((Some(cut), at)) => (cut, at),
            // Historical access survives the loss of current project authority.
            Ok((None, _)) | Err(PersistenceError::Conflict(_)) => return Ok(None),
            Err(error) => return Err(error),
        }
    };
    crate::sidecar_authority_cut::locked_audience(conn, cut, at)
        .await
        .map(Some)
}

pub(super) fn verify_signed(
    reader: &OwnerSidecarHistoryReader,
    snapshot: &RealmStateSnapshot,
) -> PersistenceResult<()> {
    let sig = &snapshot.signature;
    let station = &reader.account().station_id;
    if snapshot.governance_generation != 0
        || derived_snapshot_id(snapshot)? != snapshot.snapshot_id
        || sig.created_at != snapshot.created_at
        || arkret_wire::detached_signature_service_id(sig)
            .map_err(|_| undisclosable("invalid historical source or signing proof"))?
            != *station
    {
        return Err(undisclosable(
            "invalid home Station history signature context",
        ));
    }
    verify_home_signature(
        reader,
        sig,
        snapshot,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
    )?;
    snapshot
        .validate_purpose()
        .map_err(|_| undisclosable("invalid historical source or signing proof"))
}

fn verify_home_signature(
    reader: &OwnerSidecarHistoryReader,
    sig: &arkret_wire::DetachedObjectSignature,
    value: &impl serde::Serialize,
    context: arkret_wire::DetachedSignatureContext,
) -> PersistenceResult<()> {
    let station = &reader.controller().station_id;
    if arkret_wire::detached_signature_service_id(sig)
        .map_err(|_| undisclosable("invalid H signer"))?
        != *station
    {
        return Err(undisclosable("history has a foreign issuer"));
    }
    let doc = arkret_identity::authenticated_service_document_at(
        &reader.station_history,
        station,
        sig.created_at,
    )
    .map_err(|_| undisclosable("invalid historical source or signing proof"))?;
    arkret_identity::validate_verification_method_relationship(
        &doc,
        &sig.verification_method,
        &doc.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(|_| undisclosable("invalid historical source or signing proof"))?;
    let key = arkret_identity::public_key_material_from_document(&doc, &sig.verification_method)
        .map_err(|_| undisclosable("invalid historical source or signing proof"))?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        sig,
        &arkret_canonical::unsigned_value(value, &["signature"])
            .map_err(|_| undisclosable("invalid historical source or signing proof"))?,
        context,
        &key,
    )
    .map_err(|_| undisclosable("invalid historical source or signing proof"))
}

pub(crate) fn verify_create_commit(
    reader: &OwnerSidecarHistoryReader,
    create: &arkret_wire::CommittedEventFullView,
) -> PersistenceResult<()> {
    let commit = &create.commit;
    commit
        .validate_content_address()
        .map_err(|_| undisclosable("creation commit identity is invalid"))?;
    if commit.governance_generation != 0 || commit.signature.created_at != commit.committed_at {
        return Err(undisclosable("invalid private creation receipt"));
    }
    verify_home_signature(
        reader,
        &commit.signature,
        commit,
        arkret_wire::DetachedSignatureContext::StreamCommit,
    )
}

pub(super) async fn verify_creation(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    snapshot: &RealmStateSnapshot,
) -> PersistenceResult<arkret_wire::CommittedEventFullView> {
    use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
    let (reference, _) = snapshot
        .sidecar_history_definition()
        .map_err(|_| undisclosable("missing private creation revision"))?;
    let create =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &reference.event_id)
            .await?
            .ok_or_else(|| undisclosable("private creation original is unavailable"))?;
    snapshot
        .validate_sidecar_history_create(&create)
        .map_err(|_| undisclosable("invalid historical source or signing proof"))?;
    verify_create_commit(reader, &create)?;
    Ok(create)
}

pub(crate) async fn creation_signer(
    conn: &mut AsyncPgConnection,
    create: &arkret_wire::CommittedEventFullView,
) -> PersistenceResult<Option<arkret_models_identity::SignerKeyResolution>> {
    use arkret_models_identity::{HistoricalSignerKeyQuerySender, SignerKeyQuerySelector};
    let Some(device) = create
        .event
        .account_device_producer()
        .map_err(|_| undisclosable("invalid historical source or signing proof"))?
    else {
        return Ok(None);
    };
    let Some(proof) = &create.event.producer_proof else {
        return Ok(None);
    };
    let selector = SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::AccountDevice {
            actor: create.event.actor_id.clone(),
            device_id: device.device_id.clone(),
            verification_method: proof.verification_method.clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                event_id: create.event.event_id.clone(),
                commit_id: create.commit.commit_id.clone(),
                stream_position: create.commit.stream_position,
            },
        },
    };
    let resolved = crate::producer_signer_keys::read_original_in_connection(
        conn,
        &create.commit.stream_ref,
        &selector,
    )
    .await?;
    if let Some(arkret_models_identity::SignerKeyResolution::HistoricalResolved {
        key,
        accepted_at,
        endpoint_bundle_id,
        ..
    }) = &resolved
    {
        // A historical key's accepted_at is the admission time of the device
        // authorization. Its selector separately identifies the later create.
        let authorization = &key.authorization_ref;
        let accepted_authorization = sql_query(
            "SELECT EXISTS(SELECT 1 FROM stream_commits WHERE commit_id=$1 AND realm_id=$2 \
             AND stream_ref=$3 AND stream_position=$4 AND commit_json->>'event_id'=$5 \
             AND (commit_json->>'committed_at')::timestamptz=$6) AS present",
        )
        .bind::<Text, _>(authorization.commit_id.as_str())
        .bind::<Text, _>(
            authorization
                .stream_ref
                .require_realm_id()
                .map_err(PersistenceError::wire_validation)?
                .as_str(),
        )
        .bind::<Jsonb, _>(serde_json::json!(authorization.stream_ref))
        .bind::<crate::BigInt, _>(
            i64::try_from(authorization.stream_position)
                .map_err(|_| undisclosable("invalid device authorization position"))?,
        )
        .bind::<Text, _>(authorization.event_id.as_str())
        .bind::<diesel::sql_types::Timestamptz, _>(*accepted_at)
        .get_result::<crate::query_rows::ExistsRow>(conn)
        .await
        .map_err(PersistenceError::database)?;
        if !accepted_authorization.present {
            return Err(undisclosable(
                "the retained signing fact differs from its authorized device source",
            ));
        }
        let fact = arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact {
            endpoint_bundle_id: endpoint_bundle_id.clone(),
            event_id: create.event.event_id.clone(),
            actor: create.event.actor_id.clone(),
            device_id: device.device_id,
            verification_method: proof.verification_method.clone(),
            key: key.clone(),
            accepted_at: *accepted_at,
        };
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(&create.event,&fact,create.event.event_id.digest_suite_code().digest_suite()).map_err(|_|undisclosable("private create owner signature is invalid"))?;
    }
    Ok(resolved)
}

pub(super) async fn issue_head(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    cut: &RealmStateSnapshotMaterial,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<Option<RealmStateSnapshot>> {
    let signed = sign(cut)?;
    if !coland_storage::signed_snapshot_matches_material(&signed, cut) {
        return Err(undisclosable("history signer changed its cut"));
    }
    verify_signed(reader, &signed)?;
    let create = verify_creation(conn, reader, &signed).await?;
    if creation_signer(conn, &create).await?.is_none() {
        tracing::warn!("private history create has no retained owner signing fact");
        return Ok(None);
    }
    coland_storage::enforce_inline_realm_state_snapshot_capacity(&signed)?;
    issue_head_in_connection(conn, reader.account(), cut, signed)
        .await
        .map(Some)
}

pub(crate) async fn head(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    stream: &StreamRef,
    issuer: &DidCoreId,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
    let issued = {
        let mut conn = pg_conn(pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query(preparation_isolation(Some(reader)))
                .execute(&mut *conn)
                .await?;
            crate::sync_cursor::retention::lock(conn, false).await?;
            let cut = crate::boxed_future(|| {
                crate::snapshot_disclosure_gate::owner_history_material(
                    conn, reader, stream, issuer, None,
                )
            })
            .await?;
            if Some(&cut.realm_id) != stream.realm_id()
                || &crate::human_account_identity::human_realm_in_connection(
                    conn,
                    reader.controller(),
                )
                .await?
                    != realm
            {
                return Err(undisclosable("private history owner changed").into());
            }
            Ok(crate::boxed_future(|| issue_head(conn, reader, &cut, sign)).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)?
    };
    let Some(snapshot) = issued else {
        return Ok(None);
    };
    // Commit issuance first. Hold a fresh authorization cut until delivery completes.
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let expiry = qualify_delivery(&mut held, reader, realm, issuer).await?;
    retained(held.connection(), reader, &snapshot, issuer).await?;
    held.probe().await?;
    Ok(Some((
        snapshot,
        crate::pcr_history_read::delivery_guard(held, expiry),
    )))
}

/// Intersect the Account's personal stream directory with this physical endpoint's
/// effective enrollments, holding the current cut through transport delivery.
pub(crate) async fn stream_listing(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::PrivateSidecarStreamListing> {
    if reader.agent_credentials().is_none() {
        return Ok(None);
    }
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let expiry = qualify_delivery(&mut held, reader, realm, issuer).await?;
    let rows = crate::self_current_reads::list_private_streams(held.connection(), reader)
        .await
        .map_err(PgTransactionError::into_persistence)?;
    let mut visible = Vec::new();
    for (stream, row) in rows {
        if stream.realm_id() == Some(realm)
            && agent_effective(held.connection(), reader, &stream).await?
        {
            visible.push(row);
        }
    }
    if visible.is_empty() {
        held.finish().await?;
        return Ok(None);
    }
    held.probe().await?;
    Ok(Some((
        visible,
        crate::pcr_history_read::delivery_guard(held, expiry),
    )))
}

/// Hold one delivery cut for exact private evidence. The PCR creation requires
/// a live reservation. Sidecar-stream selectors require a currently readable Full row.
pub(crate) async fn originals(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    events: &[arkret_wire::EventId],
    selectors: &[arkret_models_identity::SignerKeyQuerySelector],
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::PrivateSidecarOriginalDelivery> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let mut expiry = qualify_delivery(&mut held, reader, realm, issuer).await?;
    let account = account_key(reader.account())?;
    let mut originals = Vec::new();
    for event in events
        .iter()
        .filter(|_| reader.agent_credentials().is_some())
    {
        let private_realm = RealmId::from_event_id(event);
        let stream = StreamRef::Realm {
            realm_id: private_realm.clone(),
        };
        if !agent_effective(held.connection(), reader, &stream).await? {
            continue;
        }
        let reservations=sql_query("SELECT s.snapshot_json,r.expires_at_ms FROM realm_state_snapshot_window_reservations r
            JOIN realm_state_snapshots s USING(snapshot_id) JOIN realm_state_snapshot_issuances i ON i.snapshot_id=s.snapshot_id AND i.account_id=r.account_id
            WHERE s.realm_id=$1 AND r.account_id=$2 AND r.stream_key=$3 AND r.expires_at_ms>$4 AND s.snapshot_json->>'snapshot_kind'='stream_history'
              AND s.snapshot_json#>'{history_basis,stream_ref}'=$5
            ORDER BY r.expires_at_ms DESC,s.snapshot_id FOR SHARE OF r,i,s")
            .bind::<Text,_>(private_realm.as_str()).bind::<Text,_>(&account).bind::<Text,_>(crate::authority_commit::stream_key(&stream)?)
            .bind::<crate::BigInt,_>(arkret_canonical::Timestamp::now().as_millisecond())
            .bind::<Jsonb,_>(serde_json::json!(stream))
            .load::<ReservedSnapshotRow>(held.connection()).await.map_err(PersistenceError::database)?;
        let mut checked = std::collections::BTreeSet::new();
        for row in reservations {
            let Ok(signed) =
                crate::issued_realm_snapshots::load_pages(held.connection(), row.snapshot_json)
                    .await
            else {
                continue;
            };
            if !checked.insert(signed.snapshot_id.clone()) {
                continue;
            }
            match retained(held.connection(), reader, &signed, issuer).await {
                Ok(()) => {}
                Err(PersistenceError::SchemaViolation(_)) => continue,
                Err(error) => return Err(error),
            }
            let create = verify_creation(held.connection(), reader, &signed).await?;
            if let Some(key) = creation_signer(held.connection(), &create).await? {
                let deadline = arkret_canonical::Timestamp::from_millisecond(row.expires_at_ms)
                    .ok()
                    .ok_or_else(|| undisclosable("invalid reservation deadline"))?;
                expiry = expiry.min(deadline);
                originals.push((create, key));
                break;
            }
        }
    }
    let caller = arkret_wire::ActorId::account(reader.account().clone());
    for selector in selectors {
        let Some(target) = selector.committed_event_ref() else {
            continue;
        };
        let live = crate::account_stream_scan::committed_event_for_member_in_connection(
            held.connection(),
            &target.event_id,
            &caller,
            issuer,
        )
        .await
        .map_err(PgTransactionError::into_persistence)?;
        let coland_storage::MemberCommittedEventRead::Read(view) = live else {
            continue;
        };
        let arkret_wire::CommittedEventView::Full(full) = *view else {
            continue;
        };
        if full.commit.commit_id != target.commit_id
            || full.commit.stream_position != target.stream_position
            || full.commit.event_ref != target.event_id
            || full.event.event_id != target.event_id
            || full
                .event
                .stream_ref()
                .map_err(PersistenceError::wire_validation)?
                != full.commit.stream_ref
        {
            continue;
        }
        if crate::sidecar_authority_cut::private_id(
            held.connection(),
            &full.commit.stream_ref.scope_ref(),
        )
        .await?
        .is_none()
            || (reader.agent_credentials().is_some()
                && !agent_effective(held.connection(), reader, &full.commit.stream_ref).await?)
        {
            continue;
        }
        if let Some(key) = crate::producer_signer_keys::read_original_in_connection(
            held.connection(),
            &full.commit.stream_ref,
            selector,
        )
        .await?
        {
            originals.push((full, key));
        }
    }
    if originals.is_empty() {
        held.finish().await?;
        return Ok(None);
    }
    held.probe().await?;
    Ok(Some((
        originals,
        crate::pcr_history_read::delivery_guard(held, expiry),
    )))
}

pub(crate) async fn current(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    stream: &StreamRef,
    issuer: &DidCoreId,
) -> PersistenceResult<RealmStateSnapshotMaterial> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query(preparation_isolation(Some(reader)))
            .execute(&mut *conn)
            .await?;
        Ok(crate::boxed_future(|| {
            crate::snapshot_disclosure_gate::owner_history_material(
                conn, reader, stream, issuer, None,
            )
        })
        .await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn accepted_head(
    conn: &mut AsyncPgConnection,
    head: &CommitStreamHead,
) -> PersistenceResult<bool> {
    let original = crate::authority_commit::stream_page_in_connection(
        conn,
        &arkret_wire::StreamScanRequestBody {
            stream_ref: head.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(head.stream_position.checked_sub(1)),
            limit: 1,
        },
    )
    .await?;
    Ok(original.committed_events.first().is_some_and(|v| {
        v.commit().commit_id == head.commit_id && v.commit().stream_position == head.stream_position
    }))
}

pub(crate) async fn visible_heads(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
    minimum: &[CommitStreamHead],
) -> PersistenceResult<Vec<CommitStreamHead>> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query(preparation_isolation(Some(reader)))
            .execute(&mut *conn)
            .await?;
        qualify(conn, reader, realm, issuer).await?;
        let rows = crate::self_current_reads::list_private_streams(conn, reader).await?;
        if rows.is_empty() {
            return Err(undisclosable("owner stream discovery is unavailable").into());
        };
        let mut heads = Vec::new();
        for (stream, row) in &rows {
            if reader.agent_credentials().is_some()
                && !agent_effective(conn, reader, stream).await?
            {
                continue;
            }
            let position = row
                .next_position
                .checked_sub(1)
                .ok_or_else(|| undisclosable("invalid Sidecar stream head"))?;
            heads.push(CommitStreamHead {
                stream_ref: stream.clone(),
                stream_position: position,
                commit_id: row.head_commit_ref.clone(),
            });
        }
        for required in minimum {
            if !heads.iter().any(|h| h.stream_ref == required.stream_ref) {
                return Err(undisclosable("the selected Sidecar is no longer available").into());
            }
            if reader.agent_credentials().is_some() {
                let floor = rows
                    .iter()
                    .find(|(stream, _)| stream == &required.stream_ref)
                    .and_then(|(_, row)| row.readable_floor.as_ref())
                    .ok_or_else(|| undisclosable("private enrollment floor unavailable"))?;
                if required.stream_position < floor.oldest_position
                    || !accepted_head(conn, required).await?
                {
                    return Err(undisclosable("previous private window cannot resume").into());
                }
                continue;
            }
            let material = crate::boxed_future(|| {
                crate::snapshot_disclosure_gate::owner_history_material(
                    conn,
                    reader,
                    &required.stream_ref,
                    issuer,
                    None,
                )
            })
            .await?;
            if material
                .retention_and_history_floor
                .stream_floors
                .iter()
                .any(|f| {
                    f.stream_ref == required.stream_ref
                        && f.oldest_position > required.stream_position
                })
            {
                return Err(undisclosable("previous Sidecar enrollment cannot resume").into());
            }
            if !crate::snapshot_disclosure_gate::continuation_heads_covered_in_material(
                conn,
                &material.realm_id,
                &material,
                std::slice::from_ref(required),
            )
            .await?
            {
                return Err(undisclosable(
                    "the selected private continuation is no longer covered",
                )
                .into());
            }
        }
        Ok(heads)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(super) async fn window_material(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    request: &coland_storage::AccountRealmWindowRequest,
) -> PersistenceResult<(RealmStateSnapshotMaterial, Vec<RealmStateSnapshotMaterial>)> {
    if *reader.account() != request.account || reader.account().station_id != request.issuer {
        return Err(undisclosable(
            "window recipient is not the native home reader",
        ));
    }
    let streams = request
        .selected_stream_refs
        .as_deref()
        .ok_or_else(|| undisclosable("owner history needs target streams"))?;
    if streams.is_empty() || streams.len() > 64 {
        return Err(undisclosable("invalid owner stream selection"));
    }
    if reader.agent_credentials().is_some() {
        qualify(conn, reader, &request.realm_id, &request.issuer).await?;
        let rows = crate::self_current_reads::list_private_streams(conn, reader)
            .await
            .map_err(PgTransactionError::into_persistence)?;
        if rows.is_empty() {
            return Err(undisclosable("private stream list unavailable"));
        };
        let caller = arkret_wire::ActorId::account(reader.account().clone());
        let mut preview = RealmStateSnapshotMaterial {
            realm_id: request.realm_id.clone(),
            governance_generation: 0,
            purpose: RealmSnapshotPurpose::StreamHistory,
            history_basis: None,
            current_state_entries: Vec::new(),
            visible_stream_heads: Vec::new(),
            retention_and_history_floor: arkret_wire::RetentionAndHistoryFloor {
                history_access: arkret_wire::HistoryAccess::SinceJoin,
                stream_floors: Vec::new(),
            },
        };
        let mut candidates = Vec::new();
        for stream in streams {
            if !agent_effective(conn, reader, stream).await? {
                return Err(undisclosable("private enrollment is not effective"));
            }
            let row = rows
                .iter()
                .find(|(source, _)| source == stream)
                .map(|(_, row)| row)
                .ok_or_else(|| undisclosable("private stream is not visible"))?;
            let Some(ref sidecar_id) =
                crate::sidecar_authority_cut::private_id(conn, &stream.scope_ref()).await?
            else {
                return Err(undisclosable("private stream must be a Sidecar"));
            };
            let source_project =
                crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
            let floor = crate::sidecar_membership_provenance::agent_floor_in_connection(
                conn,
                &source_project,
                sidecar_id,
                &caller,
            )
            .await?
            .ok_or_else(|| undisclosable("current private enrollment floor unavailable"))?;
            preview.visible_stream_heads.push(CommitStreamHead {
                stream_ref: stream.clone(),
                stream_position: row
                    .next_position
                    .checked_sub(1)
                    .ok_or_else(|| undisclosable("private stream is empty"))?,
                commit_id: row.head_commit_ref.clone(),
            });
            preview.retention_and_history_floor.stream_floors.push(
                arkret_wire::StreamHistoryFloor {
                    stream_ref: stream.clone(),
                    oldest_position: floor.oldest_position,
                },
            );
            match crate::boxed_future(|| {
                crate::snapshot_disclosure_gate::owner_history_material(
                    conn,
                    reader,
                    stream,
                    &request.issuer,
                    None,
                )
            })
            .await
            {
                Ok(cut) => candidates.push(cut),
                Err(PersistenceError::SchemaViolation(reason)) => {
                    tracing::warn!(%reason, "private history evidence unavailable for window preview");
                }
                Err(error) => return Err(error),
            }
        }
        return Ok((preview, candidates));
    }
    let mut cuts = Vec::new();
    for stream in streams {
        cuts.push(
            crate::boxed_future(|| {
                crate::snapshot_disclosure_gate::owner_history_material(
                    conn,
                    reader,
                    stream,
                    &request.issuer,
                    None,
                )
            })
            .await?,
        );
    }
    let mut window = cuts[0].clone();
    for cut in &cuts[1..] {
        for h in &cut.visible_stream_heads {
            if !window.visible_stream_heads.contains(h) {
                window.visible_stream_heads.push(h.clone());
            }
        }
        for f in &cut.retention_and_history_floor.stream_floors {
            if !window.retention_and_history_floor.stream_floors.contains(f) {
                window
                    .retention_and_history_floor
                    .stream_floors
                    .push(f.clone());
            }
        }
        for row in &cut.current_state_entries {
            if !window.current_state_entries.contains(row) {
                window.current_state_entries.push(row.clone());
            }
        }
    }
    window
        .visible_stream_heads
        .sort_by(|l, r| l.stream_ref.cmp(&r.stream_ref));
    window
        .retention_and_history_floor
        .stream_floors
        .sort_by(|l, r| l.stream_ref.cmp(&r.stream_ref));
    Ok((window, cuts))
}

pub(super) async fn retained(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    snapshot: &RealmStateSnapshot,
    issuer: &DidCoreId,
) -> PersistenceResult<()> {
    verify_signed(reader, snapshot)?;
    let basis = snapshot
        .history_basis
        .as_ref()
        .ok_or_else(|| undisclosable("missing private history basis"))?;
    if &basis.account_id != reader.account() {
        return Err(undisclosable("owner history belongs to another Account"));
    }
    let checked = crate::boxed_future(|| {
        crate::snapshot_disclosure_gate::owner_history_material(
            conn,
            reader,
            &basis.stream_ref,
            issuer,
            Some(snapshot),
        )
    })
    .await?;
    if !coland_storage::signed_snapshot_matches_material(snapshot, &checked) {
        return Err(undisclosable(
            "one or more private historical components are no longer visible",
        ));
    }
    Ok(())
}

pub(crate) async fn by_ref(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    stream: &StreamRef,
    id: &RealmSnapshotId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let mut expiry = qualify_delivery(&mut held, reader, realm, issuer).await?;
    let private_realm = stream
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let found = sql_query(
        "SELECT s.snapshot_json FROM realm_state_snapshots s
        JOIN realm_state_snapshot_issuances i USING(snapshot_id)
        WHERE s.snapshot_id=$1 AND i.account_id=$2 AND s.snapshot_json->>'snapshot_kind'='stream_history'
        AND s.realm_id=$3 AND s.snapshot_json#>'{history_basis,stream_ref}'=$4",
    )
    .bind::<Text, _>(id.as_str())
    .bind::<Text, _>(account_key(reader.account())?)
    .bind::<Text, _>(private_realm.as_str())
    .bind::<Jsonb, _>(serde_json::json!(stream))
    .get_result::<SnapshotJsonRow>(held.connection())
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(row) = found else {
        held.finish().await?;
        return Ok(None);
    };
    let snapshot: RealmStateSnapshot =
        crate::issued_realm_snapshots::load_pages(held.connection(), row.snapshot_json)
            .await
            .map_err(|_| undisclosable("invalid retained snapshot"))?;
    if &snapshot.snapshot_id != id || &snapshot.realm_id != private_realm {
        return Err(undisclosable("stored history coordinates differ"));
    }

    if reader.agent_credentials().is_some() {
        let basis = snapshot
            .history_basis
            .as_ref()
            .ok_or_else(|| undisclosable("missing recipient history basis"))?;
        #[derive(QueryableByName)]
        struct Deadline {
            #[diesel(sql_type = crate::BigInt)]
            expires_at_ms: i64,
        }
        let active=sql_query("SELECT expires_at_ms FROM realm_state_snapshot_window_reservations WHERE snapshot_id=$1 AND account_id=$2 AND stream_key=$3 AND expires_at_ms>$4 ORDER BY expires_at_ms DESC LIMIT 1 FOR SHARE")
            .bind::<Text,_>(id.as_str()).bind::<Text,_>(account_key(reader.account())?).bind::<Text,_>(crate::authority_commit::stream_key(&basis.stream_ref)?).bind::<crate::BigInt,_>(arkret_canonical::Timestamp::now().as_millisecond())
            .get_result::<Deadline>(held.connection()).await.optional().map_err(PersistenceError::database)?;
        let Some(active) = active else {
            held.finish().await?;
            return Ok(None);
        };
        expiry = expiry.min(
            arkret_canonical::Timestamp::from_millisecond(active.expires_at_ms)
                .ok()
                .ok_or_else(|| undisclosable("invalid reservation deadline"))?,
        );
    }
    retained(held.connection(), reader, &snapshot, issuer).await?;
    held.probe().await?;
    Ok(Some((
        snapshot,
        crate::pcr_history_read::delivery_guard(held, expiry),
    )))
}

pub(super) async fn candidate(
    conn: &mut AsyncPgConnection,
    reader: &OwnerSidecarHistoryReader,
    snapshot: &RealmStateSnapshot,
    stream: &StreamRef,
    anchor: &CommitStreamHead,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<RealmStateSnapshot>> {
    if snapshot.purpose != RealmSnapshotPurpose::StreamHistory
        || !snapshot.history_basis.as_ref().is_some_and(|b| {
            &b.stream_ref == stream
                && b.anchor_commit_ref == anchor.commit_id
                && b.anchor_position == anchor.stream_position
        })
    {
        return Ok(None);
    }
    match retained(conn, reader, snapshot, issuer).await {
        Ok(()) => Ok(Some(snapshot.clone())),
        Err(PersistenceError::SchemaViolation(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The DB locks fence writers, but a deadline can pass between frame
/// validation and the transport's final synchronous handoff.
async fn audience_deadline(
    conn: &mut AsyncPgConnection,
    current: &arkret_models_collaboration::sidecar::SidecarAudienceUnsigned,
    reader: &OwnerSidecarHistoryReader,
    expires_at: arkret_canonical::Timestamp,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    #[derive(QueryableByName)]
    struct Deadline {
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        until: arkret_canonical::Timestamp,
    }
    let project = crate::sidecar_authority_cut::source_project(conn, &current.realm_id).await?;
    let row = sql_query("SELECT LEAST($1,
        (SELECT min(key_deadline) FROM sidecar_admission_generations WHERE sidecar_id=$2 AND key_deadline>$3),
        (SELECT CASE WHEN h.process_id=$6 AND h.deadline_ms>$7 AND h.generation=a.generation AND h.expires_at>$8
             THEN LEAST(h.expires_at,$8::timestamptz + (h.deadline_ms-$7)*interval '1 millisecond')
             ELSE $8::timestamptz END
          FROM realm_authorities a LEFT JOIN project_head_observations h USING(realm_id)
          WHERE a.realm_id=$4 AND a.service_id<>$5)) AS until")
        .bind::<diesel::sql_types::Timestamptz,_>(expires_at)
        .bind::<Text,_>(current.realm_id.as_str())
        .bind::<diesel::sql_types::Timestamptz,_>(current.issued_at)
        .bind::<Text,_>(project.as_str())
        .bind::<Text,_>(current.governance_station_id.as_str())
        .bind::<diesel::sql_types::Uuid,_>(crate::project_head::clock_basis())
        .bind::<diesel::sql_types::BigInt,_>(crate::project_head::ticks())
        .bind::<diesel::sql_types::Timestamptz,_>(arkret_canonical::Timestamp::now())
        .get_result::<Deadline>(conn).await.map_err(PersistenceError::database)?;
    let (policies, _) =
        crate::policy_current_states::sidecar_policy_history(conn, &project, reader.controller())
            .await?;
    Ok(policies
        .into_iter()
        .flat_map(|p| [p.not_before, p.expires_at])
        .flatten()
        .filter(|boundary| *boundary > current.issued_at)
        .fold(row.until, std::cmp::min))
}

pub(crate) async fn guard_frame(
    pool: &PgPool,
    publication: &coland_storage::OwnerSidecarWindowPublication,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
    detail: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
    let rejected = || undisclosable("private window no longer matches its authorized originals");
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    let expiry = qualify_delivery(&mut held, reader, realm, issuer).await?;
    if detail.current.is_some() || detail.baseline.is_some() {
        return Err(rejected());
    }
    let windows = detail.streams.as_ref().ok_or_else(rejected)?;
    if publication.account != *reader.account()
        || &publication.realm != realm
        || detail.window_snapshot_cursor.as_ref() != Some(&publication.cursor)
        || publication.expires_at_ms <= arkret_canonical::Timestamp::now().as_millisecond()
        || publication.streams.len() != windows.len()
        || !publication
            .streams
            .iter()
            .map(|(window, _)| window)
            .eq(windows.iter())
        || windows.is_empty()
        || windows.len() > 64
        || detail.state_at_window_start.is_some()
        || detail.account_data.is_some()
        || detail.summary.is_some()
        || detail.member_roster.is_some()
        || detail.unread_notifications.is_some()
        || detail.unavailable.is_some()
    {
        return Err(rejected());
    }
    let mut current = match windows.as_slice() {
        [window] => {
            crate::boxed_future(|| {
                audience_in_connection(held.connection(), reader, &window.stream_ref)
            })
            .await?
        }
        _ => None,
    };
    let expiry = if let Some(cut) = &current {
        crate::boxed_future(|| audience_deadline(held.connection(), cut, reader, expiry)).await?
    } else {
        expiry
    };
    // The signature timestamp is frozen at preparation, not a change to access.
    if let (Some(current), Some(frozen)) = (&mut current, &publication.audience_state) {
        current.issued_at = frozen.issued_at;
    }
    if current != publication.audience_state {
        return Err(rejected());
    }
    let mut heads = Vec::new();
    let mut entries = Vec::new();
    for window in windows {
        window.validate().map_err(PersistenceError::database)?;
        let private_realm = window
            .stream_ref
            .require_realm_id()
            .map_err(|_| rejected())?;
        let Some(ref sidecar_id) = crate::sidecar_authority_cut::private_id(
            held.connection(),
            &window.stream_ref.scope_ref(),
        )
        .await?
        else {
            return Err(rejected());
        };
        if private_realm == realm || window.next_position == 0 || window.e2ee_epoch.is_some() {
            return Err(rejected());
        }
        let head = CommitStreamHead {
            stream_ref: window.stream_ref.clone(),
            commit_id: window.head_commit_ref.clone(),
            stream_position: window.next_position - 1,
        };
        // Even an empty or preview window requires the current enrollment's own floor.
        if reader.agent_credentials().is_some() {
            if windows.len() > 1
                && !agent_effective(held.connection(), reader, &window.stream_ref).await?
            {
                return Err(rejected());
            }
            let source_project =
                crate::sidecar_authority_cut::source_project(held.connection(), sidecar_id).await?;
            let floor = crate::sidecar_authority_cut::caller_floor_in_connection(
                held.connection(),
                &source_project,
                sidecar_id,
                &arkret_wire::ActorId::account(reader.account().clone()),
            )
            .await?
            .ok_or_else(rejected)?;
            if head.stream_position < floor.oldest_position
                || !publication
                    .streams
                    .iter()
                    .any(|(w, start)| w == window && *start >= floor.oldest_position)
            {
                return Err(rejected());
            }
            if !accepted_head(held.connection(), &head).await? {
                return Err(rejected());
            }
        } else {
            let rows=sql_query("SELECT s.snapshot_json FROM realm_state_snapshots s JOIN realm_state_snapshot_issuances i USING(snapshot_id) WHERE s.realm_id=$1 AND i.account_id=$2 AND s.snapshot_json->>'snapshot_kind'='stream_history' AND s.snapshot_json->'history_basis'->'stream_ref'=$3 AND s.snapshot_json->'visible_stream_heads' @> $4 ORDER BY i.issued_at DESC LIMIT $5")
            .bind::<Text,_>(private_realm.as_str()).bind::<Text,_>(account_key(reader.account())?)
            .bind::<Jsonb,_>(serde_json::to_value(&window.stream_ref).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(serde_json::to_value([&head]).map_err(PersistenceError::database)?)
            .bind::<crate::BigInt,_>(coland_storage::MAX_UNRESERVED_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE)
            .load::<SnapshotJsonRow>(held.connection()).await.map_err(PersistenceError::database)?;
            let mut found = false;
            for row in rows {
                let signed: RealmStateSnapshot =
                    crate::issued_realm_snapshots::load_pages(held.connection(), row.snapshot_json)
                        .await
                        .map_err(PersistenceError::database)?;
                retained(held.connection(), reader, &signed, issuer).await?;
                for h in signed.visible_stream_heads {
                    if !heads.contains(&h) {
                        heads.push(h);
                    }
                }
                for r in signed.current_state_entries {
                    if !entries.contains(&r) {
                        entries.push(r);
                    }
                }
                found = true;
                break;
            }
            if !found {
                let active = crate::boxed_future(|| {
                    crate::snapshot_disclosure_gate::owner_history_material(
                        held.connection(),
                        reader,
                        &window.stream_ref,
                        issuer,
                        None,
                    )
                })
                .await?;
                if !active.visible_stream_heads.contains(&head) {
                    return Err(rejected());
                }
                for h in active.visible_stream_heads {
                    if !heads.contains(&h) {
                        heads.push(h);
                    }
                }
                for r in active.current_state_entries {
                    if !entries.contains(&r) {
                        entries.push(r);
                    }
                }
            }
        }
        if let Some(basis) = &window.window_start_basis {
            let cursor = detail
                .window_snapshot_cursor
                .as_ref()
                .ok_or_else(rejected)?;
            let row=sql_query("SELECT s.snapshot_json FROM realm_state_snapshot_window_reservations r JOIN realm_state_snapshots s USING(snapshot_id) WHERE r.window_cursor=$1 AND r.account_id=$2 AND r.stream_key=$3 AND r.snapshot_id=$4 AND r.expires_at_ms>$5 AND s.realm_id=$6")
               .bind::<Text,_>(cursor).bind::<Text,_>(account_key(reader.account())?).bind::<Text,_>(crate::authority_commit::stream_key(&window.stream_ref)?)
               .bind::<Text,_>(basis.snapshot_ref.as_str()).bind::<crate::BigInt,_>(arkret_canonical::Timestamp::now().as_millisecond()).bind::<Text,_>(private_realm.as_str())
               .get_result::<SnapshotJsonRow>(held.connection()).await.optional().map_err(PersistenceError::database)?.ok_or_else(rejected)?;
            let old: RealmStateSnapshot =
                crate::issued_realm_snapshots::load_pages(held.connection(), row.snapshot_json)
                    .await
                    .map_err(|_| undisclosable("invalid retained snapshot"))?;
            retained(held.connection(), reader, &old, issuer).await?;
            let signed = old.history_basis.as_ref().ok_or_else(rejected)?;
            if signed.stream_ref != window.stream_ref
                || signed.anchor_position != basis.anchor_position
                || signed.anchor_commit_ref != basis.anchor_commit_ref
                || basis.governance_generation != old.governance_generation
                || basis.accepted_dependency_refs.as_deref()
                    != Some(signed.accepted_dependency_refs.as_slice())
            {
                return Err(rejected());
            }
        }
    }
    let delivered = detail.committed_events.as_deref().ok_or_else(rejected)?;
    let mut remaining = delivered;
    for (window, start) in &publication.streams {
        let count = window
            .next_position
            .checked_sub(*start)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(rejected)?;
        if u32::from(count) > window.max_window_event_count {
            return Err(rejected());
        }
        if count == 0 {
            continue;
        }
        let (expected, tail) = remaining
            .split_at_checked(usize::from(count))
            .ok_or_else(rejected)?;
        let request = arkret_wire::StreamScanRequestBody {
            stream_ref: window.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(start.checked_sub(1)),
            limit: count,
        };
        let coland_storage::AccountStreamScan::Page(page) =
            crate::account_stream_scan::scan_stream_for_account_in_connection(
                held.connection(),
                &request,
                reader.account(),
                issuer,
            )
            .await
            .map_err(PgTransactionError::into_persistence)?
        else {
            return Err(rejected());
        };
        if page.committed_events.as_slice() != expected
            || expected.iter().enumerate().any(|(i, row)| {
                row.commit().stream_ref != window.stream_ref
                    || row.commit().stream_position != start + i as u64
            })
            || expected.last().map(|row| &row.commit().commit_id) != Some(&window.head_commit_ref)
        {
            return Err(rejected());
        }
        remaining = tail;
    }
    if !remaining.is_empty() {
        return Err(rejected());
    }
    let expiry = expiry.min(
        arkret_canonical::Timestamp::from_millisecond(publication.expires_at_ms)
            .ok()
            .ok_or_else(rejected)?,
    );
    held.probe().await?;
    Ok(crate::pcr_history_read::delivery_guard(held, expiry))
}
