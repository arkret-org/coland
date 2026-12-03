//! Native H issuance for the controller's private Sidecar stream.
use arkret_wire::{
    CommitStreamHead, CommitStreamRef, DidCoreId, RealmId, RealmSnapshotId, RealmSnapshotPurpose,
    RealmStateSnapshot,
};
use coland_storage::{
    AccountContentDeliveryGuard as _, OwnerSidecarHistoryReader, RealmStateSnapshotMaterial,
};

use super::*;

pub(super) fn verify_signed(
    reader: &OwnerSidecarHistoryReader,
    snapshot: &RealmStateSnapshot,
) -> PersistenceResult<()> {
    verify_home_signature(
        &reader.station_history,
        &reader.device.account_id.station_id,
        snapshot,
    )
}

pub(super) fn verify_home_signature(
    history: &arkret_models_identity::AuthenticatedServiceResolution,
    station: &DidCoreId,
    snapshot: &RealmStateSnapshot,
) -> PersistenceResult<()> {
    let sig = &snapshot.signature;
    if snapshot.governance_generation != 0
        || derived_snapshot_id(snapshot)? != snapshot.snapshot_id
        || sig.created_at != snapshot.created_at
        || arkret_wire::detached_signature_service_id(sig).map_err(PersistenceError::database)?
            != *station
    {
        return Err(undisclosable(
            "invalid home Station history signature context",
        ));
    }
    let doc = arkret_identity::authenticated_service_document_at(history, station, sig.created_at)
        .map_err(PersistenceError::database)?;
    arkret_identity::validate_verification_method_relationship(
        &doc,
        &sig.verification_method,
        &doc.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(PersistenceError::database)?;
    let key = arkret_identity::public_key_material_from_document(&doc, &sig.verification_method)
        .map_err(PersistenceError::database)?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        sig,
        &arkret_canonical::unsigned_value(snapshot, &["signature"])
            .map_err(PersistenceError::database)?,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &key,
    )
    .map_err(PersistenceError::database)?;
    snapshot
        .validate_purpose()
        .map_err(PersistenceError::database)
}

pub(crate) async fn current(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    stream: &CommitStreamRef,
    issuer: &DidCoreId,
) -> PersistenceResult<RealmStateSnapshotMaterial> {
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *conn)
            .await?;
        Ok(crate::snapshot_disclosure_gate::owner_history_material(
            conn,
            &reader.device,
            stream,
            issuer,
            None,
        )
        .await?)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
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
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .execute(&mut *conn)
            .await?;
        if reader.device.account_status_observation.is_none() {
            return Err(undisclosable("current owner status is required").into());
        }
        crate::pcr_history_read::qualify(conn, &reader.device, realm, issuer).await?;
        let caller = arkret_wire::ActorId::account(reader.device.account_id.clone());
        let coland_storage::AccountRealmStreamList::Listed(rows) =
            crate::self_current_reads::list_streams_in_connection(conn, realm, &caller, issuer)
                .await?
        else {
            return Err(undisclosable("owner stream discovery is unavailable").into());
        };
        let mut heads = Vec::new();
        for row in rows {
            if !matches!(row.stream_ref, CommitStreamRef::Sidecar { .. }) {
                continue;
            }
            let position = row
                .next_position
                .checked_sub(1)
                .ok_or_else(|| undisclosable("invalid Sidecar stream head"))?;
            heads.push(CommitStreamHead {
                stream_ref: row.stream_ref,
                stream_position: position,
                commit_id: row.head_commit_ref,
            });
        }
        for required in minimum {
            if !heads.iter().any(|h| h.stream_ref == required.stream_ref) {
                return Err(undisclosable("the selected Sidecar is no longer available").into());
            }
            let material = crate::snapshot_disclosure_gate::owner_history_material(
                conn,
                &reader.device,
                &required.stream_ref,
                issuer,
                None,
            )
            .await?;
            if !crate::snapshot_disclosure_gate::continuation_heads_covered_in_material(
                conn,
                realm,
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
    if reader.device.account_id != request.account
        || reader.device.account_id.station_id != request.issuer
    {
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
    let mut cuts = Vec::new();
    for stream in streams {
        if stream.realm_id() != &request.realm_id
            || !matches!(stream, CommitStreamRef::Sidecar { .. })
        {
            return Err(undisclosable("owner history selection crosses scope"));
        }
        cuts.push(
            crate::snapshot_disclosure_gate::owner_history_material(
                conn,
                &reader.device,
                stream,
                &request.issuer,
                None,
            )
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
    if &basis.account_id != &reader.device.account_id {
        return Err(undisclosable("owner history belongs to another Account"));
    }
    let checked = crate::snapshot_disclosure_gate::owner_history_material(
        conn,
        &reader.device,
        &basis.stream_ref,
        issuer,
        Some(snapshot),
    )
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
    id: &RealmSnapshotId,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::OwnerSidecarSnapshotDelivery> {
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    if reader.device.account_status_observation.is_none() {
        return Err(PersistenceError::Conflict(
            "capability_denied: current owner status is required".into(),
        ));
    }
    let expiry =
        crate::pcr_history_read::qualify(held.connection(), &reader.device, realm, issuer).await?;
    let found=sql_query("SELECT s.snapshot_json FROM realm_state_snapshots s JOIN realm_state_snapshot_issuances i USING(snapshot_id) WHERE s.realm_id=$1 AND s.snapshot_id=$2 AND i.account_id=$3 AND s.snapshot_json->>'purpose'='stream_history' AND s.snapshot_json#>>'{history_basis,stream_ref,kind}'='sidecar'")
        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(id.as_str()).bind::<Text,_>(account_key(&reader.device.account_id)?).get_result::<SnapshotJsonRow>(held.connection()).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = found else {
        held.finish().await?;
        return Ok(None);
    };
    let snapshot: RealmStateSnapshot =
        serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
    if &snapshot.snapshot_id != id || &snapshot.realm_id != realm {
        return Err(undisclosable("stored history coordinates differ"));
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
    stream: &CommitStreamRef,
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
    retained(conn, reader, snapshot, issuer).await?;
    Ok(Some(snapshot.clone()))
}

pub(crate) async fn guard_retained_frame(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
    detail: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> PersistenceResult<Box<dyn coland_storage::AccountContentDeliveryGuard>> {
    let cursor = detail
        .window_snapshot_cursor
        .as_ref()
        .ok_or_else(|| undisclosable("owner window cursor absent"))?;
    let mut conn = pg_conn(pool).await?;
    let row=sql_query("SELECT publication AS payload FROM personal_sidecar_window_publications WHERE window_cursor=$1 AND account_id=$2 AND expires_at_ms>$3 AND bindings='[]'::jsonb")
        .bind::<Text,_>(cursor).bind::<Text,_>(account_key(&reader.device.account_id)?).bind::<crate::BigInt,_>(chrono::Utc::now().timestamp_millis())
        .get_result::<crate::JsonPayloadRow>(&mut conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(||undisclosable("owner frozen window is unavailable"))?;
    let publication = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
    drop(conn);
    guard_frame(pool, &publication, reader, realm, issuer, detail).await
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
    let expiry =
        crate::pcr_history_read::qualify(held.connection(), &reader.device, realm, issuer).await?;
    let current = detail.current.as_ref().ok_or_else(rejected)?;
    let windows = detail.streams.as_ref().ok_or_else(rejected)?;
    if publication.account != reader.device.account_id
        || &publication.realm != realm
        || detail.window_snapshot_cursor.as_ref() != Some(&publication.cursor)
        || publication.expires_at_ms <= chrono::Utc::now().timestamp_millis()
        || publication.streams.len() != windows.len()
        || !publication
            .streams
            .iter()
            .map(|(window, _)| window)
            .eq(windows.iter())
        || &current.realm_id != realm
        || current.governance_generation != 0
        || windows.is_empty()
        || windows.len() > 64
        || detail.state_at_window_start.is_some()
        || detail.account_data.is_some()
        || detail.summary.is_some()
        || detail.member_roster.is_some()
        || detail.unread_notifications.is_some()
        || detail.event_states.is_some()
        || detail.unavailable.is_some()
    {
        return Err(rejected());
    }
    let mut heads = Vec::new();
    let mut entries = Vec::new();
    for window in windows {
        window.validate().map_err(PersistenceError::database)?;
        if window.stream_ref.realm_id() != realm
            || !matches!(&window.stream_ref, CommitStreamRef::Sidecar { .. })
            || window.next_position == 0
            || window.e2ee_epoch.is_some()
        {
            return Err(rejected());
        }
        let head = CommitStreamHead {
            stream_ref: window.stream_ref.clone(),
            commit_id: window.head_commit_ref.clone(),
            stream_position: window.next_position - 1,
        };
        let rows=sql_query("SELECT s.snapshot_json FROM realm_state_snapshots s JOIN realm_state_snapshot_issuances i USING(snapshot_id) WHERE s.realm_id=$1 AND i.account_id=$2 AND s.snapshot_json->>'purpose'='stream_history' AND s.snapshot_json->'history_basis'->'stream_ref'=$3 AND s.snapshot_json->'visible_stream_heads' @> $4 ORDER BY i.issued_at DESC LIMIT $5")
            .bind::<Text,_>(realm.as_str()).bind::<Text,_>(account_key(&reader.device.account_id)?)
            .bind::<Jsonb,_>(serde_json::to_value(&window.stream_ref).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(serde_json::to_value([&head]).map_err(PersistenceError::database)?)
            .bind::<crate::BigInt,_>(coland_storage::MAX_UNRESERVED_ISSUED_SNAPSHOTS_PER_ACCOUNT_COVERAGE)
            .load::<SnapshotJsonRow>(held.connection()).await.map_err(PersistenceError::database)?;
        let mut found = false;
        for row in rows {
            let signed: RealmStateSnapshot =
                serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
            if signed
                .visible_stream_heads
                .iter()
                .any(|h| !current.stream_heads.contains(h))
            {
                continue;
            }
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
            return Err(rejected());
        }
        if let Some(basis) = &window.window_start_basis {
            let cursor = detail
                .window_snapshot_cursor
                .as_ref()
                .ok_or_else(rejected)?;
            let row=sql_query("SELECT s.snapshot_json FROM realm_state_snapshot_window_reservations r JOIN realm_state_snapshots s USING(snapshot_id) WHERE r.window_cursor=$1 AND r.account_id=$2 AND r.stream_key=$3 AND r.snapshot_id=$4 AND r.expires_at_ms>$5 AND s.realm_id=$6")
               .bind::<Text,_>(cursor).bind::<Text,_>(account_key(&reader.device.account_id)?).bind::<Text,_>(crate::authority_commit::stream_key(&window.stream_ref)?)
               .bind::<Text,_>(basis.snapshot_ref.as_str()).bind::<crate::BigInt,_>(chrono::Utc::now().timestamp_millis()).bind::<Text,_>(realm.as_str())
               .get_result::<SnapshotJsonRow>(held.connection()).await.optional().map_err(PersistenceError::database)?.ok_or_else(rejected)?;
            let old: RealmStateSnapshot =
                serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
            retained(held.connection(), reader, &old, issuer).await?;
            let signed = old.history_basis.as_ref().ok_or_else(rejected)?;
            if &signed.stream_ref != &window.stream_ref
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
    if heads.len() != current.stream_heads.len()
        || heads.iter().any(|h| !current.stream_heads.contains(h))
        || entries.len() != current.entries.len()
        || entries.iter().any(|r| !current.entries.contains(r))
    {
        return Err(rejected());
    }
    if let Some(base) = &detail.baseline {
        if base.complete
            || base.coverage.complete_for_authorized_streams
            || base.coverage.realm_id != *realm
            || base.coverage.stream_heads != current.stream_heads
        {
            return Err(rejected());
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
            realm_id: realm.clone(),
            stream_ref: window.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(start.checked_sub(1)),
            limit: count,
        };
        let coland_storage::AccountStreamScan::Page(page) =
            crate::account_stream_scan::scan_stream_for_account_in_connection(
                held.connection(),
                &request,
                &reader.device.account_id,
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
        chrono::DateTime::from_timestamp_millis(publication.expires_at_ms).ok_or_else(rejected)?,
    );
    held.probe().await?;
    Ok(crate::pcr_history_read::delivery_guard(held, expiry))
}

pub(crate) async fn signers(
    pool: &PgPool,
    reader: &OwnerSidecarHistoryReader,
    realm: &RealmId,
    selectors: &[arkret_models_identity::SignerKeyQuerySelector],
    issuer: &DidCoreId,
) -> PersistenceResult<
    coland_storage::GuardedSidecarHistory<Vec<arkret_models_identity::SignerKeyResolution>>,
> {
    use arkret_models_identity::SignerKeyResolution;
    let mut held = crate::account_content_delivery::DeliveryGuard::begin(pool).await?;
    if reader.device.account_status_observation.is_none() {
        return Ok(None);
    }
    let expires =
        crate::pcr_history_read::qualify(held.connection(), &reader.device, realm, issuer).await?;
    let account = &reader.device.account_id;
    let caller = arkret_wire::ActorId::account(account.clone());
    let mut rows = Vec::with_capacity(selectors.len());
    let mut found = false;
    for selector in selectors {
        let mut row = SignerKeyResolution::Unavailable {
            selector: selector.clone(),
        };
        if let Some(target) = selector.committed_event_ref()
            && let CommitStreamRef::Sidecar {
                realm_id,
                sidecar_id,
            } = &target.stream_ref
            && realm_id == realm
            && let Some(floor) = crate::sidecar_authority_cut::controller_floor_in_connection(
                held.connection(),
                realm,
                sidecar_id,
                &caller,
            )
            .await?
            && target.stream_position >= floor.oldest_position
            && let Some(resolved) = super::message_signer::from_scan(
                held.connection(),
                account,
                issuer,
                &reader.station_history,
                selector,
                target,
            )
            .await?
        {
            row = resolved;
            found = true;
        }
        rows.push(row);
    }
    if !found {
        held.finish().await?;
        return Ok(None);
    }
    held.probe().await?;
    Ok(Some((
        rows,
        crate::pcr_history_read::delivery_guard(held, expires),
    )))
}
