//! The Agent's one-create exception at its controller's home Station.
use arkret_models_collaboration::agent_sidecar::SidecarHistorySnapshotExt as _;
use arkret_models_identity::{
    HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
};
use arkret_wire::{
    AccountId, ActorId, CommitStreamHead, CommitStreamRef, CommittedEventFullView, DidCoreId,
    EventId, RealmId, RealmSnapshotId, RealmStateSnapshot,
};
use coland_storage::{
    AccountContentDeliveryGuard, AccountRealmWindowRequest, AgentSidecarHistoryReader,
    GuardedSidecarHistory, OwnerSidecarWindowPublication, RealmStateSnapshotMaterial,
};

use super::*;
use crate::account_content_delivery::{DeliveryClockProof, DeliveryGuard};

fn denied() -> PersistenceError {
    PersistenceError::Conflict("revision_unavailable: personal Sidecar history is unavailable at this endpoint or enrollment".into())
}

struct Qualification {
    controller: AccountId,
    floor: arkret_wire::ReadableFloor,
    binding: Value,
    clock: DeliveryClockProof,
}

async fn credential<'r>(
    conn: &mut AsyncPgConnection,
    reader: &'r AgentSidecarHistoryReader,
    realm_id: &RealmId,
    issuer: &DidCoreId,
) -> PersistenceResult<(
    AccountId,
    &'r coland_storage::AgentEndpointGuard,
    DeliveryClockProof,
)> {
    let input = &reader.credentials;
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let controller = &input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(denied)?
        .accepted_binding()
        .controller_account;
    if &reader.account.station_id != issuer
        || &controller.station_id != issuer
        || controller == &reader.account
        || endpoint.agent_id != reader.account.principal_id
        || input.applet_endpoint.is_some()
        || input.watch_local_session.is_some()
        || input.watch_delivery_device.is_some()
    {
        return Err(denied());
    }
    let home = crate::human_account_identity::human_realm_in_connection(conn, controller).await?;
    if &home != realm_id
        || !crate::self_current_reads::current_personal_stream_host(conn, realm_id, issuer).await?
    {
        return Err(denied());
    }
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm_id).await?;
    let clock = crate::account_content_delivery::private_agent_clock(
        conn,
        &reader.account,
        issuer,
        input,
        endpoint,
        arkret_wire::WireResourceSelector::realm(home),
        Default::default(),
        arkret_wire::CapabilityActionId::EventRead,
        input.credential_expires_at.ok_or_else(denied)?,
    )
    .await?;
    if !clock.permits_at(chrono::Utc::now()) {
        return Err(denied());
    }
    Ok((controller.clone(), endpoint, clock))
}

async fn qualify(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    stream: &CommitStreamRef,
    issuer: &DidCoreId,
) -> PersistenceResult<Qualification> {
    qualify_window(conn, reader, stream, issuer, None)
        .await?
        .ok_or_else(denied)
}

/// None is reserved for a later owner-signed enrollment, verified against H's
/// retained publication for this account, stream, endpoint and minimum head.
async fn qualify_window(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    stream: &CommitStreamRef,
    issuer: &DidCoreId,
    prior: Option<(&Value, &CommitStreamHead)>,
) -> PersistenceResult<Option<Qualification>> {
    let CommitStreamRef::Sidecar {
        realm_id,
        sidecar_id,
    } = stream
    else {
        return Err(denied());
    };
    let (controller, endpoint, clock) = credential(conn, reader, realm_id, issuer).await?;
    let cut =
        crate::sidecar_authority_cut::locked_in_connection(conn, realm_id, sidecar_id, &controller)
            .await?
            .ok_or_else(denied)?;
    let enrollment =
        crate::sidecar_authority_cut::enrollment(conn, realm_id, sidecar_id, &reader.account)
            .await?
            .ok_or_else(denied)?;
    let enrollment_id = EventId::new(&enrollment.event_id).map_err(PersistenceError::database)?;
    let original =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &enrollment_id)
            .await?
            .ok_or_else(denied)?;
    verify_home_commit(
        &reader.station_history,
        &reader.account.station_id,
        &original,
    )?;
    if original.event.kind != arkret_wire::EventKind::SidecarMemberState
        || &original.commit.stream_ref != stream
        || original.commit.commit_id.as_str() != enrollment.commit_id
        || original.event.executed_by.is_some()
        || original.event.applet_id.is_some()
        || historical_owner_key(conn, &original, &controller)
            .await?
            .is_none()
    {
        return Err(denied());
    }
    let create =
        EventId::from_token_bytes(sidecar_id.token_bytes()).map_err(PersistenceError::database)?;
    if let Some((binding, head)) = prior {
        let frozen: AcceptedEnrollmentBinding =
            serde_json::from_value(binding.clone()).map_err(PersistenceError::database)?;
        if &frozen.stream != stream
            || frozen.create_event != create
            || frozen.controller != controller
            || frozen.authorization_ref != endpoint.authorization_ref
            || frozen.verification_method != endpoint.verification_method
        {
            return Err(denied());
        }
        let same_event = frozen.enrollment_event == original.event.event_id;
        let same_commit = frozen.enrollment_commit == original.commit.commit_id;
        if same_event != same_commit {
            return Err(denied());
        }
        if !same_event {
            let choice: arkret_models_collaboration::events_payloads::sidecar::SidecarMemberStatePayload =
                serde_json::from_value(serde_json::to_value(&original.event.payload).map_err(PersistenceError::database)?)
                    .map_err(PersistenceError::database)?;
            if choice.agent_account_id != reader.account
                || choice.predecessor_event_ref.is_none()
                || original.commit.stream_position <= head.stream_position
            {
                return Err(denied());
            }
            // H admits one canonical Commit per stream position. Verify that
            // both coordinates retained at issuance still belong to that stream.
            let on_chain = sql_query("SELECT EXISTS(
                SELECT 1 FROM realm_commits h JOIN realm_commits e ON e.realm_id=h.realm_id AND e.stream_key=h.stream_key
                  JOIN canonical_events ev ON ev.pk=e.event_pk
                WHERE h.realm_id=$1 AND h.stream_ref=$2 AND h.stream_position=$3 AND h.commit_id=$4
                  AND e.stream_position<=h.stream_position AND e.commit_id=$5 AND ev.envelope->>'event_id'=$6
                  AND ev.kind='ak.sidecar.member.state' AND ev.state='committed'
                  AND ev.envelope->'payload'->'agent_account_id'=$7 AND ev.envelope->'payload'->>'membership'='join'
            ) AS present")
                .bind::<Text,_>(realm_id.as_str()).bind::<Jsonb,_>(serde_json::json!(stream))
                .bind::<crate::BigInt,_>(i64::try_from(head.stream_position).map_err(PersistenceError::database)?)
                .bind::<Text,_>(head.commit_id.as_str()).bind::<Text,_>(frozen.enrollment_commit.as_str())
                .bind::<Text,_>(frozen.enrollment_event.as_str()).bind::<Jsonb,_>(serde_json::json!(reader.account))
                .get_result::<crate::ExistsRow>(conn).await.map_err(PersistenceError::database)?;
            if !on_chain.present || !clock.permits_at(chrono::Utc::now()) {
                return Err(denied());
            }
            return Ok(None);
        }
    }
    let actor = ActorId::account(reader.account.clone());
    if !crate::sidecar_access::desired_participant(&cut, &actor)
        || !crate::sidecar_effective_access::effective_agents_for_endpoint_in_connection(
            conn,
            &cut,
            Some((
                &endpoint.agent_id,
                &endpoint.verification_method,
                Some(&endpoint.authorization_ref.event_id),
            )),
        )
        .await?
        .contains(&endpoint.agent_id)
    {
        return Err(denied());
    }
    let floor = crate::sidecar_membership_provenance::agent_floor_in_connection(
        conn, realm_id, sidecar_id, &actor,
    )
    .await?
    .ok_or_else(denied)?;
    let binding = serde_json::to_value(AcceptedEnrollmentBinding {
        create_event: create,
        stream: stream.clone(),
        controller: controller.clone(),
        authorization_ref: endpoint.authorization_ref.clone(),
        verification_method: endpoint.verification_method.clone(),
        enrollment_event: original.event.event_id.clone(),
        enrollment_commit: original.commit.commit_id.clone(),
        floor_commit: floor.floor_commit_id.clone(),
    })
    .map_err(PersistenceError::database)?;
    Ok(Some(Qualification {
        controller,
        floor,
        binding,
        clock,
    }))
}

pub(super) fn verify_home_commit(
    history: &arkret_models_identity::AuthenticatedServiceResolution,
    station: &DidCoreId,
    original: &CommittedEventFullView,
) -> PersistenceResult<()> {
    let commit = &original.commit;
    let sig = &commit.signature;
    if commit.governance_generation != 0
        || commit.event_ref != original.event.event_id
        || commit.committed_at != sig.created_at
        || arkret_wire::detached_signature_service_id(sig).map_err(PersistenceError::database)?
            != *station
    {
        return Err(denied());
    }
    commit
        .verify_commit_id_matches_content()
        .map_err(PersistenceError::database)?;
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
        &arkret_canonical::unsigned_value(commit, &["signature"])
            .map_err(PersistenceError::database)?,
        arkret_wire::DetachedSignatureContext::RealmCommit,
        &key,
    )
    .map_err(PersistenceError::database)
}

/// The producer fact and its historical key come from this accepted owner submission.
async fn historical_owner_key(
    conn: &mut AsyncPgConnection,
    original: &CommittedEventFullView,
    owner: &AccountId,
) -> PersistenceResult<Option<SignerKeyResolution>> {
    let event = &original.event;
    let suite = event.realm_id.digest_suite_code().digest_suite();
    let producer = event
        .verify_producer_proof_self_consistency(suite)
        .map_err(PersistenceError::database)?
        .ok_or_else(denied)?;
    let proof = event.producer_proof.as_ref().ok_or_else(denied)?;
    if &producer.account_id != owner || event.actual_signer().as_account_id() != Some(owner) {
        return Err(denied());
    }
    let selector = SignerKeyQuerySelector::HistoricalEvent {
        sender: HistoricalSignerKeyQuerySender::AccountDevice {
            actor: event.actor_id.clone(),
            device_id: producer.device_id.clone(),
            verification_method: proof.verification_method.clone(),
            committed_event_ref: arkret_wire::CommittedEventRef {
                stream_ref: original.commit.stream_ref.clone(),
                stream_position: original.commit.stream_position,
                commit_id: original.commit.commit_id.clone(),
                event_id: event.event_id.clone(),
            },
        },
    };
    let found = crate::agent_producer_signer_keys::self_pcr_key_in_connection(
        conn,
        &event.realm_id,
        &selector,
        owner,
    )
    .await?;
    let Some(SignerKeyResolution::HistoricalResolved {
        key, accepted_at, ..
    }) = &found
    else {
        return Ok(None);
    };
    let fact = arkret_models_collaboration::authority_commit::AccountDeviceHistoricalSignerFact {
        event_id: event.event_id.clone(),
        actor: event.actor_id.clone(),
        device_id: producer.device_id,
        verification_method: proof.verification_method.clone(),
        key: key.clone(),
        accepted_at: *accepted_at,
    };
    arkret_identity::account_device_signer_evidence::verify_historical_account_device_event_signature(event,&fact,suite).map_err(PersistenceError::database)?;
    Ok(found)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptedEnrollmentBinding {
    create_event: EventId,
    stream: CommitStreamRef,
    controller: AccountId,
    authorization_ref: arkret_wire::CommittedEventRef,
    verification_method: arkret_wire::DidUrl,
    enrollment_event: EventId,
    enrollment_commit: arkret_wire::RealmCommitId,
    floor_commit: arkret_wire::RealmCommitId,
}

async fn prior_window_binding(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    stream: &CommitStreamRef,
    minimum: &[CommitStreamHead],
    window_cursor: Option<&str>,
) -> PersistenceResult<Option<Value>> {
    if minimum.is_empty() {
        return Ok(None);
    }
    let row = read_publication(conn, account, window_cursor.ok_or_else(denied)?).await?;
    let publication: OwnerSidecarWindowPublication =
        serde_json::from_value(row.publication).map_err(PersistenceError::database)?;
    let frozen: Vec<FrozenStream> =
        serde_json::from_value(row.bindings).map_err(PersistenceError::database)?;
    if &publication.realm != stream.realm_id()
        || &publication.account != account
        || minimum.iter().any(|h| {
            !publication.streams.iter().any(|(w, _)| {
                &w.stream_ref == stream
                    && h.stream_ref == w.stream_ref
                    && w.next_position.checked_sub(1) == Some(h.stream_position)
                    && w.head_commit_ref == h.commit_id
            })
        })
    {
        return Err(denied());
    }
    let mut selected = frozen.into_iter().filter(|f| &f.stream == stream);
    let binding = selected.next().ok_or_else(denied)?.binding;
    if selected.next().is_some() {
        return Err(denied());
    }
    Ok(Some(binding))
}

pub(crate) async fn heads(
    pool: &PgPool,
    reader: &AgentSidecarHistoryReader,
    stream: &CommitStreamRef,
    issuer: &DidCoreId,
    minimum: &[CommitStreamHead],
    window_cursor: Option<&str>,
) -> PersistenceResult<coland_storage::AgentSidecarHeads> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let frozen = prior_window_binding(
        held.connection(),
        &reader.account,
        stream,
        minimum,
        window_cursor,
    )
    .await?;
    let prior = frozen
        .as_ref()
        .zip(minimum.iter().max_by_key(|h| h.stream_position));
    let Some(q) = qualify_window(held.connection(), reader, stream, issuer, prior).await? else {
        held.finish().await?;
        return Ok(coland_storage::AgentSidecarHeads::EnrollmentEnded);
    };
    if frozen.as_ref().is_some_and(|binding| binding != &q.binding) {
        return Err(denied());
    }
    let (cut, _) = crate::snapshot_disclosure_gate::agent_sidecar_material(
        held.connection(),
        &reader.account,
        &q.controller,
        stream,
        &q.floor,
        None,
    )
    .await?;
    if minimum
        .iter()
        .any(|h| &h.stream_ref != stream || h.stream_position < q.floor.oldest_position)
        || !crate::snapshot_disclosure_gate::continuation_heads_covered_in_material(
            held.connection(),
            stream.realm_id(),
            &cut,
            minimum,
        )
        .await?
        || !q.clock.permits_at(chrono::Utc::now())
    {
        return Err(denied());
    }
    held.finish().await?;
    Ok(coland_storage::AgentSidecarHeads::Visible(
        cut.visible_stream_heads,
    ))
}

pub(crate) async fn window(
    pool: &PgPool,
    reader: &AgentSidecarHistoryReader,
    request: &AccountRealmWindowRequest,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
    prior_window_cursor: Option<&str>,
) -> PersistenceResult<Option<coland_storage::AccountRealmWindow>> {
    super::freeze_window(
        pool,
        request,
        sign,
        None,
        Some((reader, prior_window_cursor)),
    )
    .await
}

pub(super) async fn window_material(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    request: &AccountRealmWindowRequest,
    prior_window_cursor: Option<&str>,
) -> PersistenceResult<(RealmStateSnapshotMaterial, Vec<RealmStateSnapshotMaterial>)> {
    let streams = request.selected_stream_refs.as_ref().ok_or_else(denied)?;
    if streams.is_empty()
        || streams.len() > 64
        || streams
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != streams.len()
        || request.account != reader.account
    {
        return Err(denied());
    }
    let mut cuts = Vec::new();
    let mut selected = streams.clone();
    selected.sort();
    for stream in selected {
        if stream.realm_id() != &request.realm_id {
            return Err(denied());
        }
        let q = qualify(conn, reader, &stream, &request.issuer).await?;
        let prior: Vec<_> = request
            .delivered_heads
            .iter()
            .filter(|h| h.stream_ref == stream)
            .cloned()
            .collect();
        if prior_window_binding(conn, &reader.account, &stream, &prior, prior_window_cursor)
            .await?
            .is_some_and(|binding| binding != q.binding)
        {
            return Err(denied());
        }
        let (cut, _) = crate::snapshot_disclosure_gate::agent_sidecar_material(
            conn,
            &reader.account,
            &q.controller,
            &stream,
            &q.floor,
            None,
        )
        .await?;
        cuts.push(cut);
    }
    let mut combined = cuts[0].clone();
    for cut in &cuts[1..] {
        combined
            .visible_stream_heads
            .extend_from_slice(&cut.visible_stream_heads);
        combined
            .current_state_entries
            .extend_from_slice(&cut.current_state_entries);
        combined
            .retention_and_history_floor
            .stream_floors
            .extend_from_slice(&cut.retention_and_history_floor.stream_floors);
    }
    Ok((combined, cuts))
}

#[derive(QueryableByName)]
struct StoredOriginal {
    #[diesel(sql_type=Jsonb)]
    snapshot_json: Value,
    #[diesel(sql_type=Jsonb)]
    binding: Value,
}

async fn retained(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    issuer: &DidCoreId,
    signed: &RealmStateSnapshot,
    binding: &Value,
) -> PersistenceResult<(Qualification, CommittedEventFullView, SignerKeyResolution)> {
    owner::verify_home_signature(&reader.station_history, issuer, signed)?;
    let basis = signed.history_basis.as_ref().ok_or_else(denied)?;
    if basis.account_id != reader.account || basis.stream_ref.realm_id() != &signed.realm_id {
        return Err(denied());
    }
    let q = qualify(conn, reader, &basis.stream_ref, issuer).await?;
    if binding != &q.binding {
        return Err(denied());
    }
    let (cut, create) = crate::snapshot_disclosure_gate::agent_sidecar_material(
        conn,
        &reader.account,
        &q.controller,
        &basis.stream_ref,
        &q.floor,
        Some(signed),
    )
    .await?;
    if !coland_storage::signed_snapshot_matches_material(signed, &cut) {
        return Err(denied());
    }
    verify_home_commit(&reader.station_history, &reader.account.station_id, &create)?;
    let key = historical_owner_key(conn, &create, &q.controller)
        .await?
        .ok_or_else(denied)?;
    Ok((q, create, key))
}

async fn archived(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    realm: &RealmId,
    id: &RealmSnapshotId,
) -> PersistenceResult<Option<StoredOriginal>> {
    sql_query("SELECT s.snapshot_json,i.agent_sidecar_binding AS binding FROM realm_state_snapshot_issuances i JOIN realm_state_snapshots s USING(snapshot_id) WHERE i.account_id=$1 AND s.realm_id=$2 AND s.snapshot_id=$3 AND i.agent_sidecar_binding IS NOT NULL FOR SHARE OF i")
        .bind::<Text,_>(account_key(&reader.account)?).bind::<Text,_>(realm.as_str()).bind::<Text,_>(id.as_str()).get_result::<StoredOriginal>(&mut *conn).await.optional().map_err(PersistenceError::database)
}

pub(super) async fn candidate(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    signed: &RealmStateSnapshot,
    stream: &CommitStreamRef,
    anchor: &CommitStreamHead,
    issuer: &DidCoreId,
) -> PersistenceResult<bool> {
    if !signed.history_basis.as_ref().is_some_and(|b| {
        &b.stream_ref == stream
            && b.anchor_position == anchor.stream_position
            && b.anchor_commit_ref == anchor.commit_id
    }) {
        return Ok(false);
    }
    let Some(row) = archived(conn, reader, stream.realm_id(), &signed.snapshot_id).await? else {
        return Ok(false);
    };
    let q = qualify(conn, reader, stream, issuer).await?;
    if row.binding != q.binding {
        return Ok(false);
    }
    match retained(conn, reader, issuer, signed, &row.binding).await {
        Ok(_) => Ok(true),
        Err(PersistenceError::Conflict(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

async fn issue(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    issuer: &DidCoreId,
    cut: &RealmStateSnapshotMaterial,
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<FrozenStream> {
    let stream = &cut.history_basis.as_ref().ok_or_else(denied)?.stream_ref;
    let q = qualify(conn, reader, stream, issuer).await?;
    let signed = sign(cut)?;
    owner::verify_home_signature(&reader.station_history, issuer, &signed)?;
    let (current, create) = crate::snapshot_disclosure_gate::agent_sidecar_material(
        conn,
        &reader.account,
        &q.controller,
        stream,
        &q.floor,
        Some(&signed),
    )
    .await?;
    signed
        .validate_sidecar_history_create(&create)
        .map_err(PersistenceError::database)?;
    if current != *cut
        || !coland_storage::signed_snapshot_matches_material(&signed, cut)
        || !q.clock.permits_at(chrono::Utc::now())
    {
        return Err(denied());
    }
    verify_home_commit(&reader.station_history, &reader.account.station_id, &create)?;
    let snapshot_id = if historical_owner_key(conn, &create, &q.controller)
        .await?
        .is_some()
    {
        coland_storage::enforce_inline_realm_state_snapshot_capacity(&signed)?;
        Some(
            issue_bound_head(
                conn,
                &ActorId::account(reader.account.clone()),
                cut,
                signed,
                Some(&q.binding),
            )
            .await?
            .snapshot_id,
        )
    } else {
        None
    };
    Ok(FrozenStream {
        stream: stream.clone(),
        binding: q.binding,
        snapshot_id,
    })
}

struct HistoryDelivery {
    held: Box<DeliveryGuard>,
    clocks: Vec<DeliveryClockProof>,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for HistoryDelivery {
    fn permits_handoff(&self) -> bool {
        let now = chrono::Utc::now();
        !self.clocks.is_empty() && self.clocks.iter().all(|proof| proof.permits_at(now))
    }
    async fn prepare_handoff(&mut self) -> bool {
        self.held.probe().await.is_ok() && self.permits_handoff()
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

async fn protect(
    held: Box<DeliveryGuard>,
    clocks: Vec<DeliveryClockProof>,
) -> PersistenceResult<Box<dyn AccountContentDeliveryGuard>> {
    let mut delivery = HistoryDelivery { held, clocks };
    if !delivery.prepare_handoff().await {
        return Err(denied());
    }
    Ok(Box::new(delivery))
}

pub(crate) async fn by_ref(
    pool: &PgPool,
    reader: &AgentSidecarHistoryReader,
    realm: &RealmId,
    id: &RealmSnapshotId,
    issuer: &DidCoreId,
) -> PersistenceResult<GuardedSidecarHistory<RealmStateSnapshot>> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let Some(row) = archived(held.connection(), reader, realm, id).await? else {
        let (_, _, clock) = credential(held.connection(), reader, realm, issuer).await?;
        if !clock.permits_at(chrono::Utc::now()) {
            return Err(denied());
        }
        held.finish().await?;
        return Ok(None);
    };
    let signed: RealmStateSnapshot =
        serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
    if &signed.snapshot_id != id || &signed.realm_id != realm {
        return Err(denied());
    }
    let (q, ..) = retained(held.connection(), reader, issuer, &signed, &row.binding).await?;
    Ok(Some((signed, protect(held, vec![q.clock]).await?)))
}

async fn dependency(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    event: &EventId,
    issuer: &DidCoreId,
) -> PersistenceResult<Option<(Qualification, CommittedEventFullView, SignerKeyResolution)>> {
    let rows=sql_query("SELECT s.snapshot_json,i.agent_sidecar_binding AS binding FROM realm_state_snapshot_issuances i JOIN realm_state_snapshots s USING(snapshot_id) WHERE i.account_id=$1 AND i.agent_sidecar_binding IS NOT NULL AND i.agent_sidecar_binding->>'create_event'=$2 ORDER BY i.issued_at DESC,s.snapshot_id LIMIT 40 FOR SHARE OF i")
        .bind::<Text,_>(account_key(&reader.account)?).bind::<Text,_>(event.as_str()).load::<StoredOriginal>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let signed: RealmStateSnapshot =
            serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
        match retained(conn, reader, issuer, &signed, &row.binding).await {
            Ok((q, create, key)) if &create.event.event_id == event => {
                return Ok(Some((q, create, key)));
            }
            Err(PersistenceError::Conflict(_)) | Ok(_) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

pub(crate) async fn create(
    pool: &PgPool,
    reader: &AgentSidecarHistoryReader,
    event: &EventId,
    issuer: &DidCoreId,
) -> PersistenceResult<GuardedSidecarHistory<CommittedEventFullView>> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let Some((q, create, _)) = dependency(held.connection(), reader, event, issuer).await? else {
        held.finish().await?;
        return Ok(None);
    };
    Ok(Some((create, protect(held, vec![q.clock]).await?)))
}

pub(crate) async fn signers(
    pool: &PgPool,
    reader: &AgentSidecarHistoryReader,
    realm: &RealmId,
    selectors: &[SignerKeyQuerySelector],
    issuer: &DidCoreId,
) -> PersistenceResult<GuardedSidecarHistory<Vec<SignerKeyResolution>>> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let mut result = Vec::with_capacity(selectors.len());
    let mut clocks = Vec::new();
    for selector in selectors {
        let mut item = SignerKeyResolution::Unavailable {
            selector: selector.clone(),
        };
        if let Some(target) = selector.committed_event_ref()
            && matches!(&target.stream_ref, CommitStreamRef::Sidecar { realm_id, .. } if realm_id == realm)
        {
            let qualified =
                match qualify(held.connection(), reader, &target.stream_ref, issuer).await {
                    Ok(cut) => Some(cut),
                    Err(PersistenceError::Conflict(_)) => None,
                    Err(error) => return Err(error),
                };
            if let Some(q) = qualified
                && target.stream_position >= q.floor.oldest_position
                && let Some(key) = super::message_signer::from_scan(
                    held.connection(),
                    &reader.account,
                    issuer,
                    &reader.station_history,
                    selector,
                    target,
                )
                .await?
            {
                item = key;
                clocks.push(q.clock);
            }
        } else if let SignerKeyQuerySelector::HistoricalEvent {
            sender:
                HistoricalSignerKeyQuerySender::AccountDevice {
                    committed_event_ref,
                    ..
                },
        } = selector
            && matches!(&committed_event_ref.stream_ref, CommitStreamRef::Realm { realm_id } if realm_id == realm)
            && let Some((q, _, key)) = dependency(
                held.connection(),
                reader,
                &committed_event_ref.event_id,
                issuer,
            )
            .await?
            && key.selector() == selector
        {
            item = key;
            clocks.push(q.clock);
        }
        result.push(item);
    }
    if clocks.is_empty() {
        held.finish().await?;
        return Ok(None);
    };
    Ok(Some((result, protect(held, clocks).await?)))
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FrozenStream {
    stream: CommitStreamRef,
    binding: Value,
    /// Absent when the original admits preview only.
    snapshot_id: Option<RealmSnapshotId>,
}

pub(super) async fn issue_publication(
    conn: &mut AsyncPgConnection,
    reader: &AgentSidecarHistoryReader,
    issuer: &DidCoreId,
    publication: &OwnerSidecarWindowPublication,
    cuts: &[RealmStateSnapshotMaterial],
    sign: coland_storage::RealmStateSnapshotSigner<'_>,
) -> PersistenceResult<()> {
    let mut frozen = Vec::with_capacity(cuts.len());
    for cut in cuts {
        frozen.push(issue(conn, reader, issuer, cut, sign).await?);
    }
    super::record_private_publication(conn, publication, serde_json::json!(frozen)).await
}

#[derive(QueryableByName)]
struct PublicationRow {
    #[diesel(sql_type=Jsonb)]
    publication: Value,
    #[diesel(sql_type=Jsonb)]
    bindings: Value,
}

async fn read_publication(
    conn: &mut AsyncPgConnection,
    account: &AccountId,
    cursor: &str,
) -> PersistenceResult<PublicationRow> {
    sql_query("SELECT publication,bindings FROM personal_sidecar_window_publications WHERE window_cursor=$1 AND account_id=$2 AND expires_at_ms>$3 FOR SHARE")
        .bind::<Text,_>(cursor).bind::<Text,_>(account_key(account)?).bind::<crate::BigInt,_>(chrono::Utc::now().timestamp_millis()).get_result::<PublicationRow>(conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(denied)
}

#[allow(
    clippy::too_many_arguments,
    reason = "The frame, trusted publication, current credential, and exact stream must remain bound together."
)]
pub(crate) async fn guard_frame(
    pool: &PgPool,
    local: Option<&OwnerSidecarWindowPublication>,
    reader: &AgentSidecarHistoryReader,
    realm: &RealmId,
    issuer: &DidCoreId,
    detail: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> PersistenceResult<Box<dyn AccountContentDeliveryGuard>> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let cursor = detail.window_snapshot_cursor.as_ref().ok_or_else(denied)?;
    let row = read_publication(held.connection(), &reader.account, cursor).await?;
    let publication: OwnerSidecarWindowPublication =
        serde_json::from_value(row.publication).map_err(PersistenceError::database)?;
    let frozen: Vec<FrozenStream> =
        serde_json::from_value(row.bindings).map_err(PersistenceError::database)?;
    let windows = detail.streams.as_ref().ok_or_else(denied)?;
    if local.is_some_and(|l| l != &publication)
        || publication.account != reader.account
        || &publication.realm != realm
        || &publication.cursor != cursor
        || windows.is_empty()
        || windows.len() > 64
        || frozen.len() != windows.len()
        || !publication
            .streams
            .iter()
            .map(|(w, _)| w)
            .eq(windows.iter())
        || detail.current.is_some()
        || detail.account_data.is_some()
        || detail.state_at_window_start.is_some()
        || detail.summary.is_some()
        || detail.member_roster.is_some()
        || detail.unread_notifications.is_some()
        || detail.event_states.is_some()
        || detail.unavailable.is_some()
        || detail.baseline.is_some()
    {
        return Err(denied());
    }
    let deadline =
        chrono::DateTime::from_timestamp_millis(publication.expires_at_ms).ok_or_else(denied)?;
    let mut bounded_reader = reader.clone();
    bounded_reader.credentials.credential_expires_at = Some(
        deadline.min(
            reader
                .credentials
                .credential_expires_at
                .ok_or_else(denied)?,
        ),
    );
    let mut clocks = Vec::with_capacity(windows.len());
    let mut remaining = detail.committed_events.as_deref().ok_or_else(denied)?;
    for (window, start) in &publication.streams {
        let stream = &window.stream_ref;
        let issued = frozen
            .iter()
            .find(|r| &r.stream == stream)
            .ok_or_else(denied)?;
        let q = qualify(held.connection(), &bounded_reader, stream, issuer).await?;
        if issued.binding != q.binding
            || *start < q.floor.oldest_position
            || window.next_position == 0
            || window.e2ee_epoch.is_some()
        {
            return Err(denied());
        }
        let stream_heads = if let Some(id) = &issued.snapshot_id {
            let row = archived(held.connection(), reader, realm, id)
                .await?
                .ok_or_else(denied)?;
            let signed: RealmStateSnapshot =
                serde_json::from_value(row.snapshot_json).map_err(PersistenceError::database)?;
            retained(held.connection(), reader, issuer, &signed, &row.binding).await?;
            signed.visible_stream_heads
        } else {
            if window.window_start_basis.is_some() {
                return Err(denied());
            }
            let (cut, _) = crate::snapshot_disclosure_gate::agent_sidecar_material(
                held.connection(),
                &reader.account,
                &q.controller,
                stream,
                &q.floor,
                None,
            )
            .await?;
            cut.visible_stream_heads
        };
        let [h] = stream_heads.as_slice() else {
            return Err(denied());
        };
        if &h.stream_ref != stream
            || h.stream_position != window.next_position - 1
            || h.commit_id != window.head_commit_ref
        {
            return Err(denied());
        }
        if let Some(basis) = &window.window_start_basis {
            let reservation=sql_query("SELECT EXISTS(SELECT 1 FROM realm_state_snapshot_window_reservations WHERE window_cursor=$1 AND account_id=$2 AND stream_key=$3 AND snapshot_id=$4 AND expires_at_ms>$5) AS present")
                .bind::<Text,_>(cursor).bind::<Text,_>(account_key(&reader.account)?).bind::<Text,_>(crate::authority_commit::stream_key(stream)?).bind::<Text,_>(basis.snapshot_ref.as_str()).bind::<crate::BigInt,_>(chrono::Utc::now().timestamp_millis()).get_result::<crate::query_rows::ExistsRow>(held.connection()).await.map_err(PersistenceError::database)?;
            if !reservation.present {
                return Err(denied());
            }
            let old = archived(held.connection(), reader, realm, &basis.snapshot_ref)
                .await?
                .ok_or_else(denied)?;
            let signed: RealmStateSnapshot =
                serde_json::from_value(old.snapshot_json).map_err(PersistenceError::database)?;
            retained(held.connection(), reader, issuer, &signed, &old.binding).await?;
            let b = signed.history_basis.as_ref().ok_or_else(denied)?;
            if &b.stream_ref != stream
                || b.anchor_position != basis.anchor_position
                || b.anchor_commit_ref != basis.anchor_commit_ref
                || signed.governance_generation != basis.governance_generation
                || basis.accepted_dependency_refs.as_deref()
                    != Some(b.accepted_dependency_refs.as_slice())
            {
                return Err(denied());
            }
        }
        let count = window
            .next_position
            .checked_sub(*start)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(denied)?;
        if u32::from(count) > window.max_window_event_count {
            return Err(denied());
        }
        if count != 0 {
            let (expected, tail) = remaining
                .split_at_checked(usize::from(count))
                .ok_or_else(denied)?;
            let scan = arkret_wire::StreamScanRequestBody {
                realm_id: realm.clone(),
                stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::After(start.checked_sub(1)),
                limit: count,
            };
            let coland_storage::AccountStreamScan::Page(page) =
                crate::account_stream_scan::scan_stream_for_account_in_connection(
                    held.connection(),
                    &scan,
                    &reader.account,
                    issuer,
                )
                .await
                .map_err(PgTransactionError::into_persistence)?
            else {
                return Err(denied());
            };
            if page.committed_events.as_slice() != expected
                || expected.iter().enumerate().any(|(i, r)| {
                    &r.commit().stream_ref != stream
                        || r.commit().stream_position != start + i as u64
                })
                || expected.last().map(|r| &r.commit().commit_id) != Some(&window.head_commit_ref)
            {
                return Err(denied());
            }
            remaining = tail;
        }
        clocks.push(q.clock);
    }
    if !remaining.is_empty() {
        return Err(denied());
    }
    protect(held, clocks).await
}
