//! Complete MLS historical roster at one member-authorized PostgreSQL cut.
//! Never expose a partial result: missing/corrupt Add provenance is uniformly
//! unavailable to an otherwise authorized caller.
mod recovery;

use arkret_models_crypto::MlsCommitPayload;
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_models_kernel::mls_roster_authority::{
    MlsRosterAuthorityReadRequestBody, MlsRosterRecord,
};
use arkret_wire::{
    ActorId, Base64UrlString, DidCoreId, EventId, EventKind, MlsGroupValue, StreamRef,
};
use coland_storage::{
    MlsMemberGroupStateMaterialRead, MlsRosterAuthorityFacts, MlsRosterAuthorityPreflight,
    MlsRosterAuthorityRead,
};
use diesel::sql_types::{BigInt, Binary, Integer, Jsonb, Text};

use crate::{
    AsyncConnection, AsyncPgConnection, OptionalExtension, PersistenceError, PersistenceResult,
    PgPool, PgTransactionError, QueryableByName, RunQueryDsl, pg_conn, sql_query,
};

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Text)]
    mls_group_id: String,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(QueryableByName)]
struct ProvenanceRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
    #[diesel(sql_type = Text)]
    mls_group_id: String,
    #[diesel(sql_type = Text)]
    genesis_event_ref: String,
}

#[derive(QueryableByName)]
struct AuthorityRow {
    #[diesel(sql_type = Text)]
    service_id: String,
}

pub(crate) async fn member_selector(
    pool: &PgPool,
    request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::MlsMemberRosterSelectorRead> {
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        member_selector_in_connection(conn, request, issuer)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

pub(crate) async fn member_selector_in_connection(
    conn: &mut AsyncPgConnection,
    request: &arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
) -> PersistenceResult<coland_storage::MlsMemberRosterSelectorRead> {
    let request_realm_id = request.effective_scope.realm_id();
    use coland_storage::MlsMemberRosterSelectorRead as Selected;

    use crate::mls_group_state_material_read::MemberMlsTargetSelector;
    if request
        .caller_actor_id
        .as_realm_actor_id()
        .is_some_and(|actor| Some(&actor.realm_id) != request_realm_id)
        || request
            .caller_actor_id
            .fixed_route_service_id()
            .is_some_and(|station| station != issuer)
    {
        return Ok(Selected::NotFound);
    }
    let selector = MemberMlsTargetSelector {
        effective_scope: request.effective_scope.clone(),
        mls_group_id: request
            .effective_scope
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        group_state_event_id: None,
        group_state_epoch: None,
        caller_actor_id: request.caller_actor_id.clone(),
        target_commit_event_ref: request.target_commit_event_ref.clone(),
        target_epoch: request.target_epoch,
    };
    match crate::mls_group_state_material_read::read_in_connection(conn, &selector, issuer, None)
        .await?
    {
        MlsMemberGroupStateMaterialRead::NotFound => return Ok(Selected::NotFound),
        MlsMemberGroupStateMaterialRead::RevisionUnavailable => {
            return Ok(Selected::RevisionUnavailable);
        }
        MlsMemberGroupStateMaterialRead::Authorized { .. } => {}
    }
    let key = String::from_utf8(
        arkret_canonical::canonical_json_bytes(&request.effective_scope)
            .map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let current =
        sql_query("SELECT mls_group_id,value FROM mls_group_current_states WHERE scope_key=$1")
            .bind::<Text, _>(&key)
            .get_result::<GroupRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
    let mut genesis = None;
    if let Some(row) = current {
        let Ok(group) = serde_json::from_value::<MlsGroupValue>(row.value) else {
            return Ok(Selected::RevisionUnavailable);
        };
        if row.mls_group_id
            != request
                .effective_scope
                .canonical_mls_group_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str()
            || group.effective_scope != request.effective_scope
        {
            return Ok(Selected::RevisionUnavailable);
        }
        genesis = Some(group.genesis_event_ref);
    }
    let frozen = sql_query("SELECT realm_id,mls_group_id,genesis_event_ref FROM mls_replica_genesis_provenance WHERE scope_key=$1")
        .bind::<Text, _>(&key).get_result::<ProvenanceRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(row) = frozen {
        let Ok(reference) = EventId::new(row.genesis_event_ref) else {
            return Ok(Selected::RevisionUnavailable);
        };
        if Some(row.realm_id.as_str()) != request_realm_id.map(|id| id.as_str())
            || row.mls_group_id
                != request
                    .effective_scope
                    .canonical_mls_group_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .as_str()
            || genesis.as_ref().is_some_and(|value| value != &reference)
        {
            return Ok(Selected::RevisionUnavailable);
        }
        genesis = Some(reference);
    }
    let Some(genesis) = genesis else {
        return Ok(Selected::RevisionUnavailable);
    };
    let peer = request.with_accepted_genesis(genesis);
    if peer.validate().is_err() {
        return Ok(Selected::RevisionUnavailable);
    }
    if crate::sidecar_authority_cut::private_id(conn, &request.effective_scope)
        .await?
        .is_some()
    {
        return Ok(Selected::Authorized {
            request: Box::new(peer),
            governance_station_id: issuer.clone(),
        });
    }
    let Some(request_realm_id) = request_realm_id else {
        return Ok(Selected::NotFound);
    };
    let Some(authority) = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(request_realm_id.as_str())
        .get_result::<AuthorityRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
    else {
        return Ok(Selected::RevisionUnavailable);
    };
    let Ok(governance_station_id) = DidCoreId::new(authority.service_id) else {
        return Ok(Selected::RevisionUnavailable);
    };
    Ok(Selected::Authorized {
        request: Box::new(peer),
        governance_station_id,
    })
}

#[derive(QueryableByName)]
struct AcceptedRow {
    #[diesel(sql_type = Jsonb)]
    envelope: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    commit_json: serde_json::Value,
}

#[derive(QueryableByName)]
struct AddRow {
    #[diesel(sql_type = Text)]
    commit_event_ref: String,
    #[diesel(sql_type = BigInt)]
    commit_stream_position: i64,
    #[diesel(sql_type = BigInt)]
    epoch: i64,
    #[diesel(sql_type = BigInt)]
    consumed_proposal_ordinal: i64,
    #[diesel(sql_type = Integer)]
    proposal_type: i32,
    #[diesel(sql_type = Binary)]
    proposal_wire: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    sender_actor_id: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    target_after_actor_id: serde_json::Value,
    #[diesel(sql_type = Text)]
    target_after_signature_key: String,
}

fn unavailable() -> MlsRosterAuthorityRead {
    MlsRosterAuthorityRead::RevisionUnavailable
}

pub(crate) async fn accepted(
    conn: &mut AsyncPgConnection,
    reference: &EventId,
) -> PersistenceResult<Option<(arkret_wire::Event, arkret_wire::StreamCommit)>> {
    let Some(token) = crate::ids::parse_event_id(reference.as_str()) else {
        return Ok(None);
    };
    let row = sql_query(
        "SELECT e.envelope,c.commit_json FROM canonical_events e \
         JOIN stream_commits c ON c.event_pk=e.pk \
         WHERE e.id=$1 AND e.state='committed'",
    )
    .bind::<Binary, _>(token.to_vec())
    .get_result::<AcceptedRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|row| {
        let event = serde_json::from_value(row.envelope).map_err(|error| {
            PersistenceError::Internal(format!("stored MLS roster Event invalid: {error}"))
        })?;
        let commit = serde_json::from_value(row.commit_json).map_err(|error| {
            PersistenceError::Internal(format!("stored MLS roster Commit invalid: {error}"))
        })?;
        Ok((event, commit))
    })
    .transpose()
}

pub(crate) async fn read_in_connection(
    conn: &mut AsyncPgConnection,
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsRosterAuthorityRead> {
    let genesis = match authorize_genesis(conn, request, issuer, source_peer).await? {
        MlsMemberGroupStateMaterialRead::NotFound => return Ok(MlsRosterAuthorityRead::NotFound),
        MlsMemberGroupStateMaterialRead::RevisionUnavailable => return Ok(unavailable()),
        MlsMemberGroupStateMaterialRead::Authorized {
            group_state_event: None,
        } => {
            return Ok(MlsRosterAuthorityRead::Authorized { facts: None });
        }
        MlsMemberGroupStateMaterialRead::Authorized {
            group_state_event: Some(full),
        } => full,
    };
    original_facts(conn, request, &genesis.event).await
}

async fn authorize_genesis(
    conn: &mut AsyncPgConnection,
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsMemberGroupStateMaterialRead> {
    use crate::mls_group_state_material_read::MemberMlsTargetSelector;

    let selector = MemberMlsTargetSelector {
        effective_scope: request.effective_scope.clone(),
        mls_group_id: request
            .effective_scope
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        group_state_event_id: Some(request.genesis_event_ref.clone()),
        group_state_epoch: Some(0),
        caller_actor_id: request.caller_actor_id.clone(),
        target_commit_event_ref: request.target_commit_event_ref.clone(),
        target_epoch: request.target_epoch,
    };
    crate::mls_group_state_material_read::read_in_connection(conn, &selector, issuer, source_peer)
        .await
}

/// Authorize the live scope and select the governor head before resolving an
/// opaque continuation. The signed read repeats authorization and loads the
/// original facts, so this preflight does not need to materialize every Add.
pub(crate) async fn preflight(
    pool: &PgPool,
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsRosterAuthorityPreflight> {
    use MlsRosterAuthorityPreflight as Preflight;
    request
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        match authorize_genesis(conn, request, issuer, source_peer).await? {
            MlsMemberGroupStateMaterialRead::NotFound => return Ok(Preflight::NotFound),
            MlsMemberGroupStateMaterialRead::RevisionUnavailable => {
                return Ok(Preflight::RevisionUnavailable);
            }
            MlsMemberGroupStateMaterialRead::Authorized {
                group_state_event: None,
            } => return Ok(Preflight::ForwardRequired),
            MlsMemberGroupStateMaterialRead::Authorized {
                group_state_event: Some(genesis),
            } => {
                if genesis.event.kind != EventKind::MlsGenesis
                    || genesis.event.event_id != request.genesis_event_ref
                    || genesis.event.scope_ref != request.effective_scope
                {
                    return Ok(Preflight::RevisionUnavailable);
                }
            }
        }
        let key = String::from_utf8(
            arkret_canonical::canonical_json_bytes(&request.effective_scope)
                .map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
        let Some(group) =
            sql_query("SELECT mls_group_id,value FROM mls_group_current_states WHERE scope_key=$1")
                .bind::<Text, _>(&key)
                .get_result::<GroupRow>(&mut *conn)
                .await
                .optional()?
        else {
            return Ok(Preflight::RevisionUnavailable);
        };
        let current: MlsGroupValue =
            serde_json::from_value(group.value).map_err(PersistenceError::database)?;
        if group.mls_group_id
            != request
                .effective_scope
                .canonical_mls_group_id()
                .map_err(PersistenceError::wire_validation)?
                .as_str()
            || current.genesis_event_ref != request.genesis_event_ref
            || current.effective_scope != request.effective_scope
            || current.epoch < request.target_epoch
        {
            return Ok(Preflight::RevisionUnavailable);
        }
        Ok(Preflight::Authorized {
            authority_head_commit_event_ref: current.current_mls_commit_event_ref,
        })
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

/// The caller has independently authorized its operation and selected the
/// accepted Genesis. The full native roster remains private to this read cut.
pub(crate) async fn original_facts(
    conn: &mut AsyncPgConnection,
    request: &MlsRosterAuthorityReadRequestBody,
    genesis: &arkret_wire::Event,
) -> PersistenceResult<MlsRosterAuthorityRead> {
    if genesis.kind != EventKind::MlsGenesis
        || genesis.event_id != request.genesis_event_ref
        || genesis.scope_ref != request.effective_scope
    {
        return Ok(unavailable());
    }
    let payload: MlsGenesisPayload = serde_json::to_value(&genesis.payload)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(|| PersistenceError::Internal("stored roster Genesis invalid".to_owned()))?;
    payload.validate().map_err(|error| {
        PersistenceError::Internal(format!("stored roster Genesis invalid: {error}"))
    })?;
    let key = String::from_utf8(
        arkret_canonical::canonical_json_bytes(&request.effective_scope)
            .map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let Some(group) =
        sql_query("SELECT mls_group_id,value FROM mls_group_current_states WHERE scope_key=$1")
            .bind::<Text, _>(&key)
            .get_result::<GroupRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
    else {
        return Ok(unavailable());
    };
    let current: MlsGroupValue = serde_json::from_value(group.value).map_err(|error| {
        PersistenceError::Internal(format!("stored MLS group current invalid: {error}"))
    })?;
    if group.mls_group_id
        != request
            .effective_scope
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str()
        || current.genesis_event_ref != request.genesis_event_ref
        || current.effective_scope != request.effective_scope
        || current.epoch < request.target_epoch
    {
        return Ok(unavailable());
    }
    let Some((target_event, target_commit)) =
        accepted(conn, &request.target_commit_event_ref).await?
    else {
        return Ok(unavailable());
    };
    let Some((head_event, head_commit)) =
        accepted(conn, &current.current_mls_commit_event_ref).await?
    else {
        return Ok(unavailable());
    };
    let expected_stream = StreamRef::from_scope(&request.effective_scope, None)
        .map_err(PersistenceError::wire_validation)?;
    if target_commit.stream_ref != expected_stream
        || head_commit.stream_ref != expected_stream
        || target_commit.event_ref != target_event.event_id
        || head_commit.event_ref != head_event.event_id
        || target_event.event_id != request.target_commit_event_ref
        || head_event.event_id != current.current_mls_commit_event_ref
        || target_event.scope_ref != request.effective_scope
        || head_event.scope_ref != request.effective_scope
        || head_commit.stream_position < target_commit.stream_position
        || (request.target_epoch == 0 && head_event.event_id != request.genesis_event_ref)
    {
        return Ok(unavailable());
    }
    let (head_epoch, head_group) = match head_event.kind {
        EventKind::MlsGenesis => (
            0,
            payload.mls_group_id().map_err(|error| {
                PersistenceError::Internal(format!("stored roster Genesis group invalid: {error}"))
            })?,
        ),
        EventKind::MlsCommit => {
            let Ok(value) = serde_json::to_value(&head_event.payload) else {
                return Ok(unavailable());
            };
            let Ok(payload) = serde_json::from_value::<MlsCommitPayload>(value) else {
                return Ok(unavailable());
            };
            let group = payload.mls_group_id().map_err(|error| {
                PersistenceError::Internal(format!("stored roster head group invalid: {error}"))
            })?;
            (payload.next_epoch(), group)
        }
        _ => return Ok(unavailable()),
    };
    if head_epoch != current.epoch
        || head_group
            != request
                .effective_scope
                .canonical_mls_group_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
    {
        return Ok(unavailable());
    }
    let Some((original, genesis_commit)) = accepted(conn, &genesis.event_id).await? else {
        return Ok(unavailable());
    };
    if original != *genesis || genesis_commit.event_ref != genesis.event_id {
        return Ok(unavailable());
    }
    let mut service_resolutions = std::collections::BTreeMap::new();
    let mut records = vec![MlsRosterRecord::Genesis {
        committed_at: genesis_commit.committed_at,
        genesis_event_ref: request.genesis_event_ref.clone(),
        actor_id: genesis.actual_signer().clone(),
        leaf_signature_key_base64url: payload.creator_leaf_authority.leaf_signature_key_base64url,
        endpoint: payload.creator_leaf_authority.endpoint,
        authorization_event_ref: payload.creator_leaf_authority.authorization_event_ref,
    }];

    let additions = sql_query(
        "SELECT commit_event_ref,commit_stream_position,epoch,consumed_proposal_ordinal, \
         proposal_type,proposal_wire,sender_actor_id,target_after_actor_id,target_after_signature_key \
         FROM mls_consumed_proposal_provenance \
         WHERE scope_key=$1 AND proposal_type=1 AND commit_stream_position<=$2 \
         ORDER BY commit_stream_position,consumed_proposal_ordinal",
    )
    .bind::<Text, _>(&key)
    .bind::<BigInt, _>(i64::try_from(target_commit.stream_position).map_err(PersistenceError::database)?)
    .load::<AddRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut previous = None;
    for row in additions {
        let position = (row.commit_stream_position, row.consumed_proposal_ordinal);
        if previous.is_some_and(|prior| prior >= position) || row.proposal_type != 1 {
            return Ok(unavailable());
        }
        previous = Some(position);
        let Ok(commit_ref) = EventId::new(row.commit_event_ref.clone()) else {
            return Ok(unavailable());
        };
        let Some((event, commit)) = accepted(conn, &commit_ref).await? else {
            return Ok(unavailable());
        };
        let Ok(payload_value) = serde_json::to_value(&event.payload) else {
            return Ok(unavailable());
        };
        let Ok(commit_payload) = serde_json::from_value::<MlsCommitPayload>(payload_value) else {
            return Ok(unavailable());
        };
        if event.kind != EventKind::MlsCommit
            || event.scope_ref != request.effective_scope
            || event.event_id != commit_ref
            || commit.event_ref != commit_ref
            || commit.stream_ref != expected_stream
            || i64::try_from(commit.stream_position).ok() != Some(row.commit_stream_position)
            || i64::try_from(commit_payload.next_epoch()).ok() != Some(row.epoch)
        {
            return Ok(unavailable());
        }
        let Ok(parsed) =
            arkret_mls::verify_add_proposal_leaf_at(&row.proposal_wire, commit.committed_at)
        else {
            return Ok(unavailable());
        };
        let Ok(target_actor) = serde_json::from_value::<ActorId>(row.target_after_actor_id) else {
            return Ok(unavailable());
        };
        let Ok(sender_actor) = serde_json::from_value::<ActorId>(row.sender_actor_id) else {
            return Ok(unavailable());
        };
        if parsed.actor_id != target_actor
            || parsed.leaf_signature_key.as_str() != row.target_after_signature_key
            || sender_actor != event.actor_id
        {
            return Ok(unavailable());
        }
        let Some(source) = sql_query("SELECT jsonb_build_object('claim_attestation',claim_attestation,
              'claim_issuer_resolution',claim_issuer_resolution) AS payload FROM mls_roster_add_claims
              WHERE scope_key=$1 AND commit_event_ref=$2 AND consumed_proposal_ordinal=$3 AND claim_id=claim_attestation->>'claim_id'")
            .bind::<Text,_>(&key).bind::<Text,_>(commit_ref.as_str()).bind::<BigInt,_>(row.consumed_proposal_ordinal)
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
        else { return Ok(unavailable()); };
        let Ok(source) = serde_json::from_value::<
            arkret_models_kernel::authority_commit::MlsAddClaimSource,
        >(source.payload) else {
            return Ok(unavailable());
        };
        let claim = source.claim_attestation;
        let issuer = parsed
            .actor_id
            .fixed_route_service_id()
            .unwrap_or(&claim.issuer_station_id);
        if arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            &claim,
            issuer,
            &source.claim_issuer_resolution,
        )
        .is_err()
            || !arkret_wire::ProtocolTimeToleranceScenario::MlsClaimReplay.accepts_window(
                claim.claimed_at,
                claim.expires_at,
                commit.committed_at,
            )
            || claim.intended_scope != request.effective_scope
            || claim.actor_id != parsed.actor_id
            || claim.requester_actor_id != sender_actor
            || claim.leaf_signature_key_base64url != parsed.leaf_signature_key
            || arkret_canonical::sha256_digest(&parsed.key_package_bytes)
                != claim.keypackage_ref.as_str()
        {
            return Ok(unavailable());
        }
        let Ok(proposal_wire_base64url) =
            Base64UrlString::new(arkret_canonical::base64url_encode(&row.proposal_wire))
        else {
            return Ok(unavailable());
        };
        let claim_issuer_resolution_digest =
            arkret_models_kernel::mls_roster_authority::resolution_digest(
                &source.claim_issuer_resolution,
            )
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        service_resolutions
            .entry(claim_issuer_resolution_digest.as_str().to_owned())
            .or_insert(source.claim_issuer_resolution);
        records.push(MlsRosterRecord::Add {
            committed_at: commit.committed_at,
            commit_event_ref: commit_ref,
            consumed_proposal_ordinal: u64::try_from(row.consumed_proposal_ordinal)
                .map_err(PersistenceError::database)?,
            sender_actor_id: sender_actor,
            proposal_wire_base64url,
            commit_stream_position: commit.stream_position,
            epoch: commit_payload.next_epoch(),
            claim_attestation: claim,
            claim_issuer_resolution_digest,
        });
    }
    if !recovery::merge(
        conn,
        request,
        &key,
        &target_commit,
        &mut records,
        &mut service_resolutions,
    )
    .await?
    {
        return Ok(unavailable());
    }
    // Keep the accepted private-stream origin check, but the manifest
    // cannot restate the Realm's signed backup strategy.
    if let Some(sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &request.effective_scope).await?
    {
        use arkret_event_draft::EventPayloadExt as _;
        let Some((create, commit)) = accepted(conn, &sidecar_id.event_id()).await? else {
            return Ok(unavailable());
        };
        if create.scope_ref != arkret_wire::ScopeRef::RealmGenesis
            || !create.is_sidecar_genesis()
            || commit.stream_ref != expected_stream
            || commit.stream_position != 0
            || create.as_realm_create().is_err()
        {
            return Ok(unavailable());
        }
    }
    let mut bundles = std::collections::BTreeMap::new();
    {
        let commit = genesis_commit;
        let entries = crate::endpoint_authority::stream_bundles(
            conn,
            &[arkret_wire::CommittedEventView::Full(
                arkret_wire::CommittedEventFullView {
                    event: original,
                    commit,
                },
            )],
        )
        .await?;
        for entry in entries {
            bundles.insert(entry.endpoint_bundle_ref.clone(), entry);
        }
    }
    for record in &records {
        use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact as Fact;
        let id = match record {
            MlsRosterRecord::Genesis { .. } => None,
            MlsRosterRecord::Add {
                claim_attestation, ..
            } => claim_attestation.endpoint_bundle_ref.as_ref(),
            MlsRosterRecord::Recovery {
                producer_signer_fact,
                ..
            } => match producer_signer_fact {
                Fact::AccountDevice(f) => Some(&f.endpoint_bundle_ref),
                Fact::AgentRuntime(f) => Some(&f.endpoint_bundle_ref),
                _ => None,
            },
        };
        if let Some(id) = id
            && !bundles.contains_key(id)
        {
            bundles.insert(
                id.clone(),
                crate::endpoint_authority::by_id_in_connection(conn, id).await?,
            );
        }
    }
    Ok(MlsRosterAuthorityRead::Authorized {
        facts: Some(MlsRosterAuthorityFacts {
            service_resolutions,
            endpoint_auth_bundles: bundles.into_values().collect(),
            group_info_ref: payload.group_info_ref,
            ratchet_tree_ref: payload.ratchet_tree_ref,
            authority_head_commit_event_ref: head_event.event_id,
            records,
        }),
    })
}

pub(crate) async fn read(
    pool: &PgPool,
    request: &MlsRosterAuthorityReadRequestBody,
    issuer: &DidCoreId,
    source_peer: Option<&DidCoreId>,
) -> PersistenceResult<MlsRosterAuthorityRead> {
    request
        .validate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let mut conn = pg_conn(pool).await?;
    conn.transaction::<_, PgTransactionError, _>(async move |conn| {
        sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *conn)
            .await?;
        read_in_connection(conn, request, issuer, source_peer)
            .await
            .map_err(PgTransactionError::from)
    })
    .await
    .map_err(PgTransactionError::into_persistence)
}

#[derive(QueryableByName)]
struct Material {
    #[diesel(sql_type=Binary)]
    info: Vec<u8>,
    #[diesel(sql_type=Binary)]
    tree: Vec<u8>,
}
pub(crate) async fn accepted_public_leaves(
    conn: &mut AsyncPgConnection,
    target: &arkret_wire::Event,
    epoch: u64,
) -> PersistenceResult<Option<(arkret_wire::BlobRef, Vec<arkret_mls::MlsPublicEndpointLeaf>)>> {
    use arkret_event_draft::EventPayloadExt as _;
    let (info_ref, tree_ref) = match target.kind {
        EventKind::MlsGenesis if epoch == 0 => {
            let Ok(genesis) = target.as_mls_genesis() else {
                return Ok(None);
            };
            (genesis.group_info_ref, genesis.ratchet_tree_ref)
        }
        EventKind::MlsCommit => {
            let Ok(payload) = target.as_mls_commit() else {
                return Ok(None);
            };
            if payload.next_epoch() != epoch {
                return Ok(None);
            }
            (
                payload.group_info_ref().clone(),
                payload.ratchet_tree_ref().clone(),
            )
        }
        _ => return Ok(None),
    };
    let Some(bytes)=sql_query("SELECT a.mls_public_bytes AS info,b.mls_public_bytes AS tree FROM blobs a,blobs b WHERE a.id=$1 AND b.id=$2 AND NOT a.redacted AND NOT b.redacted AND a.mls_public_bytes IS NOT NULL AND b.mls_public_bytes IS NOT NULL")
            .bind::<Text,_>(info_ref.as_str()).bind::<Text,_>(tree_ref.as_str())
            .get_result::<Material>(&mut *conn).await.optional().map_err(PersistenceError::database)? else{return Ok(None)};
    if !info_ref.matches_bytes(&bytes.info) || !tree_ref.matches_bytes(&bytes.tree) {
        return Ok(None);
    }
    let Ok(tracker) = arkret_mls::MlsPublicGroupTracker::from_accepted_external(
        &bytes.info,
        &bytes.tree,
        target
            .scope_ref
            .canonical_mls_group_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
        epoch,
    ) else {
        return Ok(None);
    };
    let Ok(leaves) = tracker.leaves() else {
        return Ok(None);
    };
    Ok(Some((tree_ref, leaves)))
}
