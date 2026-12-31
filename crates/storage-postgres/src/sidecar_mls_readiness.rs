//! Endpoint readiness consumes formal delivery/claim evidence at the read cut.
use arkret_wire::{ActorId, EndpointId, EventId, MlsWelcomeDelivery, ScopeRef};
use diesel::QueryableByName;
use diesel::sql_types::{Binary, Jsonb, Text};
use horme::{OptionalExtension, RunQueryDsl};

#[derive(QueryableByName)]
struct Evidence {
    #[diesel(sql_type = Jsonb)]
    delivery: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    receipt: serde_json::Value,
    #[diesel(sql_type = diesel::sql_types::Nullable<Text>)]
    consume_request_digest: Option<String>,
    #[diesel(sql_type = Text)]
    claim_request_token: String,
    #[diesel(sql_type = Text)]
    keypackage_ref: String,
    #[diesel(sql_type = Jsonb)]
    consume_issuer_resolution: serde_json::Value,
}

#[derive(QueryableByName)]
struct PublicState {
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
}

#[derive(QueryableByName)]
struct AcceptedGroup {
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
    #[diesel(sql_type = Jsonb)]
    envelope: serde_json::Value,
    #[diesel(sql_type = Jsonb)]
    genesis: serde_json::Value,
}

/// H verifies every retained leaf against its original binding and current
/// endpoint authority before admitting a transition or releasing new secrets.
pub(crate) async fn tree_authorized_in_connection(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    public_state: &[u8],
    candidate: Option<&coland_storage::AuthorityCommitTransaction>,
) -> coland_storage::PersistenceResult<bool> {
    check_tree(conn, cut, current, public_state, candidate, None).await
}

pub(crate) async fn tree_allows_device_add(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    public_state: &[u8],
    target: &arkret_wire::DeviceId,
) -> coland_storage::PersistenceResult<bool> {
    check_tree(conn, cut, current, public_state, None, Some(target)).await
}

async fn check_tree(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    public_state: &[u8],
    candidate: Option<&coland_storage::AuthorityCommitTransaction>,
    absent: Option<&arkret_wire::DeviceId>,
) -> coland_storage::PersistenceResult<bool> {
    use coland_storage::PersistenceError;
    let scope = ScopeRef::Realm {
        realm_id: cut.realm_id.clone(),
    };
    if current.effective_scope != scope {
        return Ok(false);
    }
    let group = scope
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let leaves =
        arkret_mls::MlsPublicGroupTracker::restore(public_state, group.as_str(), current.epoch)
            .and_then(|tracker| tracker.leaves())
            .map_err(PersistenceError::database)?;
    if leaves.is_empty() {
        return Ok(false);
    }
    for leaf in leaves {
        let Some(account) = leaf.actor_id.as_account_id() else {
            return Ok(false);
        };
        if account != &cut.controller_account_id
            && (account.station_id != cut.controller_account_id.station_id
                || !cut
                    .desired_agents
                    .iter()
                    .any(|a| &a.agent_account_id == account))
        {
            return Ok(false);
        }
        let Some((endpoint, authorization)) =
            leaf_origin_in_connection(conn, current, &leaf, candidate).await?
        else {
            return Ok(false);
        };
        if matches!(&endpoint,EndpointId::Device{device_id} if absent==Some(device_id))
            || !endpoint_current_in_connection(conn, account, &endpoint, &authorization).await?
        {
            return Ok(false);
        }
        if !matches!(
            (&endpoint, account == &cut.controller_account_id),
            (EndpointId::Device { .. }, true) | (EndpointId::AgentRuntime { .. }, false)
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Current native authorization for one actual producer/Add/recipient at H.
/// Its MLS key binding is independently checked from the original creator,
/// claim or Add source; the Event producer key need not equal the MLS key.
pub(crate) async fn endpoint_current_in_connection(
    conn: &mut crate::AsyncPgConnection,
    account: &arkret_wire::AccountId,
    endpoint: &EndpointId,
    authorization: &EventId,
) -> coland_storage::PersistenceResult<bool> {
    use coland_storage::PersistenceError;
    let actor = ActorId::account(account.clone());
    match endpoint.clone() {
        EndpointId::Device { device_id } => {
            let Some(status) =
                crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
                    conn,
                    account,
                    &device_id,
                    arkret_canonical::Timestamp::now(),
                )
                .await
                .map_err(crate::PgTransactionError::into_persistence)?
            else {
                return Ok(false);
            };
            if status.lifecycle != crate::pcr_device_status_fold::PcrDeviceLifecycle::Active {
                return Ok(false);
            }
            let Some(source) = status.authority.authorization else {
                return Ok(false);
            };
            if &source.event_id != authorization {
                return Ok(false);
            }
        }
        EndpointId::AgentRuntime {
            verification_method,
        } => {
            #[derive(QueryableByName)]
            struct RuntimeRow {
                #[diesel(sql_type = Jsonb)]
                value: serde_json::Value,
                #[diesel(sql_type = Text)]
                agent_key_id: String,
            }
            let keys = diesel::sql_query("SELECT k.value,k.agent_key_id FROM agent_key_current_states k \
                JOIN agent_status_current_states s ON s.realm_id=k.realm_id AND s.agent_id=k.agent_id \
                JOIN stream_commits c ON c.realm_id=k.realm_id AND c.commit_id=k.current_commit_id AND c.stream_position=k.current_stream_position \
                JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
                WHERE k.agent_id=$1 AND s.actor_id=$2::jsonb AND s.value='\"active\"'::jsonb")
                .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(actor.to_string())
                .load::<RuntimeRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            let tag = format!("{}:1", authorization);
            let mut authorized = false;
            for key in keys {
                let Some(entries) = arkret_models_identity::agent_key_witnesses(&key.value) else {
                    return Ok(false);
                };
                for entry in entries {
                    if entry.get("tag_id").and_then(serde_json::Value::as_str) != Some(tag.as_str())
                    {
                        continue;
                    }
                    let payload: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
                        serde_json::from_value(entry["value"].clone()).map_err(PersistenceError::database)?;
                    if payload.agent_id != account.principal_id
                        || payload.key_id.as_str() != key.agent_key_id
                        || payload.public_key.verification_method != verification_method
                        || payload
                            .expires_at
                            .is_some_and(|expiry| expiry <= arkret_canonical::Timestamp::now())
                    {
                        continue;
                    }
                    arkret_signatures::agent::validate_agent_runtime_public_key(
                        &payload.public_key,
                        &verification_method,
                    )
                    .map_err(PersistenceError::database)?;
                    #[derive(QueryableByName)]
                    struct Source {
                        #[diesel(sql_type = Jsonb)]
                        payload: serde_json::Value,
                    }
                    let source = diesel::sql_query("SELECT e.envelope->'payload' AS payload FROM canonical_events e \
                        JOIN stream_commits c ON c.event_pk=e.pk JOIN agent_status_current_states s ON s.realm_id=c.realm_id \
                        WHERE e.envelope->>'event_id'=$1 AND e.state='committed' AND e.kind=$3 \
                        AND e.envelope->'actor_id'=$2::jsonb AND s.actor_id=$2::jsonb")
                        .bind::<Text,_>(authorization.as_str()).bind::<Jsonb,_>(serde_json::to_value(&actor).map_err(PersistenceError::database)?)
                        .bind::<Text,_>(arkret_wire::EventKind::AgentKeyAuthorize.as_str())
                        .get_result::<Source>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
                    authorized |= source.is_some_and(|source| serde_json::from_value::<arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload>(source.payload).ok().is_some_and(|original|
                        serde_json::to_value(original).ok() == serde_json::to_value(&payload).ok()));
                }
            }
            if !authorized {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

async fn leaf_origin_in_connection(
    conn: &mut crate::AsyncPgConnection,
    current: &arkret_wire::MlsGroupValue,
    leaf: &arkret_mls::MlsPublicEndpointLeaf,
    candidate: Option<&coland_storage::AuthorityCommitTransaction>,
) -> coland_storage::PersistenceResult<Option<(EndpointId, EventId)>> {
    use coland_storage::PersistenceError;
    if let Some(candidate) = candidate {
        if candidate.event.kind == arkret_wire::EventKind::MlsGenesis {
            let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
                serde_json::from_value(
                    serde_json::to_value(&candidate.event.payload)
                        .map_err(PersistenceError::database)?,
                )
                .map_err(PersistenceError::database)?;
            if leaf.leaf_index == 0
                && leaf.actor_id == candidate.event.actor_id
                && leaf.signature_key == payload.creator_leaf_authority.leaf_signature_key_base64url
            {
                return Ok(Some((
                    payload.creator_leaf_authority.endpoint,
                    payload.creator_leaf_authority.authorization_event_ref,
                )));
            }
            return Ok(None);
        }
        if candidate
            .mls_state
            .as_ref()
            .and_then(|state| {
                state.consumed_proposals.iter().find(|proposal| {
                    proposal.proposal_type == 1
                        && proposal.target_after.as_ref().is_some_and(|target| {
                            target.leaf_index == leaf.leaf_index
                                && target.actor_id == leaf.actor_id
                                && target.signature_key == leaf.signature_key
                        })
                })
            })
            .is_some()
        {
            for welcome in &candidate.welcomes {
                let Some(source) = &welcome.claim_source else {
                    continue;
                };
                let a = &source.claim_attestation;
                let Some(issuer) = leaf.actor_id.fixed_route_service_id() else {
                    continue;
                };
                if arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
                    a,
                    issuer,
                    &source.claim_issuer_resolution,
                )
                .is_ok()
                    && a.intended_scope == current.effective_scope
                    && a.claim_id == welcome.delivery.keypackage_claim_ref
                    && a.mls_group_id
                        == current
                            .effective_scope
                            .canonical_mls_group_id()
                            .map_err(PersistenceError::database)?
                    && welcome.delivery.commit_event_ref == candidate.event.event_id
                    && welcome.delivery.recipient_actor_id == leaf.actor_id
                    && welcome.delivery.recipient_endpoint == a.endpoint
                    && a.actor_id == leaf.actor_id
                    && a.leaf_signature_key_base64url == leaf.signature_key
                {
                    return Ok(Some((
                        a.endpoint.clone(),
                        a.authorization_event_ref.clone(),
                    )));
                }
            }
            return Ok(None);
        }
    }
    if let Some(a) =
        accepted_add_origin(conn, &current.effective_scope, current.epoch, leaf).await?
    {
        return Ok((a.intended_scope == current.effective_scope
            && a.actor_id == leaf.actor_id
            && a.leaf_signature_key_base64url == leaf.signature_key)
            .then_some((a.endpoint, a.authorization_event_ref)));
    }
    let genesis = diesel::sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
        WHERE e.envelope->>'event_id'=$1 AND e.state='committed' AND e.kind='ak.mls.genesis' AND e.envelope->'scope_ref'=$2")
        .bind::<Text,_>(current.genesis_event_ref.as_str()).bind::<Jsonb,_>(serde_json::to_value(&current.effective_scope).map_err(PersistenceError::database)?)
        .get_result::<super::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(genesis) = genesis else {
        return Ok(None);
    };
    let event: arkret_wire::Event =
        serde_json::from_value(genesis.payload).map_err(PersistenceError::database)?;
    let payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
        serde_json::from_value(
            serde_json::to_value(event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
    Ok((leaf.leaf_index == 0
        && event.actor_id == leaf.actor_id
        && payload.creator_leaf_authority.leaf_signature_key_base64url == leaf.signature_key)
        .then_some((
            payload.creator_leaf_authority.endpoint,
            payload.creator_leaf_authority.authorization_event_ref,
        )))
}

/// A reused leaf index belongs to the most recent accepted Add. Select the
/// origin before considering consumption, including when its Welcome is pending.
async fn accepted_add_origin(
    conn: &mut crate::AsyncPgConnection,
    scope: &ScopeRef,
    epoch: u64,
    leaf: &arkret_mls::MlsPublicEndpointLeaf,
) -> coland_storage::PersistenceResult<Option<arkret_wire::KeyPackageClaimAttestation>> {
    use coland_storage::PersistenceError;
    use diesel::sql_types::{BigInt, Nullable};
    #[derive(QueryableByName)]
    struct Origin {
        #[diesel(sql_type = Nullable<Text>)]
        claim_id: Option<String>,
        #[diesel(sql_type = Nullable<Jsonb>)]
        claim_attestation: Option<serde_json::Value>,
        #[diesel(sql_type = Nullable<Jsonb>)]
        claim_issuer_resolution: Option<serde_json::Value>,
    }
    let scope_key = crate::mls_group_current_states::scope_key(scope)?;
    // A missing claim on the latest Add must not select an earlier occupant.
    let origin = diesel::sql_query(
        "SELECT a.claim_id, a.claim_attestation, a.claim_issuer_resolution
         FROM mls_consumed_proposal_provenance p
         JOIN canonical_events e ON e.envelope->>'event_id'=p.commit_event_ref AND e.state='committed'
         JOIN stream_commits c ON c.event_pk=e.pk AND c.stream_position=p.commit_stream_position
         LEFT JOIN mls_roster_add_claims a ON a.scope_key=p.scope_key
             AND a.commit_event_ref=p.commit_event_ref
             AND a.consumed_proposal_ordinal=p.consumed_proposal_ordinal
         WHERE p.scope_key=$1 AND p.proposal_type=1 AND p.epoch<=$2 AND p.target_after_leaf_index=$3
         ORDER BY p.commit_stream_position DESC,p.consumed_proposal_ordinal DESC LIMIT 1",
    )
    .bind::<Text,_>(&scope_key).bind::<BigInt,_>(i64::try_from(epoch).map_err(PersistenceError::database)?)
    .bind::<BigInt,_>(i64::from(leaf.leaf_index)).get_result::<Origin>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(origin) = origin {
        let invalid = || {
            PersistenceError::SchemaViolation(
                "Current MLS Add requires its own claim evidence".to_owned(),
            )
        };
        let a: arkret_wire::KeyPackageClaimAttestation =
            serde_json::from_value(origin.claim_attestation.ok_or_else(invalid)?)
                .map_err(PersistenceError::database)?;
        if origin.claim_id.as_deref() != Some(a.claim_id.as_str()) {
            return Err(invalid());
        }
        let resolution =
            serde_json::from_value(origin.claim_issuer_resolution.ok_or_else(invalid)?)
                .map_err(PersistenceError::database)?;
        let Some(issuer) = leaf.actor_id.fixed_route_service_id() else {
            return Ok(None);
        };
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            &a,
            issuer,
            &resolution,
        )
        .map_err(PersistenceError::database)?;
        return Ok(Some(a));
    }
    Ok(None)
}

pub(crate) async fn controller_device_ready_in_connection(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    device: &arkret_wire::DeviceId,
) -> coland_storage::PersistenceResult<bool> {
    let status = controller_readiness(conn, cut, current, device).await?;
    Ok(status.device && status.tree)
}

/// An authorized owner leaf can repair an unsafe tree. New secrets still
/// require both the exact owner device and every retained leaf to be current.
#[derive(Default)]
pub(crate) struct ControllerReadiness {
    pub device: bool,
    pub tree: bool,
}

pub(crate) async fn controller_readiness(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    device: &arkret_wire::DeviceId,
) -> coland_storage::PersistenceResult<ControllerReadiness> {
    use coland_storage::PersistenceError;
    let scope = ScopeRef::Realm {
        realm_id: cut.realm_id.clone(),
    };
    if current.effective_scope != scope {
        return Ok(ControllerReadiness::default());
    }
    let scope_key = crate::mls_group_current_states::scope_key(&scope)?;
    let group = diesel::sql_query("SELECT g.public_state,e.envelope,genesis.envelope AS genesis FROM mls_group_current_states g \
        JOIN stream_commits c ON c.commit_id=g.current_commit_id AND c.stream_ref=g.value->'effective_scope' AND c.stream_position=g.current_stream_position \
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' \
        JOIN canonical_events genesis ON genesis.envelope->>'event_id'=g.value->>'genesis_event_id' AND genesis.state='committed' \
        WHERE g.scope_key=$1 AND (g.value->>'epoch')::bigint=$2")
        .bind::<Text,_>(&scope_key).bind::<diesel::sql_types::BigInt,_>(i64::try_from(current.epoch).map_err(PersistenceError::database)?)
        .get_result::<AcceptedGroup>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(group) = group else {
        return Ok(ControllerReadiness::default());
    };
    let tree = tree_authorized_in_connection(conn, cut, current, &group.public_state, None).await?;
    let device = controller_leaf_ready(conn, cut, current, device, group, scope).await?;
    Ok(ControllerReadiness { device, tree })
}

async fn controller_leaf_ready(
    conn: &mut crate::AsyncPgConnection,
    cut: &crate::sidecar_authority_cut::SidecarParticipantAuthorityCut,
    current: &arkret_wire::MlsGroupValue,
    device: &arkret_wire::DeviceId,
    group: AcceptedGroup,
    scope: ScopeRef,
) -> coland_storage::PersistenceResult<bool> {
    use coland_storage::PersistenceError;
    let Some(status) =
        crate::pcr_device_status_reader::confirmed_pcr_device_status_cut_in_connection(
            conn,
            &cut.controller_account_id,
            device,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?
    else {
        return Ok(false);
    };
    if status.lifecycle != crate::pcr_device_status_fold::PcrDeviceLifecycle::Active {
        return Ok(false);
    }
    let Some(authorization) = status.authority.authorization else {
        return Ok(false);
    };
    let key = authorization
        .payload
        .device_public_key_did
        .as_str()
        .strip_prefix("did:key:")
        .ok_or_else(|| {
            PersistenceError::SchemaViolation("Sidecar controller key is not did:key".into())
        })?;
    let key = arkret_canonical::multibase::decode_ed25519_multibase(key)
        .map_err(PersistenceError::database)?;
    let key = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(key))
        .map_err(PersistenceError::database)?;
    let actor = ActorId::account(cut.controller_account_id.clone());
    let event: arkret_wire::Event =
        serde_json::from_value(group.envelope).map_err(PersistenceError::database)?;
    let binding = match event.kind {
        arkret_wire::EventKind::MlsGenesis => {
            serde_json::from_value::<arkret_models_kernel::events_payloads::mls::MlsGenesisPayload>(
                serde_json::to_value(event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
            .governance_binding
        }
        arkret_wire::EventKind::MlsCommit => {
            serde_json::from_value::<arkret_models_kernel::events_payloads::mls::MlsCommitPayload>(
                serde_json::to_value(event.payload).map_err(PersistenceError::database)?,
            )
            .map_err(PersistenceError::database)?
            .governance_binding()
            .clone()
        }
        _ => return Ok(false),
    };
    if binding.effective_scope() != &scope {
        return Ok(false);
    }
    let leaves = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        scope
            .canonical_mls_group_id()
            .map_err(PersistenceError::database)?
            .as_str(),
        current.epoch,
    )
    .and_then(|tracker| tracker.leaves())
    .map_err(PersistenceError::database)?;
    let Some(leaf) = leaves
        .iter()
        .find(|leaf| leaf.actor_id == actor && leaf.signature_key == key)
    else {
        return Ok(false);
    };
    if leaf_origin_in_connection(conn, current, leaf, None).await?
        != Some((
            EndpointId::Device {
                device_id: device.clone(),
            },
            authorization.event_id.clone(),
        ))
    {
        return Ok(false);
    }
    let genesis: arkret_wire::Event =
        serde_json::from_value(group.genesis).map_err(PersistenceError::database)?;
    if genesis.scope_ref == scope
        && genesis.actor_id == actor
        && genesis
            .account_device_producer()
            .map_err(PersistenceError::database)?
            .is_some_and(|producer| producer.device_id == *device)
    {
        return Ok(true);
    }
    consumed_endpoint_in_connection(
        conn,
        &scope,
        &actor,
        &cut.controller_account_id,
        &EndpointId::Device {
            device_id: device.clone(),
        },
        &authorization.event_id,
        &key,
        current.epoch,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Consumed endpoint checks retain group, member, device and readiness inputs."
)]
pub(crate) async fn consumed_endpoint_in_connection(
    conn: &mut crate::AsyncPgConnection,
    scope: &ScopeRef,
    actor: &ActorId,
    owner_account: &arkret_wire::AccountId,
    endpoint: &EndpointId,
    authorization_ref: &EventId,
    signature_key: &arkret_wire::Base64UrlString,
    current_epoch: u64,
) -> coland_storage::PersistenceResult<bool> {
    endpoint_delivery_in_connection(
        conn,
        scope,
        actor,
        owner_account,
        endpoint,
        authorization_ref,
        signature_key,
        current_epoch,
        DeliveryRequirement::Consumed,
    )
    .await
}

#[derive(Clone, Copy)]
pub(crate) enum DeliveryRequirement<'a> {
    Consumed,
    ControllerSend,
    Pending(&'a arkret_wire::ReadableFloor),
}

#[expect(
    clippy::too_many_arguments,
    reason = "The endpoint delivery check needs the full participant and MLS context."
)]
pub(crate) async fn endpoint_delivery_in_connection(
    conn: &mut crate::AsyncPgConnection,
    scope: &ScopeRef,
    actor: &ActorId,
    owner_account: &arkret_wire::AccountId,
    endpoint: &EndpointId,
    authorization_ref: &EventId,
    signature_key: &arkret_wire::Base64UrlString,
    current_epoch: u64,
    requirement: DeliveryRequirement<'_>,
) -> coland_storage::PersistenceResult<bool> {
    use arkret_models_crypto::http_bodies::KeyPackageConsumeReceipt;
    use coland_storage::PersistenceError;
    let invalid = |message: &str| PersistenceError::SchemaViolation(message.to_owned());
    let scope_key = crate::mls_group_current_states::scope_key(scope)?;
    let group = scope
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let public = diesel::sql_query("SELECT public_state FROM mls_group_current_states WHERE scope_key=$1 AND (value->>'epoch')::bigint=$2")
        .bind::<Text,_>(&scope_key).bind::<diesel::sql_types::BigInt,_>(i64::try_from(current_epoch).map_err(PersistenceError::database)?)
        .get_result::<PublicState>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(public) = public else {
        return Ok(false);
    };
    let leaves = arkret_mls::MlsPublicGroupTracker::restore(
        &public.public_state,
        group.as_str(),
        current_epoch,
    )
    .and_then(|tracker| tracker.leaves())
    .map_err(PersistenceError::database)?;
    // An old consume receipt does not make a removed or replaced leaf ready.
    // The caller supplies the key from its accepted current authorization.
    let Some(leaf) = leaves
        .iter()
        .find(|leaf| leaf.actor_id == *actor && leaf.signature_key == *signature_key)
    else {
        return Ok(false);
    };
    let Some(origin) = accepted_add_origin(conn, scope, current_epoch, leaf).await? else {
        return Ok(false);
    };
    if origin.intended_scope != *scope
        || origin.mls_group_id != group
        || origin.actor_id != *actor
        || origin.leaf_signature_key_base64url != *signature_key
        || origin.endpoint != *endpoint
        || origin.authorization_event_ref != *authorization_ref
    {
        return Ok(false);
    }
    let token = crate::ids::parse_event_id(authorization_ref.as_str())
        .ok_or_else(|| invalid("Sidecar endpoint authorization ref is invalid"))?;
    let account = actor
        .as_account_id()
        .ok_or_else(|| invalid("Sidecar endpoint actor is not an Account"))?;
    if !endpoint_current_in_connection(conn, account, endpoint, authorization_ref).await? {
        return Ok(false);
    }
    // Agent packages belong to their controller's local Account; device
    // packages belong to the recipient itself. Both keep the exact Station.
    if owner_account.station_id != account.station_id
        || (matches!(endpoint, EndpointId::Device { .. }) && owner_account != account)
    {
        return Ok(false);
    }
    let (device, method) = match endpoint {
        EndpointId::Device { device_id } => (device_id.as_str(), ""),
        EndpointId::AgentRuntime {
            verification_method,
        } => ("", verification_method.as_str()),
    };
    if let DeliveryRequirement::Pending(floor) = requirement {
        if !matches!(endpoint, EndpointId::AgentRuntime { .. })
            || origin.source_station_id != owner_account.station_id
            || origin.requester_actor_id.as_account_id() != Some(owner_account)
        {
            return Ok(false);
        }
        // Pin the queued bytes and the local winning allocation through handoff.
        // The signed leaf origin above identifies this exact Add, not a prior
        // allocation for another runtime of the same Agent.
        let row = diesel::sql_query("SELECT jsonb_build_object('delivery',d.delivery_json,
                'outcome',p.outcome,'event',w.commit_event_ref,'digest',w.delivery_digest) AS payload
            FROM mls_welcome_deliveries d
            JOIN mls_welcome_provenance w ON w.welcome_id=d.welcome_id AND w.claim_id=d.keypackage_claim_ref
            JOIN keypackage_claim_welcome_bindings b ON b.claim_id=w.claim_id AND b.welcome_id=w.welcome_id
                AND b.commit_event_ref=w.commit_event_ref AND b.welcome_digest=w.delivery_digest
            JOIN peer_keypackage_claims p ON p.source_id=b.source_id AND p.claim_request_token=b.claim_request_token
            JOIN mls_key_packages k ON k.id=p.keypackage_id
            JOIN canonical_events e ON e.pk=d.commit_event_pk AND e.state='committed'
                AND e.kind='ak.mls.commit' AND e.envelope->>'event_id'=w.commit_event_ref
            JOIN stream_commits c ON c.event_pk=e.pk AND c.commit_id=$7 AND c.stream_position=$8
            WHERE w.scope_key=$1 AND w.claim_id=$2 AND w.recipient_station_id=$3
              AND d.recipient=$4 AND d.recipient_endpoint_kind='agent_runtime' AND d.recipient_verification_method=$5
              AND d.recipient_authorization_event_ref=$6 AND d.state='queued'
              AND d.delivery_json=convert_from(w.delivery_canonical_json,'UTF8')::jsonb
              AND d.delivery_json->>'welcome_id'=w.welcome_id
              AND b.source_id=$3 AND b.consume_receipt IS NULL
              AND b.claim_request_token=$13 AND p.request_digest=$14
              AND p.state='claimed' AND p.key_package_use='single_use' AND p.consume_receipt IS NULL
              AND NOT k.last_resort AND k.owner_actor_id=$9 AND k.actor_id=$4 AND k.endpoint_verification_method=$5
              AND k.agent_key_authorize_event_id=$10 AND k.keypackage_ref=$11 AND k.claimed_by_mls_group_id=$12
              AND k.disposal_receipt IS NULL AND k.consumed_at IS NULL
            FOR SHARE OF d,b,p,k")
            .bind::<Text,_>(&scope_key).bind::<Text,_>(origin.claim_id.as_str()).bind::<Text,_>(account.station_id.as_str())
            .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(method).bind::<Text,_>(authorization_ref.as_str())
            .bind::<Text,_>(floor.floor_commit_id.as_str())
            .bind::<diesel::sql_types::BigInt,_>(i64::try_from(floor.oldest_position).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(serde_json::json!(ActorId::account(owner_account.clone())))
            .bind::<Binary,_>(token.to_vec()).bind::<Text,_>(origin.keypackage_ref.as_str()).bind::<Text,_>(group.as_str())
            .bind::<Text,_>(origin.claim_request_token.as_str()).bind::<Text,_>(origin.request_digest.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
        let Some(row) = row else { return Ok(false) };
        let delivery: MlsWelcomeDelivery = serde_json::from_value(row.payload["delivery"].clone())
            .map_err(PersistenceError::database)?;
        let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
            serde_json::from_value(row.payload["outcome"].clone())
                .map_err(PersistenceError::database)?;
        return Ok(delivery.validate_shape().is_ok()
            && delivery.effective_scope == *scope
            && delivery.recipient_actor_id == *actor
            && delivery.recipient_endpoint == *endpoint
            && delivery.keypackage_claim_ref == origin.claim_id
            && row.payload["event"] == delivery.commit_event_ref.as_str()
            && row.payload["digest"]
                == delivery
                    .durable_receipt_digest()
                    .map_err(PersistenceError::database)?
                    .as_str()
            && outcome.validate_shape().is_ok()
            && outcome
                .claims
                .iter()
                .any(|claim| claim.claim_attestation == origin));
    }
    if matches!(requirement, DeliveryRequirement::ControllerSend)
        && matches!(endpoint, EndpointId::AgentRuntime { .. })
    {
        let queued=diesel::sql_query("SELECT EXISTS(
            SELECT 1 FROM mls_welcome_deliveries d
            JOIN mls_welcome_provenance w ON w.welcome_id=d.welcome_id AND w.claim_id=d.keypackage_claim_ref
            JOIN canonical_events e ON e.pk=d.commit_event_pk AND e.state='committed' AND e.envelope->>'event_id'=w.commit_event_ref
            JOIN mls_roster_add_claims a ON a.scope_key=w.scope_key AND a.commit_event_ref=w.commit_event_ref AND a.claim_id=w.claim_id
            WHERE w.scope_key=$1 AND w.claim_id=$2 AND w.recipient_station_id=$3
            AND d.recipient=$4 AND d.recipient_endpoint_kind='agent_runtime' AND d.recipient_verification_method=$5
            AND d.recipient_authorization_event_ref=$6 AND d.state IN ('queued','deferred','delivered')
            AND d.delivery_json=convert_from(w.delivery_canonical_json,'UTF8')::jsonb
        ) AS present")
        .bind::<Text,_>(&scope_key).bind::<Text,_>(origin.claim_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(method).bind::<Text,_>(authorization_ref.as_str())
        .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if queued.present {
            return Ok(true);
        }
    }
    let evidence = diesel::sql_query("SELECT convert_from(w.delivery_canonical_json,'UTF8')::jsonb AS delivery, \
        p.consume_receipt AS receipt,p.consume_request_digest,p.claim_request_token,k.keypackage_ref,b.consume_issuer_resolution \
        FROM mls_key_packages k JOIN accounts a ON a.principal_id=k.owner_actor_id->'account_id'->>'principal_id' AND a.station_id=k.owner_actor_id->'account_id'->>'station_id' \
        JOIN peer_keypackage_claims p ON p.keypackage_id=k.id \
        JOIN keypackage_claim_welcome_bindings b ON b.source_id=p.source_id AND b.claim_request_token=p.claim_request_token \
        JOIN mls_welcome_provenance w ON w.claim_id=b.claim_id AND w.welcome_id=b.welcome_id AND w.commit_event_ref=b.commit_event_ref \
        JOIN mls_roster_add_claims a_claim ON a_claim.claim_id=w.claim_id \
            AND a_claim.scope_key=w.scope_key AND a_claim.commit_event_ref=w.commit_event_ref AND a_claim.claim_attestation->>'issuer_station_id'=w.recipient_station_id \
        JOIN canonical_events e ON e.envelope->>'event_id'=w.commit_event_ref AND e.state='committed' \
        JOIN stream_commits c ON c.event_pk=e.pk \
        JOIN mls_group_current_states g ON g.scope_key=w.scope_key \
        WHERE w.claim_id=$10 AND k.actor_id=$1 AND a.principal_id=$9 AND a.station_id=$3 AND w.scope_key=$2 AND w.recipient_station_id=$3 \
        AND p.state='consumed' AND b.consume_receipt=p.consume_receipt AND b.consume_issuer_resolution IS NOT NULL \
        AND b.welcome_digest=w.delivery_digest AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',$4) \
        AND c.stream_position<=g.current_stream_position \
        AND (($5<>'' AND k.device_id=$5 AND k.device_authorize_event_id=$7) \
          OR ($6<>'' AND k.endpoint_verification_method=$6 AND k.agent_key_authorize_event_id=$7)) \
        AND ((NOT k.last_resort AND p.key_package_use='single_use' AND k.consumed_at IS NOT NULL AND k.claimed_by_mls_group_id=$8) \
          OR (k.last_resort AND p.key_package_use='last_resort'))")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(&scope_key).bind::<Text,_>(account.station_id.as_str())
        .bind::<Text,_>(scope.require_realm_id().map_err(PersistenceError::wire_validation)?.as_str())
        .bind::<Text,_>(device).bind::<Text,_>(method).bind::<Binary,_>(token.to_vec()).bind::<Text,_>(group.as_str()).bind::<Text,_>(owner_account.principal_id.as_str())
        .bind::<Text,_>(origin.claim_id.as_str())
        .load::<Evidence>(&mut *conn).await.map_err(PersistenceError::database)?;
    for evidence in evidence {
        let delivery: MlsWelcomeDelivery =
            serde_json::from_value(evidence.delivery).map_err(PersistenceError::database)?;
        let receipt: KeyPackageConsumeReceipt =
            serde_json::from_value(evidence.receipt).map_err(PersistenceError::database)?;
        delivery
            .validate_shape()
            .map_err(PersistenceError::database)?;
        receipt.validate_shape().map_err(invalid)?;
        let durable = &receipt.recipient_durable_receipt;
        // Claim and consumption may span a key rotation. Only the matching
        // terminal binding carries the issuer history frozen at consumption.
        let resolution = serde_json::from_value(evidence.consume_issuer_resolution)
            .map_err(PersistenceError::database)?;
        if arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_consume_receipt_signature(
            &receipt,
            &account.station_id,
            &resolution,
        )
        .is_err()
        {
            continue;
        }
        let signer_matches = durable.recipient_actor_id == *actor
            && durable.recipient_endpoint == *endpoint
            && durable.authorization_event_id == *authorization_ref;
        if delivery.effective_scope == *scope
            && delivery.recipient_actor_id == *actor
            && delivery.recipient_endpoint == *endpoint
            && receipt.recipient_durable_receipt.claim_id == delivery.keypackage_claim_ref
            && durable.welcome_ref == delivery.welcome_id
            && durable.welcome_digest
                == delivery
                    .durable_receipt_digest()
                    .map_err(PersistenceError::database)?
            && durable.claim_request_token.as_str() == evidence.claim_request_token
            && evidence.consume_request_digest.as_deref() == Some(receipt.request_digest.as_str())
            && durable.keypackage_ref.as_str() == evidence.keypackage_ref
            && durable.recipient_id == account.station_id
            && durable.effective_scope == *scope
            && durable
                .effective_scope
                .canonical_mls_group_id()
                .ok()
                .as_ref()
                == Some(&group)
            && durable.mls_epoch <= current_epoch
            && signer_matches
        {
            return Ok(true);
        }
    }
    Ok(false)
}
