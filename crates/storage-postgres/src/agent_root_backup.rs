//! Native Agent uploads for its PCR and the separately authorized private Sidecar.
use arkret_event_draft::EventPayloadExt as _;
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyScopeResourceKind,
};
use arkret_models_crypto::{
    ContentRootContext, KeyBackup, KeyBackupPutStatus, KeyBackupRecipientMethod,
    KeysBackupsReplaceResponseBody, RecoveryMethod, RecoveryPolicy, SecretStorageItemKind,
    SidecarBackupSeriesContextResponseBody,
};
use arkret_wire::{ActorId, ScopeRef, ServiceOperationId, SidecarId};
use chrono::{DateTime, Utc};
use coland_storage::{
    AccountContentDeliveryGuard, AccountContentDeliveryInput, IdempotencyRecord, PersistenceError,
    PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::{OptionalExtension as _, RunQueryDsl as _};

mod controller;
mod segment;
use arkret_models_crypto::realm_actor_content_backup::SidecarCapturePrepareQuery;
pub(crate) use controller::put_controller;
pub(crate) use segment::prepare_capture;

use crate::account_content_delivery::DeliveryGuard;
use crate::{AsyncPgConnection, PgPool, PgTransactionError};

fn denied() -> PersistenceError {
    PersistenceError::Conflict("capability_denied: Agent root writer is unavailable".into())
}

struct WriterCut {
    series_id: arkret_wire::BackupSeriesId,
    private: bool,
    custody_ref: arkret_wire::EventId,
    policy_ref: arkret_models_crypto::RecoveryPolicyRef,
    recipient: arkret_models_crypto::RecoveryKeyAgreementEntry,
    actor: ActorId,
    custodian: ActorId,
    public_key: [u8; 32],
    valid_from: DateTime<Utc>,
    valid_until: DateTime<Utc>,
}

pub(crate) fn active_recipient(
    policy: &RecoveryPolicy,
    now: DateTime<Utc>,
) -> Option<&arkret_models_crypto::RecoveryKeyEntry> {
    if policy.validate_shape().is_err()
        || policy.issued_at > now
        || policy.not_before.is_some_and(|t| t > now)
        || policy.expires_at.is_some_and(|t| t <= now)
    {
        return None;
    }
    policy
        .methods
        .iter()
        .filter_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .find(|key| {
            key.backup_hpke.not_before <= now
                && key.backup_hpke.expires_at > now
                && key.backup_hpke.revoked_at.is_none_or(|t| t > now)
                && key.backup_hpke.hpke_suites.contains(
                    &arkret_models_crypto::RecoveryBackupHpkeSuite::X25519AeadChacha20Poly1305V1,
                )
                && key.not_before <= now
                && key.expires_at > now
                && key.revoked_at.is_none_or(|at| now < at)
        })
}

async fn current(
    conn: &mut AsyncPgConnection,
    input: &AccountContentDeliveryInput,
    sidecar: Option<&SidecarId>,
    capture: Option<(
        &SidecarCapturePrepareQuery,
        Option<&arkret_models_crypto::SecretStorageContentIndex>,
    )>,
) -> PersistenceResult<WriterCut> {
    let now = Utc::now();
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let evidence = input
        .qualified_agent_scope_evidence
        .as_ref()
        .ok_or_else(denied)?;
    let (actions, details) = input.agent_session_scope.as_ref().ok_or_else(denied)?;
    let expires = input.credential_expires_at.ok_or_else(denied)?;
    let binding = evidence.accepted_binding();
    let owner = &binding.controller_account;
    let account = arkret_wire::AccountId::new(endpoint.agent_id.clone(), owner.station_id.clone());
    let actor = ActorId::account(account.clone());
    let custodian = ActorId::account(owner.clone());
    if expires <= now
        || owner == &account
        || details.controller_principal_id != owner.principal_id
        || details.agent_key_authorization_ref != endpoint.authorization_ref.event_id
        || !crate::sidecar_access::is_owning_station_in_connection(conn, owner).await?
    {
        return Err(denied());
    }
    let realm = crate::human_account_identity::human_realm_in_connection(conn, owner).await?;
    crate::pcr_private_authority::require_active_human_account(conn, owner).await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &realm).await?;
    let project = if let Some(id) = sidecar {
        let project = crate::sidecar_authority_cut::source_project(conn, id).await?;
        crate::project_head::require_current(conn, &project, &owner.station_id).await?;
        Some(project)
    } else {
        None
    };
    if let (Some(sidecar), Some(project)) = (sidecar, project.as_ref())
        && (crate::sidecar_access::controller_account_in_connection(conn, project, sidecar)
            .await?
            .as_ref()
            != Some(owner)
            || (capture.is_none()
                && !crate::sidecar_access::can_reply_in_connection(
                    conn,
                    project,
                    sidecar,
                    &account,
                    &endpoint.verification_method,
                    Some(&endpoint.authorization_ref.event_id),
                )
                .await?)
            || crate::sidecar_authority_cut::controller_floor_in_connection(
                conn, project, sidecar, &custodian,
            )
            .await?
            .is_none())
    {
        return Err(denied());
    }
    crate::agent_current_states::lock_agent_producer_current(
        conn,
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
    )
    .await?;
    crate::authority_commit::check_agent_endpoint_current_in_connection(
        conn,
        &endpoint.pcr_realm_id,
        &endpoint.agent_id,
        &endpoint.authorization_ref,
        &endpoint.verification_method,
        now,
    )
    .await?;
    let original_key = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &endpoint.authorization_ref.event_id,
    )
    .await?
    .ok_or_else(denied)?;
    let key = AgentKeyAuthorizePayload::try_from(&original_key.event).map_err(|_| denied())?;
    let authorizing_scope = crate::account_content_delivery::authorizing_key_scope_in_connection(
        conn,
        endpoint,
        evidence,
        &owner.station_id,
    )
    .await?;
    let ceilings = [&key.agent_key_scope, &authorizing_scope];
    let put = ServiceOperationId::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1;
    let permits = |op: &str| {
        actions.iter().any(|a| a == op)
            && ceilings
                .iter()
                .all(|scope| scope.actions.iter().any(|a| a == op))
    };
    if !permits(put) {
        return Err(denied());
    }
    if let (Some(sidecar), Some(project)) = (sidecar, project.as_ref()) {
        if !permits(ServiceOperationId::SELF_KEYS_BACKUPS_READ_LIST_V1)
            || details.realm_ids.as_slice() != std::slice::from_ref(project)
            || !details.strand_ids.is_empty()
            || !details.resources.strand_ids.is_empty()
            || details.constraints.allowed_strand_ids.is_some()
            || (!details.resources.realm_ids.is_empty()
                && !details.resources.realm_ids.contains(project))
        {
            return Err(denied());
        }
        if let Some((query, item)) = capture {
            if query.realm_id != arkret_wire::RealmId::from_event_id(&sidecar.event_id()) {
                return Err(denied());
            }
            let action = Box::pin(segment::require_source(
                conn, input, project, owner, query, item,
            ))
            .await?;
            let target = arkret_wire::WireResourceSelector::realm(project.clone());
            let facts = coland_storage::OperationFacts {
                object_kind: Some("call".into()),
                ..Default::default()
            };
            let operation = coland_storage::AuthorizationOperation {
                actor: &actor,
                target: &target,
                facts: &facts,
                at: now,
                actions: &[action],
            };
            for scope in ceilings {
                crate::agent_management_admission::require_key_scope_content_ceiling(
                    scope, &operation,
                )?;
            }
            crate::agent_management_admission::require_session_content_ceiling(
                actions, details, &operation,
            )?;
        } else {
            require_current_reply(
                conn, project, sidecar, &account, owner, actions, details, ceilings, now,
            )
            .await?;
        }
    } else {
        let service = &owner.station_id;
        for ceiling in ceilings {
            if !ceiling.resources.iter().any(|resource| {
                resource.service_id.as_ref().is_none_or(|id| id == service)
                    && resource
                        .realm_id
                        .as_ref()
                        .is_none_or(|id| id == &endpoint.pcr_realm_id)
                    && resource.schema_ref.is_none()
                    && resource.resource_ref.is_none()
                    && match resource.kind {
                        AgentKeyScopeResourceKind::Operation => {
                            resource.operation.as_deref() == Some(put)
                        }
                        AgentKeyScopeResourceKind::Service => {
                            resource.service_id.as_ref() == Some(service)
                                && resource.operation.as_deref().is_none_or(|op| op == put)
                        }
                        _ => false,
                    }
            }) {
                return Err(denied());
            }
        }
        // A PCR backup is a whole-Realm operation; it cannot consume a
        // credential restricted to a different Realm or a particular Strand.
        for realms in [&details.realm_ids, &details.resources.realm_ids] {
            if !realms.is_empty() && !realms.contains(&endpoint.pcr_realm_id) {
                return Err(denied());
            }
        }
        if !details.strand_ids.is_empty()
            || !details.resources.strand_ids.is_empty()
            || details
                .constraints
                .allowed_strand_ids
                .as_ref()
                .is_some_and(|ids| !ids.is_empty())
        {
            return Err(denied());
        }
    }
    let (controller_realm, provision, reference) =
        crate::agent_provisioning::declared_agent_provision_in_connection(
            conn,
            &endpoint.pcr_realm_id,
        )
        .await
        .map_err(PgTransactionError::into_persistence)?
        .ok_or_else(denied)?;
    if reference != binding.provision_ref
        || controller_realm != realm
        || provision.agent_id != account.principal_id
        || custodian.as_account_id().map(|a| &a.principal_id)
            != Some(&provision.controller_principal_id)
        || key.agent_id != endpoint.agent_id
        || key.verification_method != endpoint.verification_method
        || key.issued_at > now
    {
        return Err(denied());
    }
    let series_id = if let Some(sidecar) = sidecar {
        let row=sql_query("SELECT to_jsonb(deposit_series_id) AS payload FROM sidecar_current_states WHERE sidecar_id=$1 AND controller_account_id=$2 FOR SHARE")
            .bind::<Text,_>(sidecar.as_str()).bind::<diesel::sql_types::Jsonb,_>(serde_json::json!(owner))
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        serde_json::from_value(row.payload).map_err(PersistenceError::database)?
    } else {
        let pointer = crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(
            conn, &account,
        )
        .await?
        .ok_or_else(denied)?;
        if pointer.control_realm_id != endpoint.pcr_realm_id {
            return Err(denied());
        }
        let series_id = pointer
            .secret_storage
            .series_id()
            .cloned()
            .ok_or_else(denied)?;
        series_id
    };
    let row = crate::pcr_recovery_policy_unit::current_policy(conn, owner)
        .await
        .map_err(PgTransactionError::into_persistence)?
        .ok_or_else(denied)?;
    let policy: RecoveryPolicy =
        serde_json::from_value(row.raw_payload).map_err(PersistenceError::database)?;
    let policy_ref = arkret_models_crypto::RecoveryPolicyRef {
        policy_id: policy.policy_id.clone(),
        policy_revision: policy.policy_revision,
    };
    let recipient = active_recipient(&policy, now).ok_or_else(denied)?;
    let mut valid_until = expires
        .min(recipient.expires_at)
        .min(recipient.backup_hpke.expires_at);
    for bound in [
        key.expires_at,
        policy.expires_at,
        recipient.revoked_at,
        recipient.backup_hpke.revoked_at,
    ]
    .into_iter()
    .flatten()
    {
        valid_until = valid_until.min(bound);
    }
    if now >= valid_until {
        return Err(denied());
    }
    let public_key = arkret_signatures::agent::validate_agent_runtime_public_key(
        &key.public_key,
        &endpoint.verification_method,
    )
    .map_err(|_| denied())?
    .raw_public_key;
    crate::key_backup::lock_backup_series_in_connection(
        conn,
        if sidecar.is_some() {
            &custodian
        } else {
            &actor
        },
    )
    .await?;
    Ok(WriterCut {
        private: sidecar.is_some(),
        series_id,
        custody_ref: reference.event_id,
        policy_ref,
        recipient: recipient.backup_hpke.clone(),
        actor,
        custodian,
        public_key,
        valid_from: key.issued_at,
        valid_until,
    })
}

pub(crate) async fn sidecar_context(
    conn: &mut AsyncPgConnection,
    sidecar: &SidecarId,
) -> PersistenceResult<ContentRootContext> {
    let scope = ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
    };
    let group =
        crate::mls_group_current_states::held_current_value_in_connection(conn, &scope, None)
            .await?
            .ok_or_else(denied)?;
    let create =
        crate::committed_disclosure::accepted_full_event_in_connection(conn, &sidecar.event_id())
            .await?
            .ok_or_else(denied)?;
    let creation: arkret_models_collaboration::events_payloads::RealmCreatePayload =
        serde_json::from_value(serde_json::json!(create.event.payload)).map_err(|_| denied())?;
    if group.effective_scope != scope
        || !create.event.is_sidecar_genesis()
        || create.event.scope_ref != ScopeRef::RealmGenesis
        || create.commit.stream_position != 0
        || create.commit.stream_ref.scope_ref() != scope
        || create.commit.event_ref != sidecar.event_id()
        || creation.object.source_realm_id
            != Some(crate::sidecar_authority_cut::source_project(conn, sidecar).await?)
    {
        return Err(denied());
    }
    let (encryption_backup_strategy, backup_strategy_ref) = if creation.object.encryption_mode
        == Some(arkret_models_collaboration::sidecar::SidecarEncryptionMode::MlsRequired)
    {
        (
            creation.object.initial_encryption_backup_strategy,
            create.event.event_id,
        )
    } else {
        let genesis = crate::committed_disclosure::accepted_full_event_in_connection(
            conn,
            &group.genesis_event_ref,
        )
        .await?
        .ok_or_else(denied)?;
        if genesis.event.scope_ref != scope
            || genesis.commit.stream_ref != create.commit.stream_ref
            || genesis.commit.event_ref != group.genesis_event_ref
        {
            return Err(denied());
        }
        (
            genesis
                .event
                .as_mls_genesis()
                .map_err(|_| denied())?
                .encryption_backup_strategy
                .ok_or_else(denied)?,
            genesis.event.event_id,
        )
    };
    Ok(ContentRootContext {
        effective_scope: scope,
        genesis_event_ref: group.genesis_event_ref,
        epoch: group.epoch,
        group_state_ref: group.current_mls_commit_event_ref,
        cipher_suite: group.cipher_suite.as_str().into(),
        encryption_backup_strategy,
        backup_strategy_ref,
    })
}

async fn next_sequence(
    conn: &mut AsyncPgConnection,
    cut: &WriterCut,
) -> PersistenceResult<(
    u64,
    Option<arkret_wire::BackupId>,
    Option<arkret_wire::Hash>,
)> {
    let predecessor = sql_query("SELECT jsonb_build_array('ak:backup:' || id::text, signing_payload_digest, series_sequence, deleted_at IS NULL) AS payload
        FROM key_backup_identities WHERE actor_id=$1 AND series_id=$2 ORDER BY series_sequence DESC LIMIT 1 FOR SHARE")
        .bind::<Text,_>(cut.custodian.to_string()).bind::<Text,_>(cut.series_id.as_str())
        .get_result::<crate::JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?;
    let (series_sequence, supersedes_id, supersedes_digest) = match predecessor {
        None => (0, None, None),
        Some(row) => {
            let (id, digest, sequence, live): (
                arkret_wire::BackupId,
                arkret_wire::Hash,
                u64,
                bool,
            ) = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
            if !live {
                return Err(denied());
            }
            (
                sequence.checked_add(1).ok_or_else(denied)?,
                Some(id),
                Some(digest),
            )
        }
    };
    Ok((series_sequence, supersedes_id, supersedes_digest))
}

pub(crate) async fn active_owner_replacement(
    conn: &mut AsyncPgConnection,
    owner: &arkret_wire::AccountId,
    backup: &KeyBackup,
) -> PersistenceResult<bool> {
    if backup.signature_proof.device_id.is_none()
        || backup.custodian_actor_id.is_some()
        || backup.actor_id != ActorId::account(owner.clone())
    {
        return Ok(false);
    }
    let active =
        crate::key_backup_current_states::confirmed_key_backup_pointer_in_connection(conn, owner)
            .await?;
    Ok(active
        .as_ref()
        .and_then(|pointer| pointer.secret_storage.series_id())
        == Some(&backup.series_id))
}

async fn covered_root(
    conn: &mut AsyncPgConnection,
    cut: &WriterCut,
    context: &ContentRootContext,
) -> PersistenceResult<Option<arkret_models_crypto::SidecarCurrentEpochCoveredBackup>> {
    let rows = sql_query(
        "SELECT jsonb_build_array(b.payload,i.writer_admission) AS payload
        FROM key_backup_identities i JOIN key_backups b ON b.id=i.id AND b.actor_id=i.actor_id
        WHERE i.actor_id=$1 AND i.deleted_at IS NULL AND i.content_index @> $2
          AND b.payload#>>'{encryption,recipient_key_ref}'=$3
        ORDER BY i.admitted_at DESC FOR SHARE OF i,b",
    )
    .bind::<Text, _>(cut.custodian.to_string())
    .bind::<diesel::sql_types::Jsonb, _>(
        serde_json::json!([{"item_kind":"content_epoch_root","root_context":context}]),
    )
    .bind::<Text, _>(cut.recipient.key_agreement_ref.as_str())
    .load::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    for row in rows {
        let (backup, admission): (
            KeyBackup,
            crate::key_backup_authority::BackupWriterAdmission,
        ) = serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        let [item] = backup.contents.as_slice() else {
            continue;
        };
        if backup.actor_id != cut.custodian
            || backup.custodian_actor_id.is_some()
            || item.root_context.as_ref() != Some(context)
            || backup.recovery_policy_ref.as_ref() != Some(&cut.policy_ref)
            || backup.expires_at.flatten().is_some_and(|t| t <= Utc::now())
        {
            continue;
        }
        admission.verify_retained_envelope(&backup)?;
        if admission.deposit_agent().is_some() {
            if backup.series_id != cut.series_id {
                continue;
            }
        } else if !active_owner_replacement(
            conn,
            cut.custodian.as_account_id().ok_or_else(denied)?,
            &backup,
        )
        .await?
        {
            continue;
        }
        crate::key_backup_authority::verify_current_backup_recipient(conn, &backup, Utc::now())
            .await
            .map_err(PgTransactionError::into_persistence)?;
        return Ok(Some(
            arkret_models_crypto::SidecarCurrentEpochCoveredBackup {
                backup_id: backup.backup_id,
                root_ref: item.root_ref.clone().ok_or_else(denied)?,
            },
        ));
    }
    Ok(None)
}

async fn current_prepare(
    conn: &mut AsyncPgConnection,
    input: &AccountContentDeliveryInput,
    sidecar: &SidecarId,
) -> PersistenceResult<(SidecarBackupSeriesContextResponseBody, DateTime<Utc>)> {
    let cut = current(conn, input, Some(sidecar), None).await?;
    let root_context = sidecar_context(conn, sidecar).await?;
    let (series_sequence, supersedes_id, supersedes_digest) = next_sequence(conn, &cut).await?;
    let current_epoch_covered_backup = covered_root(conn, &cut, &root_context).await?;
    let prepare = SidecarBackupSeriesContextResponseBody {
        realm_id: arkret_wire::RealmId::from_event_id(&sidecar.event_id()),
        root_context,
        series_id: cut.series_id,
        series_sequence,
        supersedes_id,
        supersedes_digest,
        recovery_policy_ref: cut.policy_ref,
        backup_hpke: cut.recipient,
        current_epoch_covered_backup,
    };
    prepare.validate().map_err(PersistenceError::database)?;
    Ok((prepare, cut.valid_until))
}

/// A private write is scoped by its complete owner and one source project.
/// Neither public message grants nor a Strand ceiling confer private access.
#[allow(clippy::too_many_arguments)]
async fn require_current_reply(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    sidecar: &SidecarId,
    agent: &arkret_wire::AccountId,
    controller: &arkret_wire::AccountId,
    actions: &[String],
    details: &arkret_models_identity::SessionGrantScope,
    ceilings: [&arkret_models_collaboration::events_payloads::agent::AgentKeyScope; 2],
    now: DateTime<Utc>,
) -> PersistenceResult<()> {
    if !crate::sidecar_access::has_context(conn, controller, realm, sidecar).await? {
        return Err(denied());
    }
    let actor = ActorId::account(agent.clone());
    let target = arkret_wire::WireResourceSelector::realm(realm.clone());
    let facts = coland_storage::OperationFacts {
        object_kind: Some("message".into()),
        ..Default::default()
    };
    let operation = coland_storage::AuthorizationOperation {
        actor: &actor,
        target: &target,
        facts: &facts,
        at: now,
        actions: &[arkret_wire::CapabilityActionId::SIDECAR_WRITE],
    };
    for scope in ceilings {
        crate::agent_management_admission::require_key_scope_content_ceiling(scope, &operation)?;
    }
    crate::agent_management_admission::require_session_content_ceiling(actions, details, &operation)
}

struct PreparedDelivery {
    held: Box<DeliveryGuard>,
    input: AccountContentDeliveryInput,
    expected: SidecarBackupSeriesContextResponseBody,
    expires: DateTime<Utc>,
}

#[async_trait::async_trait]
impl AccountContentDeliveryGuard for PreparedDelivery {
    fn permits_handoff(&self) -> bool {
        Utc::now() < self.expires
    }
    async fn prepare_handoff(&mut self) -> bool {
        self.permits_handoff()
            && current_prepare(
                self.held.connection(),
                &self.input,
                &SidecarId::from_event_id(&self.expected.realm_id.event_id()),
            )
            .await
            .is_ok_and(|(prepare, _)| prepare == self.expected)
            && self.held.probe().await.is_ok()
            && self.permits_handoff()
    }
    async fn finish(self: Box<Self>) -> PersistenceResult<()> {
        self.held.finish().await
    }
}

pub(crate) async fn prepare(
    pool: &PgPool,
    input: &AccountContentDeliveryInput,
    id: &SidecarId,
) -> PersistenceResult<(
    SidecarBackupSeriesContextResponseBody,
    Box<dyn AccountContentDeliveryGuard>,
)> {
    let mut held = DeliveryGuard::begin(pool).await?;
    let (prepare, expires) = current_prepare(held.connection(), input, id).await?;
    let delivery = PreparedDelivery {
        held,
        input: input.clone(),
        expected: prepare.clone(),
        expires,
    };
    Ok((prepare, Box::new(delivery)))
}

pub(crate) async fn put(
    pool: &PgPool,
    input: &AccountContentDeliveryInput,
    backup: &KeyBackup,
    token: &str,
) -> PersistenceResult<KeysBackupsReplaceResponseBody> {
    let mut held = DeliveryGuard::begin(pool).await?;
    backup
        .validate()
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let endpoint = input.agent_endpoint.as_ref().ok_or_else(denied)?;
    let cut = if let [item] = backup.contents.as_slice()
        && item.capture_segment.is_some()
    {
        let coords = item.capture_segment.as_ref().ok_or_else(denied)?;
        let query = SidecarCapturePrepareQuery {
            realm_id: coords.realm_id.clone(),
            start_event_ref: coords.start_event_ref.clone(),
        };
        Box::pin(current(
            held.connection(),
            input,
            Some(&arkret_wire::SidecarId::from_event_id(
                &coords.realm_id.event_id(),
            )),
            Some((&query, Some(item))),
        ))
        .await?
    } else {
        let first = backup
            .contents
            .first()
            .and_then(|item| item.root_context.as_ref())
            .ok_or_else(denied)?;
        let sidecar = match &first.effective_scope {
            ScopeRef::Realm { realm_id } if realm_id == &endpoint.pcr_realm_id => None,
            ScopeRef::Realm { .. } if backup.contents.len() == 1 => Some(
                crate::sidecar_authority_cut::private_id(held.connection(), &first.effective_scope)
                    .await?
                    .ok_or_else(denied)?,
            ),
            _ => return Err(denied()),
        };
        let cut = current(held.connection(), input, sidecar.as_ref(), None).await?;
        if let Some(id) = sidecar.as_ref() {
            let item = &backup.contents[0];
            if item.item_kind != SecretStorageItemKind::ContentEpochRoot
                || item.root_ref.is_none()
                || *first != sidecar_context(held.connection(), id).await?
            {
                return Err(denied());
            }
        } else {
            validate_pcr_roots(held.connection(), backup, &endpoint.pcr_realm_id).await?;
        }
        cut
    };
    let now = Utc::now();
    if token.is_empty()
        || token.len() > 128
        || backup.created_at < cut.valid_from
        || backup.created_at > now
        || now >= cut.valid_until
        || backup.expires_at.flatten().is_some_and(|at| at <= now)
        || if cut.private {
            backup.actor_id != cut.custodian
                || backup.custodian_actor_id.is_some()
                || backup.custody_authorization_ref.is_some()
        } else {
            backup.actor_id != cut.actor
                || backup.custodian_actor_id.as_ref() != Some(&cut.custodian)
                || backup.custody_authorization_ref.as_ref() != Some(&cut.custody_ref)
        }
        || backup.series_id != cut.series_id
        || backup.recovery_policy_ref.as_ref() != Some(&cut.policy_ref)
        || backup.encryption.recipient_method != KeyBackupRecipientMethod::RecoveryPublicKey
        || backup.encryption.recipient_key_ref.as_deref()
            != Some(cut.recipient.key_agreement_ref.as_str())
    {
        return Err(denied());
    }
    let admission = crate::key_backup_authority::BackupWriterAdmission::verify_agent(
        backup,
        &cut.actor,
        endpoint,
        &cut.public_key,
        now,
    )?;
    crate::key_backup_authority::verify_current_backup_recipient(held.connection(), backup, now)
        .await
        .map_err(PgTransactionError::into_persistence)?;
    store_verified(held, backup, token, admission, cut.actor, now).await
}

async fn store_verified(
    mut held: Box<DeliveryGuard>,
    backup: &KeyBackup,
    token: &str,
    admission: crate::key_backup_authority::BackupWriterAdmission,
    caller: ActorId,
    now: DateTime<Utc>,
) -> PersistenceResult<KeysBackupsReplaceResponseBody> {
    let response = KeysBackupsReplaceResponseBody {
        status: KeyBackupPutStatus::Accepted,
        backup_id: backup.backup_id.clone(),
        ciphertext_digest: backup.ciphertext_digest.clone(),
    };
    let replay = IdempotencyRecord {
        authenticated_actor: caller,
        operation_id: "ak.self.keys.backups.resource.replace".into(),
        idempotency_key: token.to_owned(),
        request_hash: arkret_canonical::canonical_sha256(backup)
            .map_err(PersistenceError::database)?,
        response_body: serde_json::to_value(&response).map_err(PersistenceError::database)?,
        response_status: 200,
        created_at: now,
        expires_at: now + chrono::Duration::hours(24),
    };
    crate::key_backup::put_key_backup_in_connection(
        held.connection(),
        backup.backup_id.as_str(),
        &serde_json::json!(backup),
        &admission,
    )
    .await?;
    crate::idempotency::record_idempotency_in_connection(held.connection(), &replay).await?;
    let stored = crate::idempotency::preparation_record(held.connection(), &replay)
        .await?
        .ok_or_else(denied)?;
    if stored.request_hash != replay.request_hash || stored.response_body != replay.response_body {
        return Err(PersistenceError::Conflict(
            "duplicate_conflict: Agent backup retry changed its signed packet".into(),
        ));
    }
    held.commit().await?;
    Ok(response)
}

async fn validate_pcr_roots(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
    pcr: &arkret_wire::RealmId,
) -> PersistenceResult<()> {
    let scope = ScopeRef::Realm {
        realm_id: pcr.clone(),
    };
    if backup.contents.is_empty()
        || !backup.contents.iter().all(|item| {
            item.item_kind == SecretStorageItemKind::ContentEpochRoot
                && item.root_ref.is_some()
                && item.root_context.as_ref().is_some_and(|ctx| {
                    ctx.effective_scope == scope && ctx.backup_strategy_ref == pcr.event_id()
                })
        })
    {
        return Err(denied());
    }
    let group =
        crate::mls_group_current_states::held_current_value_in_connection(conn, &scope, None)
            .await?
            .ok_or_else(denied)?;
    let declaration = crate::content_dependencies::original_event(conn, &pcr.event_id()).await?;
    for item in &backup.contents {
        crate::content_dependencies::validate_root_basis(
            conn,
            item.root_context.as_ref().ok_or_else(denied)?,
            &group,
            &declaration,
        )
        .await?;
    }
    Ok(())
}
