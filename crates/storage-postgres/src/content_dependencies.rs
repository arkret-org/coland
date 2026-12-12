//! Public dependencies and key-use uniqueness at the original Commit cut.
//! No root secret, content key or portable MLS private state reaches this unit.

use std::collections::{BTreeMap, BTreeSet};

use arkret_event_draft::{EventContentEnvelopesExt as _, EventPayloadExt as _};
use arkret_models_collaboration::events_payloads::RealmPurpose;
use arkret_models_crypto::{
    ContentContext, ContentRootContext, EncryptedEnvelopeEncryptionContext, KeyBackup,
    SecretStorageItemKind,
};
use arkret_wire::{ActorId, CommittedEventRef, Event, EventKind, MlsGroupValue, RealmId};
use coland_storage::{AuthorityCommitTransaction, PersistenceError, PersistenceResult};
use diesel::sql_types::{Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use crate::{AsyncPgConnection, PgTransactionError};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct StoredContentCoverage {
    pub source: CommittedEventRef,
    pub root_refs: Vec<arkret_wire::Hash>,
    pub blob_refs: Vec<arkret_wire::BlobRef>,
}

fn invalid(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::SchemaViolation(detail.into())
}

fn missing(detail: impl Into<String>) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {}", detail.into()))
}

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
}

#[derive(QueryableByName)]
struct DomainRow {
    #[diesel(sql_type = Text)]
    event_id: String,
    #[diesel(sql_type = Text)]
    content_path: String,
    #[diesel(sql_type = Jsonb)]
    content_context: Value,
}

pub(crate) async fn original_event(
    conn: &mut AsyncPgConnection,
    event_id: &arkret_wire::EventId,
) -> PersistenceResult<Event> {
    let row = sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND e.state='committed'")
        .bind::<Text,_>(event_id.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await.optional().map_err(PersistenceError::database)?
        .ok_or_else(|| missing("content root basis is not an accepted original"))?;
    serde_json::from_value(row.payload).map_err(PersistenceError::database)
}

pub(crate) async fn validate_root_basis(
    conn: &mut AsyncPgConnection,
    root: &ContentRootContext,
    group: &MlsGroupValue,
    declaration: &Event,
) -> PersistenceResult<()> {
    if root.effective_scope != group.effective_scope
        || root.genesis_event_ref != group.genesis_event_ref
        || root.cipher_suite != group.cipher_suite.as_str()
        || root.epoch > group.epoch
    {
        return Err(invalid(
            "content root context differs from its accepted group",
        ));
    }
    validate_original_root_basis(conn, root, declaration).await
}

pub(crate) async fn validate_original_root_basis(
    conn: &mut AsyncPgConnection,
    root: &ContentRootContext,
    declaration: &Event,
) -> PersistenceResult<()> {
    root.validate()
        .map_err(|error| invalid(error.to_string()))?;
    let strategy = declaration
        .as_realm_create()
        .map_err(|error| invalid(error.to_string()))?
        .object
        .initial_encryption_backup_strategy;
    if root.backup_strategy_ref != declaration.event_id
        || root.encryption_backup_strategy != strategy
    {
        return Err(invalid(
            "content root context differs from its original strategy",
        ));
    }
    let state = original_event(conn, &root.group_state_ref).await?;
    if state.scope_ref != root.effective_scope {
        return Err(invalid(
            "content root basis belongs to another effective scope",
        ));
    }
    let epoch = match state.kind {
        EventKind::MlsGenesis if state.event_id == root.genesis_event_ref => state
            .as_mls_genesis()
            .map_err(|error| invalid(error.to_string()))?
            .governance_binding
            .next_epoch(),
        EventKind::MlsCommit => state
            .as_mls_commit()
            .map_err(|error| invalid(error.to_string()))?
            .governance_binding()
            .next_epoch(),
        _ => {
            return Err(invalid(
                "content root basis is not its accepted MLS Genesis or Commit",
            ));
        }
    };
    if epoch != root.epoch {
        return Err(invalid(
            "content root epoch differs from the accepted original MLS result",
        ));
    }
    Ok(())
}

pub(crate) struct NativeContentGroup {
    pub group: MlsGroupValue,
    pub(crate) public_state: Vec<u8>,
    pub(crate) realm_declaration: Option<Event>,
}

type RootDependencies = BTreeMap<String, (Option<ContentRootContext>, Option<String>)>;

pub(crate) struct LocalOriginalDependencies {
    pub roots: RootDependencies,
    pub required_roots: BTreeMap<String, arkret_wire::Hash>,
    pub blob_refs: BTreeMap<String, arkret_wire::BlobRef>,
    pub retain_full_history: bool,
    pub source_valid_until: chrono::DateTime<chrono::Utc>,
}

async fn lock_local_root_subjects(
    conn: &mut AsyncPgConnection,
    realm: Option<&RealmId>,
    recipients: &BTreeMap<String, ActorId>,
    actors: &BTreeMap<String, ActorId>,
) -> Result<(), PgTransactionError> {
    // Keep every Account policy lock ahead of every sorted Actor-series lock.
    // Native recipients use the already-held owning Realm cut, not a PCR policy.
    for recipient in recipients.values() {
        if let Some(account) = recipient.as_account_id() {
            crate::pcr_recovery_policy_unit::current_policy(conn, account).await?;
        } else if let Some(subject) = recipient.as_realm_actor_id() {
            if Some(&subject.realm_id) != realm {
                return Err(missing("native root package belongs to another Realm").into());
            }
        } else {
            return Err(missing("root custodian has no full Account policy").into());
        }
    }
    for actor in actors.values() {
        if let Some(subject) = actor.as_realm_actor_id() {
            if Some(&subject.realm_id) != realm {
                return Err(missing("native root package belongs to another Realm").into());
            }
            crate::realm_actor_content_backup::lock_namespace(conn, actor).await?;
        } else {
            crate::key_backup::lock_backup_series_in_connection(conn, actor).await?;
        }
    }
    Ok(())
}

pub(crate) async fn current_group_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
) -> Result<NativeContentGroup, PgTransactionError> {
    crate::mls_group_current_states::require_mls_send_gate_in_connection(conn, event).await?;
    let scope_key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let row = sql_query(
        "SELECT value,public_state FROM mls_group_current_states WHERE scope_key=$1 FOR SHARE",
    )
    .bind::<Text, _>(&scope_key)
    .get_result::<GroupRow>(&mut *conn)
    .await
    .optional()?
    .ok_or_else(|| missing("encrypted original has no accepted MLS group"))?;
    let group: MlsGroupValue =
        serde_json::from_value(row.value).map_err(PersistenceError::database)?;
    Ok(NativeContentGroup {
        group,
        public_state: row.public_state,
        realm_declaration: None,
    })
}

/// Verify physical root custody without admitting a target Event or reserving
/// its nonce domain. The caller separately qualifies the actual producer.
pub(crate) async fn local_original_dependencies_in_connection(
    conn: &mut AsyncPgConnection,
    event: &Event,
    current: &NativeContentGroup,
    endpoint: &arkret_models_crypto::ContentEndpoint,
    agent_custody: Option<&crate::agent_control::ProfileRootCustody>,
) -> Result<LocalOriginalDependencies, PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let declaration = if let Some(declaration) = &current.realm_declaration {
        declaration.clone()
    } else {
        let declaration = sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.realm_id=$1 AND e.kind='ak.realm.create' AND e.state='committed' ORDER BY c.stream_position LIMIT 1")
        .bind::<Text,_>(event_realm_id.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?
        .ok_or_else(|| missing("scope has no accepted original backup strategy declaration"))?;
        serde_json::from_value::<Event>(declaration.payload).map_err(PersistenceError::database)?
    };
    let realm = declaration
        .as_realm_create()
        .map_err(|error| invalid(error.to_string()))?;
    if matches!(
        event.kind,
        EventKind::ProfileCreate | EventKind::ProfileUpdate
    ) && !matches!(
        realm.object.purpose,
        RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
    ) {
        return Err(invalid("private Profile envelope requires its original Account PCR").into());
    }
    if (realm.object.purpose == RealmPurpose::AgentControl) != agent_custody.is_some() {
        return Err(
            missing("Agent PCR content requires the native delegated Profile admission").into(),
        );
    }
    let pcr_actor = if agent_custody.is_some() {
        Some(event.actor_id.clone())
    } else if realm.object.purpose == RealmPurpose::PrincipalControl {
        #[derive(QueryableByName)]
        struct Owner {
            #[diesel(sql_type=Text)]
            principal_id: String,
            #[diesel(sql_type=Text)]
            station_id: String,
        }
        let owner = sql_query("SELECT principal_id,station_id FROM principal_resolutions WHERE pcr_realm_id=$1 FOR SHARE")
            .bind::<Text,_>(event_realm_id.as_str()).get_result::<Owner>(&mut *conn).await.optional()?
            .ok_or_else(|| missing("PCR has no accepted full Account owner"))?;
        Some(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new(owner.principal_id)
                .map_err(|error| invalid(error.to_string()))?,
            arkret_wire::DidCoreId::new(owner.station_id)
                .map_err(|error| invalid(error.to_string()))?,
        )))
    } else {
        None
    };

    let retain_full_history = matches!(
        realm.object.purpose,
        RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
    );
    local_packages(
        conn,
        event,
        current,
        endpoint,
        agent_custody,
        pcr_actor.as_ref(),
        OriginalBasis::Realm(&declaration, retain_full_history),
    )
    .await
}

enum OriginalBasis<'a> {
    Realm(&'a Event, bool),
    Sidecar(&'a ContentRootContext),
}

/// A private original is kept by its controller. Its actual producer may be
/// a runtime, but the immutable carrier and any replacement belong to the owner.
async fn local_packages(
    conn: &mut AsyncPgConnection,
    event: &Event,
    current: &NativeContentGroup,
    endpoint: &arkret_models_crypto::ContentEndpoint,
    agent_custody: Option<&crate::agent_control::ProfileRootCustody>,
    pcr_actor: Option<&ActorId>,
    basis: OriginalBasis<'_>,
) -> Result<LocalOriginalDependencies, PgTransactionError> {
    let group = &current.group;
    let carriers = event
        .event_content_envelopes()
        .map_err(|error| invalid(error.to_string()))?;
    if carriers.is_empty() {
        return Err(invalid("root custody requires registered encrypted content").into());
    }
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(|error| invalid(error.to_string()))?
            .as_str(),
        group.epoch,
    )
    .map_err(|error| invalid(error.to_string()))?;
    if tracker
        .leaves()
        .map_err(|error| invalid(error.to_string()))?
        .iter()
        .filter(|leaf| {
            leaf.actor_id == endpoint.actor_id
                && leaf.signature_key.as_str() == endpoint.signature_key_base64url
        })
        .count()
        != 1
    {
        return Err(invalid("original producer is not one exact accepted MLS leaf").into());
    }
    let mut backup_ids = BTreeSet::new();
    let mut required_roots = BTreeMap::new();
    let mut blob_refs = BTreeMap::new();
    if matches!(&basis, OriginalBasis::Realm(_, true)) {
        for blob in arkret_event_draft::pcr_public_blob_dependencies(event)
            .map_err(|error| invalid(error.to_string()))?
        {
            blob_refs.insert(blob.to_string(), blob);
        }
    }
    for carrier in &carriers {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch,
            group_state_ref,
            protection,
            ..
        } = &carrier.envelope.encryption_context;
        if *epoch != group.epoch || *group_state_ref != group.current_mls_commit_event_ref {
            return Err(invalid(
                "new encrypted original does not name the current accepted MLS result",
            )
            .into());
        }
        for id in &protection.backup_refs {
            backup_ids.insert(id.clone());
        }
        for root in &protection.root_refs {
            required_roots.insert(root.as_str().to_owned(), root.clone());
        }
        for blob in &protection.blob_refs {
            blob_refs.insert(blob.as_str().to_owned(), blob.clone());
        }
    }
    if required_roots.is_empty() {
        return Err(missing("encrypted original requires a content root commitment").into());
    }
    if matches!(
        endpoint.endpoint,
        arkret_wire::EndpointId::AgentRuntime { .. }
    ) && agent_custody.is_none()
    {
        let without_package = match &basis {
            OriginalBasis::Realm(declaration, false) => {
                let strategy = declaration
                    .as_realm_create()
                    .map_err(|e| invalid(e.to_string()))?
                    .object
                    .initial_encryption_backup_strategy;
                let context = ContentRootContext {
                    effective_scope: event.scope_ref.clone(),
                    genesis_event_ref: group.genesis_event_ref.clone(),
                    epoch: group.epoch,
                    group_state_ref: group.current_mls_commit_event_ref.clone(),
                    cipher_suite: group.cipher_suite.as_str().to_owned(),
                    encryption_backup_strategy: strategy,
                    backup_strategy_ref: declaration.event_id.clone(),
                };
                validate_root_basis(conn, &context, group, declaration).await?;
                Some(context)
            }
            OriginalBasis::Sidecar(context) => {
                let account = pcr_actor
                    .and_then(ActorId::as_account_id)
                    .ok_or_else(|| missing("private content owner unavailable"))?;
                let row = crate::pcr_recovery_policy_unit::current_policy(conn, account)
                    .await?
                    .ok_or_else(|| missing("current owner recovery policy unavailable"))?;
                let policy: arkret_models_crypto::RecoveryPolicy =
                    serde_json::from_value(row.raw_payload).map_err(PersistenceError::database)?;
                let now = chrono::Utc::now();
                if &policy.account_id != account
                    || policy.expires_at.is_some_and(|expires| expires <= now)
                    || policy.not_before.is_some_and(|not_before| not_before > now)
                {
                    return Err(missing("owner recovery policy is not active").into());
                }
                (!policy.methods.iter().any(|method| {
                    matches!(
                        method,
                        arkret_models_crypto::RecoveryMethod::RecoveryUnlock { .. }
                    )
                }))
                .then(|| (*context).clone())
            }
            OriginalBasis::Realm(_, true) => {
                return Err(invalid("private profile requires native custody").into());
            }
        };
        if let Some(context) = without_package {
            if !backup_ids.is_empty() {
                return Err(invalid(
                    "runtime content cannot borrow a backup package in this scope",
                )
                .into());
            }
            // The producer and current root remain authenticated even when
            // this scope creates no durable backup obligation for the runtime.
            let roots = required_roots
                .keys()
                .map(|root| (root.clone(), (Some(context.clone()), None)))
                .collect();
            return Ok(LocalOriginalDependencies {
                roots,
                required_roots,
                blob_refs,
                retain_full_history: matches!(basis, OriginalBasis::Sidecar(_)),
                source_valid_until: chrono::DateTime::<chrono::Utc>::MAX_UTC,
            });
        }
    }
    // Discover immutable actors first, then use the same actor-before-body lock
    // order as PUT, ordinary deletion, rotation and series erasure.
    let mut actors = BTreeMap::new();
    let mut recipients = BTreeMap::new();
    for id in &backup_ids {
        let (actor, recipient) =
            crate::content_root_packages::subjects_in_connection(conn, id).await?;
        recipients.insert(recipient.to_string(), recipient);
        actors.insert(actor.to_string(), actor);
    }
    if let Some(owner) = pcr_actor
        && matches!(basis, OriginalBasis::Sidecar(_))
        && actors
            .values()
            .chain(recipients.values())
            .any(|subject| subject != owner)
    {
        return Err(invalid("Sidecar root references must belong to the controller").into());
    }
    lock_local_root_subjects(conn, event.scope_ref.realm_id(), &recipients, &actors).await?;
    let mut source_valid_until = chrono::DateTime::<chrono::Utc>::MAX_UTC;
    let mut roots = RootDependencies::new();
    let mut packet_roots = BTreeMap::new();
    let wanted = required_roots.keys().cloned().collect::<Vec<_>>();
    for id in &backup_ids {
        let original = crate::content_root_packages::original_index_in_connection(conn, id).await?;
        if let Some(custody) = agent_custody
            && !original
                .profile_custody
                .as_ref()
                .is_some_and(|(actor, source)| {
                    actor == &custody.endpoint.actor_id && source == &custody.provision_ref
                })
        {
            return Err(invalid("original Agent root belongs to another custody provision").into());
        }
        if pcr_actor
            .as_ref()
            .is_some_and(|owner| !original.covers_personal_scope(owner, &event.scope_ref))
        {
            return Err(invalid("root package subject does not cover this original").into());
        }
        let mut used = false;
        let mut selected = BTreeSet::new();
        for (root_ref, context) in original
            .roots
            .iter()
            .filter(|(root, _)| wanted.iter().any(|wanted| wanted == root.as_str()))
        {
            let (packet, until) = crate::content_root_packages::current_root_in_connection(
                conn,
                &original.actor,
                root_ref,
                context,
            )
            .await?;
            let recipient = agent_custody.map(|c| &c.endpoint.actor_id).or(pcr_actor);
            if recipient.is_some_and(|owner| owner != &packet.recipient_subject)
                || agent_custody.is_some_and(|c| !packet.has_profile_custody(c))
            {
                return Err(
                    invalid("root package recipient does not cover this personal scope").into(),
                );
            }
            source_valid_until = source_valid_until.min(until);
            used = true;
            selected.insert(root_ref.as_str().to_owned());
            match &basis {
                OriginalBasis::Realm(declaration, _) => {
                    validate_root_basis(conn, context, group, declaration).await?
                }
                OriginalBasis::Sidecar(expected) => {
                    if context != *expected {
                        return Err(
                            invalid("root does not cover the current private MLS context").into(),
                        );
                    }
                }
            }
            if let Some((previous, _)) = roots.get(root_ref.as_str()) {
                if previous.as_ref() != Some(context) {
                    return Err(
                        invalid("one root reference binds different accepted contexts").into(),
                    );
                }
            } else {
                roots.insert(
                    root_ref.as_str().to_owned(),
                    (Some(context.clone()), Some(original.actor.to_string())),
                );
            }
        }
        if !used {
            return Err(
                invalid("an original backup reference has no matching selected root").into(),
            );
        }
        packet_roots.insert(id.clone(), selected);
    }
    if roots.len() != required_roots.len() {
        return Err(missing("not every authenticated root has a durable native package").into());
    }
    for carrier in &carriers {
        let EncryptedEnvelopeEncryptionContext::EpochContent { protection, .. } =
            &carrier.envelope.encryption_context;
        for root in &protection.root_refs {
            if !protection.backup_refs.iter().any(|id| {
                packet_roots
                    .get(id)
                    .is_some_and(|roots| roots.contains(root.as_str()))
            }) {
                return Err(missing(
                    "an envelope's own signed backup references do not cover its roots",
                )
                .into());
            }
        }
        for id in &protection.backup_refs {
            if !packet_roots.get(id).is_some_and(|roots| {
                protection
                    .root_refs
                    .iter()
                    .any(|root| roots.contains(root.as_str()))
            }) {
                return Err(invalid(
                    "an envelope's backup reference has no matching selected root",
                )
                .into());
            }
        }
    }
    Ok(LocalOriginalDependencies {
        roots,
        required_roots,
        blob_refs,
        source_valid_until,
        retain_full_history: matches!(
            basis,
            OriginalBasis::Realm(_, true) | OriginalBasis::Sidecar(_)
        ),
    })
}

/// A foreign keeper proves physical root custody; this governor independently
/// binds current scope, actual RFC leaf, original bytes and every typed slot.
async fn foreign_original_dependencies_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    current: &NativeContentGroup,
    endpoint: &arkret_models_crypto::ContentEndpoint,
) -> Result<LocalOriginalDependencies, PgTransactionError> {
    let event = &transaction.event;
    let source = transaction.content_backup_source.as_ref().ok_or_else(|| {
        missing("foreign encrypted original requires its native owning-Station root source")
    })?;
    let now = chrono::Utc::now();
    source
        .attestation
        .validate_at(now)
        .map_err(|e| invalid(e.to_string()))?;
    source
        .attestation
        .validate_at(transaction.commit.committed_at)
        .map_err(|e| invalid(e.to_string()))?;
    source
        .validate_submission_binding(
            event,
            endpoint,
            &transaction.expected_authority.service_id,
            &event
                .event_content_protections_digest()
                .map_err(|e| invalid(e.to_string()))?,
        )
        .map_err(|e| invalid(e.to_string()))?;
    arkret::verify_content_backup_source_signature(source).map_err(|e| invalid(e.to_string()))?;
    let group = &current.group;
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(|e| invalid(e.to_string()))?
            .as_str(),
        group.epoch,
    )
    .map_err(|e| invalid(e.to_string()))?;
    if tracker
        .leaves()
        .map_err(|e| invalid(e.to_string()))?
        .iter()
        .filter(|leaf| {
            leaf.actor_id == endpoint.actor_id
                && leaf.signature_key.as_str() == endpoint.signature_key_base64url
        })
        .count()
        != 1
    {
        return Err(invalid("foreign original producer is not one exact current RFC leaf").into());
    }
    let declaration = sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.realm_id=$1 AND e.kind='ak.realm.create' AND e.state='committed' ORDER BY c.stream_position LIMIT 1")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?
        .ok_or_else(|| missing("foreign original has no accepted strategy declaration"))?;
    let declaration: Event =
        serde_json::from_value(declaration.payload).map_err(PersistenceError::database)?;
    let realm = declaration
        .as_realm_create()
        .map_err(|e| invalid(e.to_string()))?;
    if matches!(
        realm.object.purpose,
        RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
    ) {
        return Err(invalid(
            "an Account PCR cannot use a foreign keeper to change its logical Station",
        )
        .into());
    }
    let context = ContentRootContext {
        effective_scope: event.scope_ref.clone(),
        genesis_event_ref: group.genesis_event_ref.clone(),
        epoch: group.epoch,
        group_state_ref: group.current_mls_commit_event_ref.clone(),
        cipher_suite: group.cipher_suite.as_str().to_owned(),
        encryption_backup_strategy: realm.object.initial_encryption_backup_strategy,
        backup_strategy_ref: declaration.event_id.clone(),
    };
    validate_root_basis(conn, &context, group, &declaration).await?;
    let mut roots = BTreeMap::new();
    let mut required_roots = BTreeMap::new();
    let mut blob_refs = BTreeMap::new();
    for carrier in event
        .event_content_envelopes()
        .map_err(|e| invalid(e.to_string()))?
    {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch,
            group_state_ref,
            root_ref,
            protection,
            ..
        } = carrier.envelope.encryption_context;
        protection
            .validate_for_producer(endpoint, &event.scope_ref)
            .map_err(|error| invalid(error.to_string()))?;
        if epoch != group.epoch || group_state_ref != group.current_mls_commit_event_ref {
            return Err(
                invalid("foreign original differs from current accepted MLS result").into(),
            );
        }
        for root in protection.root_refs {
            // The primary context is independently known from the current RFC
            // result. Secondary authenticated dependencies can name older
            // roots; only their keeper knows the original root contexts.
            roots
                .entry(root.as_str().to_owned())
                .or_insert((None, None));
            required_roots.insert(root.as_str().to_owned(), root);
        }
        roots.insert(root_ref.as_str().to_owned(), (Some(context.clone()), None));
        for blob in protection.blob_refs {
            blob_refs.insert(blob.as_str().to_owned(), blob);
        }
    }
    Ok(LocalOriginalDependencies {
        roots,
        required_roots,
        blob_refs,
        retain_full_history: false,
        source_valid_until: source.attestation.expires_at,
    })
}

async fn require_blobs_in_connection(
    conn: &mut AsyncPgConnection,
    blob_refs: &BTreeMap<String, arkret_wire::BlobRef>,
    scope: &arkret_wire::ScopeRef,
) -> Result<(), PgTransactionError> {
    for blob in blob_refs.values() {
        let exists =
            sql_query("SELECT payload FROM blobs WHERE id=$1 AND redacted=false FOR SHARE")
                .bind::<Text, _>(blob.as_str())
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .optional()?;
        if exists.is_none_or(|row| {
            matches!(scope, arkret_wire::ScopeRef::Sidecar { .. })
                && row.payload.get("scope_ref") != Some(&serde_json::json!(scope))
        }) {
            return Err(missing("original references a missing durable ciphertext blob").into());
        }
    }
    Ok(())
}

/// Called only inside the same native transaction that verified the producer,
/// serialized the effective scope and is installing this original Commit.
pub(crate) async fn commit_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    agent_custody: Option<&crate::agent_control::ProfileRootCustody>,
) -> Result<(), PgTransactionError> {
    let event = &transaction.event;
    let carriers = event
        .event_content_envelopes()
        .map_err(|error| invalid(error.to_string()))?;
    if carriers.is_empty() {
        if transaction.content_backup_source.is_some() {
            return Err(invalid("clear original cannot carry a root custody source").into());
        }
        return commit_plain_pcr_coverage(conn, transaction).await;
    }
    let current = current_group_in_connection(conn, event).await?;
    let group = &current.group;
    let endpoint = match agent_custody {
        Some(custody) => custody.endpoint.clone(),
        None => {
            crate::content_endpoint_bindings::current_producer_in_connection(
                conn,
                transaction,
                group,
            )
            .await?
        }
    };
    let foreign = endpoint
        .actor_id
        .as_account_id()
        .is_some_and(|account| account.station_id != transaction.expected_authority.service_id);
    let dependencies = if foreign
        && matches!(endpoint.endpoint, arkret_wire::EndpointId::Device { .. })
    {
        foreign_original_dependencies_in_connection(conn, transaction, &current, &endpoint).await?
    } else {
        if transaction.content_backup_source.is_some() {
            return Err(
                invalid("only foreign Human Device content may carry a backup source").into(),
            );
        }
        local_original_dependencies_in_connection(conn, event, &current, &endpoint, agent_custody)
            .await?
    };
    let source = transaction
        .content_backup_source
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(PersistenceError::database)?;
    persist_original(
        conn,
        event,
        &transaction.commit,
        group,
        &endpoint,
        dependencies,
        source,
    )
    .await
}

pub(crate) async fn commit_private(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &coland_storage::PrivatePosition,
    controller: &arkret_wire::AccountId,
) -> Result<(), PgTransactionError> {
    let sidecar = event
        .scope_ref
        .sidecar_id()
        .ok_or_else(|| invalid("private scope missing"))?;
    let key = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let group = crate::mls_group_current_states::locked_group(conn, &key)
        .await?
        .ok_or_else(|| missing("private group unavailable"))?;
    let current = NativeContentGroup {
        group: group.value,
        public_state: group.public_state,
        realm_declaration: None,
    };
    let (endpoint, authorization) = if let Some(fact) = position.fact.as_ref() {
        (
            arkret_wire::EndpointId::Device {
                device_id: fact.device_id.clone(),
            },
            fact.key.authorization_ref.event_id.clone(),
        )
    } else if let coland_storage::SelfProducerCommitGuard::Agent {
        verification_method,
        authorization_ref,
        ..
    } = &position.guard
    {
        (
            arkret_wire::EndpointId::AgentRuntime {
                verification_method: verification_method.clone(),
            },
            authorization_ref.event_id.clone(),
        )
    } else {
        return Err(invalid("private original requires an authorized endpoint").into());
    };
    let producer = crate::content_endpoint_bindings::current_endpoint_in_connection(
        conn,
        event,
        &current.group,
        event.actor_id.clone(),
        endpoint,
        authorization,
    )
    .await?;
    let owner = ActorId::account(controller.clone());
    let context = crate::agent_root_backup::sidecar_context(conn, sidecar).await?;
    let dependencies = local_packages(
        conn,
        event,
        &current,
        &producer,
        None,
        Some(&owner),
        OriginalBasis::Sidecar(&context),
    )
    .await?;
    persist_original(
        conn,
        event,
        &position.commit,
        &current.group,
        &producer,
        dependencies,
        None,
    )
    .await
}

async fn persist_original(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &arkret_wire::StreamCommit,
    group: &MlsGroupValue,
    endpoint: &arkret_models_crypto::ContentEndpoint,
    dependencies: LocalOriginalDependencies,
    backup_source: Option<Value>,
) -> Result<(), PgTransactionError> {
    let foreign = backup_source.is_some();
    let carriers = event
        .event_content_envelopes()
        .map_err(|error| invalid(error.to_string()))?;
    let LocalOriginalDependencies {
        roots,
        required_roots,
        blob_refs,
        retain_full_history,
        source_valid_until: _,
    } = dependencies;
    require_blobs_in_connection(conn, &blob_refs, &event.scope_ref).await?;
    let source = CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: commit.commit_id.clone(),
        stream_ref: commit.stream_ref.clone(),
        stream_position: commit.stream_position,
    };
    let coverage = StoredContentCoverage {
        source,
        root_refs: required_roots.into_values().collect(),
        blob_refs: blob_refs.into_values().collect(),
    };
    freeze_coverage(conn, event, backup_source, &coverage, retain_full_history).await?;
    for (root, (context, actor)) in &roots {
        let context = context
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(PersistenceError::database)?;
        sql_query("INSERT INTO content_original_roots(event_id,root_ref,root_context,backup_actor_id,source_backed) VALUES($1,$2,$3,$4,$5)")
            .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(root)
            .bind::<diesel::sql_types::Nullable<Jsonb>,_>(context).bind::<diesel::sql_types::Nullable<Text>,_>(actor.as_deref())
            .bind::<diesel::sql_types::Bool,_>(foreign).execute(&mut *conn).await?;
    }
    let producer_digest =
        arkret_canonical::canonical_sha256(&endpoint).map_err(PersistenceError::database)?;
    for carrier in carriers {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            content_key_salt,
            root_ref,
            ..
        } = &carrier.envelope.encryption_context;
        let (root, _) = roots
            .get(root_ref.as_str())
            .ok_or_else(|| missing("primary root is missing"))?;
        let root = root
            .as_ref()
            .ok_or_else(|| missing("primary root has no native current context"))?;
        if root.epoch != group.epoch || root.group_state_ref != group.current_mls_commit_event_ref {
            return Err(
                invalid("primary content root is not the current accepted MLS result").into(),
            );
        }
        let context = ContentContext {
            root_context: root.clone(),
            root_ref: root_ref.clone(),
            purpose: arkret_models_crypto::ContentPurpose::EventBody,
            encryption_scheme: carrier.envelope.encryption_scheme,
            encryption_algorithm: arkret_models_crypto::ContentEncryptionAlgorithm::Aes128Gcm,
            producer: endpoint.clone(),
            content_key_salt: content_key_salt.clone(),
        };
        context
            .validate()
            .map_err(|error| invalid(error.to_string()))?;
        let value = serde_json::to_value(&context).map_err(PersistenceError::database)?;
        sql_query("INSERT INTO content_key_domains(root_ref,producer_digest,purpose,content_key_salt,event_id,content_path,content_context) VALUES($1,$2,'event_body',$3,$4,$5,$6) ON CONFLICT(root_ref,producer_digest,purpose,content_key_salt) DO NOTHING")
            .bind::<Text,_>(root_ref.as_str()).bind::<Text,_>(&producer_digest).bind::<Text,_>(content_key_salt)
            .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(&carrier.content_path).bind::<Jsonb,_>(&value)
            .execute(&mut *conn).await?;
        let winner = sql_query("SELECT event_id,content_path,content_context FROM content_key_domains WHERE root_ref=$1 AND producer_digest=$2 AND purpose='event_body' AND content_key_salt=$3 FOR SHARE")
            .bind::<Text,_>(root_ref.as_str()).bind::<Text,_>(&producer_digest).bind::<Text,_>(content_key_salt)
            .get_result::<DomainRow>(&mut *conn).await?;
        if winner.event_id != event.event_id.as_str()
            || winner.content_path != carrier.content_path
            || winner.content_context != value
        {
            return Err(invalid(
                "content key and nonce domain is already bound to another immutable intent",
            )
            .into());
        }
    }
    Ok(())
}

async fn freeze_coverage(
    conn: &mut AsyncPgConnection,
    event: &Event,
    backup_source: Option<Value>,
    coverage: &StoredContentCoverage,
    retain_full_history: bool,
) -> Result<(), PgTransactionError> {
    let inserted = sql_query("INSERT INTO content_originals(event_id,event_pk,commit_id,scope_key,coverage,retain_full_history,backup_source) SELECT $1,e.pk,c.commit_id,$3,$4,$5,$6 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND c.commit_id=$2 AND e.state='committed'")
        .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(coverage.source.commit_id.as_str())
        .bind::<Text,_>(crate::mls_group_current_states::scope_key(&event.scope_ref)?)
        .bind::<Jsonb,_>(serde_json::to_value(coverage).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Bool,_>(retain_full_history).bind::<diesel::sql_types::Nullable<Jsonb>,_>(backup_source).execute(&mut *conn).await?;
    if inserted != 1 {
        return Err(missing("coverage has no same-transaction original Commit").into());
    }
    for reference in &coverage.blob_refs {
        // The deferred FK permits a verified MLS material staging record here;
        // its native group unit must install the Blob before transaction end.
        sql_query("INSERT INTO content_original_blobs(event_id,blob_ref) VALUES($1,$2)")
            .bind::<Text, _>(event.event_id.as_str())
            .bind::<Text, _>(reference.as_str())
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

async fn commit_plain_pcr_coverage(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<(), PgTransactionError> {
    let event = &transaction.event;
    let declaration = if event.kind == EventKind::RealmCreate {
        Some(event.clone())
    } else {
        sql_query("SELECT e.envelope AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.realm_id=$1 AND e.kind='ak.realm.create' AND e.state='committed' ORDER BY c.stream_position LIMIT 1")
            .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?
            .map(|row| serde_json::from_value::<Event>(row.payload)).transpose().map_err(PersistenceError::database)?
    };
    let Some(declaration) = declaration else {
        return Ok(());
    };
    let purpose = declaration
        .as_realm_create()
        .map_err(|error| invalid(error.to_string()))?
        .object
        .purpose;
    if !matches!(
        purpose,
        RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
    ) {
        return Ok(());
    }
    let blobs = arkret_event_draft::pcr_public_blob_dependencies(event)
        .map_err(|error| invalid(error.to_string()))?;
    for reference in &blobs {
        let present =
            sql_query("SELECT payload FROM blobs WHERE id=$1 AND redacted=false FOR SHARE")
                .bind::<Text, _>(reference.as_str())
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .optional()?
                .is_some();
        let staged = transaction.mls_state.as_ref().is_some_and(|state| {
            state
                .public_blobs
                .iter()
                .any(|blob| &blob.blob_ref == reference)
        });
        if !present && !staged {
            return Err(missing("PCR original references an unavailable durable Blob").into());
        }
    }
    let coverage = StoredContentCoverage {
        source: CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: transaction.commit.commit_id.clone(),
            stream_ref: transaction.commit.stream_ref.clone(),
            stream_position: transaction.commit.stream_position,
        },
        root_refs: vec![],
        blob_refs: blobs.into_iter().collect(),
    };
    freeze_coverage(conn, event, None, &coverage, true).await
}

/// Policy publication precedes the actor-series/body locks in every writer.
/// Merely locking does not assert that an old envelope's recipient is current.
async fn lock_recipient_policy(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> Result<(), PgTransactionError> {
    let subject = backup
        .custodian_actor_id
        .as_ref()
        .unwrap_or(&backup.actor_id);
    let account = subject
        .as_account_id()
        .ok_or_else(|| missing("root custodian has no full Account policy"))?;
    crate::pcr_recovery_policy_unit::current_policy(conn, account).await?;
    Ok(())
}

/// From first native PUT, delete/series erase must leave an admitted sufficient
/// package for every root. The immutable original reference itself is
/// never rewritten; matching retained R/context is the replacement mapping.
pub(crate) async fn guard_delete_in_connection(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> Result<(), PgTransactionError> {
    if backup.actor_id.as_realm_actor_id().is_some() {
        return Err(invalid(
            "native first-PUT custody has no registered resource-delete operation",
        )
        .into());
    }
    if backup
        .contents
        .iter()
        .any(|item| item.item_kind == SecretStorageItemKind::ContentEpochRoot)
    {
        lock_recipient_policy(conn, backup).await?;
    }
    crate::key_backup::lock_backup_series_in_connection(conn, &backup.actor_id).await?;
    if backup
        .contents
        .iter()
        .any(|item| item.item_kind == SecretStorageItemKind::ContentEpochRoot)
    {
        let source = sql_query("SELECT writer_admission AS payload FROM key_backup_identities WHERE id=$1 AND deleted_at IS NULL FOR SHARE")
            .bind::<diesel::sql_types::Uuid,_>(crate::ids::typed_uuid_part_expect_internal(backup.backup_id.as_str()))
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await?;
        let admission: crate::key_backup_authority::BackupWriterAdmission =
            serde_json::from_value(source.payload).map_err(PersistenceError::database)?;
        admission.verify_retained_envelope(backup)?;
    }
    for item in &backup.contents {
        if item.item_kind != SecretStorageItemKind::ContentEpochRoot {
            continue;
        }
        let (Some(root), Some(context)) = (&item.root_ref, &item.root_context) else {
            return Err(invalid("root package has an incomplete public index").into());
        };
        let selector = serde_json::json!([{"item_kind":"content_epoch_root","root_ref":root,"root_context":context}]);
        let mut after = uuid::Uuid::nil();
        let mut sufficient = false;
        // This is bounded storage pagination, never the ordinary 64-object
        // download allowance. Arbitrarily many compacted packages remain valid.
        loop {
            #[derive(QueryableByName)]
            struct Candidate {
                #[diesel(sql_type=diesel::sql_types::Uuid)]
                id: uuid::Uuid,
            }
            let page = sql_query("SELECT b.id FROM key_backups b JOIN key_backup_identities i ON i.id=b.id WHERE b.actor_id=$1 AND b.id<>$2 AND b.id>$3 AND i.deleted_at IS NULL AND i.content_index @> $4 ORDER BY b.id LIMIT 64 FOR SHARE OF b,i")
                .bind::<Text,_>(backup.actor_id.to_string())
                .bind::<diesel::sql_types::Uuid,_>(crate::ids::typed_uuid_part_expect_internal(backup.backup_id.as_str()))
                .bind::<diesel::sql_types::Uuid,_>(after).bind::<Jsonb,_>(&selector)
                .get_results::<Candidate>(&mut *conn).await?;
            let final_page = page.len() < 64;
            for candidate in page {
                after = candidate.id;
                let id = arkret_wire::BackupId::new(format!("ak:backup:{}", candidate.id))
                    .map_err(|error| invalid(error.to_string()))?;
                let replacement = crate::content_root_packages::read_in_connection(
                    conn,
                    &id,
                    &[root.as_str().to_owned()],
                )
                .await?;
                if replacement
                    .expires_at
                    .is_some_and(|expiry| expiry <= chrono::Utc::now())
                {
                    continue;
                }
                if !replacement
                    .roots
                    .iter()
                    .any(|(reference, basis)| reference == root && basis == context)
                {
                    continue;
                }
                match replacement.require_current_recipient(conn).await {
                    Ok(_) => {
                        sufficient = true;
                        break;
                    }
                    Err(PersistenceError::Conflict(_)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if sufficient || final_page {
                break;
            }
        }
        if !sufficient {
            return Err(missing("ordinary deletion would remove the last sufficient current-recipient content root package").into());
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "content_dependencies/recipient_lock_tests.rs"]
mod recipient_lock_tests;
