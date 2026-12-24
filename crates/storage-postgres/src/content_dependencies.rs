//! Public dependencies and key-use uniqueness at the original Commit cut.
//! No root secret, content key or portable MLS private state reaches this unit.

use std::collections::BTreeMap;

use arkret_event_draft::{EventContentEnvelopesExt as _, EventPayloadExt as _};
use arkret_models_crypto::{
    ContentRootContext, EncryptedEnvelopeEncryptionContext, KeyBackup, SecretStorageItemKind,
};
use arkret_models_kernel::events_payloads::realm::RealmPurpose;
use arkret_wire::{CommittedEventRef, Event, EventKind, MlsGroupValue};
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

pub(crate) struct LocalOriginalDependencies {
    context: ContentRootContext,
    pub required_roots: BTreeMap<String, arkret_wire::Hash>,
    pub blob_refs: BTreeMap<String, arkret_wire::BlobRef>,
    pub retain_full_history: bool,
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

/// Verify the public group context without admitting a target Event or reserving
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
        EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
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
    let retain_full_history = matches!(
        realm.object.purpose,
        RealmPurpose::PrincipalControl | RealmPurpose::AgentControl
    );
    local_packages(
        conn,
        event,
        current,
        endpoint,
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
    basis: OriginalBasis<'_>,
) -> Result<LocalOriginalDependencies, PgTransactionError> {
    let group = &current.group;
    let carriers = event
        .event_content_envelopes()
        .map_err(|error| invalid(error.to_string()))?;
    if carriers.is_empty() {
        return Err(invalid("expected registered encrypted content").into());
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
            root_ref,
            ..
        } = &carrier.envelope.encryption_context;
        if *epoch != group.epoch || *group_state_ref != group.current_mls_commit_event_ref {
            return Err(invalid(
                "new encrypted original does not name the current accepted MLS result",
            )
            .into());
        }
        required_roots.insert(root_ref.as_str().to_owned(), root_ref.clone());
    }
    let context = match &basis {
        OriginalBasis::Realm(declaration, _) => {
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
            context
        }
        OriginalBasis::Sidecar(context) => (*context).clone(),
    };
    Ok(LocalOriginalDependencies {
        context,
        required_roots,
        blob_refs,
        retain_full_history: matches!(
            basis,
            OriginalBasis::Realm(_, true) | OriginalBasis::Sidecar(_)
        ),
    })
}

async fn require_blobs_in_connection(
    conn: &mut AsyncPgConnection,
    blob_refs: &BTreeMap<String, arkret_wire::BlobRef>,
    scope: &arkret_wire::ScopeRef,
) -> Result<(), PgTransactionError> {
    let is_sidecar = crate::sidecar_authority_cut::private_id(conn, scope)
        .await?
        .is_some();
    for blob in blob_refs.values() {
        let exists =
            sql_query("SELECT payload FROM blobs WHERE id=$1 AND redacted=false FOR SHARE")
                .bind::<Text, _>(blob.as_str())
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .optional()?;
        if exists.is_none_or(|row| {
            is_sidecar && row.payload.get("scope_ref") != Some(&serde_json::json!(scope))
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
        return check_control_profile_blobs(conn, transaction).await;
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
    let dependencies =
        local_original_dependencies_in_connection(conn, event, &current, &endpoint, agent_custody)
            .await?;
    persist_original(
        conn,
        event,
        &transaction.commit,
        group,
        &endpoint,
        dependencies,
    )
    .await
}

pub(crate) async fn commit_private(
    conn: &mut AsyncPgConnection,
    event: &Event,
    position: &coland_storage::PrivatePosition,
) -> Result<(), PgTransactionError> {
    let sidecar = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref)
        .await?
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
    let context = crate::agent_root_backup::sidecar_context(conn, &sidecar).await?;
    let dependencies = local_packages(
        conn,
        event,
        &current,
        &producer,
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
) -> Result<(), PgTransactionError> {
    let carriers = event
        .event_content_envelopes()
        .map_err(|error| invalid(error.to_string()))?;
    let LocalOriginalDependencies {
        context,
        required_roots,
        blob_refs,
        retain_full_history,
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
    freeze_coverage(conn, event, &coverage, retain_full_history).await?;
    let encoded = serde_json::to_value(&context).map_err(PersistenceError::database)?;
    for root in &coverage.root_refs {
        sql_query(
            "INSERT INTO content_original_roots(event_id,root_ref,root_context) VALUES($1,$2,$3)",
        )
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<Text, _>(root.as_str())
        .bind::<Jsonb, _>(&encoded)
        .execute(&mut *conn)
        .await?;
    }
    let producer_digest =
        arkret_canonical::canonical_sha256(&endpoint).map_err(PersistenceError::database)?;
    for carrier in carriers {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            content_key_salt,
            root_ref,
            ..
        } = &carrier.envelope.encryption_context;
        let root = &context;
        if root.epoch != group.epoch || root.group_state_ref != group.current_mls_commit_event_ref {
            return Err(
                invalid("primary content root is not the current accepted MLS result").into(),
            );
        }
        let context = arkret_models_crypto::ContentKdfContext {
            root_ref: root_ref.clone(),
            purpose: arkret_models_crypto::ContentPurpose::EventBody,
            encryption_scheme: carrier.envelope.encryption_scheme,
            encryption_algorithm: arkret_models_crypto::ContentEncryptionAlgorithm::Aes128Gcm,
            producer: endpoint.clone(),
            content_key_salt: content_key_salt.clone(),
        }
        .resolve(root.clone())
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
    coverage: &StoredContentCoverage,
    retain_full_history: bool,
) -> Result<(), PgTransactionError> {
    let inserted = sql_query("INSERT INTO content_originals(event_id,event_pk,commit_id,scope_key,coverage,retain_full_history) SELECT $1,e.pk,c.commit_id,$3,$4,$5 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND c.commit_id=$2 AND e.state='committed'")
        .bind::<Text,_>(event.event_id.as_str()).bind::<Text,_>(coverage.source.commit_id.as_str())
        .bind::<Text,_>(crate::mls_group_current_states::scope_key(&event.scope_ref)?)
        .bind::<Jsonb,_>(serde_json::to_value(coverage).map_err(PersistenceError::database)?)
        .bind::<diesel::sql_types::Bool,_>(retain_full_history).execute(&mut *conn).await?;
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

async fn check_control_profile_blobs(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> Result<(), PgTransactionError> {
    let event = &transaction.event;
    // Control Events are recovered from the signed PCR prefix. Only the
    // current profile, not each historic original, retains its avatar.
    if !matches!(
        event.kind,
        EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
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
        if !present {
            return Err(missing("profile references an unavailable durable Blob").into());
        }
    }
    Ok(())
}

/// Policy publication precedes the actor-series/body locks in every writer.
/// Merely locking does not assert that an old envelope's recipient is current.
async fn lock_recipient_policy(
    conn: &mut AsyncPgConnection,
    backup: &KeyBackup,
) -> Result<(), PgTransactionError> {
    let account = backup
        .actor_id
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
    if backup.actor_id.as_account_id().is_none() {
        return Err(invalid(
            "backup deletion requires an Account custodian",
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
        if crate::content_root_packages::covering_deposits(
            conn,
            &backup.actor_id,
            &root.clone().into(),
            context,
            Some(&backup.backup_id),
        )
        .await?
        .is_none()
        {
            return Err(missing("ordinary deletion would remove the last sufficient current-recipient content root package").into());
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "content_dependencies/recipient_lock_tests.rs"]
mod recipient_lock_tests;
