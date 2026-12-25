//! The `mls_group` typed current at the StreamCommit cut.
//!
//! One row per MLS effective scope (encryption-and-audit.md §2.5). The scope's
//! accepted `ak.mls.genesis` creates it (§5.1), each winning `ak.mls.commit`
//! merges its epoch, current Commit ref and covered key-access revision, and
//! a departure with current or uncertain access advances its key-access
//! revision (§2.4.1). The accepting transaction of an MLS Event decides here,
//! under the Realm authority row lock, everything its admission depends on:
//! the actor's same-cut authorization, the exact current group the serving
//! layer verified the RFC 9420 public transition against, the key-access
//! revision the binding names, and every Welcome's claim ledger row, recipient
//! authorization and queue capacity. Any refusal rolls the whole Commit back.
//!
//! Realm groups use their exact membership and authority cut. Sidecar
//! groups need their own scope membership basis and stay closed.

pub(crate) mod call;
pub(crate) mod capacity;
mod departures;
mod leaf_replacement;

use arkret_event_draft::{
    EventContentEnvelopesExt as _, EventMetadataSendGateExt as _, EventPayloadExt as _,
};
use arkret_models_crypto::MlsCommitPayload;
use arkret_models_kernel::events_payloads::mls::MlsGenesisPayload;
use arkret_wire::{EventKind, MlsGroupValue, ScopeRef};
use coland_storage::{
    AuthorityCommitTransaction, ConflictCode, MlsGroupCurrentRecord, MlsGroupCurrentStore,
    PersistenceError, PersistenceResult,
};
pub(crate) use departures::{advance_key_access_revision_in_connection, excluded_members};
use diesel::sql_types::{BigInt, Binary, Integer, Jsonb, Nullable, Text, Timestamptz};
use diesel_async::{AsyncConnection, AsyncPgConnection};
use horme::RunQueryDsl;

use crate::{OptionalExtension, PgPool, QueryableByName, async_trait, ids, sql_query};

pub struct PgMlsGroupCurrentStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct GroupRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = Binary)]
    public_state: Vec<u8>,
}

#[derive(QueryableByName)]
struct HistoryAccessRow {
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(QueryableByName)]
struct ClaimLedgerRow {
    #[diesel(sql_type = Text)]
    request_digest: String,
    #[diesel(sql_type = Text)]
    state: String,
    #[diesel(sql_type = Nullable<BigInt>)]
    claim_expires_at_unix_ms: Option<i64>,
}

#[derive(QueryableByName)]
struct EventPkRow {
    #[diesel(sql_type = BigInt)]
    pk: i64,
}

fn refused(code: ConflictCode, detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::Conflict(format!("{code}: {detail}"))
}

fn failed_precondition(detail: impl std::fmt::Display) -> PersistenceError {
    refused(ConflictCode::FailedPrecondition, detail)
}

fn binding_mismatch(detail: impl std::fmt::Display) -> PersistenceError {
    refused(ConflictCode::GovernanceBindingMismatch, detail)
}

/// The primary key of one scope: the canonical JSON of its `ScopeRef`.
pub(crate) fn scope_key(scope: &ScopeRef) -> PersistenceResult<String> {
    String::from_utf8(
        arkret_canonical::canonical_json_bytes(scope).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)
}

fn position(value: u64) -> PersistenceResult<i64> {
    i64::try_from(value).map_err(|_| {
        PersistenceError::SchemaViolation("MLS group stream position exceeds BIGINT".to_owned())
    })
}

fn decode_row(row: GroupRow) -> PersistenceResult<MlsGroupCurrentRecord> {
    let invalid = |what: &str, error: &dyn std::fmt::Display| {
        PersistenceError::Internal(format!("stored mls_group {what} is invalid: {error}"))
    };
    Ok(MlsGroupCurrentRecord {
        value: serde_json::from_value(row.value).map_err(|error| invalid("value", &error))?,
        current_commit_id: arkret_wire::StreamCommitId::new(row.current_commit_id)
            .map_err(|error| invalid("covering Commit id", &error))?,
        current_stream_position: u64::try_from(row.current_stream_position)
            .map_err(|error| invalid("covering stream position", &error))?,
        public_state: row.public_state,
    })
}

pub(crate) async fn locked_group(
    conn: &mut AsyncPgConnection,
    key: &str,
) -> PersistenceResult<Option<MlsGroupCurrentRecord>> {
    sql_query(
        "SELECT realm_id,current_commit_id,current_stream_position,value,public_state \
         FROM mls_group_current_states WHERE scope_key=$1 FOR UPDATE",
    )
    .bind::<Text, _>(key)
    .get_result::<GroupRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(decode_row)
    .transpose()
}

/// The native private stream accepts a device-authored Genesis on H. There
/// is no Realm authority row, Realm MLS clock or forwarded peer transaction.
pub(crate) async fn install_sidecar_genesis(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    position: &coland_storage::PrivatePosition,
    sidecar: &arkret_models_collaboration::sidecar::Sidecar,
) -> PersistenceResult<()> {
    let Some(installation) = &position.mls_state else {
        return Err(failed_precondition("private Genesis material missing"));
    };
    let Some(fact) = &position.fact else {
        return Err(failed_precondition(
            "a verified controller device is required",
        ));
    };
    let payload = event
        .as_mls_genesis()
        .map_err(|e| failed_precondition(e.to_string()))?;
    let key = scope_key(&event.scope_ref)?;
    let scope = &payload.governance_binding;
    scope
        .validate_for_scope(&event.scope_ref)
        .map_err(binding_mismatch)?;
    if installation.base.is_some()
        || installation.epoch != 0
        || installation.recovery_source.is_some()
        || !installation.consumed_proposals.is_empty()
        || installation.effective_scope != event.scope_ref
        || scope.effective_scope() != &event.scope_ref
        || installation.member_principals.len() != 1
        || !installation.member_principals.contains(&event.actor_id)
        || event.actor_id.as_account_id() != Some(&sidecar.controller_account_id)
        || payload.creator_leaf_authority.endpoint
            != (arkret_wire::EndpointId::Device {
                device_id: fact.device_id.clone(),
            })
        || payload.creator_leaf_authority.authorization_event_ref
            != fact.key.authorization_ref.event_id
    {
        return Err(failed_precondition(
            "private Genesis must bind the authorized controller device",
        ));
    }
    if locked_group(conn, &key).await?.is_some() {
        return Err(refused(
            ConflictCode::MlsActivationIrreversible,
            "private Genesis is already installed",
        ));
    }
    crate::sidecar_authority_cut::validate_mls_binding_in_connection(
        conn,
        scope,
        &sidecar.controller_account_id,
    )
    .await?;
    // The Sidecar's signed Realm creation fixes the strategy even when
    // activation follows a plaintext period. MLS Genesis cannot replace it.
    let creation = crate::committed_disclosure::accepted_full_event_in_connection(
        conn,
        &sidecar.id.event_id(),
    )
    .await?
    .ok_or_else(|| failed_precondition("missing original Sidecar creation"))?;
    let original = creation
        .event
        .as_realm_create()
        .map_err(PersistenceError::wire_validation)?;
    if !creation.event.is_sidecar_genesis()
        || creation.event.scope_ref != ScopeRef::RealmGenesis
        || creation.event.actor_id.as_account_id() != Some(&sidecar.controller_account_id)
        || creation.commit.stream_position != 0
        || creation.commit.stream_ref.scope_ref() != event.scope_ref
        || creation.commit.event_ref != sidecar.id.event_id()
        || original.object.source_realm_id.as_ref() != Some(&sidecar.source_realm_id)
    {
        return Err(failed_precondition(
            "private MLS activation differs from its Realm creation",
        ));
    }
    capacity::reserve(event, installation, None, 0)?;
    let next = MlsGroupValue {
        effective_scope: event.scope_ref.clone(),
        genesis_event_ref: event.event_id.clone(),
        cipher_suite: payload.cipher_suite,
        current_mls_commit_event_ref: event.event_id.clone(),
        epoch: scope.next_epoch(),
        current_key_access_revision: scope.key_access_revision(),
        covered_key_access_revision: scope.key_access_revision(),
        public_tree_ref: payload.ratchet_tree_ref,
    };
    crate::sidecar_membership_provenance::freeze_original(
        conn,
        event,
        &position.commit,
        installation,
    )
    .await?;
    write_group(
        conn,
        &key,
        &next,
        &installation.public_state,
        &position.commit,
    )
    .await?;
    store_public_blobs(conn, event, &installation.public_blobs, &position.commit).await?;
    crate::content_endpoint_bindings::install_verified(conn, event, installation, &[]).await
}

/// Reconcile a controller-owned group on H. The source membership, accepted
/// base, consumed Add claims, public material and all local deliveries are
/// frozen in the same transaction as the new private stream position.
pub(crate) async fn install_sidecar_commit(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    position: &coland_storage::PrivatePosition,
    sidecar: &arkret_models_collaboration::sidecar::Sidecar,
) -> PersistenceResult<()> {
    let fail = || failed_precondition("private Commit has no matching live controller group");
    let installation = position.mls_state.as_ref().ok_or_else(fail)?;
    let fact = position.fact.as_ref().ok_or_else(fail)?;
    let base = installation.base.as_ref().ok_or_else(fail)?;
    let payload = event.as_mls_commit().map_err(binding_mismatch)?;
    let binding = payload.governance_binding();
    binding
        .validate_for_scope(&event.scope_ref)
        .map_err(binding_mismatch)?;
    let cut = if position.welcomes.is_empty()
        && installation.member_principals.len() == 1
        && installation.member_principals.contains(&event.actor_id)
        && payload.recovery_binding().is_none()
    {
        crate::sidecar_membership_provenance::owner_only_cut(
            conn,
            &sidecar.source_realm_id,
            &sidecar.id,
            &sidecar.controller_account_id,
        )
        .await?
    } else {
        crate::sidecar_authority_cut::validate_mls_binding_in_connection(
            conn,
            binding,
            &sidecar.controller_account_id,
        )
        .await?
    };
    let key = scope_key(&event.scope_ref)?;
    let old = locked_group(conn, &key).await?.ok_or_else(fail)?;
    if payload.recovery_binding().is_none() {
        capacity::reserve(event, installation, Some(&old), 0)?;
    }
    let prior = old.value.clone();
    if event.actor_id.as_account_id() != Some(&sidecar.controller_account_id)
        || installation.recovery_source.is_some() != payload.recovery_binding().is_some()
        || installation.effective_scope != event.scope_ref
        || binding.effective_scope() != &event.scope_ref
        || base.current_mls_commit_event_ref != prior.current_mls_commit_event_ref
        || base.epoch != prior.epoch
        || payload.base_group_state_ref() != &prior.current_mls_commit_event_ref
        || payload.base_epoch() != prior.epoch
        || payload.next_epoch() != installation.epoch
        || binding.key_access_revision() != prior.current_key_access_revision
        || payload.covered_key_access_revision() != prior.current_key_access_revision
        || !installation.member_principals.contains(&event.actor_id)
    {
        return Err(fail());
    }
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: fact.device_id.clone(),
    };
    let authorized = sql_query(
        "SELECT EXISTS(SELECT 1 FROM mls_endpoint_current_bindings
        WHERE scope_key=$1 AND actor_id=$2 AND current_event_ref=$3 AND binding->'endpoint'=$4
          AND binding->>'authorization_event_id'=$5) AS present",
    )
    .bind::<Text, _>(&key)
    .bind::<Jsonb, _>(serde_json::json!(event.actor_id))
    .bind::<Text, _>(prior.current_mls_commit_event_ref.as_str())
    .bind::<Jsonb, _>(serde_json::json!(endpoint))
    .bind::<Text, _>(fact.key.authorization_ref.event_id.as_str())
    .get_result::<crate::query_rows::ExistsRow>(conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    let recovering = payload.recovery_binding().is_some();
    if recovering {
        if !position.welcomes.is_empty() {
            return Err(fail());
        }
        let signer =
            arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::AccountDevice(
                fact.clone(),
            );
        Box::pin(crate::security_transactions::local_rekey::accept_signed(
            conn,
            event,
            &position.commit,
            &signer,
            &sidecar.controller_account_id.station_id,
            installation,
        ))
        .await?;
    }
    crate::security_transactions::rekey_exclusions::guard_transition(
        conn,
        event,
        &position.welcomes,
        installation,
    )
    .await?;
    if !authorized && !recovering {
        return Err(fail());
    }
    let next = MlsGroupValue {
        current_mls_commit_event_ref: event.event_id.clone(),
        epoch: installation.epoch,
        covered_key_access_revision: payload.covered_key_access_revision(),
        public_tree_ref: payload.ratchet_tree_ref().clone(),
        ..prior
    };
    let commit = &position.commit;
    crate::sidecar_membership_provenance::freeze_original(conn, event, commit, installation)
        .await?;
    freeze_consumed_proposals(conn, event, commit, installation, &key).await?;
    freeze_add_claims(conn, event, commit, &position.welcomes, installation, &key).await?;
    write_group(conn, &key, &next, &installation.public_state, commit).await?;
    store_public_blobs(conn, event, &installation.public_blobs, commit).await?;
    crate::content_endpoint_bindings::install_verified(
        conn,
        event,
        installation,
        &position.welcomes,
    )
    .await?;
    crate::security_transactions::rekey_exclusions::record_isolation(conn, &key).await?;
    // External recovery retains the exact prior leaves until the following
    // Remove. Its intermediate group is never eligible for business data.
    if !(recovering && !authorized)
        && !crate::sidecar_mls_readiness::tree_authorized_in_connection(
            conn,
            &cut,
            &next,
            &installation.public_state,
            None,
        )
        .await?
    {
        return Err(fail());
    }
    crate::sidecar_membership_provenance::close_removed_agents(
        conn,
        &event.scope_ref,
        &old,
        installation,
        &sidecar.controller_account_id,
    )
    .await?;
    let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1 AND state='committed'")
        .bind::<diesel::sql_types::Binary, _>(event.event_id.token_bytes().to_vec())
        .get_result::<EventPkRow>(conn)
        .await
        .map_err(PersistenceError::database)?
        .pk;
    let mut deadlines = Vec::new();
    for welcome in &position.welcomes {
        let delivery = &welcome.delivery;
        let account = delivery
            .recipient_actor_id
            .as_account_id()
            .ok_or_else(fail)?;
        let source = welcome.claim_source.as_ref().ok_or_else(fail)?;
        let proof = &source.claim_attestation;
        if account.station_id != sidecar.controller_account_id.station_id
            || delivery.effective_scope != event.scope_ref
            || delivery.commit_event_ref != event.event_id
            || proof.endpoint != delivery.recipient_endpoint
            || proof.actor_id != delivery.recipient_actor_id
            || proof.claim_id != delivery.keypackage_claim_ref
            || !crate::sidecar_mls_readiness::endpoint_current_in_connection(
                conn,
                account,
                &proof.endpoint,
                &proof.authorization_event_ref,
            )
            .await?
        {
            return Err(fail());
        }
        let claim = welcome.claim.as_ref().ok_or_else(fail)?;
        require_native_welcome_target(conn, welcome).await?;
        deadlines.push(
            require_live_claim(conn, claim, None, false)
                .await?
                .min(proof.expires_at),
        );
        crate::devices::enqueue_mls_welcome_in_connection(
            conn,
            delivery,
            event_pk,
            commit.committed_at,
            Some(position.recipient_queue_capacity),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        bind_claim_welcome_in_connection(conn, claim, delivery).await?;
        crate::realm_fanout::freeze_welcomes_in_connection(conn, event, commit, &[delivery])
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
    }
    require_live_claim_deadlines(conn, &deadlines).await
}

async fn write_group(
    conn: &mut AsyncPgConnection,
    key: &str,
    value: &MlsGroupValue,
    public_state: &[u8],
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let group_id = value
        .effective_scope
        .canonical_mls_group_id()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    sql_query(
        "INSERT INTO mls_group_current_states \
         (realm_id,scope_key,mls_group_id,current_commit_id,current_stream_position,value,public_state,updated_at) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) \
         ON CONFLICT (scope_key) DO UPDATE SET \
           current_commit_id=EXCLUDED.current_commit_id, \
           current_stream_position=EXCLUDED.current_stream_position, \
           value=EXCLUDED.value, public_state=EXCLUDED.public_state, updated_at=EXCLUDED.updated_at",
    )
    .bind::<diesel::sql_types::Nullable<Text>, _>(value.effective_scope.realm_id().map(|id|id.as_str()))
    .bind::<Text, _>(key)
    .bind::<Text, _>(group_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position(commit.stream_position)?)
    .bind::<Jsonb, _>(serde_json::to_value(value).map_err(PersistenceError::database)?)
    .bind::<Binary, _>(public_state)
    .bind::<Timestamptz, _>(commit.committed_at)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(())
}

/// Install the transition of an accepted `ak.mls.genesis` or `ak.mls.commit`
/// and queue every Welcome it carries, after its Event and StreamCommit were
/// written in the same transaction.
#[inline(never)]
pub(crate) fn commit_mls_group_current_state_in_connection<'a>(
    conn: &'a mut AsyncPgConnection,
    transaction: &'a AuthorityCommitTransaction,
    prepared: Option<&'a coland_storage::EventApprovalCommit>,
    missing_approval: &'a mut Option<PersistenceError>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = PersistenceResult<()>> + Send + 'a>> {
    let event = &transaction.event;
    if !matches!(event.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
        return Box::pin(std::future::ready(Ok(())));
    }
    crate::boxed_future(|| {
        commit_mls_group_current_state_in_connection_inner(
            conn,
            transaction,
            prepared,
            missing_approval,
        )
    })
}

async fn commit_mls_group_current_state_in_connection_inner(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    missing_approval: &mut Option<PersistenceError>,
) -> PersistenceResult<()> {
    if matches!(transaction.event.scope_ref, ScopeRef::Call { .. }) {
        return Box::pin(call::realm(conn, transaction)).await;
    }
    let installation =
        crate::boxed_future(|| qualify_mls_group(conn, transaction, prepared, missing_approval))
            .await?;
    crate::boxed_future(|| install_authorized_mls_group(conn, transaction, installation)).await
}

async fn qualify_mls_group<'a>(
    conn: &mut AsyncPgConnection,
    transaction: &'a AuthorityCommitTransaction,
    prepared: Option<&coland_storage::EventApprovalCommit>,
    missing_approval: &mut Option<PersistenceError>,
) -> PersistenceResult<&'a coland_storage::MlsStateInstallation> {
    let event = &transaction.event;
    let commit = &transaction.commit;
    let installation = transaction.mls_state.as_ref().ok_or_else(|| {
        PersistenceError::SchemaViolation(
            "an MLS Event commits only with its verified public transition".to_owned(),
        )
    })?;
    if event.kind == EventKind::MlsCommit
        && event
            .as_mls_commit()
            .map_err(|e| failed_precondition(e.to_string()))?
            .recovery_binding()
            .is_some()
    {
        crate::boxed_future(|| {
            crate::security_transactions::local_rekey::accept(conn, transaction, installation)
        })
        .await?;
        return Ok(installation);
    }
    if installation.recovery_source.is_some() {
        return Err(failed_precondition("unexpected recovery source"));
    }
    if matches!(event.scope_ref, ScopeRef::Call { .. })
        || !matches!(&event.scope_ref, ScopeRef::Realm { .. })
    {
        return Err(PersistenceError::Internal(
            "the MLS effective scope has no supported authority cut".to_owned(),
        ));
    }
    let sidecar_id = crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?;
    let own_pcr_genesis = qualified_pcr_genesis(conn, transaction).await?;
    let scope_member = if own_pcr_genesis {
        true
    } else if let Some(ref sidecar_id) = sidecar_id {
        let source_realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        crate::sidecar_membership_provenance::actor_is_member_in_connection(
            conn,
            &source_realm,
            sidecar_id,
            &event.actor_id,
        )
        .await?
    } else {
        crate::scope_access::scope_member_in_connection(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &event.scope_ref,
            &event.actor_id,
        )
        .await?
    };
    if !own_pcr_genesis && !scope_member {
        return Err(refused(
            ConflictCode::CapabilityDenied,
            "MLS author is not joined to the exact scope",
        ));
    }
    let controller_reconciliation = if let Some(ref sidecar_id) = sidecar_id {
        let source_realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        crate::sidecar_membership_provenance::controller_in_connection(
            conn,
            &source_realm,
            sidecar_id,
        )
        .await?
        .is_some_and(|controller| event.actor_id.as_account_id() == Some(&controller))
    } else {
        false
    };
    if !controller_reconciliation && !own_pcr_genesis {
        if Box::pin(departures::repair(conn, transaction, installation)).await? {
            return Ok(installation);
        }
        let authorization =
            crate::realm_authorization_cut::authorize_capability_gated_event_with_source(
                conn, event, commit, prepared,
            )
            .await;
        match authorization {
            Ok(_) => {}
            Err(error)
                if event.kind == EventKind::MlsCommit
                    && matches!(event.scope_ref, ScopeRef::Realm { .. })
                    && error.conflict_code() == Some(ConflictCode::ApprovalRequired) =>
            {
                // Continue only inside this transaction. A later failed gate
                // takes precedence and the business unit always rolls back.
                *missing_approval = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Ok(installation)
}

/// The validated five-slot unit supplies its authority from the founding pair.
/// It cannot run the ordinary post-founding capability check before the pair exists.
pub(crate) async fn install_direct_genesis(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> PersistenceResult<()> {
    let state = transaction
        .mls_state
        .as_ref()
        .ok_or_else(|| failed_precondition("Direct founding omits verified Genesis state"))?;
    if transaction.event.kind != EventKind::MlsGenesis
        || transaction.commit.stream_position != 4
        || state.epoch != 0
        || state.base.is_some()
        || state.recovery_source.is_some()
        || state.member_principals.len() != 1
        || !state
            .member_principals
            .contains(&transaction.event.actor_id)
    {
        return Err(failed_precondition(
            "Direct founding requires a single founder leaf",
        ));
    }
    Box::pin(install_authorized_mls_group(conn, transaction, state)).await
}

pub(crate) fn genesis_group_value(
    event: &arkret_wire::Event,
    payload: serde_json::Value,
) -> PersistenceResult<MlsGroupValue> {
    let payload: MlsGenesisPayload = serde_json::from_value(payload)
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    let binding = &payload.governance_binding;
    binding
        .validate_for_scope(&event.scope_ref)
        .map_err(binding_mismatch)?;
    Ok(MlsGroupValue {
        effective_scope: event.scope_ref.clone(),
        genesis_event_ref: event.event_id.clone(),
        cipher_suite: payload.cipher_suite.clone(),
        current_mls_commit_event_ref: event.event_id.clone(),
        epoch: binding.next_epoch(),
        current_key_access_revision: binding.key_access_revision(),
        covered_key_access_revision: binding.key_access_revision(),
        public_tree_ref: payload.ratchet_tree_ref.clone(),
    })
}

async fn install_authorized_mls_group(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    installation: &coland_storage::MlsStateInstallation,
) -> PersistenceResult<()> {
    let event = &transaction.event;
    let commit = &transaction.commit;
    let key = scope_key(&event.scope_ref)?;
    let current = locked_group(conn, &key).await?;
    let payload = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    crate::security_transactions::rekey_exclusions::guard_transition(
        conn,
        event,
        &transaction.welcomes,
        installation,
    )
    .await?;
    if installation.recovery_source.is_none() {
        capacity::reserve(event, installation, current.as_ref(), 0)?;
    }
    let next = match event.kind {
        EventKind::MlsGenesis => {
            if current.is_some() {
                return Err(refused(
                    ConflictCode::MlsActivationIrreversible,
                    "the scope's MLS Genesis is already accepted",
                ));
            }
            require_registered_history_access(conn, &event.scope_ref).await?;
            genesis_group_value(event, payload)?
        }
        _ => {
            let current = current
                .ok_or_else(|| failed_precondition("the scope has no accepted MLS Genesis"))?;
            let payload: MlsCommitPayload = serde_json::from_value(payload)
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            let binding = payload.governance_binding();
            binding
                .validate_for_scope(&event.scope_ref)
                .map_err(binding_mismatch)?;
            let base = installation.base.as_ref().ok_or_else(|| {
                PersistenceError::SchemaViolation(
                    "an MLS Commit installs over one verified base".to_owned(),
                )
            })?;
            let group = &current.value;
            if group.current_mls_commit_event_ref != base.current_mls_commit_event_ref
                || group.epoch != base.epoch
                || payload.base_group_state_ref() != &group.current_mls_commit_event_ref
                || payload.base_epoch() != group.epoch
            {
                return Err(binding_mismatch(
                    "the Commit base is not the scope's current MLS group",
                ));
            }
            if binding.key_access_revision() != group.current_key_access_revision
                || payload.covered_key_access_revision() != group.current_key_access_revision
            {
                return Err(binding_mismatch(
                    "the Commit binding does not name the scope's current key-access revision",
                ));
            }
            if group.current_key_access_revision > group.covered_key_access_revision {
                departures::require_exclusion(conn, &key, group, transaction, installation).await?;
            }
            // A consumed claim identifies exactly one accepted Add. Its original
            // leaf allocation will also be stale after that Add, so resolve the
            // durable claim winner before evaluating a replacement proposal.
            if !transaction.welcomes.is_empty() {
                let claims: Vec<_> = transaction
                    .welcomes
                    .iter()
                    .map(|welcome| welcome.delivery.keypackage_claim_ref.to_string())
                    .collect();
                let reused = sql_query("SELECT EXISTS(SELECT 1 FROM mls_roster_add_claims WHERE scope_key=$3 AND claim_id=ANY($1) AND commit_event_ref<>$2) AS present")
                    .bind::<diesel::sql_types::Array<Text>,_>(&claims)
                    .bind::<Text,_>(event.event_id.as_str())
                    .bind::<Text, _>(&key)
                      .get_result::<crate::query_rows::ExistsRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
                if reused {
                    return Err(PersistenceError::Conflict(format!(
                        "{}: claim already serves a different Add",
                        ConflictCode::DuplicateConflict
                    )));
                }
            }
            crate::boxed_future(|| {
                leaf_replacement::check_grants(conn, transaction, installation, group, &key)
            })
            .await?;
            MlsGroupValue {
                current_mls_commit_event_ref: event.event_id.clone(),
                epoch: payload.next_epoch(),
                covered_key_access_revision: payload.covered_key_access_revision(),
                public_tree_ref: payload.ratchet_tree_ref().clone(),
                ..group.clone()
            }
        }
    };
    if next.epoch != installation.epoch {
        return Err(binding_mismatch(
            "the installed public state is not at the Commit's epoch",
        ));
    }
    if let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?
    {
        let source_realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        let controller = crate::sidecar_membership_provenance::controller_in_connection(
            conn,
            &source_realm,
            sidecar_id,
        )
        .await?
        .ok_or_else(|| failed_precondition("Sidecar controller is unavailable"))?;
        // A deployment that is both H and G still performs both duties. A
        // remote G must never infer H ownership from a missing native PCR.
        if crate::sidecar_access::is_owning_station_in_connection(conn, &controller).await? {
            let binding = if event.kind == EventKind::MlsGenesis {
                event
                    .as_mls_genesis()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                    .governance_binding
            } else {
                event
                    .as_mls_commit()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                    .governance_binding()
                    .clone()
            };
            let cut = if event.kind == EventKind::MlsCommit
                && transaction.welcomes.is_empty()
                && installation.member_principals.len() == 1
                && installation
                    .member_principals
                    .contains(&arkret_wire::ActorId::account(controller.clone()))
                && event.actor_id.as_account_id() == Some(&controller)
                && installation.recovery_source.is_none()
            {
                binding
                    .validate_for_scope(&event.scope_ref)
                    .map_err(binding_mismatch)?;
                crate::sidecar_membership_provenance::owner_only_cut(
                    conn,
                    &source_realm,
                    sidecar_id,
                    &controller,
                )
                .await?
            } else {
                crate::sidecar_authority_cut::validate_mls_binding_in_connection(
                    conn,
                    &binding,
                    &controller,
                )
                .await?
            };
            if !crate::sidecar_mls_readiness::tree_authorized_in_connection(
                conn,
                &cut,
                &next,
                &installation.public_state,
                Some(transaction),
            )
            .await?
            {
                return Err(binding_mismatch(
                    "the Sidecar post-transition tree retains an unauthorized Actor or historical endpoint",
                ));
            }
        }
    }
    let deadlines = crate::boxed_future(|| {
        fresh_claim_deadlines_in_connection(conn, transaction, FirstAddPhase::Bind)
    })
    .await?;
    require_live_claim_deadlines(conn, &deadlines).await?;
    crate::sidecar_membership_provenance::freeze_in_connection(conn, transaction, installation)
        .await?;
    if event.kind == EventKind::MlsGenesis {
        sql_query(
            "INSERT INTO mls_admission_clocks(realm_id,governance_generation,floor_at)
            VALUES ($1,$2,$3) ON CONFLICT (realm_id) DO NOTHING",
        )
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .bind::<BigInt, _>(
            i64::try_from(commit.governance_generation).map_err(PersistenceError::database)?,
        )
        .bind::<Timestamptz, _>(commit.committed_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    } else if !transaction.welcomes.is_empty() {
        let updated = sql_query(
            "UPDATE mls_admission_clocks SET floor_at=$3
            WHERE realm_id=$1 AND governance_generation=$2 AND floor_at<=$3",
        )
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .bind::<BigInt, _>(
            i64::try_from(commit.governance_generation).map_err(PersistenceError::database)?,
        )
        .bind::<Timestamptz, _>(commit.committed_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if updated != 1 {
            return Err(failed_precondition(
                "Add admission precedes its durable governance floor",
            ));
        }
    }
    write_group(conn, &key, &next, &installation.public_state, commit).await?;
    if event.kind == EventKind::MlsCommit {
        freeze_consumed_proposals(conn, event, commit, installation, &key).await?;
        freeze_add_claims(
            conn,
            event,
            commit,
            &transaction.welcomes,
            installation,
            &key,
        )
        .await?;
    }
    store_public_blobs(conn, event, &installation.public_blobs, commit).await?;
    crate::content_endpoint_bindings::install_in_connection(conn, transaction).await?;
    if event.kind == EventKind::MlsCommit {
        crate::security_transactions::rekey_exclusions::record_isolation(conn, &key).await?;
    }
    crate::direct_conversation_admission::record_group_state_in_connection(
        conn,
        event,
        &installation.member_principals,
    )
    .await?;
    if transaction.welcomes.is_empty() {
        return Ok(());
    }
    let token = ids::parse_event_id(event.event_id.as_str()).ok_or_else(|| {
        PersistenceError::SchemaViolation("MLS Commit Event id is not canonical".to_owned())
    })?;
    let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1")
        .bind::<diesel::sql_types::Binary, _>(token.to_vec())
        .get_result::<EventPkRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?
        .pk;
    for welcome in &transaction.welcomes {
        require_joined_recipient(
            conn,
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
            &event.scope_ref,
            &welcome.delivery.recipient_actor_id,
        )
        .await?;
        // A remote recipient's Welcome rides the Commit's committed
        // replication; `crate::realm_fanout` writes it into that intent.
        let Some(claim) = welcome.claim.as_ref() else {
            continue;
        };
        require_native_welcome_target(conn, welcome).await?;
        require_live_claim(conn, claim, None, false).await?;
        crate::devices::enqueue_mls_welcome_in_connection(
            conn,
            &welcome.delivery,
            event_pk,
            commit.committed_at,
            Some(transaction.recipient_queue_capacity),
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        bind_claim_welcome_in_connection(conn, claim, &welcome.delivery).await?;
        crate::realm_fanout::freeze_welcomes_in_connection(
            conn,
            event,
            commit,
            &[&welcome.delivery],
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    }
    Ok(())
}

/// Freeze the native H proof together with the accepted RFC leaf and MLS head.
async fn freeze_add_claims(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
    installation: &coland_storage::MlsStateInstallation,
    scope: &str,
) -> PersistenceResult<()> {
    for proposal in installation
        .consumed_proposals
        .iter()
        .filter(|p| p.proposal_type == 1)
    {
        let leaf =
            arkret_mls::verify_add_proposal_leaf_at(&proposal.proposal_wire, commit.committed_at)
                .map_err(binding_mismatch)?;
        let mut sources = welcomes
            .iter()
            .filter_map(|w| Some((w.claim_source.as_ref()?, w.claim_bundle.as_ref())))
            .filter(|(s, _)| {
                s.claim_attestation.leaf_signature_key_base64url == leaf.leaf_signature_key
            });
        let (source, bundle) = sources
            .next()
            .ok_or_else(|| failed_precondition("Add has no claim for its RFC leaf"))?;
        let claim = &source.claim_attestation;
        let issuer = leaf
            .actor_id
            .fixed_route_service_id()
            .unwrap_or(&claim.issuer_station_id);
        arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
            claim,
            issuer,
            &source.claim_issuer_resolution,
        )
        .map_err(|e| refused(ConflictCode::SignatureInvalid, e))?;
        if sources.next().is_some()
            || claim.actor_id != leaf.actor_id
            || claim.keypackage_ref.as_str()
                != arkret_canonical::sha256_digest(&leaf.key_package_bytes)
            || claim.intended_scope != event.scope_ref
            || !claim.covers_commit(commit.committed_at)
            || !claim.is_live_at(arkret_canonical::Timestamp::now())
        {
            return Err(failed_precondition(
                "Add claim differs from the accepted proposal or admission cut",
            ));
        }
        let record = arkret_models_kernel::mls_roster_authority::MlsRosterRecord::Add {
            committed_at: commit.committed_at,
            commit_event_ref: event.event_id.clone(),
            commit_stream_position: commit.stream_position,
            epoch: installation.epoch,
            consumed_proposal_ordinal: proposal.ordinal,
            sender_actor_id: proposal.sender_leaf.actor_id.clone(),
            proposal_wire_base64url: arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode(&proposal.proposal_wire),
            )
            .map_err(binding_mismatch)?,
            claim_attestation: claim.clone(),
            claim_issuer_resolution_digest:
                arkret_models_kernel::mls_roster_authority::resolution_digest(
                    &source.claim_issuer_resolution,
                )
                .map_err(PersistenceError::wire_validation)?,
        };
        let stored_bundle;
        let entry = match (&claim.endpoint_bundle_ref, bundle) {
            (Some(id), Some(entry)) if id == &entry.endpoint_bundle_ref => {
                std::slice::from_ref(entry)
            }
            (Some(id), None) => {
                stored_bundle = crate::endpoint_authority::by_id_in_connection(conn, id).await?;
                std::slice::from_ref(&stored_bundle)
            }
            (None, None) => &[],
            _ => return Err(failed_precondition("Add roster endpoint bundle mismatch")),
        };
        require_roster_page_budget(&record, entry, &source.claim_issuer_resolution)?;
        if bundle.is_some() {
            crate::endpoint_authority::retain_claim_endpoint(
                conn,
                claim,
                &leaf.key_package_bytes,
                bundle,
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
        }
        let stored = sql_query("INSERT INTO mls_roster_add_claims
            (scope_key,commit_event_ref,consumed_proposal_ordinal,claim_id,claim_attestation,claim_issuer_resolution)
            VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
            .bind::<Text,_>(scope).bind::<Text,_>(event.event_id.as_str())
            .bind::<BigInt,_>(i64::try_from(proposal.ordinal).map_err(PersistenceError::database)?)
            .bind::<Text,_>(claim.claim_id.as_str()).bind::<Jsonb,_>(serde_json::json!(claim))
            .bind::<Jsonb,_>(serde_json::json!(source.claim_issuer_resolution))
            .execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if stored != 1 {
            return Err(refused(
                ConflictCode::DuplicateConflict,
                "Add claim already won in this scope",
            ));
        }
    }
    Ok(())
}

/// All reserved JSON values are represented by a single zero byte before substitution.
pub(crate) fn require_roster_page_budget(
    record: &arkret_models_kernel::mls_roster_authority::MlsRosterRecord,
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
) -> PersistenceResult<()> {
    let (peer, own) = arkret_models_kernel::mls_roster_authority::roster_page_bounds(
        std::slice::from_ref(record),
        bundles,
        std::slice::from_ref(resolution),
    )
    .map_err(PersistenceError::wire_validation)?;
    use arkret_models_kernel::mls_roster_authority::{
        MLS_ROSTER_PEER_BYTES, MLS_ROSTER_SELF_BYTES,
    };
    if peer > MLS_ROSTER_PEER_BYTES || own > MLS_ROSTER_SELF_BYTES {
        return Err(failed_precondition(
            "a singleton roster record exceeds the page budget",
        ));
    }
    Ok(())
}

/// The first PCR MLS leaf is the actual Human Device, including the explicitly
/// delegated controller of an Agent PCR. Both branches verify the current
/// Device proof and accept only a single-leaf Genesis in the exact PCR.
async fn qualified_pcr_genesis(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
) -> PersistenceResult<bool> {
    let event = &transaction.event;
    if event.kind != EventKind::MlsGenesis
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
    {
        return Ok(false);
    }
    let governance = crate::pcr_private_authority::accepted_governance(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let (actor, endpoint, authorization) = match &governance {
        arkret_wire::GenesisGovernance::Human(_) => {
            crate::content_endpoint_bindings::home_human_device_producer(conn, transaction, None)
                .await?
        }
        arkret_wire::GenesisGovernance::Agent(agent) => {
            governance
                .validate_current(
                    &transaction.expected_authority.service_id,
                    transaction.expected_authority.generation,
                )
                .map_err(|e| failed_precondition(e.to_string()))?;
            let controller = event
                .executed_by
                .as_ref()
                .and_then(|a| a.as_account_id())
                .ok_or_else(|| {
                    failed_precondition("Agent PCR Genesis requires its native controller Device")
                })?;
            let (controller_pcr, provision, _) =
                crate::agent_provisioning::declared_agent_provision_in_connection(
                    conn,
                    &event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                )
                .await
                .map_err(crate::PgTransactionError::into_persistence)?
                .ok_or_else(|| failed_precondition("Agent PCR has no custody provision"))?;
            if event.actor_id.as_account_id() != Some(agent)
                || agent == controller
                || controller.station_id != agent.station_id
                || provision.agent_id != agent.principal_id
                || provision.principal_control_realm_id
                    != event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?
                || provision.controller_principal_id != controller.principal_id
                || event.authorization_ref.as_ref().map(|r| r.as_str())
                    != Some(provision.principal_control_realm_id.event_id().as_str())
            {
                return Err(failed_precondition(
                    "Agent PCR Genesis differs from its accepted control delegation",
                ));
            }
            crate::pcr_private_authority::require_active_human_account(conn, controller).await?;
            if crate::agent_interaction_current_states::owned_provenance_in_connection(
                conn,
                agent,
                controller,
                arkret_canonical::Timestamp::now(),
                true,
            )
            .await?
            .is_none()
            {
                return Err(failed_precondition(
                    "Agent PCR creator has no current controller binding",
                ));
            }
            let device = event
                .account_device_producer()
                .map_err(|e| failed_precondition(e.to_string()))?
                .filter(|d| &d.account_id == controller)
                .ok_or_else(|| {
                    failed_precondition("Agent PCR creator must be the actual controller Device")
                })?;
            let (cut, _) = crate::actor_profiles::verify_device_signer_in_connection(
                conn,
                event,
                controller,
                &device.device_id,
                &controller_pcr,
                arkret_canonical::Timestamp::now(),
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .digest_suite_code()
                    .digest_suite(),
                "Agent PCR MLS Genesis",
            )
            .await
            .map_err(crate::PgTransactionError::into_persistence)?;
            let accepted = cut.authority.authorization.ok_or_else(|| {
                failed_precondition("controller Device has no current authorization")
            })?;
            (
                arkret_wire::ActorId::account(controller.clone()),
                arkret_wire::EndpointId::Device {
                    device_id: device.device_id,
                },
                accepted.event_id,
            )
        }
        _ => return Ok(false),
    };
    let payload: MlsGenesisPayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(PersistenceError::database)?;
    let installation = transaction
        .mls_state
        .as_ref()
        .ok_or_else(|| failed_precondition("PCR Genesis has no verified public state"))?;
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &installation.public_state,
        event
            .scope_ref
            .canonical_mls_group_id()
            .map_err(PersistenceError::database)?
            .as_str(),
        0,
    )
    .map_err(PersistenceError::database)?;
    let leaves = tracker.leaves().map_err(PersistenceError::database)?;
    if payload.creator_leaf_authority.endpoint != endpoint
        || payload.creator_leaf_authority.authorization_event_ref != authorization
        || leaves.len() != 1
        || leaves[0].actor_id != actor
        || leaves[0].signature_key != payload.creator_leaf_authority.leaf_signature_key_base64url
        || installation.member_principals.len() != 1
        || !installation.member_principals.contains(&actor)
        || !transaction.welcomes.is_empty()
        || !installation.consumed_proposals.is_empty()
    {
        return Err(failed_precondition(
            "PCR Genesis differs from its native Human creator endpoint",
        ));
    }
    Ok(true)
}

async fn freeze_consumed_proposals(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    installation: &coland_storage::MlsStateInstallation,
    key: &str,
) -> PersistenceResult<()> {
    for proposal in &installation.consumed_proposals {
        let before = proposal.target_before.as_ref();
        let after = proposal.target_after.as_ref();
        let before_actor = before
            .map(|leaf| serde_json::to_value(&leaf.actor_id))
            .transpose()
            .map_err(PersistenceError::database)?;
        let after_actor = after
            .map(|leaf| serde_json::to_value(&leaf.actor_id))
            .transpose()
            .map_err(PersistenceError::database)?;
        sql_query(
            "INSERT INTO mls_consumed_proposal_provenance \
             (realm_id,scope_key,commit_event_ref,commit_stream_position,epoch,consumed_proposal_ordinal,\
              proposal_type,proposal_wire,proposal_ref,sender_actor_id,sender_leaf_index,sender_signature_key,\
              target_before_actor_id,target_before_leaf_index,target_before_signature_key,\
              target_after_actor_id,target_after_leaf_index,target_after_signature_key,created_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
        )
        .bind::<diesel::sql_types::Nullable<Text>, _>(event.scope_ref.realm_id().map(|id|id.as_str()))
        .bind::<Text, _>(key)
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<BigInt, _>(position(commit.stream_position)?)
        .bind::<BigInt, _>(position(installation.epoch)?)
        .bind::<BigInt, _>(position(proposal.ordinal)?)
        .bind::<Integer, _>(i32::from(proposal.proposal_type))
        .bind::<Binary, _>(&proposal.proposal_wire)
        .bind::<Binary, _>(&proposal.proposal_ref)
        .bind::<Jsonb, _>(
            serde_json::to_value(&proposal.sender_leaf.actor_id)
                .map_err(PersistenceError::database)?,
        )
        .bind::<BigInt, _>(i64::from(proposal.sender_leaf.leaf_index))
        .bind::<Text, _>(proposal.sender_leaf.signature_key.as_str())
        .bind::<Nullable<Jsonb>, _>(before_actor)
        .bind::<Nullable<BigInt>, _>(before.map(|leaf| i64::from(leaf.leaf_index)))
        .bind::<Nullable<Text>, _>(before.map(|leaf| leaf.signature_key.as_str()))
        .bind::<Nullable<Jsonb>, _>(after_actor)
        .bind::<Nullable<BigInt>, _>(after.map(|leaf| i64::from(leaf.leaf_index)))
        .bind::<Nullable<Text>, _>(after.map(|leaf| leaf.signature_key.as_str()))
        .bind::<Timestamptz, _>(commit.committed_at)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    Ok(())
}

/// encryption-and-audit.md §2.2 (cross-station recipient): in the
/// replica transaction of an `ak.mls.commit`, queue each Welcome whose claim
/// the serving layer re-verified against this Station's own ledger, and bind
/// the claim to it. Each Welcome stands alone: one whose recipient is no
/// joined member here, whose claim is no longer live or already bound to
/// another Welcome, or whose endpoint cannot receive it is not queued, only
/// logged, and never blocks the replica. A Welcome already queued and bound
/// by an earlier attempt is left as it is. Replicated Welcomes count toward
/// but are never refused by the endpoint capacity.
pub(crate) async fn queue_replicated_welcomes_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    welcomes: &[coland_storage::VerifiedMlsWelcome],
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if welcomes.is_empty() {
        return Ok(());
    }
    if event.kind != EventKind::MlsCommit {
        return Err(PersistenceError::SchemaViolation(
            "replicated Welcomes accompany only an ak.mls.commit".to_owned(),
        ));
    }
    let token = ids::parse_event_id(event.event_id.as_str()).ok_or_else(|| {
        PersistenceError::SchemaViolation("MLS Commit Event id is not canonical".to_owned())
    })?;
    let event_pk = sql_query("SELECT pk FROM canonical_events WHERE id=$1")
        .bind::<diesel::sql_types::Binary, _>(token.to_vec())
        .get_result::<EventPkRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| {
            PersistenceError::Internal("a replicated Commit holds no Event bytes".to_owned())
        })?
        .pk;
    for welcome in welcomes {
        // A refused Welcome must roll back its own queue/binding/outbox rows,
        // while the already accepted source Commit remains installed.
        let attempt = conn
            .transaction::<_, crate::PgTransactionError, _>(async move |conn| {
                queue_one_replicated_welcome(conn, event, commit, event_pk, welcome, at)
                    .await
                    .map_err(crate::PgTransactionError::from)
            })
            .await
            .map_err(crate::PgTransactionError::into_persistence);
        match attempt {
            Ok(()) => {}
            // Lock contention leaves the native cut undecided. The peer must
            // replay the exact item before its transport receipt is committed.
            Err(error) if error.conflict_code() == Some(ConflictCode::TemporarilyUnavailable) => {
                return Err(error);
            }
            Err(PersistenceError::Conflict(detail) | PersistenceError::SchemaViolation(detail)) => {
                tracing::warn!(
                    welcome_id = %welcome.delivery.welcome_id.as_str(),
                    %detail,
                    "replicated MLS Welcome not queued"
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn queue_one_replicated_welcome(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    event_pk: i64,
    welcome: &coland_storage::VerifiedMlsWelcome,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let delivery = &welcome.delivery;
    let claim = welcome.claim.as_ref().ok_or_else(|| {
        PersistenceError::Internal("a replicated Welcome carries its local claim".to_owned())
    })?;
    if delivery.commit_event_ref != event.event_id
        || *delivery
            .effective_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event_realm_id
    {
        return Err(PersistenceError::SchemaViolation(
            "a replicated Welcome names another Commit".to_owned(),
        ));
    }
    require_joined_recipient(
        conn,
        &event_realm_id,
        &event.scope_ref,
        &delivery.recipient_actor_id,
    )
    .await?;
    let source = welcome
        .claim_source
        .as_ref()
        .ok_or_else(|| failed_precondition("replicated Welcome lacks its native H proof"))?;
    let proof = &source.claim_attestation;
    if proof.claim_id != delivery.keypackage_claim_ref
        || proof.endpoint != delivery.recipient_endpoint
        || proof.actor_id != delivery.recipient_actor_id
        || proof.intended_scope != event.scope_ref
        || proof.requester_actor_id != event.actor_id
        || commit.committed_at >= proof.expires_at
    {
        return Err(failed_precondition(
            "replicated Welcome differs from its timely accepted claim",
        ));
    }
    let key = scope_key(&event.scope_ref)?;
    let genesis = sql_query("SELECT to_jsonb(genesis_event_ref) AS payload FROM mls_replica_genesis_provenance
        WHERE scope_key=$1 UNION SELECT value->'genesis_event_id' FROM mls_group_current_states WHERE scope_key=$1")
        .bind::<Text,_>(&key).get_results::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let [genesis] = genesis.as_slice() else {
        return Err(refused(
            ConflictCode::TemporarilyUnavailable,
            "replicated Welcome awaits a unique Genesis",
        ));
    };
    let genesis =
        serde_json::from_value(genesis.payload.clone()).map_err(PersistenceError::database)?;
    if proof.source_station_id.as_str() != claim.source_id
        || proof.claim_request_token.as_str() != claim.claim_request_token
        || proof.request_digest.as_str() != claim.request_digest
    {
        return Err(binding_mismatch(
            "replicated claim differs from its original local allocation",
        ));
    }
    // Lock the H ledger before recording a winner. A stale verifier cannot revive an
    // already closed batch or replace an entry with another signed claim from H.
    let original = sql_query("SELECT EXISTS(SELECT 1 FROM jsonb_array_elements(outcome->'claims') e
            WHERE e->>'claim_id'=$4 AND e->'claim_attestation'=$5) AS present
        FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_token=$2 AND request_digest=$3 FOR UPDATE")
        .bind::<Text,_>(&claim.source_id).bind::<Text,_>(&claim.claim_request_token).bind::<Text,_>(&claim.request_digest)
        .bind::<Text,_>(proof.claim_id.as_str()).bind::<Jsonb,_>(serde_json::json!(proof))
        .get_result::<crate::ExistsRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if !original.is_some_and(|row| row.present) {
        return Err(binding_mismatch(
            "replicated Welcome differs from its retained H claim batch",
        ));
    }
    let digest = arkret_canonical::canonical_sha256(proof).map_err(PersistenceError::database)?;
    // Even a superseded recipient with no queue entry consumes this slot.
    claim_physical_slot(conn, claim, proof.claim_id.as_str()).await?;
    let kept = sql_query("INSERT INTO mls_recipient_claim_winners AS w
        (source_id,claim_request_token,claim_id,claim_digest,commit_event_ref) VALUES($1,$2,$3,$4,$5)
        ON CONFLICT(claim_id) DO UPDATE SET claim_id=EXCLUDED.claim_id
        WHERE (w.source_id,w.claim_request_token,w.claim_digest,w.commit_event_ref)=
              (EXCLUDED.source_id,EXCLUDED.claim_request_token,EXCLUDED.claim_digest,EXCLUDED.commit_event_ref)")
        .bind::<Text,_>(&claim.source_id).bind::<Text,_>(&claim.claim_request_token)
        .bind::<Text,_>(proof.claim_id.as_str()).bind::<Text,_>(&digest).bind::<Text,_>(event.event_id.as_str())
        .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if kept != 1 {
        return Err(refused(
            ConflictCode::DuplicateConflict,
            "replicated claim already has a different winning Commit",
        ));
    }
    crate::content_endpoint_history::record_native_claim(conn, &genesis, &event.event_id, proof)
        .await?;
    if claim_welcome_binding_in_connection(conn, delivery.keypackage_claim_ref.as_str())
        .await?
        .is_some()
    {
        bind_claim_welcome_in_connection(conn, claim, delivery).await?;
        return Ok(());
    }
    require_native_welcome_target(conn, welcome).await?;
    if is_frozen_recovery_claim(conn, welcome, claim, &proof.authorization_event_ref).await? {
        // The governor accepted this Add while its claim was live. Reconcile
        // the winning original without creating a Welcome delivery or an ACK
        // binding for the superseded Device.
        require_live_claim(conn, claim, Some(commit.committed_at), true).await?;
        return Ok(());
    }
    require_live_claim(conn, claim, Some(commit.committed_at), false).await?;
    crate::devices::enqueue_mls_welcome_in_connection(conn, delivery, event_pk, at, None)
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
    bind_claim_welcome_in_connection(conn, claim, delivery).await?;
    if welcome.applet_device_scope_guard.is_some() {
        // Queue/outbox writers may wait while temporal sources expire. Refuse
        // only this delivery at the replica's existing savepoint.
        crate::boxed_future(|| require_native_welcome_target(conn, welcome)).await?;
    }
    Ok(())
}

async fn is_frozen_recovery_claim(
    conn: &mut AsyncPgConnection,
    welcome: &coland_storage::VerifiedMlsWelcome,
    claim: &coland_storage::MlsWelcomeClaimLedgerKey,
    original_authorization: &arkret_wire::EventId,
) -> PersistenceResult<bool> {
    let delivery = &welcome.delivery;
    if !matches!(
        delivery.recipient_endpoint,
        arkret_wire::EndpointId::Device { .. }
    ) || !crate::content_recovery_fence::locked_active(conn, &delivery.recipient_actor_id)
        .await?
    {
        return Ok(false);
    }
    let origin = serde_json::json!({
        "source_id": claim.source_id,
        "claim_request_token": claim.claim_request_token,
        "request_digest": claim.request_digest,
    });
    let held = sql_query(
        "SELECT s.source AS payload FROM content_recovery_episodes e
         JOIN content_recovery_census_sources s USING (authorization_event_ref)
         WHERE e.actor_id=$1 AND e.security_completed_at IS NULL
           AND e.authorization_event_ref <> $2 AND s.effective_scope=$3
           AND s.source_kind='incoming_claim' AND s.source=$4 LIMIT 1 FOR SHARE OF e",
    )
    .bind::<Jsonb, _>(serde_json::json!(delivery.recipient_actor_id))
    .bind::<Text, _>(original_authorization.as_str())
    .bind::<Jsonb, _>(serde_json::json!(delivery.effective_scope))
    .bind::<Jsonb, _>(origin)
    .get_result::<crate::JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    Ok(held.is_some())
}

async fn claim_welcome_binding_in_connection(
    conn: &mut AsyncPgConnection,
    claim_id: &str,
) -> PersistenceResult<Option<String>> {
    #[derive(QueryableByName)]
    struct BoundRow {
        #[diesel(sql_type = Text)]
        welcome_id: String,
    }
    Ok(
        sql_query("SELECT welcome_id FROM keypackage_claim_welcome_bindings WHERE claim_id=$1")
            .bind::<Text, _>(claim_id)
            .get_result::<BoundRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(|row| row.welcome_id),
    )
}

async fn claim_physical_slot(
    conn: &mut AsyncPgConnection,
    claim: &coland_storage::MlsWelcomeClaimLedgerKey,
    claim_id: &str,
) -> PersistenceResult<()> {
    // CAS the shared physical slot before binding a Welcome. A sibling
    // can neither replace a winner nor masquerade as its exact retry.
    let slot = sql_query(
        "SELECT to_jsonb(a.keypackage_id) AS payload
        FROM mls_post_join_allocations a JOIN peer_keypackage_claims p USING(keypackage_id)
        WHERE p.source_id=$1 AND p.claim_request_token=$2 FOR UPDATE OF a",
    )
    .bind::<Text, _>(&claim.source_id)
    .bind::<Text, _>(&claim.claim_request_token)
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if let Some(slot) = slot {
        let bound = sql_query(
            "UPDATE mls_post_join_allocations SET winning_claim_id=$2
            WHERE keypackage_id=$1 AND (winning_claim_id IS NULL OR winning_claim_id=$2)",
        )
        .bind::<Text, _>(
            slot.payload
                .as_str()
                .ok_or_else(|| failed_precondition("invalid physical package slot"))?,
        )
        .bind::<Text, _>(claim_id)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if bound != 1 {
            return Err(refused(
                ConflictCode::DuplicateConflict,
                "another claim won the physical package slot",
            ));
        }
        // Retain every original for its requester and signed closure, but
        // never expose a losing sibling as available for another Add.
        sql_query(
            "UPDATE peer_keypackage_claims SET state='revoked',
                updated_at=floor(extract(epoch FROM clock_timestamp()))::bigint
            WHERE keypackage_id=$1 AND state='claimed' AND key_package_use='single_use'
              AND (source_id,claim_request_token) <> ($2,$3)",
        )
        .bind::<Text, _>(
            slot.payload
                .as_str()
                .ok_or_else(|| failed_precondition("invalid physical package slot"))?,
        )
        .bind::<Text, _>(&claim.source_id)
        .bind::<Text, _>(&claim.claim_request_token)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    Ok(())
}

/// device-lifecycle.md §9.2.3: record, in the transaction
/// that queues `welcome`, the one Welcome binding of its claim on that
/// claim's ledger row. The same delivery replayed leaves the binding as it
/// is; any other delivery naming an already bound claim reuses the claim and
/// is `duplicate_conflict`.
pub(crate) async fn bind_claim_welcome_in_connection(
    conn: &mut AsyncPgConnection,
    claim: &coland_storage::MlsWelcomeClaimLedgerKey,
    welcome: &arkret_wire::MlsWelcomeDelivery,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct BindingRow {
        #[diesel(sql_type = Text)]
        source_id: String,
        #[diesel(sql_type = Text)]
        claim_request_token: String,
        #[diesel(sql_type = Text)]
        welcome_id: String,
        #[diesel(sql_type = Text)]
        welcome_digest: String,
        #[diesel(sql_type = Text)]
        commit_event_ref: String,
    }
    claim_physical_slot(conn, claim, welcome.keypackage_claim_ref.as_str()).await?;
    let digest = welcome
        .durable_receipt_digest()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
    sql_query(
        "INSERT INTO keypackage_claim_welcome_bindings \
         (claim_id,source_id,claim_request_token,welcome_id,welcome_digest,commit_event_ref) \
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(welcome.keypackage_claim_ref.as_str())
    .bind::<Text, _>(&claim.source_id)
    .bind::<Text, _>(&claim.claim_request_token)
    .bind::<Text, _>(welcome.welcome_id.as_str())
    .bind::<Text, _>(digest.as_str())
    .bind::<Text, _>(welcome.commit_event_ref.as_str())
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let bound = sql_query(
        "SELECT source_id,claim_request_token,welcome_id,welcome_digest,commit_event_ref \
         FROM keypackage_claim_welcome_bindings WHERE claim_id=$1",
    )
    .bind::<Text, _>(welcome.keypackage_claim_ref.as_str())
    .get_result::<BindingRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let same = bound.is_some_and(|row| {
        row.source_id == claim.source_id
            && row.claim_request_token == claim.claim_request_token
            && row.welcome_id == welcome.welcome_id.as_str()
            && row.welcome_digest == digest.as_str()
            && row.commit_event_ref == welcome.commit_event_ref.as_str()
    });
    if !same {
        return Err(refused(
            ConflictCode::DuplicateConflict,
            "the KeyPackage claim is already bound to another Welcome",
        ));
    }
    Ok(())
}

/// Publish the verified GroupInfo and ratchet tree in the accepting transaction.
async fn store_public_blobs(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    blobs: &[coland_storage::MlsPublicBlob],
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    for blob in blobs {
        if !blob.blob_ref.matches_bytes(&blob.bytes) {
            return Err(PersistenceError::Conflict(
                "digest_mismatch: MLS public Blob differs from its signed ref".into(),
            ));
        }
        let written = sql_query(
            "INSERT INTO blobs \
             (id,sha256,media_type,filename,uploaded_by,realm_id,size_bytes, \
              storage_backend,storage_key,mls_public_bytes,payload,legal_hold,redacted,visibility,created_at) \
             VALUES ($1,$2,'application/octet-stream',NULL,$3,$4,$5,$6,$7,$9, \
                     jsonb_build_object('encryption',null,'scope_ref',$10::jsonb),FALSE,FALSE,'realm_bound',$8) \
             ON CONFLICT (id) DO UPDATE SET mls_public_bytes = EXCLUDED.mls_public_bytes \
             WHERE NOT blobs.redacted AND blobs.storage_backend <> 'recovery_inventory' \
                 AND blobs.payload->'scope_ref'=EXCLUDED.payload->'scope_ref' AND NULLIF(blobs.payload->'encryption','null'::jsonb) IS NULL \
                 AND blobs.sha256 = EXCLUDED.sha256 AND blobs.size_bytes = EXCLUDED.size_bytes \
                 AND (blobs.mls_public_bytes IS NULL OR blobs.mls_public_bytes = EXCLUDED.mls_public_bytes)",
        )
        .bind::<Text, _>(blob.blob_ref.as_str())
        .bind::<Text, _>(arkret_canonical::sha256_hex(&blob.bytes))
        .bind::<Text, _>(crate::mls::actor_index(&event.actor_id)?)
        .bind::<diesel::sql_types::Nullable<Text>,_>(event.scope_ref.realm_id().map(|id|id.as_str()))
        .bind::<BigInt, _>(blob.bytes.len() as i64)
        .bind::<Text, _>(coland_storage::MLS_PUBLIC_STORAGE_BACKEND)
        .bind::<Text, _>(blob.storage_key())
        .bind::<Timestamptz, _>(commit.committed_at)
        .bind::<Binary, _>(&blob.bytes)
        .bind::<Jsonb,_>(serde_json::json!(commit.stream_ref.scope_ref()))
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if written != 1 {
            return Err(failed_precondition(
                "existing Blob cannot hold the signed MLS publication",
            ));
        }
    }
    Ok(())
}

/// realm-and-space.md §2.3.A: both registered history policies permit Genesis.
/// Content history delivery and root durability remain independent gates.
async fn require_registered_history_access(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
) -> PersistenceResult<()> {
    // Sidecar has no editable history_access facet. Its independent MLS and
    // consumed endpoint admission establish its private security boundary.
    if crate::sidecar_authority_cut::private_id(conn, scope)
        .await?
        .is_some()
    {
        return Ok(());
    }
    let history = match scope {
        // Direct's immutable since_join policy is on its Realm Genesis.
        // No mutable settings Event precedes its fifth founding slot.
        ScopeRef::Realm { realm_id } => sql_query(
            "SELECT CASE WHEN state_family='realm_genesis' THEN value->'initial_history_access'
                ELSE value->'history_access' END AS value
             FROM realm_bootstrap_current_states WHERE realm_id=$1 AND
             (state_family='realm_settings' OR (state_family='realm_genesis'
                AND value->>'purpose'='direct_conversation' AND value->>'initial_history_access'='since_join'))
             ORDER BY state_family LIMIT 1 FOR SHARE")
            .bind::<Text, _>(realm_id.as_str()).get_result::<HistoryAccessRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?,
        _ => None,
    };
    if !matches!(
        history.as_ref().and_then(|row| row.value.as_str()),
        Some("since_join" | "all_history_for_current_members")
    ) {
        return Err(failed_precondition(
            "MLS activation requires a registered scope history_access policy",
        ));
    }
    Ok(())
}

/// A Welcome belongs to the exact scope's current membership intersection.
async fn require_joined_recipient(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    scope: &ScopeRef,
    recipient: &arkret_wire::ActorId,
) -> PersistenceResult<()> {
    if let Some(ref sidecar_id) = crate::sidecar_authority_cut::private_id(conn, scope).await? {
        let source_realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        if crate::sidecar_membership_provenance::actor_is_member_in_connection(
            conn,
            &source_realm,
            sidecar_id,
            recipient,
        )
        .await?
        {
            return Ok(());
        }
        return Err(failed_precondition(
            "Sidecar Welcome recipient is outside its current controller-bound membership",
        ));
    }
    if crate::scope_access::scope_member_in_connection(conn, realm_id, scope, recipient).await? {
        Ok(())
    } else {
        Err(PersistenceError::Conflict(
            "failed_precondition: MLS Welcome recipient is not joined to its exact scope"
                .to_owned(),
        ))
    }
}

/// The claim ledger row a Welcome was verified against must still hold the
/// same request and a live claim (device-lifecycle.md, claim ledger rules).
/// A historical claim cannot authorize a new native Welcome after a scope
/// fence. Discover the immutable package from the original ledger, then check
/// its exact original Actor/Device and all current sources at the held cut.
pub(crate) async fn require_native_welcome_target(
    conn: &mut AsyncPgConnection,
    welcome: &coland_storage::VerifiedMlsWelcome,
) -> PersistenceResult<()> {
    let claim = welcome
        .claim
        .as_ref()
        .ok_or_else(|| failed_precondition("local Welcome has no claim"))?;
    #[derive(QueryableByName)]
    struct Package {
        #[diesel(sql_type=Text)]
        keypackage_ref: String,
        #[diesel(sql_type=Nullable<Jsonb>)]
        effective_scope: Option<serde_json::Value>,
        #[diesel(sql_type=Nullable<BigInt>)]
        claim_expires_at_unix_ms: Option<i64>,
    }
    // Native identity is the complete Realm Actor, never an Account/PCR
    // inference. It remains native after revocation or package removal.
    let native = match &welcome.delivery.recipient_actor_id {
        actor if actor.as_realm_actor_id().is_some() => {
            if actor.as_realm_actor_id().unwrap().realm_id
                != *welcome
                    .delivery
                    .effective_scope
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            {
                return Err(failed_precondition(
                    "Realm Welcome recipient belongs to another Realm",
                ));
            }
            true
        }
        actor if actor.as_account_id().is_some() => false,
        _ => {
            return Err(failed_precondition(
                "Welcome recipient is not an Account or Realm Actor",
            ));
        }
    };
    let package=sql_query("SELECT p.keypackage_ref,p.effective_scope,l.claim_expires_at_unix_ms FROM peer_keypackage_claims l JOIN mls_key_packages p ON p.id=l.keypackage_id WHERE l.source_id=$1 AND l.claim_request_token=$2 AND l.request_digest=$3")
        .bind::<Text,_>(&claim.source_id).bind::<Text,_>(&claim.claim_request_token).bind::<Text,_>(&claim.request_digest)
        .get_result::<Package>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(package) = package else {
        if native || welcome.applet_device_scope_guard.is_some() {
            return Err(failed_precondition(
                "native Welcome original package is unavailable",
            ));
        }
        return Ok(());
    };
    let guard = match (&package.effective_scope, &welcome.applet_device_scope_guard) {
        (None, None) if !native => return Ok(()),
        (Some(_), Some(guard)) => guard,
        _ => {
            return Err(failed_precondition(
                "Welcome native package requires its exact current proof",
            ));
        }
    };
    if serde_json::to_value(&guard.effective_scope).map_err(PersistenceError::database)?
        != package.effective_scope.unwrap()
        || welcome.delivery.effective_scope != guard.effective_scope
        || welcome.delivery.recipient_actor_id != guard.authority.actor_id.clone()
        || !matches!(&welcome.delivery.recipient_endpoint,arkret_wire::EndpointId::Device{device_id} if device_id==&guard.authority.device_id)
    {
        return Err(failed_precondition(
            "Welcome differs from its native recipient proof",
        ));
    }
    // Local UOWs planned this control Realm in their ordered current cut. A replica may
    // already hold its business cut: avoid an inverse-order wait and drop this
    // delivery at its savepoint if another transaction owns the control cut.
    sql_query(
        "SELECT to_jsonb(a) AS value FROM realm_authorities a WHERE realm_id=$1 FOR UPDATE NOWAIT",
    )
    .bind::<Text, _>(guard.authority.realm_id.as_str())
    .get_result::<HistoryAccessRow>(&mut *conn)
    .await
    .map_err(|error| match error {
        horme::Error::Query(diesel::result::Error::DatabaseError(_, ref info))
            if info.message().contains("could not obtain lock") =>
        {
            PersistenceError::Conflict(
                "temporarily_unavailable: native Welcome control cut is busy".into(),
            )
        }
        other => PersistenceError::database(other),
    })?;
    // All current cuts precede the package/ledger lock, as in claim and consume.
    crate::mls_keypackage_claim_admission::lock_cuts(conn, &[guard], &[]).await?;
    let row = crate::mls::key_package_for_delivery(conn, &package.keypackage_ref)
        .await?
        .ok_or_else(|| failed_precondition("Welcome original package disappeared"))?;
    let deadline = package
        .claim_expires_at_unix_ms
        .and_then(|millis| arkret_canonical::Timestamp::from_millisecond(millis).ok())
        .ok_or_else(|| failed_precondition("native Welcome has no original claim expiry"))?
        .min(guard.authority.expires_at);
    crate::boxed_future(|| {
        crate::mls_keypackage_claim_admission::require_target(conn, &row, guard, deadline)
    })
    .await
}

#[derive(QueryableByName)]
struct PhysicalClock {
    #[diesel(sql_type = Timestamptz)]
    at: arkret_canonical::Timestamp,
}

async fn physical_clock(
    conn: &mut AsyncPgConnection,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    Ok(sql_query("SELECT clock_timestamp() AS at")
        .get_result::<PhysicalClock>(conn)
        .await
        .map_err(PersistenceError::database)?
        .at)
}

/// The installation owns the sole write. The end-of-unit deadline check
/// must verify that exact winner without making a second allocation.
#[derive(Clone, Copy)]
pub(crate) enum FirstAddPhase {
    Bind,
    Verify,
}

/// Fresh acceptance, never historical replica installation or exact accepted
/// replay. Recheck after held-cut and writer waits: a candidate's signed Commit
/// time cannot keep an unconsumed reservation alive (§2.6).
pub(crate) async fn fresh_claim_deadlines_in_connection(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    phase: FirstAddPhase,
) -> PersistenceResult<Vec<arkret_canonical::Timestamp>> {
    let mut deadlines = Vec::new();
    if transaction.event.kind != EventKind::MlsCommit {
        return Ok(deadlines);
    }
    let scope = scope_key(&transaction.event.scope_ref)?;
    for welcome in &transaction.welcomes {
        if let Some(source) = &welcome.claim_source {
            deadlines.push(source.claim_attestation.expires_at);
        }
        let reservation_deadline = crate::boxed_future(|| {
            departures::require_current_claim_generation(conn, &scope, transaction, welcome, phase)
        })
        .await?;
        deadlines.extend(reservation_deadline);
        if let Some(claim) = &welcome.claim {
            deadlines.push(require_live_claim(conn, claim, None, false).await?);
        } else if transaction.event.actor_id.as_realm_actor_id().is_some() {
            deadlines.push(
                crate::boxed_future(|| require_realm_source_claim(conn, transaction, welcome))
                    .await?,
            );
        }
    }
    Ok(deadlines)
}

/// The final batch barrier uses one physical instant after every writer and
/// every claim's original/current checks. A later Welcome cannot keep an
/// earlier reservation alive by delaying its own verification or row lock.
pub(crate) async fn require_live_claim_deadlines(
    conn: &mut AsyncPgConnection,
    deadlines: &[arkret_canonical::Timestamp],
) -> PersistenceResult<()> {
    if !deadlines.is_empty() {
        let at = physical_clock(conn).await?;
        if deadlines.iter().any(|deadline| at >= *deadline) {
            return Err(failed_precondition(
                "an MLS Add claim reservation expired before final batch acceptance",
            ));
        }
    }
    Ok(())
}

async fn require_realm_source_claim(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    welcome: &coland_storage::VerifiedMlsWelcome,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    #[derive(QueryableByName)]
    struct Source {
        #[diesel(sql_type = Text)]
        source_id: String,
        #[diesel(sql_type = Text)]
        claim_request_token: String,
    }
    let event = &transaction.event;
    let delivery = &welcome.delivery;
    // This is the existing outbound Realm-owned ledger, not a fabricated
    // recipient ledger or an inference from Welcome wire fields. The held
    // Realm cut precedes this source row lock, as in source-result retention.
    let sources = sql_query(
        "SELECT source_id,claim_request_token FROM realm_keypackage_claim_sources \
         WHERE governing_realm_id=$1 AND result @> $2 LIMIT 2 FOR SHARE",
    )
    .bind::<Text, _>(
        event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Jsonb, _>(serde_json::json!({
        "claim_outcome": {"claims": [{"claim_id": delivery.keypackage_claim_ref.as_str()}]}
    }))
    .load::<Source>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let [source] = sources.as_slice() else {
        return Err(failed_precondition(
            "Realm Add has no unique original claim source",
        ));
    };
    // Reuse the original-method history and receipt verification. A cached
    // unsigned expiry or a producer's assertion is not sufficient evidence.
    let original = crate::boxed_future(|| {
        crate::realm_claim_source::read(conn, &source.source_id, &source.claim_request_token)
    })
    .await?
    .ok_or_else(|| failed_precondition("Realm Add original claim source disappeared"))?;
    let result = original
        .result
        .ok_or_else(|| failed_precondition("Realm Add has no original claim result"))?;
    if result.state != arkret_models_crypto::PeerKeyPackagesClaimQueryState::Claimed
        || original.request.intended_scope != event.scope_ref
        || *original
            .request
            .intended_scope
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || original.request.mls_group_id
            != event
                .scope_ref
                .canonical_mls_group_id()
                .map_err(PersistenceError::database)?
    {
        return Err(failed_precondition(
            "Realm Add claim source is not a live reservation for this group",
        ));
    }
    let outcome = result
        .claim_outcome
        .ok_or_else(|| failed_precondition("Realm Add source lost its original claim outcome"))?;
    checked_claim_deadline(conn, transaction, welcome, &original.request, &outcome).await
}

async fn checked_claim_deadline(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    welcome: &coland_storage::VerifiedMlsWelcome,
    request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let delivery = &welcome.delivery;
    let mut claims = outcome
        .claims
        .iter()
        .filter(|record| record.claim_id == delivery.keypackage_claim_ref.as_str());
    let record = claims
        .next()
        .ok_or_else(|| failed_precondition("Add original claim id differs"))?;
    if claims.next().is_some() {
        return Err(failed_precondition("Add original claim id is ambiguous"));
    }
    outcome
        .validate_for_request(request)
        .map_err(|error| failed_precondition(format!("Add original target differs: {error}")))?;
    let endpoint_matches = match &delivery.recipient_endpoint {
        arkret_wire::EndpointId::Device { device_id } => {
            record.device_id.as_ref() == Some(device_id)
        }
        arkret_wire::EndpointId::AgentRuntime {
            verification_method,
        } => record.agent_verification_method.as_ref() == Some(verification_method),
    };
    let package = arkret_canonical::base64url_decode(&record.keypackage)
        .map_err(PersistenceError::database)?;
    if record.actor_id != delivery.recipient_actor_id
        || !endpoint_matches
        || arkret_canonical::sha256_digest(&package) != record.keypackage_ref
        || arkret_canonical::canonical_sha256(&outcome.claims)
            .map_err(PersistenceError::database)?
            != outcome.claim_receipt.claims_digest.as_str()
    {
        return Err(failed_precondition(
            "Add Welcome differs from its original claim target",
        ));
    }
    let installation = transaction
        .mls_state
        .as_ref()
        .ok_or_else(|| failed_precondition("Add has no verified public transition"))?;
    let mut matches = 0_usize;
    for proposal in &installation.consumed_proposals {
        if proposal.proposal_type == 1 {
            let leaf = arkret_mls::verify_add_proposal_leaf_at(
                &proposal.proposal_wire,
                transaction.commit.committed_at,
            )
            .map_err(|error| binding_mismatch(format!("Add proposal is invalid: {error}")))?;
            if leaf.actor_id == record.actor_id && leaf.key_package_bytes == package {
                matches += 1;
            }
        }
    }
    if matches != 1 {
        return Err(failed_precondition(
            "Add original package does not match one consumed Add",
        ));
    }
    let at = physical_clock(conn).await?;
    if at >= request.expires_at || at >= outcome.claim_receipt.expires_at || at >= record.expires_at
    {
        return Err(failed_precondition(
            "Add original claim reservation expired before acceptance",
        ));
    }
    Ok(request
        .expires_at
        .min(outcome.claim_receipt.expires_at)
        .min(record.expires_at))
}

async fn require_live_claim(
    conn: &mut AsyncPgConnection,
    claim: &coland_storage::MlsWelcomeClaimLedgerKey,
    historical_at: Option<arkret_canonical::Timestamp>,
    superseded: bool,
) -> PersistenceResult<arkret_canonical::Timestamp> {
    let row = sql_query(
        "SELECT request_digest,state,claim_expires_at_unix_ms FROM peer_keypackage_claims \
         WHERE source_id=$1 AND claim_request_token=$2 FOR UPDATE",
    )
    .bind::<Text, _>(&claim.source_id)
    .bind::<Text, _>(&claim.claim_request_token)
    .get_result::<ClaimLedgerRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .ok_or_else(|| failed_precondition("the Welcome's KeyPackage claim is not in the ledger"))?;
    // A fresh acceptance may have waited on this ledger lock. The signed
    // candidate Commit timestamp is not the accepting transaction's clock.
    let at = match historical_at {
        Some(at) if row.state != "last_resort_claimed" => at,
        _ => physical_clock(conn).await?,
    };
    if row.request_digest != claim.request_digest
        || !(matches!(row.state.as_str(), "claimed" | "last_resort_claimed")
            || (superseded && historical_at.is_some() && row.state == "revoked"))
        || row
            .claim_expires_at_unix_ms
            .is_none_or(|expires| expires <= at.as_millisecond())
    {
        return Err(failed_precondition(
            "the Welcome's KeyPackage claim is no longer live",
        ));
    }
    row.claim_expires_at_unix_ms
        .and_then(|millis| arkret_canonical::Timestamp::from_millisecond(millis).ok())
        .ok_or_else(|| failed_precondition("the Welcome's original claim deadline is invalid"))
}

fn message_envelopes(
    content: Option<arkret_models_crypto::EncryptedEnvelope>,
    metadata: Option<arkret_models_crypto::EncryptedEnvelope>,
) -> PersistenceResult<Option<Vec<arkret_models_crypto::EncryptedEnvelope>>> {
    match (content, metadata) {
        (Some(content), metadata) => Ok(Some(std::iter::once(content).chain(metadata).collect())),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(PersistenceError::SchemaViolation(
            "message encrypted_metadata requires encrypted_content".to_owned(),
        )),
    }
}

/// encryption-and-audit.md §2.5.2: the current MLS send gate of one accepted
/// `ak.message.create` / `.revise` or `ak.reaction.add` / `.remove`, decided
/// on the scope's `mls_group` row read in the accepting transaction. A
/// reaction's only encrypted carrier is its `encrypted_payload`
/// (strand-and-message.md §9.8.1). The unit already rechecked the actual
/// signer's endpoint authorization at the top of this same transaction, so a
/// revoked device or Agent is refused with its own code before any answer
/// here, and a revocation never advances the key-access revision (§2.4.1).
pub(crate) async fn require_mls_send_gate_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
) -> PersistenceResult<()> {
    if event.kind == EventKind::ReactionRemove {
        let removal = event
            .as_reaction_remove()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        if removal.expected_reaction_event_id.is_some() {
            removal
                .validate()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
            // This exact-source control carries no MLS application plaintext
            // or ciphertext. Its writer still checks the current scope,
            // visibility, independent moderation grant (when reaction_actor_id
            // is present) and active Add atomically.
            return Ok(());
        }
    }
    let registered = event
        .event_content_envelopes()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
        .into_iter()
        .map(|carrier| carrier.envelope)
        .collect::<Vec<_>>();
    let envelopes = if let Some(metadata) = event
        .event_metadata_send_gate()
        .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
    {
        if metadata.user_metadata_present && !metadata.encrypted_metadata.is_empty() {
            return Err(PersistenceError::SchemaViolation(
                "metadata must not carry both plaintext fields and encrypted_metadata".to_owned(),
            ));
        }
        if !metadata.user_metadata_present && registered.is_empty() {
            return Ok(());
        }
        if registered.is_empty() {
            None
        } else {
            Some(registered.clone())
        }
    } else {
        match event.kind {
            EventKind::MessageCreate => {
                let p = event
                    .as_message_create()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                message_envelopes(p.encrypted_content, p.encrypted_metadata)?
            }
            EventKind::MessageRevise => {
                let p = event
                    .as_message_revise()
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                message_envelopes(p.encrypted_content, p.encrypted_metadata)?
            }
            EventKind::PollClose => match event.as_poll_close().map_err(|error| PersistenceError::SchemaViolation(error.to_string()))? {
                arkret_models_collaboration::events_payloads::poll::PollClosePayload::Plaintext { .. } => None,
                arkret_models_collaboration::events_payloads::poll::PollClosePayload::Encrypted { encrypted_content, .. } => Some(vec![*encrypted_content]),
            },
            EventKind::ReactionAdd => event
                .as_reaction_add()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                .encrypted_payload
                .map(|envelope| vec![envelope]),
            EventKind::ReactionRemove => event
                .as_reaction_remove()
                .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?
                .encrypted_payload
                .map(|envelope| vec![envelope]),
            EventKind::SidecarExchangeControl=>Some(vec![event.as_sidecar_exchange_control()
                .map_err(|error|PersistenceError::SchemaViolation(error.to_string()))?.encrypted_payload]),
            _ if !registered.is_empty() => Some(registered),
            _ => return Ok(()),
        }
    };

    crate::security_transactions::local_rekey::require_sendable(conn, &event.scope_ref).await?;
    let current = sql_query(
        "SELECT realm_id,current_commit_id,current_stream_position,value,public_state \
         FROM mls_group_current_states WHERE scope_key=$1 FOR SHARE",
    )
    .bind::<Text, _>(scope_key(&event.scope_ref)?)
    .get_result::<GroupRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?
    .map(decode_row)
    .transpose()?;
    if let Some(installed) = &current {
        departures::require_eligible_leaves(conn, &installed.value, &installed.public_state)
            .await?;
    }
    if let Some(ref sidecar_id) =
        crate::sidecar_authority_cut::private_id(conn, &event.scope_ref).await?
    {
        let Some(current) = &current else {
            return Err(coland_storage::MlsSendGateRefusal::EpochUpdateRequired.into_conflict());
        };
        let source_realm = crate::sidecar_authority_cut::source_project(conn, sidecar_id).await?;
        if !crate::sidecar_membership_provenance::current_state_is_confirmed(
            conn,
            &source_realm,
            sidecar_id,
            current,
        )
        .await?
        {
            return Err(coland_storage::MlsSendGateRefusal::EpochUpdateRequired.into_conflict());
        }
    }
    let envelopes = envelopes
        .as_ref()
        .map(|envelopes| envelopes.iter().collect::<Vec<_>>());
    coland_storage::decide_mls_send_gate(
        current.as_ref().map(|current| &current.value),
        &event.scope_ref,
        envelopes.as_deref(),
    )
    .map_err(coland_storage::MlsSendGateRefusal::into_conflict)
}

/// The public MLS current is distinct from the governor's admission-owned
/// RFC state. Replicas supply only an exact covered authorization projection.
pub(crate) async fn held_current_value_in_connection(
    conn: &mut AsyncPgConnection,
    scope: &ScopeRef,
    expected_head: Option<&arkret_wire::CommitStreamHead>,
) -> PersistenceResult<Option<MlsGroupValue>> {
    #[derive(QueryableByName)]
    struct HeldValueRow {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let invalid = |error: serde_json::Error| {
        PersistenceError::Internal(format!("held MLS current is invalid: {error}"))
    };
    let key = scope_key(scope)?;
    let value = if let Some(row) =
        sql_query("SELECT value FROM mls_group_current_states WHERE scope_key=$1")
            .bind::<Text, _>(&key)
            .get_result::<HeldValueRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
    {
        serde_json::from_value(row.value).map_err(invalid)?
    } else if scope.realm_id().is_none() {
        return Ok(None);
    } else {
        let stream =
            arkret_wire::StreamRef::from_scope(scope, None).map_err(PersistenceError::database)?;
        let selector = arkret_wire::CurrentSelector::MlsGroup {
            scope_ref: scope.clone(),
        };
        let Some((head, entries)) =
            crate::replica_authorization::exact_current_evidence(conn, &stream, &[selector])
                .await?
        else {
            return Ok(None);
        };
        if expected_head.is_some_and(|expected| expected != &head) {
            return Ok(None);
        }
        let Some(arkret_wire::CurrentState::Value { value, .. }) = entries.into_iter().next()
        else {
            return Ok(None);
        };
        serde_json::from_value(value).map_err(invalid)?
    };
    let value: MlsGroupValue = value;
    if &value.effective_scope != scope {
        return Err(PersistenceError::Internal(
            "held MLS current scope differs".into(),
        ));
    }
    Ok(Some(value))
}

#[async_trait]
impl MlsGroupCurrentStore for PgMlsGroupCurrentStore {
    async fn held_current_value(
        &self,
        effective_scope: &ScopeRef,
    ) -> PersistenceResult<Option<MlsGroupValue>> {
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, crate::PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            let value = held_current_value_in_connection(conn, effective_scope, None).await?;
            if value.is_none() && let Some(realm)=effective_scope.realm_id() {
                #[derive(QueryableByName)]
                struct KnownGroup {
                    #[diesel(sql_type = diesel::sql_types::Bool)]
                    known: bool,
                }
                let selector = arkret_wire::CurrentSelector::MlsGroup {
                    scope_ref: effective_scope.clone(),
                };
                let known = sql_query("SELECT EXISTS(SELECT 1 FROM replica_authorization_rows WHERE realm_id=$1 AND selector=$2) AS known")
                    .bind::<Text, _>(realm.as_str())
                    .bind::<Jsonb, _>(serde_json::to_value(selector).map_err(PersistenceError::database)?)
                    .get_result::<KnownGroup>(&mut *conn).await?;
                if known.known {
                    return Err(refused(
                        ConflictCode::TemporarilyUnavailable,
                        "held MLS current lacks an exact verified cut",
                    ).into());
                }
            }
            Ok(value)
        })
        .await
        .map_err(crate::PgTransactionError::into_persistence)
    }

    async fn current(
        &self,
        effective_scope: &ScopeRef,
    ) -> PersistenceResult<Option<MlsGroupCurrentRecord>> {
        let key = scope_key(effective_scope)?;
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,current_commit_id,current_stream_position,value,public_state \
             FROM mls_group_current_states WHERE scope_key=$1",
        )
        .bind::<Text, _>(key)
        .get_result::<GroupRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(decode_row)
        .transpose()
    }

    async fn realm_currents(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Vec<MlsGroupCurrentRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id,current_commit_id,current_stream_position,value,public_state \
             FROM mls_group_current_states WHERE realm_id=$1 \
             ORDER BY (value->'effective_scope'->>'kind') <> 'realm', scope_key",
        )
        .bind::<Text, _>(realm_id.as_str())
        .load::<GroupRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(decode_row)
        .collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn seed_test_current(&self, record: &MlsGroupCurrentRecord) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        let key = scope_key(&record.value.effective_scope)?;
        let group_id = record
            .value
            .effective_scope
            .canonical_mls_group_id()
            .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
        sql_query(
            "INSERT INTO mls_group_current_states \
             (realm_id,scope_key,mls_group_id,current_commit_id,current_stream_position,value,public_state,updated_at) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,now()) \
             ON CONFLICT (scope_key) DO UPDATE SET \
               current_commit_id=EXCLUDED.current_commit_id, \
               current_stream_position=EXCLUDED.current_stream_position, \
               value=EXCLUDED.value, public_state=EXCLUDED.public_state, updated_at=now()",
        )
        .bind::<diesel::sql_types::Nullable<Text>, _>(record.value.effective_scope.realm_id().map(|id|id.as_str()))
        .bind::<Text, _>(key)
        .bind::<Text, _>(group_id.as_str())
        .bind::<Text, _>(record.current_commit_id.as_str())
        .bind::<BigInt, _>(position(record.current_stream_position)?)
        .bind::<Jsonb, _>(serde_json::to_value(&record.value).map_err(PersistenceError::database)?)
        .bind::<Binary, _>(&record.public_state)
        .execute(&mut conn)
        .await
        .map_err(PersistenceError::database)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn realm_id() -> arkret_wire::RealmId {
        arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x61; 32],
        ))
    }

    fn at() -> arkret_canonical::Timestamp {
        arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap()
    }

    fn event(kind: EventKind) -> arkret_wire::Event {
        arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            ScopeRef::Realm {
                realm_id: realm_id(),
            },
            arkret_wire::ActorId::account(arkret_wire::AccountId::new(
                arkret_wire::DidCoreId::new("ak:did_core:web:mls-bump-member.example").unwrap(),
                arkret_wire::DidCoreId::new("ak:did_core:web:mls-bump-station.example").unwrap(),
            )),
            serde_json::json!({}),
            at(),
        )
        .unwrap()
    }

    fn commit(event: &arkret_wire::Event, position: u64) -> arkret_wire::StreamCommit {
        arkret_wire::test_support::structural_stream_commit_at(
            event,
            realm_id(),
            position,
            arkret_wire::DidUrl::new("did:web:mls-bump-station.example#authority").unwrap(),
            at(),
        )
    }

    #[tokio::test]
    async fn only_a_departure_with_unproven_absence_advances_key_access() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let store = PgMlsGroupCurrentStore { pool: pool.clone() };
        let scope = ScopeRef::Realm {
            realm_id: realm_id(),
        };
        let genesis =
            arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x62; 32]);
        let seeded = MlsGroupCurrentRecord {
            value: MlsGroupValue {
                effective_scope: scope.clone(),
                genesis_event_ref: genesis.clone(),
                cipher_suite: arkret_wire::NonEmptyString::new(
                    "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
                )
                .unwrap(),
                current_mls_commit_event_ref: genesis,
                epoch: 4,
                current_key_access_revision: 2,
                covered_key_access_revision: 2,
                public_tree_ref: arkret_wire::BlobRef::new({
                    let mut token = [0x44_u8; 33];
                    token[0] = 1;
                    arkret_identifiers::encode_digest_token("ak:blob:", token)
                })
                .unwrap(),
            },
            current_commit_id: arkret_wire::StreamCommitId::from_digest([0x05; 32]),
            current_stream_position: 5,
            public_state: vec![7],
        };
        store.seed_test_current(&seeded).await.unwrap();
        let mut conn = pool.get().await.unwrap();

        let message = event(EventKind::MessageCreate);
        advance_key_access_revision_in_connection(&mut conn, &message, &commit(&message, 6))
            .await
            .unwrap();
        assert_eq!(store.current(&scope).await.unwrap().unwrap(), seeded);

        let policy = event(EventKind::RealmSettingsUpdate);
        advance_key_access_revision_in_connection(&mut conn, &policy, &commit(&policy, 6))
            .await
            .unwrap();
        assert_eq!(store.current(&scope).await.unwrap().unwrap(), seeded);

        let mut membership = event(EventKind::MemberState);
        membership.payload = serde_json::from_value(serde_json::json!({
            "realm_id": realm_id(), "member_actor_id": membership.actor_id, "membership": "join"
        }))
        .unwrap();
        let join_commit = commit(&membership, 0);
        let join_token =
            crate::ids::event_token_part_expect_internal(membership.event_id.as_str(), "event");
        sql_query(
            "INSERT INTO canonical_events \
             (id,digest_suite,digest,actor_id,realm_id,scope_ref,kind,canonical_bytes,envelope,state,received_at,committed_at) \
             VALUES ($1,1,$2,$3,$4,$5,$6,'\\x00'::bytea,$7,'committed',$8,$8)",
        )
        .bind::<Binary, _>(join_token.to_vec())
        .bind::<Binary, _>(join_token[1..].to_vec())
        .bind::<Text, _>(membership.actor_id.to_string())
        .bind::<Text, _>(realm_id().as_str())
        .bind::<Jsonb, _>(serde_json::to_value(&membership.scope_ref).unwrap())
        .bind::<Text, _>(membership.kind.as_str())
        .bind::<Jsonb, _>(serde_json::to_value(&membership).unwrap())
        .bind::<Timestamptz, _>(join_commit.committed_at)
        .execute(&mut *conn)
        .await
        .unwrap();
        sql_query(
            "INSERT INTO stream_commits \
             (commit_id,realm_id,stream_key,stream_ref,stream_position,previous_commit_ref,event_pk,governance_generation,commit_json,committed_at) \
             SELECT $1,$2,$3,$4,0,NULL,pk,0,$5,$6 FROM canonical_events WHERE id=$7",
        )
        .bind::<Text, _>(join_commit.commit_id.as_str())
        .bind::<Text, _>(realm_id().as_str())
        .bind::<Text, _>(arkret_canonical::canonical_json_string(&join_commit.stream_ref).unwrap())
        .bind::<Jsonb, _>(serde_json::to_value(&join_commit.stream_ref).unwrap())
        .bind::<Jsonb, _>(serde_json::to_value(&join_commit).unwrap())
        .bind::<Timestamptz, _>(join_commit.committed_at)
        .bind::<Binary, _>(join_token.to_vec())
        .execute(&mut *conn)
        .await
        .unwrap();
        sql_query(
            "INSERT INTO member_state_current_states \
             (realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at) \
             VALUES ($1,$2,'join',$3,0,'{\"membership\":\"join\"}'::jsonb,$4)",
        )
        .bind::<Text, _>(realm_id().as_str())
        .bind::<Text, _>(membership.actor_id.to_string())
        .bind::<Text, _>(join_commit.commit_id.as_str())
        .bind::<Timestamptz, _>(join_commit.committed_at)
        .execute(&mut *conn)
        .await
        .unwrap();
        for kind in [EventKind::InviteAccept, EventKind::RealmInviteLinkAccept] {
            let accepted = event(kind);
            advance_key_access_revision_in_connection(&mut conn, &accepted, &commit(&accepted, 6))
                .await
                .unwrap();
        }
        for state in ["join", "knock"] {
            membership
                .payload
                .insert("membership".into(), serde_json::json!(state));
            advance_key_access_revision_in_connection(
                &mut conn,
                &membership,
                &commit(&membership, 6),
            )
            .await
            .unwrap();
            assert_eq!(store.current(&scope).await.unwrap().unwrap(), seeded);
        }
        membership
            .payload
            .insert("membership".into(), serde_json::json!("leave"));
        let membership_commit = commit(&membership, 7);
        advance_key_access_revision_in_connection(&mut conn, &membership, &membership_commit)
            .await
            .unwrap();
        let advanced = store.current(&scope).await.unwrap().unwrap();
        assert_eq!(advanced.value.current_key_access_revision, 3);
        assert_eq!(
            MlsGroupValue {
                current_key_access_revision: 2,
                ..advanced.value.clone()
            },
            seeded.value
        );
        assert_eq!(advanced.current_commit_id, membership_commit.commit_id);
        assert_eq!(advanced.current_stream_position, 7);
        assert_eq!(advanced.public_state, seeded.public_state);
    }
}

#[cfg(test)]
mod typed_application_envelope_tests {
    use super::*;

    fn envelope(content_type: &str) -> arkret_models_crypto::EncryptedEnvelope {
        let mut envelope = coland_test_support::mls_content::envelope_shape(
            7,
            &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [7; 32]),
        );
        envelope.content_type = content_type.to_owned();
        envelope
    }

    fn metadata_event(
        kind: EventKind,
        plaintext_key: &str,
        plaintext: serde_json::Value,
    ) -> arkret_wire::Event {
        let realm = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [1; 32],
        ));
        let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:mixed-metadata-member.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:mixed-metadata-station.example").unwrap(),
        ));
        let mut object = match kind {
            EventKind::SpaceCreate => serde_json::to_value(
                arkret_models_collaboration::objects::space::Space::create_object(
                    realm.clone(),
                    "kanban",
                    "Title",
                    actor.clone(),
                ),
            )
            .unwrap(),
            EventKind::StrandCreate => serde_json::to_value(
                arkret_models_collaboration::objects::strand::Strand::new_create(
                    realm.clone(),
                    "Title",
                    actor.clone(),
                ),
            )
            .unwrap(),
            _ => unreachable!(),
        };
        let fields = object.as_object_mut().unwrap();
        for key in ["title", "summary", "labels", "avatar_blob_ref", "metadata"] {
            fields.remove(key);
        }
        fields.insert(plaintext_key.to_owned(), plaintext);
        fields.insert(
            "encrypted_metadata".to_owned(),
            serde_json::to_value(envelope("application/vnd.arkret.strand-metadata+json")).unwrap(),
        );
        arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            arkret_wire::ScopeRef::Realm { realm_id: realm },
            actor,
            serde_json::json!({"object": object}),
            arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap(),
        )
        .unwrap()
    }

    #[derive(Debug, PartialEq, diesel::QueryableByName)]
    struct WriteCounts {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        events: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        commits: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        groups: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        spaces: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        strands: i64,
    }

    async fn write_counts(conn: &mut AsyncPgConnection) -> WriteCounts {
        sql_query("SELECT (SELECT COUNT(*) FROM canonical_events) AS events, (SELECT COUNT(*) FROM stream_commits) AS commits, (SELECT COUNT(*) FROM mls_group_current_states) AS groups, (SELECT COUNT(*) FROM space_current_states) AS spaces, (SELECT COUNT(*) FROM strand_current_states) AS strands")
            .get_result(conn).await.unwrap()
    }

    #[tokio::test]
    async fn postgres_send_gate_rejects_empty_or_null_plaintext_beside_ciphertext_without_writes() {
        let database = crate::test_database::TestDatabase::lease().await;
        let pool = database.pool();
        let mut conn = pool.get().await.unwrap();
        let before = write_counts(&mut conn).await;
        for (kind, key, plaintext) in [
            (EventKind::SpaceCreate, "labels", serde_json::json!([])),
            (EventKind::SpaceCreate, "title", serde_json::Value::Null),
            (
                EventKind::SpaceCreate,
                "avatar_blob_ref",
                serde_json::Value::Null,
            ),
            (EventKind::StrandCreate, "metadata", serde_json::Value::Null),
        ] {
            let is_null = plaintext.is_null();
            let event = metadata_event(kind.clone(), key, plaintext);
            if is_null {
                assert!(event.event_metadata_send_gate().is_err(), "{kind} {key}");
            } else {
                let projection = event.event_metadata_send_gate().unwrap().unwrap();
                assert!(projection.user_metadata_present, "{kind} {key}");
                assert_eq!(projection.encrypted_metadata.len(), 1);
            }
            let error = require_mls_send_gate_in_connection(&mut conn, &event)
                .await
                .unwrap_err();
            if is_null {
                assert!(
                    matches!(error, PersistenceError::SchemaViolation(ref detail) if detail.contains("present optional member must not be null")),
                    "{error}"
                );
            } else {
                assert!(
                    matches!(error, PersistenceError::SchemaViolation(ref detail) if detail == "metadata must not carry both plaintext fields and encrypted_metadata"),
                    "{error}"
                );
            }
            assert_eq!(
                write_counts(&mut conn).await,
                before,
                "{kind} {key} wrote state"
            );
        }
    }

    #[test]
    fn message_projection_retains_content_before_metadata_and_exact_epoch() {
        let projected = message_envelopes(
            Some(envelope("application/vnd.arkret.message+json")),
            Some(envelope("application/vnd.arkret.message-metadata+json")),
        )
        .unwrap()
        .unwrap();
        assert_eq!(projected.len(), 2);
        assert_eq!(
            projected[0].content_type,
            "application/vnd.arkret.message+json"
        );
        assert_eq!(
            projected[1].content_type,
            "application/vnd.arkret.message-metadata+json"
        );
        assert!(
            projected
                .iter()
                .all(|envelope| envelope.encryption_context.epoch() == 7)
        );
    }

    #[test]
    fn metadata_alone_cannot_make_a_plaintext_message_pass_the_send_gate() {
        assert!(message_envelopes(None, None).unwrap().is_none());
        assert!(
            message_envelopes(
                None,
                Some(envelope("application/vnd.arkret.message-metadata+json"))
            )
            .is_err()
        );
    }
}
