//! The Agent PCR control unit: `ak.agent.key.authorize`,
//! `ak.agent.key.revoke` and `ak.agent.{pause,resume,deactivate}`
//! (key-management.md sections 3.6 and 3.6.1).
//!
//! Each Event is authored as the Agent's complete account, executed by its
//! controller under the delegation the accepted provision recorded, and
//! signed by one of the controller's devices. The unit takes the Agent PCR
//! authority lock, orders itself against the controller PCR's writers, and
//! decides at that one cut: the provision binding (controller, delegation and
//! Agent PCR), the controller device's active status and proof, the
//! controller's accountability for the Agent, and the kind's own gate (a
//! non-terminal lifecycle for key changes, the registered lifecycle FSM for
//! status transitions, the exact active set for `supersedes`). The Event, its
//! Commit and the `agent_key` / `agent_status` current results are written
//! together or not at all.

use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyRevokePayload,
};
use arkret_wire::{EventKind, ScopeRef, StreamCommit, StreamRef};
use coland_storage::{
    AgentControlAdmissionOutcome, AgentControlAdmissionWrite, AuthorityCommitWriteOutcome,
    ConflictCode, PersistenceError,
};
use diesel::sql_types::{Binary, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::Value;

use crate::actor_profiles::{
    accountability_holds_in_connection, corrupt, rejected, verify_device_signer_in_connection,
};
use crate::{AsyncPgConnection, PgTransactionError, ids};

const WHAT: &str = "Agent control Event";

/// Produced only after the control unit admitted this specific delegated
/// Profile under the controller and Agent authority locks.
pub(crate) struct ProfileRootCustody {
    pub endpoint: arkret_models_crypto::ContentEndpoint,
}

#[derive(QueryableByName)]
struct KnownEventRow {
    #[diesel(sql_type = Jsonb)]
    envelope: Value,
    #[diesel(sql_type = diesel::sql_types::Nullable<Jsonb>)]
    commit_json: Option<Value>,
}

#[derive(QueryableByName)]
struct PcrRow {
    #[diesel(sql_type = Text)]
    pcr_realm_id: String,
}

#[derive(QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

fn schema(reason: &str) -> PgTransactionError {
    rejected(ConflictCode::SchemaViolation, reason)
}

fn precondition(reason: &str) -> PgTransactionError {
    rejected(ConflictCode::FailedPrecondition, reason)
}

/// The kinds this unit admits, each authored by the controller for the Agent.
pub(crate) fn is_agent_control_kind(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::AgentKeyAuthorize
            | EventKind::AgentKeyRevoke
            | EventKind::AgentPause
            | EventKind::AgentResume
            | EventKind::AgentDeactivate
    )
}

pub(crate) fn is_agent_control_event(event: &arkret_wire::Event) -> bool {
    is_agent_control_kind(&event.kind)
        || (matches!(
            event.kind,
            EventKind::ActorProfileCreate
                | EventKind::ActorProfileUpdate
                | EventKind::KeyBackupActiveSeries
                | EventKind::MlsHistoryRecovery
        ) && event
            .executed_by
            .as_ref()
            .is_some_and(|actor| actor.as_account_id().is_some()))
}

async fn pcr_of(
    conn: &mut AsyncPgConnection,
    account: &arkret_wire::AccountId,
) -> Result<Option<arkret_wire::RealmId>, PgTransactionError> {
    sql_query(
        "SELECT pcr_realm_id FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<PcrRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| arkret_wire::RealmId::new(row.pcr_realm_id).map_err(corrupt))
    .transpose()
}

/// Select only the immutable PCR birth accepted for this complete Agent.
/// This neither checks today's delegation nor grants controller authority.
pub(crate) async fn accepted_agent_pcr(
    conn: &mut AsyncPgConnection,
    agent: &arkret_wire::AccountId,
) -> Result<arkret_wire::RealmId, PgTransactionError> {
    let rows = sql_query(
        "SELECT c.realm_id AS pcr_realm_id FROM stream_commits c \
         JOIN canonical_events e ON e.pk=c.event_pk \
         JOIN producer_signer_keys s ON s.commit_id=c.commit_id \
         WHERE e.kind='ak.realm.create' AND e.state='committed' \
           AND e.envelope->'actor_id'=$1 \
           AND e.envelope->'payload'->'object'->>'purpose'='agent_control' \
           AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',c.realm_id) \
           AND c.stream_position=0 AND c.governance_generation=0 \
           AND s.self_admission_kind='agent_pcr_genesis'",
    )
    .bind::<Jsonb, _>(serde_json::json!(arkret_wire::ActorId::account(
        agent.clone()
    )))
    .get_results::<PcrRow>(&mut *conn)
    .await?;
    let [row] = rows.as_slice() else {
        return Err(precondition(
            "the Agent has no unique accepted PCR inception",
        ));
    };
    let realm = arkret_wire::RealmId::new(row.pcr_realm_id.clone()).map_err(corrupt)?;
    if !matches!(crate::pcr_private_authority::accepted_governance(conn, &realm).await?,
        arkret_wire::GenesisGovernance::Agent(ref account) if account == agent)
    {
        return Err(precondition(
            "the accepted PCR inception belongs to another Agent",
        ));
    }
    Ok(realm)
}

async fn lock_realm(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    mode: &str,
) -> Result<bool, PgTransactionError> {
    #[derive(QueryableByName)]
    struct LockRow {
        #[diesel(sql_type = Text)]
        realm_id: String,
    }
    Ok(sql_query(format!(
        "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR {mode}"
    ))
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<LockRow>(&mut *conn)
    .await
    .optional()?
    .filter(|row| row.realm_id == realm_id.as_str())
    .is_some())
}

pub(crate) async fn accepted_lifecycle(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
    agent: &arkret_wire::ActorId,
) -> Result<Option<String>, PgTransactionError> {
    let key = arkret_wire::derive_agent_status_current_key(agent)
        .map_err(|error| corrupt(error.to_string()))?;
    let row = sql_query(
        "SELECT value FROM agent_status_current_states \
         WHERE realm_id=$1 AND current_key=$2 FOR SHARE",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(&key)
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()?;
    row.map(|row| {
        row.value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| corrupt("stored Agent status is not a string"))
    })
    .transpose()
}

pub(crate) async fn current_control_commit_id_optional(
    conn: &mut AsyncPgConnection,
    realm_id: &arkret_wire::RealmId,
) -> Result<Option<arkret_wire::StreamCommitId>, PgTransactionError> {
    #[derive(QueryableByName)]
    struct CommitIdRow {
        #[diesel(sql_type = Text)]
        commit_id: String,
    }
    sql_query(
        "SELECT c.commit_id \
         FROM stream_commits c \
         JOIN canonical_events e ON e.pk = c.event_pk \
         WHERE c.realm_id = $1 \
           AND e.state = 'committed' \
           AND e.kind IN ( \
             'ak.realm.create', \
             'ak.agent.key.authorize', \
             'ak.agent.key.revoke', \
             'ak.agent.pause', \
             'ak.agent.resume', \
             'ak.agent.deactivate' \
           ) \
         ORDER BY c.stream_position DESC \
         LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<CommitIdRow>(&mut *conn)
    .await
    .optional()?
    .map(|row| arkret_wire::StreamCommitId::new(row.commit_id).map_err(corrupt))
    .transpose()
}

/// A conflicting attempt leaves only a private quarantine diagnostic. Return the
/// protocol refusal after the transaction has committed that diagnostic.
pub(crate) enum AgentControlDecision {
    Accepted(Box<AgentControlAdmissionOutcome>),
    Quarantined,
}

impl AgentControlDecision {
    pub(crate) fn outcome(self) -> Result<AgentControlAdmissionOutcome, PersistenceError> {
        match self {
            Self::Accepted(outcome) => Ok(*outcome),
            Self::Quarantined => {
                Err(precondition("same_authority_conflicting_binding").into_persistence())
            }
        }
    }
}

/// The original signed authorizations in the PCR log survive replacement of
/// every current dot. The caller holds the accepted Agent PCR write lock.
async fn require_unused_runtime_key(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    payload: &AgentKeyAuthorizePayload,
) -> Result<(), PgTransactionError> {
    let realm = event
        .require_realm_id()
        .map_err(PersistenceError::wire_validation)?;
    let previous = sql_query(
        "SELECT e.envelope->'payload' AS value FROM canonical_events e
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id
         WHERE e.realm_id=$1 AND e.kind='ak.agent.key.authorize' AND e.state='committed'
           AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',c.realm_id)
           AND e.envelope->'actor_id'=$2
           AND (e.envelope#>>'{payload,key_id}'=$3 OR e.envelope#>>'{payload,public_key,key}'=$4)
         LIMIT 1",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Jsonb, _>(serde_json::json!(event.actor_id))
    .bind::<Text, _>(payload.key_id.as_str())
    .bind::<Text, _>(payload.public_key.key.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()?;
    if previous.is_some() {
        return Err(precondition(
            "Agent key fragment or raw key was previously authorized",
        ));
    }
    Ok(())
}

/// Serialize first appearances across distinct Agent PCRs. The accepted signed
/// Event itself is the immutable reservation. No claim or auxiliary credential
/// is copied into the ledger.
async fn installation_conflict(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    installation: &arkret_wire::RuntimeInstallationId,
) -> Result<bool, PgTransactionError> {
    let mint = event
        .producer_proof
        .as_ref()
        .and_then(|proof| proof.verification_method.as_str().split_once('#'))
        .map(|(did, _)| did)
        .ok_or_else(|| schema("Agent installation has no verified mint"))?;
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(format!(
            "agent-installation:{mint}#{}",
            installation.as_str()
        ))
        .execute(&mut *conn)
        .await?;
    let previous = sql_query(
        "SELECT e.envelope->'actor_id' AS value FROM canonical_events e
         JOIN stream_commits c ON c.event_pk=e.pk AND c.realm_id=e.realm_id
         WHERE e.kind='ak.agent.key.authorize' AND e.state='committed'
           AND c.stream_ref=jsonb_build_object('kind','realm','realm_id',c.realm_id)
           AND split_part(e.envelope#>>'{producer_proof,verification_method}', '#', 1)=$1
           AND e.envelope#>>'{payload,runtime_installation_id}'=$2
           AND e.envelope->'actor_id' IS DISTINCT FROM $3 LIMIT 1",
    )
    .bind::<Text, _>(mint)
    .bind::<Text, _>(installation.as_str())
    .bind::<Jsonb, _>(serde_json::json!(event.actor_id))
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()?;
    if previous.is_none() {
        return Ok(false);
    }
    sql_query("INSERT INTO audit_logs(id,actor_id,action,outcome,realm_id,payload)
               SELECT $1,$2,'ak.agent.key.authorize','quarantined',$3,$4
               WHERE NOT EXISTS (SELECT 1 FROM audit_logs WHERE action='ak.agent.key.authorize'
                 AND outcome='quarantined' AND payload=$4)")
        .bind::<diesel::sql_types::Uuid,_>(uuid::Uuid::now_v7())
        .bind::<Text,_>(event.actor_id.to_string())
        .bind::<Text,_>(event.require_realm_id().map_err(PersistenceError::wire_validation)?.as_str())
        .bind::<Jsonb,_>(serde_json::json!({"event_id":event.event_id,"conflict":"same_authority_conflicting_binding"}))
        .execute(&mut *conn).await?;
    Ok(true)
}

#[expect(
    clippy::too_many_arguments,
    reason = "Agent key authorization checks the signer, event and transaction against the same locked cut."
)]
async fn validate_agent_key_authorize_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    agent: &arkret_wire::AccountId,
    controller: &arkret_wire::AccountId,
    payload: &AgentKeyAuthorizePayload,
    claim: Option<&arkret_wire::agent_runtime_key_claim::AgentRuntimeKeyClaim>,
    committed_at: arkret_canonical::Timestamp,
    force_same_key_renewal: bool,
) -> Result<arkret_signatures::agent::ValidatedAgentRuntimePublicKey, PgTransactionError> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if payload.agent_id != agent.principal_id
        || payload.accountable_principal_id != controller.principal_id
    {
        return Err(precondition(
            "the key authorization names another Agent or accountable controller",
        ));
    }
    let validated_pk = arkret_signatures::agent::validate_agent_runtime_public_key(
        &payload.public_key,
        &payload.public_key.verification_method,
    )
    .map_err(|error| schema(&error.to_string()))?;
    if payload
        .public_key
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(_, fragment)| fragment)
        != Some(payload.key_id.as_str())
        || agent.principal_id.as_str().strip_prefix("ak:did_core:key:")
            == Some(payload.key_id.as_str())
    {
        return Err(schema(
            "Agent runtime key_id must match the method fragment and differ from the birth key",
        ));
    }
    if claim.is_some_and(|claim| claim.runtime_installation_id != payload.runtime_installation_id) {
        return Err(schema(
            "Agent claim and authorization runtime_installation_id differ",
        ));
    }
    let method_did = payload
        .public_key
        .verification_method
        .as_str()
        .split_once('#')
        .and_then(|(did, _)| arkret_wire::Did::new(did.to_owned()).ok())
        .ok_or_else(|| schema("the Agent key method is not a DID URL"))?;
    if arkret_wire::project_did_to_core_id(&method_did)
        .map_err(|error| schema(&error.to_string()))?
        != agent.principal_id
    {
        return Err(schema("the Agent key method is not the Agent's DID"));
    }
    if !payload
        .audience
        .iter()
        .any(|audience| audience == agent.station_id.as_str())
    {
        return Err(precondition(
            "Agent key authorization audience excludes its Station",
        ));
    }
    if payload.agent_key_scope.actions.iter().any(|action| {
        arkret_wire::ServiceOperationId::from_wire(action).is_none()
            && arkret_schema::capability_action(action).is_none()
    }) || arkret_schema::agent_runtime_scope::assess_agent_runtime_key_scope(
        &payload.agent_key_scope.actions,
    )
    .map_err(corrupt)?
    .is_some()
    {
        return Err(precondition(
            "Agent key scope omits required or contains unregistered operations",
        ));
    }
    let current_control_commit = current_control_commit_id_optional(conn, &event_realm_id)
        .await?
        .ok_or_else(|| precondition("Agent PCR has no accepted control commit"))?;
    if payload.expected_control_commit_id != current_control_commit {
        return Err(rejected(
            ConflictCode::CommitRevisionMismatch,
            "Agent key authorization expected_control_commit_id differs from current control commit",
        ));
    }

    crate::agent_current_states::lock_agent_producer_current(
        conn,
        &event_realm_id,
        &payload.agent_id,
    )
    .await?;
    let key_rows = sql_query(
        "SELECT value FROM agent_key_current_states WHERE realm_id=$1 AND agent_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(payload.agent_id.as_str())
    .load::<ValueRow>(&mut *conn)
    .await?;

    let mut active_authorizations: Vec<(AgentKeyAuthorizePayload, String)> = Vec::new();
    for row in key_rows {
        let entries = arkret_models_identity::agent_key_witnesses(&row.value)
            .ok_or_else(|| corrupt("Agent current key entries are malformed"))?;
        for entry in entries {
            if entry
                .pointer("/value/public_key/verification_method")
                .is_none()
            {
                continue;
            }
            let prior: AgentKeyAuthorizePayload =
                serde_json::from_value(entry["value"].clone()).map_err(corrupt)?;
            let reference = entry
                .get("tag_id")
                .and_then(Value::as_str)
                .and_then(|tag| tag.rsplit_once(':'))
                .map(|(id, _)| id.to_owned())
                .ok_or_else(|| corrupt("Agent authorization dot has no original Event id"))?;
            active_authorizations.push((prior, reference));
        }
    }

    let renewal = active_authorizations.iter().find(|(prior, _)| {
        prior.key_id == payload.key_id
            && prior.public_key.verification_method == payload.public_key.verification_method
            && prior.public_key.key == payload.public_key.key
    });
    if force_same_key_renewal && renewal.is_none() {
        return Err(precondition(
            "same-key renewal requires a matching current accepted key",
        ));
    }
    if let Some((prior, _)) = renewal {
        if claim.is_some() {
            return Err(schema(
                "same-key Agent key authorization must omit agent_runtime_key_claim",
            ));
        }
        if prior.runtime_installation_id != payload.runtime_installation_id {
            return Err(precondition(
                "same-key renewal cannot change its runtime installation",
            ));
        }
    } else {
        let claim = claim.ok_or_else(|| {
            schema("new Agent runtime key authorization requires agent_runtime_key_claim")
        })?;
        arkret_signatures::agent::verify_agent_runtime_key_claim(claim, committed_at)
            .map_err(|error| rejected(ConflictCode::SignatureInvalid, &error.to_string()))?;
        if &claim.agent_account_id != agent
            || &claim.controller_account_id != controller
            || claim.principal_control_realm_id != event_realm_id
            || claim.public_key.key != payload.public_key.key
        {
            return Err(precondition(
                "agent_runtime_key_claim does not match the AgentKeyAuthorize target or public key",
            ));
        }
        require_unused_runtime_key(conn, event, payload).await?;
    }

    Ok(validated_pk)
}

pub(crate) async fn admit_agent_control_event_in_connection(
    conn: &mut AsyncPgConnection,
    write: &AgentControlAdmissionWrite,
    origin: Option<&coland_storage::AgentControlOriginSource>,
) -> Result<AgentControlDecision, PgTransactionError> {
    admit_agent_control_in_connection(conn, write, origin, false).await
}

pub(crate) async fn admit_agent_same_key_renewal_in_connection(
    conn: &mut AsyncPgConnection,
    write: &AgentControlAdmissionWrite,
    origin: Option<&coland_storage::AgentControlOriginSource>,
) -> Result<AgentControlDecision, PgTransactionError> {
    if write.commit.event.kind != EventKind::AgentKeyAuthorize {
        return Err(schema(
            "same-key renewal requires an Agent key authorization",
        ));
    }
    admit_agent_control_in_connection(conn, write, origin, true).await
}

async fn admit_agent_control_in_connection(
    conn: &mut AsyncPgConnection,
    write: &AgentControlAdmissionWrite,
    origin: Option<&coland_storage::AgentControlOriginSource>,
    same_key_renewal: bool,
) -> Result<AgentControlDecision, PgTransactionError> {
    let transaction = &write.commit;
    let event = &transaction.event;
    let commit = &transaction.commit;
    if !is_agent_control_event(event)
        || event.applet_id.is_some()
        || commit.event_ref != event.event_id
        || *commit
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || event.scope_ref
            != (ScopeRef::Realm {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
        || commit.stream_ref
            != (StreamRef::Realm {
                realm_id: event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            })
    {
        return Err(schema(
            "an Agent control Event is one direct Agent PCR Realm-stream write",
        ));
    }
    if event.kind != EventKind::AgentKeyAuthorize && write.agent_runtime_key_claim.is_some() {
        return Err(schema(
            "agent_runtime_key_claim is only valid for ak.agent.key.authorize",
        ));
    }
    let agent = event
        .actor_id
        .as_account_id()
        .cloned()
        .ok_or_else(|| schema("an Agent control Event actor is the Agent's account"))?;
    let controller = event
        .executed_by
        .as_ref()
        .and_then(arkret_wire::ActorId::as_account_id)
        .cloned()
        .ok_or_else(|| schema("an Agent control Event is executed by the controller account"))?;
    let authorization_ref = event
        .authorization_ref
        .as_deref()
        .ok_or_else(|| schema("an Agent control Event carries the controller delegation"))?;
    if agent.station_id != controller.station_id || agent.principal_id == controller.principal_id {
        return Err(precondition(
            "the Agent and its controller are two accounts of one Station",
        ));
    }
    let suite =
        arkret_canonical::canonical::digest_suite(event.event_id.digest_suite_code().as_str())
            .map_err(|error| schema(&error.to_string()))?;
    event
        .verify_event_id_matches_content_with_digest_suite(suite)
        .map_err(|_| {
            rejected(
                ConflictCode::EventIdDigestMismatch,
                "Agent control Event id does not match its content",
            )
        })?;
    let proof = event.producer_proof.as_ref().ok_or_else(|| {
        rejected(
            ConflictCode::SignatureInvalid,
            "Agent control Event is unsigned",
        )
    })?;
    let signer = crate::key_backup_current_states::verification_method_device(
        &proof.verification_method,
        &controller,
    )
    .ok_or_else(|| {
        rejected(
            ConflictCode::SignatureInvalid,
            "Agent control Event is not signed by a device of its controller",
        )
    })?;

    // An otherwise valid controller signature cannot choose the second lock.
    // Reject a wrong ordinary/native target before taking either Realm lock;
    // the locked current binding and all delegation checks below still apply.
    if accepted_agent_pcr(conn, &agent).await?
        != event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
    {
        return Err(precondition(
            "the Event Realm is not the Agent account's accepted Principal Control Realm",
        ));
    }

    // Sidecar admission can already hold the controller PCR while reading
    // the Agent PCR. Take the controller lock required by the historical
    // signer check before taking the Agent write lock.
    let controller_realm = pcr_of(conn, &controller).await?;
    let controller_authority_held = if let Some(realm) = &controller_realm {
        lock_realm(conn, realm, "UPDATE").await?
    } else {
        false
    };
    if !lock_realm(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        "UPDATE",
    )
    .await?
    {
        return Err(precondition("the Agent PCR authority is absent"));
    }
    let token = ids::parse_event_id(event.event_id.as_str())
        .ok_or_else(|| schema("Agent control Event id is not canonical"))?;
    let known = sql_query(
        "SELECT e.envelope,c.commit_json FROM canonical_events e \
         LEFT JOIN stream_commits c ON c.event_pk=e.pk WHERE e.id=$1",
    )
    .bind::<Binary, _>(token.to_vec())
    .get_result::<KnownEventRow>(&mut *conn)
    .await
    .optional()?;
    if let Some(known) = known {
        let envelope = serde_json::to_value(event).map_err(PersistenceError::database)?;
        let Some(stored) = known.commit_json.filter(|_| known.envelope == envelope) else {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "Agent control Event is already known with different content",
            ));
        };
        let stored: StreamCommit = serde_json::from_value(stored).map_err(corrupt)?;
        return Ok(AgentControlDecision::Accepted(Box::new(
            AgentControlAdmissionOutcome::Duplicate(stored),
        )));
    }

    if transaction.expected_authority.service_id != agent.station_id
        || transaction.expected_authority.generation != 0
    {
        return Err(precondition(
            "Agent PCR remains at its account Station and initial tenure",
        ));
    }
    crate::pcr_private_authority::validate_installed_governance(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;

    // The Agent PCR is the Agent account's own, and the accepted provision
    // in the controller's PCR binds this controller and delegation to it.
    if pcr_of(conn, &agent).await?.as_ref()
        != Some(
            &event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?,
        )
    {
        return Err(precondition(
            "the Event Realm is not the Agent account's Principal Control Realm",
        ));
    }
    let controller_realm = controller_realm
        .ok_or_else(|| precondition("the controller account has no Principal Control Realm"))?;
    if !controller_authority_held {
        return Err(precondition("the controller PCR authority is absent"));
    }
    let provisioning = sql_query(
        "SELECT value FROM agent_provisioning_current_states \
         WHERE realm_id=$1 AND agent_id=$2 FOR SHARE",
    )
    .bind::<Text, _>(controller_realm.as_str())
    .bind::<Text, _>(agent.principal_id.as_str())
    .get_result::<ValueRow>(&mut *conn)
    .await
    .optional()?
    .ok_or_else(|| precondition("the controller never provisioned this Agent"))?;
    let provisioning: arkret_models_collaboration::events_payloads::agent::AgentProvisioningValue =
        serde_json::from_value(provisioning.value).map_err(corrupt)?;
    if provisioning.controller_principal_id != controller.principal_id
        || provisioning.principal_control_realm_id
            != event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        || provisioning.principal_control_realm_id.event_id().as_str() != authorization_ref
    {
        return Err(precondition(
            "the Event differs from the controller delegation its provision recorded",
        ));
    }
    let (controller_status, _) = verify_device_signer_in_connection(
        conn,
        event,
        &controller,
        &signer,
        &controller_realm,
        commit.committed_at,
        suite,
        WHAT,
    )
    .await?;
    if !accountability_holds_in_connection(
        conn,
        std::slice::from_ref(&controller.principal_id),
        &agent.principal_id,
        commit.committed_at,
    )
    .await?
    {
        return Err(rejected(
            ConflictCode::AccountabilityGrantMissing,
            "the controller holds no active accountability record for the Agent",
        ));
    }

    let lifecycle = accepted_lifecycle(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        &event.actor_id,
    )
    .await?;
    match (&event.kind, lifecycle.as_deref()) {
        (EventKind::AgentPause, Some("paused")) => {
            return Err(rejected(
                ConflictCode::AgentPaused,
                "Agent is already paused",
            ));
        }
        (
            EventKind::AgentPause | EventKind::AgentResume | EventKind::AgentDeactivate,
            Some("deactivated"),
        ) => {
            return Err(rejected(
                ConflictCode::AgentDeactivated,
                "Agent is permanently deactivated",
            ));
        }
        _ => {}
    }
    let non_terminal = matches!(lifecycle.as_deref(), Some("active" | "paused"));
    let payload_value = Value::Object(event.payload.clone().into_iter().collect());
    let mut authorized_key_update: Option<(
        AgentKeyAuthorizePayload,
        arkret_signatures::agent::ValidatedAgentRuntimePublicKey,
    )> = None;
    match event.kind {
        EventKind::MlsHistoryRecovery => {
            return Err(rejected(
                ConflictCode::CapabilityDenied,
                "recovery progress requires the exact replacement endpoint's own signature",
            ));
        }
        EventKind::KeyBackupActiveSeries => {
            use arkret_models_kernel::events_payloads::key_backup::{
                KeyBackupActiveSeries, validate_key_backup_active_series_record,
            };
            let record: KeyBackupActiveSeries = serde_json::from_value(payload_value)
                .map_err(|error| schema(&error.to_string()))?;
            validate_key_backup_active_series_record(&record)
                .map_err(|error| schema(error.reason_code()))?;
            let _ = (
                non_terminal,
                controller_realm,
                agent,
                proof,
                controller_status,
            );
            return Err(precondition(
                "Agent PCR does not admit cross-subject KeyBackupActiveSeries custody",
            ));
        }
        EventKind::AgentKeyAuthorize => {
            let payload: AgentKeyAuthorizePayload = serde_json::from_value(payload_value)
                .map_err(|error| schema(&format!("Agent key authorization is invalid: {error}")))?;
            if lifecycle.as_deref() == Some("deactivated") {
                return Err(rejected(
                    ConflictCode::AgentDeactivated,
                    "Agent is permanently deactivated",
                ));
            }
            if !non_terminal {
                return Err(precondition(
                    "an Agent key is authorized only while the Agent is active or paused",
                ));
            }
            let validated_pk = validate_agent_key_authorize_in_connection(
                conn,
                event,
                &agent,
                &controller,
                &payload,
                write.agent_runtime_key_claim.as_ref(),
                commit.committed_at,
                same_key_renewal,
            )
            .await?;
            if let Some(installation) = &payload.runtime_installation_id
                && installation_conflict(conn, event, installation).await?
            {
                return Ok(AgentControlDecision::Quarantined);
            }
            authorized_key_update = Some((payload, validated_pk));
        }
        EventKind::AgentKeyRevoke => {
            let payload: AgentKeyRevokePayload = serde_json::from_value(payload_value)
                .map_err(|error| schema(&format!("Agent key revocation is invalid: {error}")))?;
            if payload.agent_id != agent.principal_id
                || payload.revoked_by != controller.principal_id
            {
                return Err(precondition(
                    "the key revocation names another Agent or revoker",
                ));
            }
            if !non_terminal {
                return Err(precondition(
                    "an Agent key is revoked only while the Agent is active or paused",
                ));
            }
        }
        _ => {}
    }

    let profile = if matches!(
        event.kind,
        EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate
    ) {
        if !non_terminal {
            return Err(precondition(
                "a deactivated Agent cannot author a new profile Event",
            ));
        }
        let profile =
            crate::actor_profiles::materialize_profile_in_connection(conn, event, commit, &agent)
                .await?;
        if profile.actor_kind != arkret_wire::ActorKind::Agent
            || !profile
                .accountable_principal_ids
                .as_ref()
                .is_some_and(|principals| principals.contains(&controller.principal_id))
        {
            return Err(precondition(
                "the Agent profile retains its kind and accountable controller",
            ));
        }
        if let Some(slug) = &profile.agent_slug {
            let selected = sql_query(
                "SELECT value FROM agent_selector_claim_current_states \
                 WHERE realm_id=$1 AND controller_principal_id=$2 AND agent_slug=$3 FOR SHARE",
            )
            .bind::<Text, _>(controller_realm.as_str())
            .bind::<Text, _>(controller.principal_id.as_str())
            .bind::<Text, _>(slug)
            .get_result::<ValueRow>(&mut *conn)
            .await
            .optional()?
            .ok_or_else(|| {
                precondition("Agent profile slug has no accepted controller selector claim")
            })?;
            let selected: arkret_models_identity::AgentSelectorClaimValue =
                serde_json::from_value(selected.value).map_err(corrupt)?;
            if selected.subject_account_id != agent {
                return Err(precondition(
                    "Agent profile slug is claimed for another Account",
                ));
            }
        }
        Some(profile)
    } else {
        None
    };
    if let Some((dependency, history)) = origin {
        crate::agent_origin::stage_control_source_in_connection(
            conn,
            &arkret_wire::CommittedEventFullView {
                event: event.clone(),
                commit: commit.clone(),
            },
            dependency,
            history,
        )
        .await?;
    }
    let historical = crate::producer_signer_keys::prepare_agent_controller_outcome_in_connection(
        conn,
        event,
        commit,
        &controller_status,
        &controller,
        &signer,
    )
    .await?;
    crate::authority_commit::queue_event_in_connection(conn, event, write.queued_at).await?;
    let custody = if profile.is_some()
        && !arkret_event_draft::EventContentEnvelopesExt::event_content_envelopes(event)
            .map_err(corrupt)?
            .is_empty()
    {
        let (owner_pcr, original, _source) =
            crate::agent_provisioning::declared_agent_provision_in_connection(
                conn,
                &event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            )
            .await?
            .ok_or_else(|| precondition("Agent profile has no original provision"))?;
        if owner_pcr != controller_realm
            || original.principal_control_realm_id
                != event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
            || original.agent_id != agent.principal_id
            || original.controller_principal_id != controller.principal_id
            || original.principal_control_realm_id.event_id().as_str() != authorization_ref
            || event
                .actual_signer()
                .as_account_id()
                .map(|a| &a.principal_id)
                != Some(&original.controller_principal_id)
            || event.scope_ref
                != (ScopeRef::Realm {
                    realm_id: event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?,
                })
        {
            return Err(precondition(
                "profile custody differs from the admitted Agent PCR control delegation",
            ));
        }
        let auth = controller_status
            .authority
            .authorization
            .as_ref()
            .ok_or_else(|| {
                precondition("profile controller has no current device authorization")
            })?;
        let current = crate::content_dependencies::current_group_in_connection(conn, event).await?;
        let endpoint = crate::content_endpoint_bindings::current_endpoint_in_connection(
            conn,
            event,
            &current.group,
            event.actual_signer().clone(),
            arkret_wire::EndpointId::Device {
                device_id: signer.clone(),
            },
            auth.event_id.clone(),
        )
        .await?;
        Some(ProfileRootCustody { endpoint })
    } else {
        None
    };
    match crate::authority_commit::commit_verified_agent_control_in_connection(
        conn,
        transaction,
        custody.as_ref(),
    )
    .await?
    {
        AuthorityCommitWriteOutcome::Committed => {}
        AuthorityCommitWriteOutcome::Duplicate => {
            return Err(rejected(
                ConflictCode::DuplicateConflict,
                "Agent control Event was committed outside this unit",
            ));
        }
        AuthorityCommitWriteOutcome::StaleAuthority(_) => {
            return Err(rejected(
                ConflictCode::TemporarilyUnavailable,
                "Agent PCR authority changed before the commit",
            ));
        }
    }
    // The registered reducer writes; a supersedes set that is not the exact
    // active set, a revoke with nothing active or a status edge outside the
    // lifecycle FSM refuses the whole Event.
    let projected = match event.kind {
        EventKind::KeyBackupActiveSeries => {
            crate::key_backup_current_states::commit_key_backup_pointer_in_connection(
                conn, event, commit,
            )
            .await
        }
        EventKind::ActorProfileCreate | EventKind::ActorProfileUpdate => {
            crate::actor_profiles::write_profile_current_in_connection(
                conn,
                event,
                commit,
                profile
                    .as_ref()
                    .expect("profile materialized at the Agent cut"),
            )
            .await
            .map_err(PgTransactionError::into_persistence)
        }
        EventKind::AgentKeyAuthorize | EventKind::AgentKeyRevoke => {
            crate::endpoint_authority::agent(conn, event, &controller, commit.committed_at).await?;
            crate::agent_current_states::project_agent_key_in_connection(conn, event, commit).await
        }
        _ => {
            crate::agent_current_states::project_agent_status_in_connection(conn, event, commit)
                .await
        }
    };
    projected.map_err(|error| {
        let code = match error.conflict_code() {
            Some(ConflictCode::CommitRevisionMismatch) => ConflictCode::CommitRevisionMismatch,
            _ => ConflictCode::ReducerProjectionFailed,
        };
        rejected(code, &format!("Agent control projection refused: {error}"))
    })?;
    if let Some((payload, validated_pk)) = authorized_key_update {
        let jwk = arkret_signatures::jwk::JsonWebKey::ed25519(payload.public_key.key.clone());
        let evidence = arkret_models_identity::authenticated_signer_resolution_evidence::build_agent_signer_evidence(
            payload.agent_id.clone(), payload.public_key.verification_method.clone(),
            serde_json::from_value(serde_json::to_value(jwk).map_err(corrupt)?).map_err(corrupt)?,
            commit.commit_id.clone(), commit.committed_at,
        ).map_err(corrupt)?;
        let reference = evidence.signer_evidence_ref().map_err(corrupt)?;
        let material = crate::agent_principal_row::pack_authorized_key_material(
            Some(event.clone()),
            Some(reference),
            Some(evidence),
        )?
        .ok_or_else(|| corrupt("Agent key authorization produced no authorized material"))?;
        let count = sql_query(
            "UPDATE agent_principals \
             SET authorized_event_ref=$1, \
                 authorized_verification_method=$2, \
                 authorized_public_key_digest=$3, \
                 authorized_key_event=$4, \
                 updated_at=$5 \
             WHERE id=$6 AND principal_control_realm_id=$7",
        )
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<Text, _>(payload.public_key.verification_method.as_str())
        .bind::<Text, _>(validated_pk.public_key_digest.as_str())
        .bind::<Jsonb, _>(material)
        .bind::<diesel::sql_types::Timestamptz, _>(commit.committed_at)
        .bind::<Text, _>(payload.agent_id.as_str())
        .bind::<Text, _>(
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .as_str(),
        )
        .execute(&mut *conn)
        .await?;
        if count != 1 {
            return Err(precondition(
                "Agent key authorization has no accepted principal binding",
            ));
        }
    }
    crate::producer_signer_keys::retain_self_outcome_in_connection(conn, event, commit, historical)
        .await?;
    if write.agent_runtime_key_claim.is_some() {
        crate::security_transactions::retain_replacement(conn, event, commit).await?;
    }
    Ok(AgentControlDecision::Accepted(Box::new(
        AgentControlAdmissionOutcome::Committed(commit.clone()),
    )))
}
