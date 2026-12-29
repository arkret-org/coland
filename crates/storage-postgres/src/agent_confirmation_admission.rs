//! Immutable controller confirmations, distinct from detached grant votes.
use arkret_models_collaboration::events_payloads::agent::{
    AgentActionApprovePayload, AgentActionRequestPayload,
};
use arkret_wire::{
    AccountId, ActorId, AgentActionRequestDecision, DidCoreId, Event, EventId, EventKind,
    HomeRequestAttestation, RealmId, StreamCommit,
};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{BigInt, Bool, Jsonb, Nullable, Text, Timestamptz};
use diesel::{QueryableByName, sql_query};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension, RunQueryDsl};

#[derive(QueryableByName)]
struct Confirmation {
    #[diesel(sql_type = Text)]
    current_event_id: String,
    #[diesel(sql_type = Nullable<Text>)]
    request_event_id: Option<String>,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
    #[diesel(sql_type = Timestamptz)]
    committed_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Jsonb)]
    controller_actor_id: serde_json::Value,
}

#[derive(QueryableByName)]
struct RequestSource {
    #[diesel(sql_type = Text)]
    controller_account_key: String,
    #[diesel(sql_type = Text)]
    accepted_event_id: String,
    #[diesel(sql_type = Jsonb)]
    request: serde_json::Value,
    #[diesel(sql_type = Text)]
    workflow_state: String,
    #[diesel(sql_type = Nullable<Jsonb>)]
    attestation: Option<serde_json::Value>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    source: Option<serde_json::Value>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalProof {
    attestation: HomeRequestAttestation,
    descriptor: arkret_wire::HomeRequestDescriptor,
}

#[derive(QueryableByName)]
struct StagedAttestationRow {
    #[diesel(sql_type = Jsonb)]
    attestation: serde_json::Value,
}

#[derive(QueryableByName)]
struct TerminalRow {
    #[diesel(sql_type = Text)]
    decision_kind: String,
    #[diesel(sql_type = Nullable<Text>)]
    approve_event_id: Option<String>,
    #[diesel(sql_type = Text)]
    agent_id: String,
    #[diesel(sql_type = Nullable<Text>)]
    request_id: Option<String>,
    #[diesel(sql_type = Nullable<Jsonb>)]
    attestation: Option<serde_json::Value>,
    #[diesel(sql_type = Jsonb)]
    decision: serde_json::Value,
}

#[derive(QueryableByName)]
struct BoolRow {
    #[diesel(sql_type = Bool)]
    present: bool,
}

fn invalid(detail: &str) -> PersistenceError {
    PersistenceError::Conflict(format!("failed_precondition: {detail}"))
}

fn already_approved() -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: Agent action request already has a winning approval",
        coland_storage::ConflictCode::AgentRequestAlreadyApproved
    ))
}

fn terminal_closed() -> PersistenceError {
    PersistenceError::Conflict(format!(
        "{}: Agent action request is already closed as expired",
        coland_storage::ConflictCode::AgentRequestTerminalClosed
    ))
}

fn required(event: &Event) -> PersistenceError {
    // This gate selects a single fresh controller confirmation of the exact
    // Event. Detached grant votes cannot discharge this layer.
    let actions = arkret_schema::capability_actions_for_event_kind(event.kind.as_str())
        .map(|descriptor| descriptor.action)
        .collect::<Vec<_>>();
    let direct = actions
        .iter()
        .copied()
        .find(|action| action.as_str() == event.kind.as_str());
    let action = direct.or_else(|| match actions.as_slice() {
        [only] => Some(*only),
        _ => None,
    });
    match action {
        Some(action) => PersistenceError::approval_shortfall(action, 1, 0),
        None => invalid("Agent confirmation action is ambiguous or unregistered"),
    }
}

async fn lock_request_terminal(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    controller_actor_key: &str,
    request_event_id: &str,
) -> PersistenceResult<()> {
    let lock_key = format!(
        "agent-action-request-terminal:{}:{controller_actor_key}:{request_event_id}",
        realm_id.as_str()
    );
    sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(lock_key)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}

pub(crate) async fn stage_verified_request_attestation(
    conn: &mut AsyncPgConnection,
    approve_event_id: &EventId,
    descriptor: &arkret_wire::HomeRequestDescriptor,
    attestation: &HomeRequestAttestation,
) -> PersistenceResult<()> {
    attestation
        .verify_descriptor(descriptor)
        .map_err(PersistenceError::wire_validation)?;
    let att_json = serde_json::to_value(ApprovalProof {
        attestation: attestation.clone(),
        descriptor: descriptor.clone(),
    })
    .map_err(PersistenceError::database)?;
    let written=sql_query(
        "INSERT INTO verified_agent_request_attestations \
         (approve_event_id, request_event_id, attestation) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (approve_event_id) DO UPDATE SET \
         attestation = EXCLUDED.attestation WHERE verified_agent_request_attestations.attestation = EXCLUDED.attestation",
    )
    .bind::<Text, _>(approve_event_id.as_str())
    .bind::<Text, _>(attestation.request_event_id.as_str())
    .bind::<Jsonb, _>(att_json)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if written != 1 {
        return Err(invalid("approval proof changed"));
    }
    Ok(())
}

async fn load_staged_attestation(
    conn: &mut AsyncPgConnection,
    approve_event_id: &EventId,
) -> PersistenceResult<Option<(HomeRequestAttestation, arkret_wire::HomeRequestDescriptor)>> {
    let row = sql_query(
        "SELECT attestation FROM verified_agent_request_attestations WHERE approve_event_id = $1",
    )
    .bind::<Text, _>(approve_event_id.as_str())
    .get_result::<StagedAttestationRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    row.map(|r| {
        serde_json::from_value::<ApprovalProof>(r.attestation)
            .map(|p| (p.attestation, p.descriptor))
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))
    })
    .transpose()
}

async fn has_local_controller_pcr(
    conn: &mut AsyncPgConnection,
    controller: &AccountId,
) -> PersistenceResult<bool> {
    let row = sql_query(
        "SELECT EXISTS(\
            SELECT 1 FROM pcr_genesis_units \
            WHERE principal_id = $1 AND station_id = $2\
         ) AS present",
    )
    .bind::<Text, _>(controller.principal_id.as_str())
    .bind::<Text, _>(controller.station_id.as_str())
    .get_result::<BoolRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    Ok(row.present)
}

/// Resolve the Agent's current human controller Actor. When `G == H` (local
/// controller PCR present), verify full PCR provenance; when `G != H`
/// (cross-Station controller on `H`), verify the governed Realm join pair on `G`.
async fn controller_for_realm(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    agent: &DidCoreId,
    expected: &AccountId,
    at: arkret_canonical::Timestamp,
    lock: bool,
) -> PersistenceResult<ActorId> {
    let agent_account = AccountId::new(agent.clone(), expected.station_id.clone());
    if has_local_controller_pcr(conn, expected).await? {
        if crate::boxed_future(|| {
            crate::agent_interaction_current_states::owned_provenance_in_connection(
                conn,
                &agent_account,
                expected,
                at,
                lock,
            )
        })
        .await?
        .is_none()
        {
            return Err(invalid(
                "Agent accepted current ownership source is unavailable",
            ));
        }
        if lock
            && crate::agent_interaction_current_states::governed_join_pair(
                conn,
                realm_id,
                &agent_account,
                at,
                true,
                None,
            )
            .await?
            .as_ref()
            .map(|pair| &pair.controller)
                != Some(expected)
        {
            return Err(invalid(
                "Agent confirmation requires the current controller and Agent member generation",
            ));
        }
    } else {
        let pair = crate::agent_interaction_current_states::governed_join_pair(
            conn,
            realm_id,
            &agent_account,
            at,
            lock,
            None,
        )
        .await?;
        if pair.as_ref().map(|p| &p.controller) != Some(expected) {
            return Err(invalid(
                "Agent confirmation requires the current controller and Agent member generation",
            ));
        }
    }
    Ok(ActorId::account(expected.clone()))
}

pub(crate) async fn admit_confirmation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
    _prepared: Option<&coland_storage::EventApprovalCommit>,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind != EventKind::AgentActionApprove {
        return Ok(());
    }
    let payload: AgentActionApprovePayload = serde_json::from_value(
        serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
    )
    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let expected = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("Agent confirmation requires a full controller Account"))?;
    if event.executed_by.is_some()
        || event.applet_id.is_some()
        || event.producer_proof.is_none()
        || event.scope_ref
            != (arkret_wire::ScopeRef::Realm {
                realm_id: event_realm_id.clone(),
            })
        || commit.stream_ref
            != (arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            })
    {
        return Err(invalid(
            "Agent confirmation must be signed by its current exact controller Actor",
        ));
    }
    // Check request terminal state and deadline before generic confirmation checks so
    // competing approvals and post-settlement late approvals always receive their
    // normative 409 reason codes (`0804` §2.2).
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event_realm_id).await?;
    if controller_for_realm(
        conn,
        &event_realm_id,
        &payload.agent_id,
        expected,
        commit.committed_at,
        true,
    )
    .await?
        != event.actor_id
    {
        return Err(invalid(
            "Agent confirmation must be signed by its current exact controller Actor",
        ));
    }
    require_confirmation_source(
        conn,
        &event_realm_id,
        event,
        &payload,
        expected,
        commit.committed_at,
    )
    .await?;
    if !payload.admits_commit_at(commit.committed_at) {
        return Err(invalid(
            "Agent confirmation covering committed_at is after expires_at",
        ));
    }
    Ok(())
}

/// Verify request-bound or direct confirmation preconditions (`0804` §2.2 & §5).
/// When `request_id` is present, `G` locks `(realm_id, controller_actor_key, request_event_id)`
/// from the verified `H` attestation and
/// enforces the 4-intent terminal dispatch without ever downgrading to direct confirmation.
async fn require_confirmation_source(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    event: &Event,
    payload: &AgentActionApprovePayload,
    owner: &AccountId,
    committed_at: arkret_canonical::Timestamp,
) -> PersistenceResult<()> {
    if payload.target.realm_id.as_ref() != Some(realm_id) {
        return Err(invalid("Agent confirmation target Realm differs"));
    }
    let staged = load_staged_attestation(conn, &event.event_id).await?;
    if payload.request_id.is_none() {
        if staged.is_some() {
            return Err(PersistenceError::SchemaViolation(
                "direct Agent confirmation must not carry a home request attestation".into(),
            ));
        }
        return Ok(());
    }
    let request_id = payload
        .request_id
        .as_ref()
        .map(arkret_wire::RequestId::as_str)
        .ok_or_else(|| invalid("missing request_id"))?;
    let controller_actor_key = event.actor_id.to_string();

    if let Some((att, descriptor)) = staged {
        att.matches_approval(&descriptor, event)
            .map_err(|e| invalid(&e.to_string()))?;
        if &att.target_realm_id != realm_id || &att.controller_account_id != owner {
            return Err(invalid(
                "home request attestation target or controller differs",
            ));
        }
        lock_request_terminal(
            conn,
            realm_id,
            &controller_actor_key,
            att.request_event_id.as_str(),
        )
        .await?;
        if let Some(existing) = load_terminal_for_update(
            conn,
            realm_id,
            &controller_actor_key,
            att.request_event_id.as_str(),
        )
        .await?
        {
            return match existing.decision_kind.as_str() {
                "approved" => {
                    if existing.approve_event_id.as_deref() == Some(event.event_id.as_str()) {
                        Ok(())
                    } else {
                        Err(already_approved())
                    }
                }
                "closed_expired" => Err(terminal_closed()),
                _ => Err(invalid("unknown Agent action request terminal state")),
            };
        }
        // If G == H also hosts the private request row, lock it and ensure consistency.
        if let Some(local) = sql_query(
            "SELECT r.controller_account_key,r.accepted_event_id,r.request,r.workflow_state,\
                    r.attestation,e.envelope AS source \
             FROM agent_action_requests r \
             LEFT JOIN actor_private_events e ON e.event_id=r.accepted_event_id AND e.kind='ak.agent.action_request' \
             WHERE r.controller_account_key=$1 AND r.agent_id=$2 AND r.request_id=$3 FOR UPDATE OF r",
        )
        .bind::<Text, _>(owner.to_string())
        .bind::<Text, _>(payload.agent_id.as_str())
        .bind::<Text, _>(request_id)
        .get_result::<RequestSource>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        {
            if local.accepted_event_id != att.request_event_id.as_str() {
                return Err(invalid(
                    "home request attestation event id differs from accepted private request",
                ));
            }
            if local.workflow_state == "approved" {
                return Err(already_approved());
            }
            if local.workflow_state == "closed_expired" {
                return Err(terminal_closed());
            }
            // A local refusal closes reminders, not an in-flight governor approval.
            if local.attestation != Some(serde_json::to_value(&att).map_err(PersistenceError::database)?) {
                return Err(invalid("home request authority changed"));
            }
        }
        if committed_at > att.request_expires_at {
            return Err(invalid(
                "Agent confirmation covering committed_at is after request_expires_at",
            ));
        }
        return Ok(());
    }

    Err(invalid("missing verified Home attestation and descriptor"))
}

async fn load_terminal_for_update(
    conn: &mut AsyncPgConnection,
    realm_id: &RealmId,
    controller_actor_key: &str,
    request_event_id: &str,
) -> PersistenceResult<Option<TerminalRow>> {
    sql_query(
        "SELECT decision_kind, approve_event_id, agent_id, request_id, attestation, decision \
         FROM agent_action_request_terminals \
         WHERE realm_id = $1 AND controller_actor_key = $2 AND request_event_id = $3 \
         FOR UPDATE",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(controller_actor_key)
    .bind::<Text, _>(request_event_id)
    .get_result::<TerminalRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)
}

pub(crate) async fn commit_confirmation(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    if event.kind != EventKind::AgentActionApprove {
        return Ok(());
    }
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let value = serde_json::to_value(&event.payload).map_err(PersistenceError::database)?;
    let payload: AgentActionApprovePayload = serde_json::from_value(value.clone())
        .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
    let owner = event
        .actor_id
        .as_account_id()
        .ok_or_else(|| invalid("missing controller"))?;
    let controller_actor_key = event.actor_id.to_string();

    // Check approval_handle and global controller approval_nonce reuse first so a
    // reused nonce reports `approval_nonce_reused` consistently across direct and
    // request-bound confirmations.
    let nonce_or_id_taken = sql_query(
        "SELECT EXISTS(\
            SELECT 1 FROM agent_action_approval_current_states \
            WHERE (realm_id = $1 AND approval_handle = $2) \
               OR (controller_actor_key = $3 AND approval_nonce = $4)\
         ) AS present",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(&payload.approval_handle)
    .bind::<Text, _>(&controller_actor_key)
    .bind::<Text, _>(&payload.approval_nonce)
    .get_result::<BoolRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?
    .present;
    if nonce_or_id_taken {
        return Err(PersistenceError::Conflict(
            "approval_nonce_reused: Agent confirmation identifier or controller nonce has already been allocated".into(),
        ));
    }

    let mut resolved_request_event_id: Option<EventId> = None;
    let mut resolved_attestation_json: Option<serde_json::Value> = None;

    if payload.request_id.is_some() {
        if let Some((att, descriptor)) = load_staged_attestation(conn, &event.event_id).await? {
            att.matches_approval(&descriptor, event)
                .map_err(|e| invalid(&e.to_string()))?;
            if commit.committed_at > att.request_expires_at {
                return Err(invalid(
                    "Agent confirmation covering committed_at is after request_expires_at",
                ));
            }
            resolved_request_event_id = Some(att.request_event_id.clone());
            resolved_attestation_json = Some(
                serde_json::to_value(ApprovalProof {
                    attestation: att,
                    descriptor,
                })
                .map_err(PersistenceError::database)?,
            );
        } else {
            return Err(invalid("missing verified Home attestation and descriptor"));
        }
    }

    if let Some(ref req_event_id) = resolved_request_event_id {
        lock_request_terminal(
            conn,
            &event_realm_id,
            &controller_actor_key,
            req_event_id.as_str(),
        )
        .await?;
        if let Some(existing) = load_terminal_for_update(
            conn,
            &event_realm_id,
            &controller_actor_key,
            req_event_id.as_str(),
        )
        .await?
        {
            return match existing.decision_kind.as_str() {
                "approved" => Err(already_approved()),
                "closed_expired" => Err(terminal_closed()),
                _ => Err(invalid("unknown Agent action request terminal state")),
            };
        }
    }

    let inserted = sql_query(
        "INSERT INTO agent_action_approval_current_states(\
            realm_id,approval_handle,controller_actor_key,approval_nonce,approved_event_id,\
            current_event_id,current_commit_id,current_stream_position,value,updated_at,request_event_id\
         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) \
         ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(&payload.approval_handle)
    .bind::<Text, _>(&controller_actor_key)
    .bind::<Text, _>(&payload.approval_nonce)
    .bind::<Text, _>(payload.approved_event_id.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(commit.stream_position as i64)
    .bind::<Jsonb, _>(value)
    .bind::<Timestamptz, _>(commit.committed_at)
    .bind::<Nullable<Text>, _>(resolved_request_event_id.as_ref().map(EventId::as_str))
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted != 1 {
        return Err(PersistenceError::Conflict(
            "approval_nonce_reused: Agent confirmation identifier or controller nonce has already been allocated".into(),
        ));
    }

    if let (Some(request_id), Some(req_event_id)) = (
        payload
            .request_id
            .as_ref()
            .map(arkret_wire::RequestId::as_str),
        resolved_request_event_id,
    ) {
        let decision = AgentActionRequestDecision::Approved {
            request_event_id: req_event_id.clone(),
            approve_event_id: event.event_id.clone(),
            commit_id: commit.commit_id.clone(),
            committed_at: commit.committed_at,
        };
        let decision_json = serde_json::to_value(&decision).map_err(PersistenceError::database)?;
        let terminal_inserted = sql_query(
            "INSERT INTO agent_action_request_terminals(\
                realm_id,controller_actor_key,request_event_id,agent_id,request_id,\
                attestation,decision_kind,approve_event_id,commit_id,stream_position,\
                committed_at,decision\
             ) VALUES($1,$2,$3,$4,$5,$6,'approved',$7,$8,$9,$10,$11) \
             ON CONFLICT DO NOTHING",
        )
        .bind::<Text, _>(event_realm_id.as_str())
        .bind::<Text, _>(&controller_actor_key)
        .bind::<Text, _>(req_event_id.as_str())
        .bind::<Text, _>(payload.agent_id.as_str())
        .bind::<Text, _>(request_id)
        .bind::<Nullable<Jsonb>, _>(resolved_attestation_json)
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<Text, _>(commit.commit_id.as_str())
        .bind::<BigInt, _>(commit.stream_position as i64)
        .bind::<Timestamptz, _>(commit.committed_at)
        .bind::<Jsonb, _>(&decision_json)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if terminal_inserted != 1 {
            return Err(already_approved());
        }

        // When G == H also stores the private request row, update it atomically.
        sql_query(
            "UPDATE agent_action_requests \
             SET workflow_state = 'approved', workflow_revision=workflow_revision+1, terminal_decision = $5 \
             WHERE controller_account_key = $1 AND agent_id = $2 AND request_id = $3 \
               AND accepted_event_id = $4 AND workflow_state = 'requested'",
        )
        .bind::<Text, _>(owner.to_string())
        .bind::<Text, _>(payload.agent_id.as_str())
        .bind::<Text, _>(request_id)
        .bind::<Text, _>(req_event_id.as_str())
        .bind::<Jsonb, _>(&decision_json)
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    }
    Ok(())
}

/// Re-run when constructing the export and when comparing a restored private
/// ledger to its signed handoff manifest. No local request row is required.
pub(crate) fn validate_archived_decision(
    realm: &RealmId,
    row: &serde_json::Value,
) -> PersistenceResult<()> {
    let malformed = || invalid("inconsistent archived Agent action request");
    let decision: AgentActionRequestDecision =
        serde_json::from_value(row["decision"].clone()).map_err(|_| malformed())?;
    let (proof, event_id, at) = match decision {
        AgentActionRequestDecision::Approved {
            request_event_id,
            approve_event_id,
            commit_id,
            committed_at,
        } => {
            let ApprovalProof {
                attestation,
                descriptor,
            } = serde_json::from_value(row["attestation"].clone()).map_err(|_| malformed())?;
            attestation
                .verify_descriptor(&descriptor)
                .map_err(|_| malformed())?;
            if row["decision_kind"] != "approved"
                || row["request_id"].as_str() != Some(descriptor.request_id.as_str())
                || row["approve_event_id"] != approve_event_id.as_str()
                || row["commit_id"] != commit_id.as_str()
                || row["stream_position"].as_u64().is_none()
                || committed_at > attestation.request_expires_at
            {
                return Err(malformed());
            }
            (attestation, request_event_id, committed_at)
        }
        AgentActionRequestDecision::ClosedExpired {
            request_event_id,
            committed_at,
        } => {
            let attestation: HomeRequestAttestation =
                serde_json::from_value(row["attestation"].clone()).map_err(|_| malformed())?;
            if row["decision_kind"] != "closed_expired"
                || committed_at <= attestation.request_expires_at
                || [
                    "request_id",
                    "approve_event_id",
                    "commit_id",
                    "stream_position",
                ]
                .iter()
                .any(|k| !row[*k].is_null())
            {
                return Err(malformed());
            }
            (attestation, request_event_id, committed_at)
        }
    };
    proof.signing_bytes().map_err(|_| malformed())?;
    if &proof.target_realm_id != realm
        || row["realm_id"] != realm.as_str()
        || proof.request_event_id != event_id
        || row["request_event_id"] != event_id.as_str()
        || row["agent_id"] != proof.agent_id.as_str()
        || row["controller_actor_key"] != ActorId::account(proof.controller_account_id).to_string()
        || row["committed_at"]
            .as_str()
            .and_then(|t| t.parse::<arkret_canonical::Timestamp>().ok())
            != Some(at)
    {
        return Err(malformed());
    }
    Ok(())
}

/// Settle an expired request on `G` (`ak.{self,peer}.agent.action_request.command.settle.v1`),
/// or return the already-committed authoritative terminal decision (`Approved` or `ClosedExpired`)
/// idempotently (`0804` §2.2).
pub(crate) async fn settle_governed_agent_action_request(
    conn: &mut AsyncPgConnection,
    governor_service_id: &DidCoreId,
    attestation: &HomeRequestAttestation,
) -> PersistenceResult<AgentActionRequestDecision> {
    use arkret_models_applet::exact_current_state::*;
    use coland_storage::SelfExactCurrentRead;
    let realm_id = &attestation.target_realm_id;
    let actor = ActorId::account(attestation.controller_account_id.clone());
    let controller_actor_key = actor.to_string();
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm_id).await?;
    lock_request_terminal(
        conn,
        realm_id,
        &controller_actor_key,
        attestation.request_event_id.as_str(),
    )
    .await?;
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        selector: ExactCurrentStateSelector::AgentActionRequestDecision(AgentRequestSelector {
            kind: AgentRequestSelectorKind::AgentActionRequestDecision,
            realm_id: realm_id.clone(),
            controller_actor_id: actor,
            request_event_id: attestation.request_event_id.clone(),
        }),
    };
    // Recheck the exact authorized view once if a concurrent terminal won.
    // Never disclose a decision from a raw unique-key collision.
    let mut raced = false;
    loop {
        let result = crate::self_current_reads::exact_current_state_in_connection(
            conn,
            &request,
            &attestation.controller_account_id,
            governor_service_id,
        )
        .await
        .map_err(crate::PgTransactionError::into_persistence)?;
        match result {
            SelfExactCurrentRead::Answer(ExactCurrentStateReadResponseBody::Present {
                current_state: ExactCurrentState::AgentActionRequestDecision(row),
                ..
            }) => {
                let prior = load_terminal_for_update(
                    conn,
                    realm_id,
                    &controller_actor_key,
                    attestation.request_event_id.as_str(),
                )
                .await?
                .and_then(|entry| entry.attestation)
                .ok_or_else(|| invalid("missing Home proof"))?;
                let original = prior.get("attestation").unwrap_or(&prior);
                if original
                    != &serde_json::to_value(attestation).map_err(PersistenceError::database)?
                {
                    return Err(PersistenceError::NotFound(
                        "Agent action request not found".into(),
                    ));
                }
                return Ok(row.value);
            }
            SelfExactCurrentRead::Answer(ExactCurrentStateReadResponseBody::NeverWritten {
                ..
            }) => (),
            SelfExactCurrentRead::NotFound => {
                return Err(PersistenceError::NotFound(
                    "Agent action request not found".into(),
                ));
            }
            _ => {
                return Err(PersistenceError::Conflict(
                    "revision_unavailable: incomplete request coverage".into(),
                ));
            }
        }
        if raced {
            return Err(PersistenceError::Conflict(
                "cas_conflict: settlement slot changed".into(),
            ));
        }
        let settle_committed_at = arkret_canonical::Timestamp::now();
        if settle_committed_at <= attestation.request_expires_at {
            return Err(invalid("agent_request_not_expired: request is still open"));
        }
        let decision = AgentActionRequestDecision::ClosedExpired {
            request_event_id: attestation.request_event_id.clone(),
            committed_at: settle_committed_at,
        };
        let decision_json = serde_json::to_value(&decision).map_err(PersistenceError::database)?;
        let att_json = serde_json::to_value(attestation).map_err(PersistenceError::database)?;

        let written = sql_query(
        "INSERT INTO agent_action_request_terminals(\
            realm_id,controller_actor_key,request_event_id,agent_id,request_id,\
            attestation,decision_kind,approve_event_id,commit_id,stream_position,\
            committed_at,decision\
         ) VALUES($1,$2,$3,$4,NULL,$5,'closed_expired',NULL,NULL,NULL,$6,$7) ON CONFLICT (realm_id,controller_actor_key,request_event_id) DO NOTHING",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(&controller_actor_key)
    .bind::<Text, _>(attestation.request_event_id.as_str())
    .bind::<Text, _>(attestation.agent_id.as_str())
    .bind::<Jsonb, _>(att_json)
    .bind::<Timestamptz, _>(settle_committed_at)
    .bind::<Jsonb, _>(&decision_json)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;

        if written == 1 {
            return Ok(decision);
        }
        raced = true;
    }
}

pub(crate) async fn sync_local_request_terminal(
    conn: &mut AsyncPgConnection,
    controller: &AccountId,
    request_event_id: &EventId,
    workflow_revision: i64,
    decision: &AgentActionRequestDecision,
) -> PersistenceResult<()> {
    let next_state = match decision {
        AgentActionRequestDecision::Approved { .. } => "approved",
        AgentActionRequestDecision::ClosedExpired { .. } => "closed_expired",
    };
    let decision_json = serde_json::to_value(decision).map_err(PersistenceError::database)?;
    let written = sql_query(
        "UPDATE agent_action_requests \
         SET workflow_state = $3, workflow_revision=workflow_revision+1, terminal_decision = $4 \
         WHERE controller_account_key = $1 AND accepted_event_id = $2 \
           AND workflow_state='requested' AND workflow_revision=$5",
    )
    .bind::<Text, _>(controller.to_string())
    .bind::<Text, _>(request_event_id.as_str())
    .bind::<Text, _>(next_state)
    .bind::<Jsonb, _>(decision_json)
    .bind::<BigInt, _>(workflow_revision)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if written == 0 {
        let matched=sql_query("SELECT EXISTS(SELECT 1 FROM agent_action_requests WHERE controller_account_key=$1 AND accepted_event_id=$2 AND terminal_decision=$3) AS present")
            .bind::<Text,_>(controller.to_string()).bind::<Text,_>(request_event_id.as_str())
            .bind::<Jsonb,_>(serde_json::to_value(decision).map_err(PersistenceError::database)?)
            .get_result::<BoolRow>(&mut *conn).await.map_err(PersistenceError::database)?.present;
        if !matched {
            return Err(PersistenceError::Conflict(
                "cas_conflict: settlement slot changed".into(),
            ));
        }
    }
    Ok(())
}

/// An accepted private action request selects its complete pre-signed Event.
/// Direct writes with no selection retain their own admission; attributed
/// Agent execution always requires its fresh controller confirmation.
/// A direct confirmation binds the complete pre-authored Event without
/// requiring a separate private request or importing editable content.
pub(crate) async fn require_publication(
    conn: &mut AsyncPgConnection,
    event: &Event,
    commit: &StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    if event.kind == EventKind::AgentActionApprove {
        return Ok(());
    }
    let actor = event.actor_id.as_account_id();
    let producer = event.actual_signer().as_account_id();
    let digest = arkret_canonical::canonical_sha256(event).map_err(PersistenceError::database)?;
    // The left join distinguishes a missing private source from no request.
    // Accepted private Events are immutable; only the workflow row is locked.
    let requests = sql_query(
        "SELECT r.controller_account_key,r.accepted_event_id,r.request,r.workflow_state,\
                r.attestation,e.envelope AS source \
         FROM agent_action_requests r \
         LEFT JOIN actor_private_events e ON e.event_id=r.accepted_event_id AND e.kind='ak.agent.action_request' \
         WHERE (r.agent_id=$1 OR r.agent_id=$2) AND r.request->>'request_canonical_digest'=$3 FOR SHARE OF r",
    )
    .bind::<Nullable<Text>, _>(actor.map(|account| account.principal_id.as_str()))
    .bind::<Nullable<Text>, _>(producer.map(|account| account.principal_id.as_str()))
    .bind::<Text, _>(&digest)
    .load::<RequestSource>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;

    if requests.is_empty() {
        if require_selected_confirmation(conn, &event_realm_id, event, commit, &digest).await? {
            return Ok(());
        }
        // Ordinary direct publication keeps its own permission gates. An
        // attributed Agent cannot manufacture a fresh controller confirmation.
        if event.actual_signer() != &event.actor_id
            && let (Some(agent), Some(expected)) = (
                event.actual_signer().as_account_id(),
                event.actor_id.as_account_id(),
            )
            && crate::realm_authorization_cut::is_owned_agent_in_connection(
                conn,
                &event_realm_id,
                agent,
            )
            .await?
        {
            controller_for_realm(
                conn,
                &event_realm_id,
                &agent.principal_id,
                expected,
                commit.committed_at,
                false,
            )
            .await?;
            return Err(required(event));
        }
        return Ok(());
    }
    for source in requests {
        let request: AgentActionRequestPayload =
            serde_json::from_value(source.request.clone()).map_err(|_| required(event))?;
        let accepted: Event = serde_json::from_value(source.source.ok_or_else(|| required(event))?)
            .map_err(|_| required(event))?;
        let Some(agent) = accepted.actor_id.as_account_id() else {
            continue;
        };
        if !matches!(
            source.workflow_state.as_str(),
            "requested" | "approved" | "rejected"
        ) || request.agent_id != agent.principal_id
            || request.request_canonical_digest.as_str() != digest
            || accepted.kind != EventKind::AgentActionRequest
            || accepted.executed_by.is_some()
            || serde_json::to_value(&accepted.payload).map_err(PersistenceError::database)?
                != source.request
        {
            continue;
        }
        let current_controller = controller_for_realm(
            conn,
            &event_realm_id,
            &agent.principal_id,
            &request.controller_account_id,
            commit.committed_at,
            false,
        )
        .await?;
        let Some(controller_account) = current_controller.as_account_id() else {
            continue;
        };
        let agent_actor = ActorId::account(agent.clone());
        let agent_owned = event.actor_id == agent_actor
            && (event.executed_by.is_none()
                || event.executed_by.as_ref() == Some(&current_controller));
        let controller_owned = event.actor_id == current_controller
            && event.executed_by.as_ref() == Some(&agent_actor);
        if agent.station_id != controller_account.station_id
            || source.controller_account_key != controller_account.to_string()
            || request.controller_account_id != *controller_account
            || !(agent_owned || controller_owned)
        {
            continue;
        }
        let rows = sql_query(
            "SELECT a.current_event_id,a.request_event_id,a.value,c.committed_at,\
                    e.envelope->'actor_id' AS controller_actor_id \
             FROM agent_action_approval_current_states a \
             JOIN stream_commits c ON c.commit_id=a.current_commit_id AND c.realm_id=a.realm_id AND c.stream_position=a.current_stream_position \
             JOIN canonical_events e ON e.pk=c.event_pk \
             WHERE a.realm_id=$1 AND a.approved_event_id=$2 AND a.controller_actor_key=$3 \
               AND e.state='committed' AND e.kind='ak.agent.action_approve' \
               AND e.envelope->>'event_id'=a.current_event_id AND e.envelope->'payload'=a.value \
               AND e.envelope->'actor_id'=$4 FOR SHARE OF a",
        )
        .bind::<Text, _>(event_realm_id.as_str())
        .bind::<Text, _>(event.event_id.as_str())
        .bind::<Text, _>(current_controller.to_string())
        .bind::<Jsonb, _>(
            serde_json::to_value(&current_controller).map_err(PersistenceError::database)?,
        )
        .load::<Confirmation>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        for row in &rows {
            let payload: AgentActionApprovePayload =
                serde_json::from_value(row.value.clone()).map_err(|_| required(event))?;
            if payload.agent_id != agent.principal_id
                || payload.approved_event_id != event.event_id
                || !payload.admits_commit_at(commit.committed_at)
                || !payload.admits_commit_at(row.committed_at)
                || payload.request_id.as_ref() != Some(&request.request_id)
                || row.request_event_id.as_deref() != Some(source.accepted_event_id.as_str())
                || payload.proposed_action != request.proposed_action
                || serde_json::to_value(&payload.target).map_err(PersistenceError::database)?
                    != serde_json::to_value(&request.target).map_err(PersistenceError::database)?
            {
                continue;
            }
            if confirmation_target_matches(&payload, event)
                && require_selected_confirmation(conn, &event_realm_id, event, commit, &digest)
                    .await?
            {
                return Ok(());
            }
        }
    }
    Err(required(event))
}

/// Evaluate accepted confirmations when no local `agent_action_requests` row is
/// present on `G`: supports both direct confirmations (`request_id: None`) and
/// cross-Station request-bound confirmations (`request_id: Some(_)`) backed by
/// `G`'s authoritative `agent_action_request_terminals` ledger.
async fn require_selected_confirmation(
    conn: &mut AsyncPgConnection,
    event_realm_id: &RealmId,
    event: &Event,
    commit: &StreamCommit,
    event_canonical_digest: &str,
) -> PersistenceResult<bool> {
    let rows = sql_query(
        "SELECT a.current_event_id,a.request_event_id,a.value,c.committed_at,\
                e.envelope->'actor_id' AS controller_actor_id \
         FROM agent_action_approval_current_states a \
         JOIN stream_commits c ON c.commit_id=a.current_commit_id AND c.realm_id=a.realm_id AND c.stream_position=a.current_stream_position \
         JOIN canonical_events e ON e.pk=c.event_pk \
         WHERE a.realm_id=$1 AND a.approved_event_id=$2 AND e.state='committed' \
           AND e.kind='ak.agent.action_approve' AND e.envelope->>'event_id'=a.current_event_id \
           AND e.envelope->'payload'=a.value AND e.actor_id=a.controller_actor_key \
           AND NOT (e.envelope ? 'executed_by') FOR SHARE OF a",
    )
    .bind::<Text, _>(event_realm_id.as_str())
    .bind::<Text, _>(event.event_id.as_str())
    .load::<Confirmation>(conn)
    .await
    .map_err(PersistenceError::database)?;
    let mut selected = false;
    for row in rows {
        let payload: AgentActionApprovePayload =
            serde_json::from_value(row.value).map_err(PersistenceError::database)?;
        let approving: ActorId =
            serde_json::from_value(row.controller_actor_id).map_err(PersistenceError::database)?;
        let Some(owner) = approving.as_account_id() else {
            continue;
        };
        let agent = ActorId::account(AccountId::new(
            payload.agent_id.clone(),
            owner.station_id.clone(),
        ));
        if !((event.actor_id == agent
            && (event.executed_by.is_none() || event.executed_by.as_ref() == Some(&approving)))
            || (event.actor_id == approving && event.executed_by.as_ref() == Some(&agent)))
        {
            continue;
        }
        selected = true;
        if payload.approved_event_id != event.event_id
            || !payload.admits_commit_at(commit.committed_at)
            || !payload.admits_commit_at(row.committed_at)
            || !confirmation_target_matches(&payload, event)
        {
            continue;
        }
        if let Some(request_id) = payload.request_id.as_ref() {
            let Some(ref req_event_id) = row.request_event_id else {
                continue;
            };
            let Some(terminal) = sql_query(
                "SELECT decision_kind, approve_event_id, agent_id, request_id, attestation, decision \
                 FROM agent_action_request_terminals \
                 WHERE realm_id = $1 AND controller_actor_key = $2 AND request_event_id = $3 \
                 FOR SHARE",
            )
            .bind::<Text, _>(event_realm_id.as_str())
            .bind::<Text, _>(approving.to_string())
            .bind::<Text, _>(req_event_id)
            .get_result::<TerminalRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            else {
                continue;
            };
            if terminal.decision_kind != "approved"
                || terminal.approve_event_id.as_deref() != Some(row.current_event_id.as_str())
                || terminal.request_id.as_deref() != Some(request_id.as_str())
                || terminal.agent_id != payload.agent_id.as_str()
            {
                continue;
            }
            if let Some(att_val) = terminal.attestation {
                let Ok(ApprovalProof {
                    attestation: att,
                    descriptor,
                }) = serde_json::from_value::<ApprovalProof>(att_val)
                else {
                    continue;
                };
                if att.verify_descriptor(&descriptor).is_err()
                    || att.request_event_id.as_str() != req_event_id
                    || &att.controller_account_id != owner
                    || att.agent_id != payload.agent_id
                    || &att.target_realm_id != event_realm_id
                    || &descriptor.request_id != request_id
                    || descriptor.request_canonical_digest.as_str() != event_canonical_digest
                    || row.committed_at > att.request_expires_at
                    || descriptor.proposed_action != payload.proposed_action
                    || serde_json::to_value(&descriptor.target_descriptor)
                        .map_err(PersistenceError::database)?
                        != serde_json::to_value(&payload.target)
                            .map_err(PersistenceError::database)?
                {
                    continue;
                }
            } else {
                continue;
            }
        }
        match controller_for_realm(
            conn,
            event_realm_id,
            &payload.agent_id,
            owner,
            commit.committed_at,
            false,
        )
        .await
        {
            Ok(current) if current == approving => return Ok(true),
            Ok(_) | Err(PersistenceError::Conflict(_) | PersistenceError::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
    }
    if selected {
        Err(required(event))
    } else {
        Ok(false)
    }
}

fn confirmation_target_matches(payload: &AgentActionApprovePayload, event: &Event) -> bool {
    let Ok(event_realm_id) = event.require_realm_id() else {
        return false;
    };
    let Some(action) = arkret_wire::CapabilityActionId::from_wire(&payload.proposed_action) else {
        return false;
    };
    if !arkret_schema::capability_action_descriptor(action)
        .target_event_kinds
        .contains(&event.kind.as_str())
    {
        return false;
    }
    let target = &payload.target;
    if target
        .realm_id
        .as_ref()
        .is_some_and(|realm| realm != &event_realm_id)
        || target.operation.is_some()
        || target.account_data_key.is_some()
    {
        return false;
    }
    match target.kind.as_str() {
        "realm" => target.realm_id.as_ref() == Some(&event_realm_id),
        "strand" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::StrandId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("strand_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (event.kind == EventKind::StrandCreate
                        && arkret_wire::StrandId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "space" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::SpaceId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("space_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (event.kind == EventKind::SpaceCreate
                        && arkret_wire::SpaceId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "message" => target.object_ref.as_ref().is_some_and(|expected| {
            arkret_wire::MessageId::new(expected.as_str()).is_ok()
                && (event
                    .payload
                    .get("message_id")
                    .or_else(|| event.payload.get("target_ref"))
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
                    || (event.kind == EventKind::MessageCreate
                        && arkret_wire::MessageId::from_event_id(&event.event_id).as_str()
                            == expected.as_str()))
        }),
        "object" => target.object_ref.as_ref().is_some_and(|expected| {
            let fields: &[&str] = match event.kind {
                EventKind::ActorProfileUpdate | EventKind::ActorProfileRealmOverride => {
                    &["actor_profile_id"]
                }
                EventKind::StrandUpdate | EventKind::StrandTracksUpdate => &["strand_id"],
                _ => &["target_ref", "object_ref"],
            };
            fields.iter().any(|field| {
                event
                    .payload
                    .get(*field)
                    .and_then(serde_json::Value::as_str)
                    == Some(expected.as_str())
            })
        }),
        _ => false,
    }
}

#[cfg(test)]
mod pg_tests;
