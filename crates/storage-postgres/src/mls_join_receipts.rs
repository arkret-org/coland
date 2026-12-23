//! C owns one-use reservations. G alone certifies a committed terminal.
use arkret_wire::{
    MlsJoinReceiptIssueRequestBody as Request, MlsJoinReceiptIssueResponseBody as Response,
};
use coland_storage::PersistenceError;
use diesel::sql_query;
use diesel::sql_types::{Jsonb, Text};
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::json;

use crate::PgTransactionError;

fn refused(reason: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("failed_precondition: {reason}")).into()
}

pub(crate) async fn require_governor_leaves(
    conn: &mut AsyncPgConnection,
    r: &arkret_wire::MlsJoinReservation,
) -> Result<(), PgTransactionError> {
    let scope = crate::mls_group_current_states::scope_key(&r.effective_scope)?;
    for holder in [&r.committer, &r.successor] {
        let method_matches = match &holder.endpoint {
            arkret_wire::EndpointId::Device { device_id } => holder
                .verification_method
                .binds_device(holder.actor_id.require_signing_principal_id()?, device_id),
            arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            } => verification_method == &holder.verification_method,
        };
        if !method_matches {
            return Err(refused(
                "reservation signer method differs from its endpoint",
            ));
        }
        let found = sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM mls_endpoint_current_bindings
                WHERE scope_key=$1 AND current_event_ref=$2 AND binding->'actor_id'=$3 AND binding->'endpoint'=$4
                AND binding->>'authorization_event_id'=$5)) AS payload")
                .bind::<Text,_>(&scope).bind::<Text,_>(r.base_group_state_ref.as_str()).bind::<Jsonb,_>(json!(holder.actor_id))
                .bind::<Jsonb,_>(json!(holder.endpoint)).bind::<Text,_>(holder.authorization_event_ref.as_str())
                .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if found.payload != true {
            return Err(refused(
                "reservation needs an authorized current committer and successor leaf",
            ));
        }
    }
    Ok(())
}

/// Qualification is read-only. Final Add admission still evaluates its exact
/// proposal facts, consumes any approval votes, and charges applicable quotas.
pub(crate) async fn require_committers(
    conn: &mut AsyncPgConnection,
    r: &arkret_wire::MlsJoinReservation,
    replica: bool,
    at: arkret_canonical::Timestamp,
) -> Result<(), PgTransactionError> {
    use coland_storage::{GrantEvaluation, OperationFacts};

    use crate::realm_authorization_cut::RealmAuthorizationCut;
    let target = arkret_wire::WireResourceSelector::realm(r.realm_id.clone());
    let actions: Vec<_> = arkret_schema::capability_actions_for_event_kind(
        arkret_wire::EventKind::MlsCommit.as_str(),
    )
    .filter(|action| action.required_evaluator_checks.is_empty())
    .map(|action| action.action.as_str())
    .collect();
    let facts = OperationFacts::default();
    let mut actors = vec![&r.committer.actor_id];
    if r.successor.actor_id != r.committer.actor_id {
        actors.push(&r.successor.actor_id);
    }
    for actor in actors {
        let cut = RealmAuthorizationCut::read_accepted(conn, &r.realm_id, actor).await?;
        let joined = if replica {
            crate::replica_authorization::current_actor_join_commit(conn, &r.realm_id, actor)
                .await?
                .is_some()
        } else {
            cut.actor_is_joined()
        };
        cut.require_open_business_mutation()?;
        let evaluation = cut.evaluate(&actions, &target, &facts, at);
        let authorized = matches!(&evaluation, GrantEvaluation::Allowed(paths) if !paths.is_empty())
            || (cut.actor_is_root_controller()
                && actions.contains(&arkret_wire::CapabilityActionId::REALM_OWNER)
                && !evaluation.is_refusal());
        if !joined || !authorized {
            return Err(refused(
                "reservation signer is not a current authorized MLS committer",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn stage(
    conn: &mut AsyncPgConnection,
    command: &Request,
    verified: Option<coland_storage::VerifiedJoinReceiptStage<'_>>,
) -> Result<Option<Response>, PgTransactionError> {
    let (event, r) = command.originals();
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let original = sql_query(
        "SELECT to_jsonb(j) AS payload FROM mls_join_receipt_journals j
        WHERE issuer_station_id=$1 AND admission_id=$2 FOR UPDATE",
    )
    .bind::<Text, _>(r.issuer_station_id.as_str())
    .bind::<Text, _>(&r.admission_id)
    .get_result::<crate::JsonPayloadRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let conflict = || {
        PersistenceError::Conflict("duplicate_conflict: join journal has another original".into())
    };
    if let Some(row) = &original {
        let saved = &row.payload["reservation_request"];
        if saved["event"] != json!(event) || saved["reservation"] != json!(r) {
            return Err(conflict().into());
        }
        if saved["commitment"] != json!(command.commitment) || row.payload["receipt"].is_null() {
            return Err(conflict().into());
        }
        let claim_request_token = &command.claim_request_token;
        let attempts = sql_query("SELECT jsonb_build_object('id',a.claim_request_token,'negative',
                    (p.state='claim_failed' AND p.terminal_receipt->>'terminal_state'='never_claimed'
                      AND p.terminal_receipt->>'request_digest'=o.request_digest),'closed',p.updated_at)
                    AS payload FROM mls_join_receipt_attempts a LEFT JOIN ordinary_keypackage_claim_sources o
                    ON o.source_id=a.issuer_station_id AND o.claim_request_token=a.claim_request_token
                    LEFT JOIN peer_keypackage_claims p ON p.source_id=o.source_id AND p.claim_request_token=o.claim_request_token AND p.request_digest=o.request_digest
                    WHERE a.issuer_station_id=$1 AND a.admission_id=$2 ORDER BY a.registered_at DESC,a.claim_request_token DESC")
                    .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                    .get_results::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if attempts
            .iter()
            .any(|a| a.payload["id"] == claim_request_token.as_str())
        {
            let receipt = serde_json::from_value(row.payload["receipt"].clone())
                .map_err(PersistenceError::database)?;
            return Ok(Some(Response::Issued {
                admission_receipt: receipt,
            }));
        }
        if !row.payload["claim_terminal_receipt"].is_null() {
            return Err(refused("reservation has already reached its terminal"));
        }
        let last = attempts
            .first()
            .ok_or_else(|| refused("reservation attempt unavailable"))?;
        let backoff = 60_i64.saturating_mul(1_i64 << (attempts.len() - 1).min(56));
        if last.payload["negative"] != true
            || !last.payload["closed"].as_i64().is_some_and(|at| {
                arkret_canonical::Timestamp::now().as_second() > at.saturating_add(backoff)
            })
        {
            return Err(refused("reservation attempt unresolved or in backoff"));
        }
    }
    let Some(verified) = verified else {
        return Ok(None);
    };
    let group = crate::mls_group_current_states::held_current_value_in_connection(
        conn,
        &r.effective_scope,
        None,
    )
    .await?
    .ok_or_else(|| refused("current group unavailable"))?;
    let at = arkret_canonical::Timestamp::now();
    if !arkret_wire::ProtocolTimeToleranceScenario::MlsReservation.accepts_window(
        r.issued_at,
        r.expires_at,
        at,
    ) || group.epoch != r.previous_epoch
        || group.current_mls_commit_event_ref != r.base_group_state_ref
        || group.current_key_access_revision != r.key_access_revision
        || group.cipher_suite != r.cipher_suite
        || group.covered_key_access_revision != group.current_key_access_revision
    {
        return Err(refused(
            "reservation refers to another group cut or expired",
        ));
    }
    let authority = crate::authority_commit::locked_authority(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?
    .ok_or_else(|| refused("group authority unavailable"))?;
    if authority.generation != r.governance_generation {
        return Err(refused("group authority changed"));
    }
    if let Some(roster) = verified.roster {
        if roster.cut != group || roster.manifest.governance_station_id != authority.service_id {
            return Err(refused(
                "verified roster no longer matches the current governor or group",
            ));
        }
    } else if r.issuer_station_id == authority.service_id {
        require_governor_leaves(conn, r).await?;
    } else {
        return Err(refused("current governor roster unavailable"));
    }
    require_committers(conn, r, verified.roster.is_some(), at).await?;
    let mut evidence = verified.device_evidence.clone();
    if let Some(roster) = verified.roster {
        evidence["governor_roster"] = json!({
            "cut": roster.cut, "manifest": roster.manifest, "manifest_signing_key": roster.signing_key,
        });
    }
    let result = verified.result;
    let Response::Issued { admission_receipt } = result else {
        return Err(refused("incomplete join issue result"));
    };
    command
        .validate()
        .map_err(PersistenceError::wire_validation)?;
    admission_receipt
        .validate_live_at(arkret_canonical::Timestamp::now())
        .map_err(PersistenceError::wire_validation)?;
    if &admission_receipt.reservation != r
        || &admission_receipt.commitment != command.commitment.as_ref()
    {
        return Err(conflict().into());
    }
    if original.is_none() {
        sql_query("INSERT INTO mls_join_receipt_journals(issuer_station_id,admission_id,reservation_request,reservation_evidence,issue_request,issue_evidence,receipt)
                VALUES ($1,$2,$3,$4,$3,$4,$5)")
                .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Jsonb,_>(json!(command)).bind::<Jsonb,_>(&evidence).bind::<Jsonb,_>(json!(admission_receipt))
                .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    }
    sql_query("INSERT INTO mls_join_receipt_attempts(issuer_station_id,admission_id,claim_request_token,checked_evidence)
                VALUES ($1,$2,$3,$4)").bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Text,_>(command.claim_request_token.as_str()).bind::<Jsonb,_>(&evidence).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if let Some(row) = original {
        let receipt = serde_json::from_value(row.payload["receipt"].clone())
            .map_err(PersistenceError::database)?;
        return Ok(Some(Response::Issued {
            admission_receipt: receipt,
        }));
    }
    Ok(Some(result.clone()))
}

fn same_terminal(
    a: &arkret_wire::MlsJoinClaimTerminalReceipt,
    b: &arkret_wire::MlsJoinClaimTerminalReceipt,
) -> bool {
    a.realm_id == b.realm_id
        && a.join_commit_id == b.join_commit_id
        && a.claim_id == b.claim_id
        && a.keypackage_ref == b.keypackage_ref
        && a.winning_terminal_commit_id == b.winning_terminal_commit_id
        && a.terminal_outcome == b.terminal_outcome
}

impl crate::PgAuthorityCommitStore {
    /// Certify only an actual winning Add or compensation Commit in G's ledger.
    pub async fn certify_join_compensation(
        &self,
        station: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        realm: &arkret_wire::RealmId,
        admission_id: &str,
        join: &arkret_wire::StreamCommitId,
        sign: &(dyn Fn(&[u8]) -> coland_storage::PersistenceResult<String> + Sync),
    ) -> coland_storage::PersistenceResult<arkret_wire::MlsJoinClaimTerminalReceipt> {
        self.resolve_join_result(station, method, realm, admission_id, join, None, sign)
            .await?
            .ok_or_else(|| PersistenceError::Conflict("join is pending".into()))
    }

    pub(crate) async fn resolve_join_result(
        &self,
        station: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        realm: &arkret_wire::RealmId,
        admission_id: &str,
        join: &arkret_wire::StreamCommitId,
        query: Option<&arkret_wire::MlsJoinFinalityRequestBody>,
        sign: impl Fn(&[u8]) -> coland_storage::PersistenceResult<String> + Sync + Send,
    ) -> coland_storage::PersistenceResult<Option<arkret_wire::MlsJoinClaimTerminalReceipt>> {
        use arkret_wire::{MlsJoinClaimTerminalOutcome, MlsJoinClaimTerminalReceipt};
        use diesel_async::AsyncConnection as _;
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            let authority = crate::authority_commit::locked_authority(conn, realm).await?
                .filter(|a| &a.service_id == station)
                .ok_or_else(|| refused("only the current governor can certify a terminal"))?;
            let row = sql_query(
                "SELECT jsonb_build_object('receipt',a.receipt,'claim',a.claim_attestation,
                     'add',a.winning_add,'certificate',a.terminal_receipt,'generation',a.terminal_generation,
                     'add_commit',added.commit_id,'remove_commit',removed.commit_id) AS payload
                 FROM mls_join_activations a
                 LEFT JOIN stream_commits added ON added.realm_id=a.realm_id
                     AND added.commit_id=a.winning_add->>'commit_id'
                 LEFT JOIN membership_compensation_evidence b ON b.delegation_id=a.delegation_id
                     AND b.admission_id=a.admission_id
                 LEFT JOIN stream_commits removed ON removed.realm_id=a.realm_id AND removed.event_pk=b.event_pk
                 WHERE a.realm_id=$1 AND a.admission_id=$2 AND a.join_commit_id=$3
                 FOR UPDATE OF a",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(admission_id)
            .bind::<Text, _>(join.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| refused("missing winning admission"))?;
            let receipt: arkret_wire::MlsJoinAdmissionReceipt =
                serde_json::from_value(row.payload["receipt"].clone()).map_err(PersistenceError::database)?;
            if &receipt.reservation.realm_id != realm || authority.generation < receipt.reservation.governance_generation {
                return Err(refused("wrong governance cut"));
            }
            let reservation=&receipt.reservation;
            receipt.validate_linkage().map_err(PersistenceError::database)?;
            let binding=if let Some(request)=query {
                request.validate().map_err(PersistenceError::database)?;
                let proof=&request.claim_attestation;
                if request.admission_id!=reservation.admission_id || &request.join_commit_id!=join
                    || reservation.timeout_authorization.is_none()
                    || proof.source_station_id!=reservation.issuer_station_id
                    || proof.actor_id!=reservation.target.actor_id || proof.endpoint!=reservation.target.endpoint
                    || proof.authorization_event_ref!=reservation.target.authorization_event_ref
                    || proof.intended_scope!=reservation.effective_scope
                    || proof.mls_group_id!=reservation.effective_scope.canonical_mls_group_id().map_err(PersistenceError::database)?
                    || proof.requester_actor_id!=reservation.committer.actor_id
                    || proof.leaf_allocation_digest.is_some()
                    || !arkret_wire::ProtocolTimeToleranceScenario::MlsJoinReceipt.accepts_window(receipt.receipt.issued_at,reservation.expires_at,proof.claimed_at) {
                    return Err(refused("claim differs from reservation"));
                }
                let value=json!(proof);
                if !row.payload["claim"].is_null() && row.payload["claim"]!=value {return Err(refused("different winning claim"));}
                value
            }else{row.payload["claim"].clone()};
            let winner=match (row.payload["add_commit"].as_str(),row.payload["remove_commit"].as_str()){
                (Some(id),None)=>(MlsJoinClaimTerminalOutcome::AdmittedAdd,id.to_owned()),
                (None,Some(id))=>(MlsJoinClaimTerminalOutcome::CompensatedTimeoutRemove,id.to_owned()),
                (None,None)=>{
                    if !row.payload["add"].is_null(){return Err(refused("missing winning commit"));}
                    let Some(member)=sql_query("SELECT jsonb_build_object('id',m.current_commit_id) AS payload
                        FROM member_state_current_states m JOIN stream_commits c ON c.commit_id=m.current_commit_id AND c.realm_id=m.realm_id
                        JOIN stream_commits j ON j.commit_id=$3 AND j.realm_id=m.realm_id
                        WHERE m.realm_id=$1 AND m.member_id=$2 AND c.stream_position>j.stream_position AND c.stream_key=j.stream_key")
                        .bind::<Text,_>(realm.as_str()).bind::<Text,_>(reservation.target.actor_id.to_string())
                        .bind::<Text,_>(join.as_str()).get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()? else{return Ok(None);};
                    let id=member.payload["id"].as_str().ok_or_else(||refused("missing replacement Commit"))?;
                    let frozen=row.payload["certificate"]["winning_terminal_commit_id"].as_str().unwrap_or(id);
                    (MlsJoinClaimTerminalOutcome::Superseded,frozen.to_owned())
                },
                _=>return Err(refused("conflicting terminal commits")),
            };
            let (terminal_outcome,winner)=winner;
            let winning_terminal_commit_id = arkret_wire::StreamCommitId::new(winner.to_owned())
                .map_err(PersistenceError::database)?;
            let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let placeholder_signature = arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode([0u8; 64]),
            )
            .map_err(PersistenceError::database)?;
            let mut terminal = MlsJoinClaimTerminalReceipt {
                realm_id: realm.clone(),
                join_commit_id: join.clone(),
                keypackage_ref: serde_json::from_value(binding["keypackage_ref"].clone()).map_err(PersistenceError::database)?,
                claim_id: serde_json::from_value(binding["claim_id"].clone()).map_err(PersistenceError::database)?,
                terminal_outcome,
                winning_terminal_commit_id,
                governor_service_id: station.clone(),
                verification_method: method.clone(),
                created_at: now,
                signature: placeholder_signature,
            };
            if !row.payload["certificate"].is_null() {
                let old: MlsJoinClaimTerminalReceipt = serde_json::from_value(row.payload["certificate"].clone())
                    .map_err(PersistenceError::database)?;
                let generation = row.payload["generation"].as_u64().ok_or_else(|| refused("missing terminal tenure"))?;
                if !same_terminal(&old, &terminal) || generation > authority.generation {
                    return Err(refused("frozen terminal conflicts with the accepted winner"));
                }
                if generation == authority.generation {
                    if &old.governor_service_id != station {
                        return Err(refused("frozen terminal belongs to another authority"));
                    }
                    return Ok(Some(old));
                }
            }
            // After handoff only the signer changes. The winner is immutable.
            crate::realm_management_archive::require_unfrozen(conn, realm).await?;
            let sig = sign(
                &terminal
                    .signing_bytes()
                    .map_err(PersistenceError::database)?,
            )?;
            terminal.signature =
                arkret_wire::Base64UrlString::new(sig).map_err(PersistenceError::database)?;
            terminal
                .validate_shape()
                .map_err(PersistenceError::database)?;
            sql_query(
                "UPDATE mls_join_activations SET terminal_receipt=$3, terminal_generation=$4
                WHERE realm_id=$1 AND join_commit_id=$2",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(join.as_str())
            .bind::<Jsonb, _>(json!(terminal))
            .bind::<diesel::sql_types::BigInt, _>(i64::try_from(authority.generation).map_err(PersistenceError::database)?)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Ok(Some(terminal))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    /// Record a governor-signed `MlsJoinClaimTerminalReceipt` on C after verifying
    /// `G`'s signature against `governor_history`.
    pub async fn settle_join_claim_terminal_receipt(
        &self,
        station: &arkret_wire::DidCoreId,
        admission_id: &str,
        terminal: &arkret_wire::MlsJoinClaimTerminalReceipt,
        governor_history: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> coland_storage::PersistenceResult<()> {
        use diesel_async::AsyncConnection as _;
        arkret_identity::mls_join_delegation::verify_mls_join_claim_terminal_receipt(
            terminal,
            governor_history,
        )
        .map_err(|e| PersistenceError::Conflict(format!("failed_precondition: {e}")))?;
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &terminal.realm_id).await?;
            let governor = crate::authority_commit::locked_authority(conn, &terminal.realm_id).await?
                .filter(|a| a.service_id == terminal.governor_service_id)
                .ok_or_else(|| refused("terminal signer is not the current governor"))?;
            let row = sql_query(
                "SELECT jsonb_build_object('receipt',j.receipt,'certificate',j.claim_terminal_receipt,
                    'claim',a.claim_attestation,'issuer',COALESCE(s.claim_issuer_resolution,h.claim_issuer_resolution)) AS payload
                 FROM mls_join_receipt_journals j
                 JOIN mls_join_receipt_attempts a USING (issuer_station_id,admission_id)
                 JOIN ordinary_keypackage_claim_sources s
                    ON s.source_id=j.issuer_station_id AND s.claim_request_token=a.claim_request_token
                    AND s.request_digest=a.claim_attestation->>'request_digest'
                    AND s.request_body->'mls_join_admission_receipt'=j.receipt
                    AND s.request_body->>'target_membership_commit_id'=$5
                 LEFT JOIN keypackage_claim_sources h
                    ON h.source_id=s.source_id AND h.claim_request_token=s.claim_request_token
                    AND h.request_digest=s.request_digest
                 WHERE j.issuer_station_id=$1 AND j.admission_id=$2
                    AND a.claim_attestation->>'claim_id'=$3
                    AND a.claim_attestation->>'keypackage_ref'=$4
                    AND a.claim_attestation->>'target_membership_commit_id'=$5
                 FOR UPDATE OF j,a",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .bind::<Text, _>(terminal.claim_id.as_str())
            .bind::<Text, _>(terminal.keypackage_ref.as_str())
            .bind::<Text, _>(terminal.join_commit_id.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await.optional().map_err(PersistenceError::database)?
            .ok_or_else(|| refused("terminal does not identify an actual one-use claim"))?;
            let receipt: arkret_wire::MlsJoinAdmissionReceipt =
                serde_json::from_value(row.payload["receipt"].clone()).map_err(PersistenceError::database)?;
            let claim: arkret_wire::KeyPackageClaimAttestation =
                serde_json::from_value(row.payload["claim"].clone()).map_err(PersistenceError::database)?;
            let r = &receipt.reservation;
            let issuer = &r.target.actor_id.as_account_id().ok_or_else(|| refused("expected a Human claim"))?.station_id;
            let history = serde_json::from_value(row.payload["issuer"].clone()).map_err(PersistenceError::database)?;
            arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(&claim, issuer, &history)
                .map_err(|_| refused("original claim signature is invalid"))?;
            if claim.source_station_id != *station || claim.actor_id != r.target.actor_id
                || claim.endpoint != r.target.endpoint || claim.authorization_event_ref != r.target.authorization_event_ref
                || claim.requester_actor_id != r.committer.actor_id || claim.intended_scope != r.effective_scope
                || terminal.realm_id != r.realm_id || governor.generation < r.governance_generation
                || !arkret_wire::ProtocolTimeToleranceScenario::MlsClaim.accepts_at(claim.claimed_at,terminal.created_at) || terminal.winning_terminal_commit_id == terminal.join_commit_id
            {
                return Err(refused("terminal receipt and admitted one-use claim differ"));
            }
            if !row.payload["certificate"].is_null() {
                let existing: arkret_wire::MlsJoinClaimTerminalReceipt =
                    serde_json::from_value(row.payload["certificate"].clone())
                        .map_err(PersistenceError::database)?;
                return if same_terminal(&existing, terminal) {
                    Ok(())
                } else {
                    Err(refused("reservation closed with a different terminal receipt"))
                };
            }
            if !terminal.is_timely_at(arkret_canonical::Timestamp::now()){
                return Err(refused("terminal receipt exceeds the clock tolerance"));
            }
            sql_query(
                "UPDATE mls_join_receipt_journals SET claim_terminal_receipt=$3
                WHERE issuer_station_id=$1 AND admission_id=$2",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .bind::<Jsonb, _>(json!(terminal))
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Ok(())
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}
