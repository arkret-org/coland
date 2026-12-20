//! C's two-stage private join journal. All fresh writes use the same admission slot.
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
        let claim_request_id = &command.claim_request_id;
        let attempts = sql_query("SELECT jsonb_build_object('id',a.claim_request_id,'negative',
                    (p.state='claim_failed' AND p.terminal_receipt->>'terminal_state'='never_claimed'
                      AND p.terminal_receipt->>'request_digest'=o.request_digest),'closed',p.updated_at)
                    AS payload FROM mls_join_receipt_attempts a LEFT JOIN ordinary_keypackage_claim_sources o
                    ON o.source_id=a.issuer_station_id AND o.claim_request_id=a.claim_request_id
                    LEFT JOIN peer_keypackage_claims p ON p.source_id=o.source_id AND p.claim_request_id=o.claim_request_id AND p.request_digest=o.request_digest
                    WHERE a.issuer_station_id=$1 AND a.admission_id=$2 ORDER BY a.registered_at DESC,a.claim_request_id DESC")
                    .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                    .get_results::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if attempts
            .iter()
            .any(|a| a.payload["id"] == claim_request_id.as_str())
        {
            let receipt = serde_json::from_value(row.payload["receipt"].clone())
                .map_err(PersistenceError::database)?;
            return Ok(Some(Response::Issued {
                admission_receipt: receipt,
            }));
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
    if at < r.issued_at
        || at >= r.expires_at
        || group.epoch != r.previous_epoch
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
        .validate_linkage()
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
    sql_query("INSERT INTO mls_join_receipt_attempts(issuer_station_id,admission_id,claim_request_id,checked_evidence)
                VALUES ($1,$2,$3,$4)").bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Text,_>(command.claim_request_id.as_str()).bind::<Jsonb,_>(&evidence).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    if let Some(row) = original {
        let receipt = serde_json::from_value(row.payload["receipt"].clone())
            .map_err(PersistenceError::database)?;
        return Ok(Some(Response::Issued {
            admission_receipt: receipt,
        }));
    }
    Ok(Some(result.clone()))
}

impl crate::PgAuthorityCommitStore {
    /// C acknowledges a private import only after its own original receipt, Event and
    /// immutable timeout compensation are bound in the same locked journal.
    pub async fn import_join_compensation_delegation(
        &self,
        station: &arkret_wire::DidCoreId,
        submission: &arkret_wire::EventAdmissionSubmission,
        author_key: &[u8; 32],
    ) -> coland_storage::PersistenceResult<arkret_wire::Hash> {
        use diesel_async::AsyncConnection as _;
        let invalid =
            |detail: &str| PersistenceError::Conflict(format!("failed_precondition: {detail}"));
        submission.validate().map_err(|e| invalid(&e.to_string()))?;
        let receipt = submission
            .mls_join_admission_receipt
            .as_deref()
            .ok_or_else(|| invalid("missing admission receipt"))?;
        let compensation = submission
            .mls_join_timeout_compensation
            .as_deref()
            .ok_or_else(|| invalid("missing timeout compensation"))?;
        let reservation = &receipt.reservation;
        if &reservation.issuer_station_id != station {
            return Err(invalid("this Station did not issue the reservation"));
        }
        let digest = arkret_wire::Hash::new(
            arkret_canonical::canonical_sha256(compensation)
                .map_err(|e| invalid(&e.to_string()))?,
        )
        .map_err(|e| invalid(&e.to_string()))?;
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let row = sql_query(
                "SELECT jsonb_build_object('receipt',receipt,'event',reservation_request->'event',
                    'delegation',compensation_delegation) AS payload FROM mls_join_receipt_journals
                    WHERE issuer_station_id=$1 AND admission_id=$2 FOR UPDATE",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(&reservation.admission_id)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| invalid("C has no private reservation journal"))?;
            if row.payload["receipt"] != json!(receipt)
                || row.payload["event"] != json!(submission.event)
            {
                return Err(invalid(
                    "receipt or signed member Event differs from the issued original",
                )
                .into());
            }
            let original = json!(compensation);
            if !row.payload["delegation"].is_null() {
                return if row.payload["delegation"] == original {
                    Ok(())
                } else {
                    Err(PersistenceError::Conflict(
                        "duplicate_conflict: another timeout compensation occupies the reservation"
                            .into(),
                    )
                    .into())
                };
            }
            arkret_identity::mls_join_delegation::verify_mls_join_delegation_author(
                submission,
                author_key,
                arkret_canonical::Timestamp::now(),
            )
            .map_err(|e| invalid(&e.to_string()))?;
            sql_query(
                "UPDATE mls_join_receipt_journals SET compensation_delegation=$3
                WHERE issuer_station_id=$1 AND admission_id=$2",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(&reservation.admission_id)
            .bind::<Jsonb, _>(&original)
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Ok(())
        })
        .await
        .map_err(PgTransactionError::into_persistence)?;
        Ok(digest)
    }
}

impl crate::PgAuthorityCommitStore {
    /// Close C's exact reservation with a governor-signed `MlsJoinClaimTerminalReceipt`
    /// (`ak.mls_join_claim_terminal_receipt.v1`).
    pub async fn certify_join_compensation(
        &self,
        station: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        realm: &arkret_wire::RealmId,
        admission_id: &str,
        join: &arkret_wire::StreamCommitId,
        sign: &(dyn Fn(&[u8]) -> coland_storage::PersistenceResult<String> + Sync),
    ) -> coland_storage::PersistenceResult<arkret_wire::MlsJoinClaimTerminalReceipt> {
        use arkret_wire::{MlsJoinClaimTerminalOutcome, MlsJoinClaimTerminalReceipt};
        use diesel_async::AsyncConnection as _;
        let mut conn = crate::pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
            let row = sql_query(
                "SELECT jsonb_build_object('receipt',receipt,'delegation',compensation_delegation,
                'certificate',compensation_terminal_certificate) AS payload FROM mls_join_receipt_journals
                WHERE issuer_station_id=$1 AND admission_id=$2 FOR UPDATE",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| refused("missing private admission original"))?;
            let receipt: arkret_wire::MlsJoinAdmissionReceipt =
                serde_json::from_value(row.payload["receipt"].clone())
                    .map_err(|_| refused("missing private admission receipt"))?;
            let compensation: arkret_wire::MlsJoinTimeoutCompensation =
                serde_json::from_value(row.payload["delegation"].clone())
                    .map_err(|_| refused("original timeout compensation was not imported"))?;
            let r = &receipt.reservation;
            if &r.realm_id != realm {
                return Err(refused("receipt belongs to another Realm"));
            }
            if !row.payload["certificate"].is_null() {
                let old: MlsJoinClaimTerminalReceipt =
                    serde_json::from_value(row.payload["certificate"].clone())
                        .map_err(PersistenceError::database)?;
                if &old.join_commit_id == join {
                    return Ok(old);
                }
                return Err(refused("reservation closed for another membership"));
            }
            let scope = crate::mls_group_current_states::scope_key(&r.effective_scope)?;
            let now =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let admitted_add = sql_query(
                "SELECT to_jsonb(sc.commit_id) AS payload
                 FROM stream_commits c
                 JOIN canonical_events e ON e.pk=c.event_pk
                 JOIN mls_join_receipt_journals j ON j.issuer_station_id=$3 AND j.admission_id=$4
                 JOIN mls_consumed_proposal_provenance a ON a.realm_id=c.realm_id
                     AND a.scope_key=$5 AND a.proposal_type=1
                     AND a.commit_stream_position>c.stream_position
                     AND a.target_after_actor_id=$6
                 JOIN stream_commits sc ON sc.realm_id=a.realm_id
                     AND sc.stream_position=a.commit_stream_position
                 WHERE c.realm_id=$1 AND c.commit_id=$2
                     AND e.envelope=j.reservation_request->'event'
                 ORDER BY sc.stream_position ASC LIMIT 1",
            )
            .bind::<Text, _>(realm.as_str())
            .bind::<Text, _>(join.as_str())
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .bind::<Text, _>(&scope)
            .bind::<Jsonb, _>(json!(r.target.actor_id))
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;

            let (terminal_outcome, winning_terminal_commit_id) = if let Some(add_row) = admitted_add
            {
                let commit_id: arkret_wire::StreamCommitId =
                    serde_json::from_value(add_row.payload).map_err(PersistenceError::database)?;
                (MlsJoinClaimTerminalOutcome::AdmittedAdd, commit_id)
            } else {
                crate::mls_keypackage_claim_admission::require_current_generation(
                    conn,
                    realm,
                    &r.target.actor_id,
                    join,
                    station,
                    true,
                )
                .await?;
                if now < r.expires_at {
                    return Err(refused("reservation can still be fulfilled"));
                }
                // The same Realm fence serializes every pre-dispatch C intent. An absent reply,
                // allocation, consumption or invalidation can never serve as negative finality.
                let slot = arkret_canonical::canonical_sha256(&json!(["join", station, admission_id]))
                    .map_err(PersistenceError::database)?;
                let evidence = sql_query(
                    "SELECT to_jsonb(EXISTS(
                        SELECT 1 FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                        JOIN mls_join_receipt_journals j ON j.issuer_station_id=$3 AND j.admission_id=$4
                        WHERE c.realm_id=$1 AND c.commit_id=$2 AND e.envelope=j.reservation_request->'event'
                        AND NOT EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance a WHERE a.realm_id=c.realm_id
                            AND a.scope_key=$6 AND a.proposal_type=1 AND a.commit_stream_position>c.stream_position AND a.target_after_actor_id=$7))
                    AND NOT EXISTS(SELECT 1 FROM ordinary_keypackage_claim_sources s LEFT JOIN peer_keypackage_claims p
                        USING(source_id,claim_request_id,request_digest)
                        WHERE s.source_id=$3 AND s.allocation_slot=$5 AND (
                            p.terminal_receipt->>'source_id'=s.source_id
                            AND p.terminal_receipt->>'destination_id'=s.request_body->'service_binding'->>'destination_id'
                            AND p.terminal_receipt->>'claim_request_id'=s.claim_request_id
                            AND p.terminal_receipt->>'request_digest'=s.request_digest AND (
                                (p.state='claim_failed' AND p.terminal_receipt->>'terminal_state'='never_claimed') OR
                                (p.state='unaccepted_expired' AND p.terminal_receipt->>'terminal_state'='unaccepted_expired'))
                        ) IS DISTINCT FROM TRUE)) AS payload",
                )
                .bind::<Text, _>(realm.as_str())
                .bind::<Text, _>(join.as_str())
                .bind::<Text, _>(station.as_str())
                .bind::<Text, _>(admission_id)
                .bind::<Text, _>(&slot)
                .bind::<Text, _>(&scope)
                .bind::<Jsonb, _>(json!(r.target.actor_id))
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .map_err(PersistenceError::database)?;
                if evidence.payload != true {
                    return Err(refused(
                        "fulfilment is pending, won, or belongs to a different original",
                    ));
                }
                let remove_commit = sql_query(
                    "SELECT to_jsonb(sc.commit_id) AS payload
                     FROM stream_commits c
                     JOIN stream_commits sc ON sc.realm_id=c.realm_id AND sc.stream_position>c.stream_position
                     JOIN canonical_events re ON re.pk=sc.event_pk
                     WHERE c.realm_id=$1 AND c.commit_id=$2
                         AND re.envelope->>'authorization_ref'=$3
                     ORDER BY sc.stream_position ASC LIMIT 1",
                )
                .bind::<Text, _>(realm.as_str())
                .bind::<Text, _>(join.as_str())
                .bind::<Text, _>(arkret_wire::AuthoritySourceId::MLS_JOIN_TIMEOUT_COMPENSATION_V1)
                .get_result::<crate::JsonPayloadRow>(&mut *conn)
                .await
                .optional()
                .map_err(PersistenceError::database)?;
                let winning_commit = match remove_commit {
                    Some(rc) => serde_json::from_value(rc.payload)
                        .map_err(PersistenceError::database)?,
                    None => join.clone(),
                };
                (
                    MlsJoinClaimTerminalOutcome::CompensatedTimeoutRemove,
                    winning_commit,
                )
            };

            let placeholder_signature = arkret_wire::Base64UrlString::new(
                arkret_canonical::base64url_encode([0u8; 64]),
            )
            .map_err(PersistenceError::database)?;
            let mut terminal = MlsJoinClaimTerminalReceipt {
                realm_id: realm.clone(),
                join_commit_id: join.clone(),
                keypackage_ref: compensation.keypackage_ref,
                claim_id: compensation.claim_id,
                terminal_outcome,
                winning_terminal_commit_id,
                governor_service_id: station.clone(),
                verification_method: method.clone(),
                created_at: now,
                signature: placeholder_signature,
            };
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
                "UPDATE mls_join_receipt_journals SET compensation_terminal_certificate=$3
                WHERE issuer_station_id=$1 AND admission_id=$2",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .bind::<Jsonb, _>(json!(terminal))
            .execute(&mut *conn)
            .await
            .map_err(PersistenceError::database)?;
            Ok(terminal)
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
            let row = sql_query(
                "SELECT jsonb_build_object('receipt',receipt,'delegation',compensation_delegation,
                'certificate',compensation_terminal_certificate) AS payload FROM mls_join_receipt_journals
                WHERE issuer_station_id=$1 AND admission_id=$2 FOR UPDATE",
            )
            .bind::<Text, _>(station.as_str())
            .bind::<Text, _>(admission_id)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| refused("missing private admission original"))?;
            let compensation: arkret_wire::MlsJoinTimeoutCompensation =
                serde_json::from_value(row.payload["delegation"].clone())
                    .map_err(|_| refused("original timeout compensation was not imported"))?;
            if compensation.realm_id != terminal.realm_id
                || compensation.claim_id != terminal.claim_id
                || compensation.keypackage_ref != terminal.keypackage_ref
            {
                return Err(refused(
                    "terminal receipt does not match imported timeout compensation",
                ));
            }
            if !row.payload["certificate"].is_null() {
                let existing: arkret_wire::MlsJoinClaimTerminalReceipt =
                    serde_json::from_value(row.payload["certificate"].clone())
                        .map_err(PersistenceError::database)?;
                return if &existing == terminal {
                    Ok(())
                } else {
                    Err(refused("reservation closed with a different terminal receipt"))
                };
            }
            sql_query(
                "UPDATE mls_join_receipt_journals SET compensation_terminal_certificate=$3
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
