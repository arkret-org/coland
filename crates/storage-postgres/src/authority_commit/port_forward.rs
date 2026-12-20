use super::*;

#[async_trait]
impl ForwardPort for PgAuthorityCommitStore {
    async fn queue_event(
        &self,
        event: &arkret_wire::Event,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            queue_event_in_connection(conn, event, queued_at).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn prepare_content_backup_source(
        &self,
        event: &arkret_wire::Event,
        issuer: &arkret_wire::DidCoreId,
        destination: &arkret_wire::DidCoreId,
        verification_method: &arkret_wire::DidUrl,
        public_evidence: Option<&coland_storage::ContentBackupSourcePublicEvidence>,
    ) -> PersistenceResult<arkret_models_crypto::ContentBackupSourceDraft> {
        crate::content_backup_source::prepare(
            &self.pool,
            event,
            issuer,
            destination,
            verification_method,
            public_evidence,
        )
        .await
    }

    async fn retain_forwarded_submission(
        &self,
        event: &arkret_wire::Event,
        submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        submission.validate().map_err(|e| invalid(e.to_string()))?;
        event
            .verify_event_id_matches_content_with_digest_suite(
                event.event_id.digest_suite_code().digest_suite(),
            )
            .map_err(invalid)?;
        let submitted = match submission {
            SelfAuthoritySubmitRequestBody::Event(value) => &value.event,
            SelfAuthoritySubmitRequestBody::MlsCommit(value) => &value.commit_event,
            _ => {
                return Err(invalid(
                    "only an Event or MLS forwarding intent may be retained",
                ));
            }
        };
        if submitted != event {
            return Err(forward_original_conflict(
                "forward intent differs from its Event",
            ));
        }
        let token = ids::parse_event_id(event.event_id.as_str())
            .ok_or_else(|| invalid("invalid Event token"))?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
        require_forward_private_owner(conn, event).await?;
        if let SelfAuthoritySubmitRequestBody::MlsCommit(unit) = submission
            && let Some(prior) = crate::mls_approval_shortfalls::forwarded_original(
                conn, event, &unit.idempotency_key
            ).await?
            && prior.original != *unit
        {
            return Err(forward_original_conflict("MLS attempt differs from the original shortfall").into());
        }
        queue_event_in_connection(conn, event, at).await?;
        let written = sql_query(
            "INSERT INTO authority_forward_attempts (event_pk,status,reason_code,attempted_at,original_submission_json) \
             SELECT e.pk,'forwarding',NULL,$3,$2 \
             FROM canonical_events e WHERE e.id=$1 AND e.envelope=$4 \
             ON CONFLICT(event_pk) DO UPDATE SET original_submission_json=EXCLUDED.original_submission_json \
             WHERE authority_forward_attempts.original_submission_json IS NULL \
                OR authority_forward_attempts.original_submission_json=EXCLUDED.original_submission_json"
        ).bind::<Binary,_>(token.to_vec()).bind::<Jsonb,_>(serde_json::to_value(submission).map_err(PersistenceError::database)?)
         .bind::<Timestamptz,_>(at).bind::<Jsonb,_>(serde_json::to_value(event).map_err(PersistenceError::database)?)
         .execute(&mut *conn).await?;
        if written != 1 {
            return Err(forward_original_conflict(
                "forward intent differs from its queued original",
            ).into());
        }
        Ok(())
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn freeze_forwarded_peer_request(
        &self,
        event: &arkret_wire::Event,
        request: &arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody,
        agent_session: Option<&arkret_models_identity::SessionGrantMetadata>,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<
        Box<arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody>,
    > {
        use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody as P;
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody as S;
        request.validate().map_err(invalid)?;
        let original = match request {
            P::AuthorityForwardEvent(v) if &v.event_submission.event == event => {
                let mut original = v.event_submission.clone();
                original.mls_group_state_material = v.mls_group_state_material.clone();
                S::Event(original)
            }
            P::AuthorityForwardMls(v) if &v.mls_submission.commit_event == event => {
                S::MlsCommit(arkret_wire::MlsCommitSubmission {
                    mls_group_state_material: Some(v.mls_group_state_material.clone()),
                    commit_event: v.mls_submission.commit_event.clone(),
                    welcomes: v.mls_submission.welcomes.clone(),
                    idempotency_key: v.mls_submission.idempotency_key,
                    approval_signatures: v.mls_submission.approval_signatures.clone(),
                    recovery_source: None,
                })
            }
            _ => {
                return Err(invalid(
                    "frozen peer request differs from the exact queued Event",
                ));
            }
        };
        let token = ids::parse_event_id(event.event_id.as_str())
            .ok_or_else(|| invalid("invalid Event token"))?;
        #[derive(QueryableByName)]
        struct Frozen {
            #[diesel(sql_type=Nullable<Jsonb>)]
            body: Option<Value>,
            #[diesel(sql_type=Nullable<Jsonb>)]
            terminal: Option<Value>,
        }
        let incoming = serde_json::to_value(request).map_err(PersistenceError::database)?;
        let stable =
            arkret_models_kernel::authority_commit::authority_forward_retry_bytes(&incoming)
                .map_err(invalid)?;
        let original = serde_json::to_value(&original).map_err(PersistenceError::database)?;
        let event_json = serde_json::to_value(event).map_err(PersistenceError::database)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_,PgTransactionError,_>(async |conn| {
            require_forward_private_owner(conn, event).await?;
            let frozen=sql_query("SELECT f.peer_request_json AS body,f.terminal_outcome_json AS terminal FROM authority_forward_attempts f JOIN canonical_events e ON f.event_pk=e.pk WHERE e.id=$1 AND f.original_submission_json=$2 AND e.envelope=$3 FOR UPDATE OF f")
                .bind::<Binary,_>(token.to_vec()).bind::<Jsonb,_>(&original).bind::<Jsonb,_>(&event_json)
                .get_result::<Frozen>(&mut *conn).await.optional()?
                .ok_or_else(||forward_original_conflict("frozen peer request has no exact original"))?;
            if let Some(previous)=frozen.body.as_ref() {
                let previous_stable=arkret_models_kernel::authority_commit::authority_forward_retry_bytes(previous)
                    .map_err(invalid)?;
                if previous_stable!=stable {
                    return Err(forward_original_conflict("forward retry changed its complete stable business body").into());
                }
            }
            if frozen.terminal.is_some() {
                // This row is an origin transport attempt, not G's source
                // archive. An acknowledgement never turns its newer W2 into
                // the W1 that G actually froze at first acceptance.
                let body=frozen.body.ok_or_else(||PersistenceError::Conflict(
                    "temporarily_unavailable: accepted forward requires original result recovery".into()))?;
                return Ok(Box::new(decode_json(body,"accepted frozen peer request")?));
            }
            if event.kind==arkret_wire::EventKind::MessageCreate && event.executed_by.is_none()
                && let P::AuthorityForwardEvent(forward)=request
                    && let Some(evidence)=&forward.producer_agent_evidence {
                        let session=agent_session.ok_or_else(||invalid("originating Agent session missing"))?;
                        crate::agent_session_authority::require_forwarded_message_source(conn,event,evidence,session,arkret_canonical::Timestamp::now()).await?;
                    }
            // The same unaccepted business Event may refresh only registered
            // dynamic evidence even after a timeout left status=forwarding.
            sql_query("UPDATE authority_forward_attempts SET peer_request_json=$2,status='forwarding',reason_code=NULL,attempted_at=$3 WHERE event_pk=(SELECT pk FROM canonical_events WHERE id=$1) AND terminal_outcome_json IS NULL")
                .bind::<Binary,_>(token.to_vec()).bind::<Jsonb,_>(&incoming).bind::<Timestamptz,_>(at)
                .execute(&mut *conn).await?;
            Ok(Box::new(decode_json(incoming.clone(),"fresh frozen peer request")?))
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn retain_forwarded_outcome(
        &self,
        event: &arkret_wire::Event,
        outcome: &arkret_wire::AuthoritySubmitResponseBody,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        use arkret_wire::AuthoritySubmitResponseBody;
        event.validate_for_submit_structural().map_err(invalid)?;
        event
            .verify_event_id_matches_content_with_digest_suite(
                event.event_id.digest_suite_code().digest_suite(),
            )
            .map_err(invalid)?;
        outcome.validate_shape().map_err(invalid)?;
        if let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome {
            commit.validate_content_address().map_err(invalid)?;
            if commit.event_ref != event.event_id
                || *commit
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    != event
                        .require_realm_id()
                        .map_err(coland_storage::PersistenceError::wire_validation)?
                || commit.stream_ref != event.stream_ref().map_err(invalid)?
            {
                return Err(invalid(
                    "forward outcome does not bind its exact Event and stream",
                ));
            }
        } else if event.kind != arkret_wire::EventKind::MlsCommit {
            return Err(invalid(
                "only a complete MLS forward retains a terminal refusal",
            ));
        }
        let token = ids::parse_event_id(event.event_id.as_str())
            .ok_or_else(|| invalid("invalid Event token"))?;
        let incoming = serde_json::to_value(outcome).map_err(PersistenceError::database)?;
        let event_json = serde_json::to_value(event).map_err(PersistenceError::database)?;
        let is_mls = event.kind == arkret_wire::EventKind::MlsCommit;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            // G already answered. A terminal hosting owner skips only this
            // optional private copy, not G's authenticated authority result.
            if !lock_forward_private_projection(conn, event).await? {
                return Ok(());
            }
            let written = sql_query(
                "UPDATE authority_forward_attempts f SET \
                   terminal_outcome_json=COALESCE(f.terminal_outcome_json,$2), \
                   peer_request_json=CASE WHEN $5 THEN NULL ELSE f.peer_request_json END, \
                   status=CASE WHEN COALESCE(f.terminal_outcome_json,$2)->>'status'='rejected' THEN 'rejected' ELSE 'forwarding' END, \
                   reason_code=COALESCE(f.terminal_outcome_json,$2)->>'reason_code', \
                   attempted_at=CASE WHEN f.terminal_outcome_json IS NULL THEN $3 ELSE f.attempted_at END \
                 FROM canonical_events e WHERE f.event_pk=e.pk AND e.id=$1 AND e.envelope=$4 \
                   AND f.original_submission_json IS NOT NULL \
                   AND (NOT $5 OR f.original_submission_json ? 'commit_event') \
                   AND (f.terminal_outcome_json IS NULL OR \
                     CASE WHEN $5 THEN f.terminal_outcome_json=$2 \
                     ELSE f.terminal_outcome_json->'commit'=$2->'commit' END)"
            ).bind::<Binary,_>(token.to_vec()).bind::<Jsonb,_>(&incoming)
             .bind::<Timestamptz,_>(at).bind::<Jsonb,_>(&event_json).bind::<Bool,_>(is_mls)
             .execute(&mut *conn).await?;
            if written != 1 {
                return Err(forward_original_conflict("forward outcome differs from its frozen original").into());
            }
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn record_forward_attempt(
        &self,
        event_id: &arkret_wire::EventId,
        status: ForwardAttemptStatus,
        reason_code: Option<&str>,
        attempted_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        if (status == ForwardAttemptStatus::Rejected) != reason_code.is_some() {
            return Err(invalid("forward attempt reason does not match status"));
        }
        let token = ids::parse_event_id(event_id.as_str())
            .ok_or_else(|| invalid("Event id is not a canonical Event token"))?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            #[derive(QueryableByName)]
            struct Original { #[diesel(sql_type = Jsonb)] envelope: Value }
            let Some(original) = sql_query("SELECT envelope FROM canonical_events WHERE id=$1")
                .bind::<Binary,_>(token.to_vec()).get_result::<Original>(&mut *conn).await.optional()? else {
                // The hosting owner may have erased this local transport row.
                return Ok(());
            };
            let event: arkret_wire::Event = decode_json(original.envelope, "forward Event")?;
            if !lock_forward_private_projection(conn, &event).await? { return Ok(()); }
            sql_query(
                "INSERT INTO authority_forward_attempts(event_pk,status,reason_code,attempted_at) \
                 SELECT pk,$2,$3,$4 FROM canonical_events WHERE id=$1 \
                 ON CONFLICT(event_pk) DO UPDATE SET \
                 status=CASE WHEN authority_forward_attempts.terminal_outcome_json IS NOT NULL THEN authority_forward_attempts.status ELSE EXCLUDED.status END, \
                 reason_code=CASE WHEN authority_forward_attempts.terminal_outcome_json IS NOT NULL THEN authority_forward_attempts.reason_code ELSE EXCLUDED.reason_code END, \
                 attempted_at=CASE WHEN authority_forward_attempts.terminal_outcome_json IS NOT NULL THEN authority_forward_attempts.attempted_at ELSE EXCLUDED.attempted_at END"
            ).bind::<Binary,_>(token.to_vec()).bind::<Text,_>(status.as_str())
             .bind::<Nullable<Text>,_>(reason_code).bind::<Timestamptz,_>(attempted_at)
             .execute(&mut *conn).await?;
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn forwarded_mls_approval_shortfall(
        &self,
        event: &arkret_wire::Event,
        key: &arkret_wire::UuidV7,
    ) -> PersistenceResult<Option<coland_storage::ForwardMlsApprovalShortfall>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            require_forward_private_owner(conn, event).await?;
            Ok(crate::mls_approval_shortfalls::forwarded_original(conn, event, key).await?)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn advance_forwarded_mls_supplement(
        &self,
        predecessor: &arkret_wire::UuidV7,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            require_forward_private_owner(conn, &request.mls_submission.commit_event).await?;
            Ok(
                crate::mls_approval_shortfalls::advance_origin(conn, predecessor, request, at)
                    .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn retain_forwarded_mls_approval_shortfall(
        &self,
        request: &arkret_models_kernel::authority_commit::PeerAuthorityForwardMlsRequestBody,
        problem: &arkret_wire::problem_details::Problem,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            require_forward_private_owner(conn, &request.mls_submission.commit_event).await?;
            Ok(
                crate::mls_approval_shortfalls::freeze_forwarded_problem(conn, request, problem)
                    .await?,
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn queued_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<QueuedEventRecord>> {
        let token = ids::parse_event_id(event_id.as_str())
            .ok_or_else(|| invalid("Event id is not a canonical Event token"))?;
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT e.envelope, e.state, e.received_at, e.rejection_reason, c.commit_json, \
                    f.status AS forward_status, f.reason_code AS forward_reason_code, \
                    f.attempted_at AS forward_attempted_at, \
                    f.original_submission_json AS forward_original_submission, f.peer_request_json AS forward_peer_request, f.terminal_outcome_json AS forward_terminal_outcome \
             FROM canonical_events e LEFT JOIN stream_commits c ON c.event_pk = e.pk \
             LEFT JOIN authority_forward_attempts f ON f.event_pk=e.pk \
             WHERE e.id = $1",
        )
        .bind::<Binary, _>(token.to_vec())
        .get_result::<EventRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| {
            let status = match row.state.as_str() {
                "queued" => QueuedEventStatus::Queued,
                "committed" => QueuedEventStatus::Committed,
                "rejected" => QueuedEventStatus::Rejected,
                other => {
                    return Err(PersistenceError::Internal(format!(
                        "stored Event has unknown queue state {other:?}"
                    )));
                }
            };
            Ok(QueuedEventRecord {
                event: decode_json(row.envelope, "queued Event")?,
                status,
                queued_at: row.received_at,
                committed: row
                    .commit_json
                    .map(|value| decode_json(value, "StreamCommit"))
                    .transpose()?,
                rejection_reason: row.rejection_reason,
                forward_attempt: match (row.forward_status, row.forward_attempted_at) {
                    (None, None) => None,
                    (Some(status), Some(attempted_at)) => Some(ForwardAttemptRecord {
                        peer_request: row
                            .forward_peer_request
                            .map(|v| decode_json(v, "frozen peer request").map(Box::new))
                            .transpose()?,
                        original_submission: row
                            .forward_original_submission
                            .map(|v| decode_json(v, "forward original submission"))
                            .transpose()?,
                        terminal_outcome: row
                            .forward_terminal_outcome
                            .map(|v| decode_json(v, "forward terminal outcome"))
                            .transpose()?,
                        status: match status.as_str() {
                            "forwarding" => ForwardAttemptStatus::Forwarding,
                            "rejected" => ForwardAttemptStatus::Rejected,
                            "temporarily_unavailable" => {
                                ForwardAttemptStatus::TemporarilyUnavailable
                            }
                            other => {
                                return Err(PersistenceError::Internal(format!(
                                    "stored forward attempt has unknown status {other:?}"
                                )));
                            }
                        },
                        reason_code: row.forward_reason_code,
                        attempted_at,
                    }),
                    _ => {
                        return Err(PersistenceError::Internal(
                            "stored forward attempt is incomplete".to_owned(),
                        ));
                    }
                },
            })
        })
        .transpose()
    }
}
