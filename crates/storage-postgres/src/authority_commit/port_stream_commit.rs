use super::*;

#[async_trait]
impl StreamCommitPort for PgAuthorityCommitStore {
    #[cfg(any(test, feature = "test-support"))]
    async fn admit_event_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            queue_event_in_connection(conn, &transaction.event, queued_at).await?;
            let outcome = require_atomic_admission_outcome(
                commit_transaction_in_connection(conn, transaction).await?,
            )?;
            if matches!(outcome, AuthorityCommitWriteOutcome::Committed) {
                commit_capability_grant_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
                commit_mimi_room_binding_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
            }
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    #[cfg(any(test, feature = "test-support"))]
    async fn admit_self_event_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
        guard: &SelfProducerCommitGuard,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::agent_management_review::lock_candidate_current_realms_in_connection(
                conn,
                &transaction.event,
                None,
                Some(guard),
                &transaction.welcomes,
            )
            .await?;
            crate::realm_authorization_cut::lock_realm_authorization_cut(
                conn,
                &transaction
                    .event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?,
            )
            .await?;
            if is_exact_accepted_event_replay(conn, &transaction.event, &transaction.commit).await?
            {
                return Ok(AuthorityCommitWriteOutcome::Duplicate);
            }
            let prepared_human =
                crate::producer_signer_keys::validate_prepared_local_account_device_in_connection(
                    conn,
                    transaction,
                )
                .await?;
            check_self_producer_guard_in_connection(
                conn,
                &transaction.event,
                guard,
                transaction.commit.committed_at,
            )
            .await?;
            queue_event_in_connection(conn, &transaction.event, queued_at).await?;
            let outcome = require_atomic_admission_outcome(
                commit_transaction_in_connection(conn, transaction).await?,
            )?;
            if matches!(outcome, AuthorityCommitWriteOutcome::Committed) {
                if let Some(fact) = prepared_human.as_ref() {
                    crate::producer_signer_keys::retain_prepared_account_device_in_connection(
                        conn,
                        &transaction.event,
                        &transaction.commit,
                        fact,
                    )
                    .await?;
                    crate::account_device_committed_evidence::retain_from_guard(
                        conn,
                        &transaction.event,
                        &transaction.commit,
                        fact,
                        Some(guard),
                    )
                    .await?;
                } else {
                    crate::producer_signer_keys::retain_in_connection(
                        conn,
                        &transaction.event,
                        &transaction.commit,
                        Some(guard),
                    )
                    .await?;
                }
                commit_capability_grant_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
                commit_mimi_room_binding_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
            }
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn commit_transaction(
        &self,
        transaction: &AuthorityCommitTransaction,
    ) -> PersistenceResult<AuthorityCommitWriteOutcome> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let outcome = commit_transaction_in_connection(conn, transaction).await?;
            if matches!(outcome, AuthorityCommitWriteOutcome::Committed) {
                commit_capability_grant_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
                commit_mimi_room_binding_current_state_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    None,
                )
                .await?;
            }
            Ok(outcome)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn stream_head(
        &self,
        stream_ref: &arkret_wire::StreamRef,
    ) -> PersistenceResult<Option<arkret_wire::CommitStreamHead>> {
        Ok(self
            .stream_head_with_committed_at(stream_ref)
            .await?
            .map(|(head, _)| head))
    }

    async fn stream_head_with_committed_at(
        &self,
        stream_ref: &arkret_wire::StreamRef,
    ) -> PersistenceResult<Option<(arkret_wire::CommitStreamHead, arkret_canonical::Timestamp)>>
    {
        let key = stream_key(stream_ref)?;
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT stream_ref, stream_position, commit_id, committed_at FROM stream_commits \
             WHERE stream_key = $1 ORDER BY stream_position DESC LIMIT 1",
        )
        .bind::<Text, _>(key)
        .get_result::<HeadWithTimeRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| {
            Ok((
                arkret_wire::CommitStreamHead {
                    stream_ref: decode_json(row.stream_ref, "commit stream ref")?,
                    stream_position: to_u64(row.stream_position, "stream position")?,
                    commit_id: decode_text(row.commit_id, "StreamCommit id")?,
                },
                row.committed_at,
            ))
        })
        .transpose()
    }

    async fn committed_event(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> PersistenceResult<Option<coland_storage::CommittedEventRecord>> {
        let token = ids::parse_event_id(event_id.as_str())
            .ok_or_else(|| invalid("committed Event lookup has malformed Event id"))?;
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT c.commit_json, e.envelope FROM stream_commits c \
             JOIN canonical_events e ON e.pk = c.event_pk \
             WHERE e.id = $1",
        )
        .bind::<Binary, _>(token.to_vec())
        .get_result::<CommitStreamRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| {
            let commit: arkret_wire::StreamCommit = decode_json(row.commit_json, "StreamCommit")?;
            let event: arkret_wire::Event = decode_json(row.envelope, "committed Event")?;
            if commit.event_ref != *event_id || event.event_id != *event_id {
                return Err(PersistenceError::Internal(
                    "durable committed Event pair disagrees with its lookup key".into(),
                ));
            }
            Ok(coland_storage::CommittedEventRecord { commit, event })
        })
        .transpose()
    }

    async fn due_join_timeouts(
        &self,
        local: &arkret_wire::DidCoreId,
        after: &str,
    ) -> coland_storage::PersistenceResult<
        Vec<(
            arkret_wire::ActorId,
            arkret_wire::RealmId,
            arkret_wire::MlsJoinTimeoutCompensation,
        )>,
    > {
        let mut conn = crate::pg_conn(&self.pool).await?;
        let now =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let rows=sql_query("SELECT jsonb_build_array(a.receipt#>'{reservation,target,actor_id}',a.realm_id,a.join_commit_id,r.generation,
            g.value->'current_mls_commit_event_id') AS payload
            FROM mls_join_activations a JOIN realm_authorities r ON r.realm_id=a.realm_id
            JOIN member_state_current_states m ON m.realm_id=a.realm_id AND m.current_commit_id=a.join_commit_id AND m.membership='join'
            JOIN mls_group_current_states g ON g.realm_id=a.realm_id AND g.value->'effective_scope'=a.receipt#>'{reservation,effective_scope}'
            WHERE r.service_id=$1 AND a.winning_add IS NULL AND a.delegation IS NULL AND a.terminal_receipt IS NULL
            AND a.receipt#>>'{reservation,timeout_authorization}'='leave_if_no_admitted_add_and_no_active_leaf'
            AND (a.receipt#>>'{reservation,expires_at}')::timestamptz<=$2 AND a.join_commit_id>$3
            ORDER BY a.join_commit_id LIMIT 32")
            .bind::<Text,_>(local.as_str()).bind::<Timestamptz,_>(now).bind::<Text,_>(after)
            .load::<crate::JsonPayloadRow>(&mut conn).await.map_err(PersistenceError::database)?;
        rows.into_iter()
            .map(|row| {
                let (actor, realm, join_commit_id, governance_generation, group_state_event_id) =
                    serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
                Ok((
                    actor,
                    realm,
                    arkret_wire::MlsJoinTimeoutCompensation {
                        join_commit_id,
                        governance_generation,
                        group_state_event_id,
                        checked_at: now,
                        admitted_add_count: 0,
                        active_leaf_count: 0,
                    },
                ))
            })
            .collect()
    }

    async fn resolve_join_finality(
        &self,
        request: &arkret_wire::MlsJoinFinalityRequestBody,
        local: &arkret_wire::DidCoreId,
        method: &arkret_wire::DidUrl,
        sign: &(
             dyn for<'bytes> Fn(&'bytes [u8]) -> coland_storage::PersistenceResult<String> + Sync
         ),
    ) -> coland_storage::PersistenceResult<arkret_wire::MlsJoinFinalityResponseBody> {
        use arkret_wire::MlsJoinFinalityResponseBody as Outcome;
        let realm = request
            .claim_attestation
            .intended_scope
            .as_realm_scope()
            .ok_or_else(|| PersistenceError::NotFound("join unavailable".into()))?;
        let result = match self
            .resolve_join_result(
                local,
                method,
                realm,
                &request.admission_id,
                &request.join_commit_id,
                Some(request),
                sign,
            )
            .await?
        {
            Some(receipt) => Outcome::Terminal {
                terminal_receipt: Box::new(receipt),
            },
            None => Outcome::Pending {
                pending: arkret_wire::ClaimFinalityPending,
            },
        };
        result
            .validate_for_request(request)
            .map_err(PersistenceError::database)?;
        Ok(result)
    }

    async fn compensation_activation(
        &self,
        realm: &arkret_wire::RealmId,
        join: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<coland_storage::MembershipCompensationActivation>> {
        let mut conn = pg_conn(&self.pool).await?;
        membership_compensation::activation(&mut conn, realm, join).await
    }

    async fn accepted_compensation(
        &self,
        unit: &arkret_models_kernel::authority_commit::MembershipCompensationUnitSubmission,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
        let mut conn = pg_conn(&self.pool).await?;
        membership_compensation::accepted(&mut conn, unit).await
    }

    async fn commit_compensation(
        &self,
        unit: &arkret_models_kernel::authority_commit::MembershipCompensationUnitSubmission,
        source: &coland_storage::MembershipCompensationExecutorSource,
        local: &arkret_wire::DidCoreId,
        signer: coland_storage::MembershipCompensationSigner<'_>,
        operation: &arkret_wire::LocalOperationId,
    ) -> PersistenceResult<
        arkret_models_kernel::authority_commit::MembershipCompensationAcceptanceOutcome,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Box::pin(membership_compensation::commit(
                conn, unit, source, local, signer, operation,
            ))
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn committed_event_by_commit_id(
        &self,
        commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<coland_storage::CommittedEventRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        let row = sql_query(
            "SELECT c.commit_json, e.envelope FROM stream_commits c \
             JOIN canonical_events e ON e.pk = c.event_pk \
             WHERE c.commit_id = $1",
        )
        .bind::<Text, _>(commit_id.as_str())
        .get_result::<CommitStreamRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        row.map(|row| {
            let commit: arkret_wire::StreamCommit = decode_json(row.commit_json, "StreamCommit")?;
            let event: arkret_wire::Event = decode_json(row.envelope, "committed Event")?;
            if commit.commit_id != *commit_id || commit.event_ref != event.event_id {
                return Err(PersistenceError::Internal(
                    "durable committed Event pair disagrees with its Commit id".into(),
                ));
            }
            Ok(coland_storage::CommittedEventRecord { commit, event })
        })
        .transpose()
    }

    async fn mimi_mapping_receipt(
        &self,
        id: &arkret_wire::EventId,
    ) -> PersistenceResult<
        Option<arkret_models_collaboration::mimi_operations::MimiContentMappingReceipt>,
    > {
        let mut conn = pg_conn(&self.pool).await?;
        crate::mimi_admission::mapping_receipt(&mut conn, id).await
    }

    async fn current_mimi_room_binding(
        &self,
        room_uri: &arkret_wire::MimiRoomUri,
    ) -> PersistenceResult<Option<coland_storage::MimiRoomBindingCurrentRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(MIMI_BINDING_CURRENT_SQL)
            .bind::<Text, _>(room_uri.as_str())
            .get_result::<MimiRoomBindingStorageRow>(&mut conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .map(decode_mimi_room_binding_current)
            .transpose()
    }
}
