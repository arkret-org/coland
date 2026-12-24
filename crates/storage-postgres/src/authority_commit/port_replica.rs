use super::*;

#[async_trait]
impl ReplicaPort for PgAuthorityCommitStore {
    async fn has_redaction_predecessor(
        &self,
        realm: &arkret_wire::RealmId,
        target: &str,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        let sql = if target.starts_with("ak:message:") {
            "SELECT to_jsonb(EXISTS(SELECT 1 FROM message_revision_current_states WHERE realm_id=$1 AND message_id=$2 AND value IS NOT NULL)) AS payload"
        } else {
            "SELECT to_jsonb(EXISTS(SELECT 1 FROM canonical_events WHERE realm_id=$1 AND envelope->>'event_id'=$2 AND state='committed')) AS payload"
        };
        let row = sql_query(sql)
            .bind::<diesel::sql_types::Text, _>(realm.as_str())
            .bind::<diesel::sql_types::Text, _>(target)
            .get_result::<crate::JsonPayloadRow>(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        Ok(row.payload == true)
    }

    async fn install_genesis_authority(
        &self,
        authority: &CurrentRealmAuthority,
    ) -> PersistenceResult<()> {
        if authority.generation != 0
            || authority.last_handoff_ref.is_some()
            || !matches!(
                authority.authority_ref,
                arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(_)
            )
        {
            return Err(invalid(
                "genesis authority must use generation 0 without a handoff reference",
            ));
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query(
                "INSERT INTO realm_authorities \
                 (realm_id, generation, service_id, authority_ref, last_handoff_ref) VALUES ($1, 0, $2, $3, NULL) \
                 ON CONFLICT (realm_id) DO NOTHING",
            )
            .bind::<Text, _>(authority.realm_id.as_str())
            .bind::<Text, _>(authority.service_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(&authority.authority_ref).map_err(PersistenceError::database)?)
            .execute(&mut *conn)
            .await?;
            let stored = locked_authority(conn, &authority.realm_id)
                .await?
                .ok_or_else(|| PersistenceError::Internal("genesis authority disappeared".into()))?;
            if !same_authority(&stored, authority) {
                return Err(PersistenceError::Conflict(
                    "realm authority already initialized differently".into(),
                )
                .into());
            }
            Ok(())
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn record_remote_authority(
        &self,
        authority: &CurrentRealmAuthority,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<()> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            replica::record_remote_authority_in_connection(conn, authority, local_service_id).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn realm_fanout_still_owed(
        &self,
        event: &arkret_wire::Event,
        local_service_id: &arkret_wire::DidCoreId,
        peer: &arkret_wire::DidCoreId,
        witnesses: &[coland_storage::RealmFanoutAuthorityWitness],
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;
            crate::realm_fanout::fanout_still_owed_in_connection(
                conn,
                event,
                local_service_id,
                peer,
                witnesses,
                at,
            )
            .await
            .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn install_scan_page(
        &self,
        page: &[coland_storage::ScannedReplica],
        retain_forward: bool,
    ) -> PersistenceResult<Vec<coland_storage::CommittedReplicaOutcome>> {
        use coland_storage::ScannedReplica;
        let first = page
            .first()
            .ok_or_else(|| invalid("empty scan installation"))?;
        let authority = first.authority();
        let stream = &first.commit().stream_ref;
        for item in page {
            if item.authority() != authority || &item.commit().stream_ref != stream {
                return Err(invalid("scan page crosses stream or authority"));
            }
        }
        for pair in page.windows(2) {
            pair[1]
                .commit()
                .validate_successor_of(pair[0].commit())
                .map_err(invalid)?;
        }
        let mut failed = 0;
        let outcome = {
            let mut conn = pg_conn(&self.pool).await?;
            conn.transaction::<_, PgTransactionError, _>(async |conn| {
                replica::require_stream_not_quarantined_in_connection(conn, stream).await?;
                let current = locked_authority(conn, &authority.realm_id).await?;
                if current.as_ref() != Some(authority) {
                    return Err(PersistenceError::Conflict("revision_unavailable".into()).into());
                }
                // Lock every affected prior projection and reject a conflicting
                // cut before writing the first Full, chain node or receipt.
                // Installation checks again against earlier rows in this page.
                for item in page {
                    if let ScannedReplica::Full(row) = item
                        && let Some(exact) = row.scan_redaction.as_deref()
                    {
                        crate::replica_current::check_scan_redaction(
                            conn,
                            &authority.realm_id,
                            &row.event,
                            &row.commit,
                            Some(exact),
                            crate::replica_current::ScanRedactionPass::Preflight,
                        )
                        .await?;
                    }
                }
                let mut outcomes = Vec::with_capacity(page.len());
                for (index, item) in page.iter().enumerate() {
                    failed = index;
                    if retain_forward && index + 1 == page.len() {
                        let ScannedReplica::Full(row) = item else {
                            return Err(invalid("withheld forward target").into());
                        };
                        port_forward::retain_forwarded_outcome_in_connection(
                            conn,
                            &row.event,
                            &arkret_wire::AuthoritySubmitResponseBody::Accepted {
                                status: arkret_wire::AuthorityCommitStatus::Duplicate,
                                commit: row.commit.clone(),
                            },
                            row.received_at,
                        )
                        .await?;
                    }
                    outcomes.push(match item {
                        ScannedReplica::Full(row) => {
                            Box::pin(replica::install_committed_replica_in_connection(conn, row))
                                .await?
                        }
                        ScannedReplica::Withheld(node) => {
                            replica::install_committed_chain_node_in_connection(conn, node).await?
                        }
                    });
                }
                Ok(outcomes)
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        };
        self.persist_equivocation_on_quarantine(&outcome, page[failed].commit())
            .await?;
        outcome
    }

    async fn install_committed_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
    ) -> PersistenceResult<coland_storage::CommittedReplicaOutcome> {
        if self
            .is_stream_quarantined(&replica.commit.stream_ref)
            .await?
        {
            return Err(PersistenceError::Conflict(format!(
                "{}: stream is frozen due to persisted federation equivocation evidence",
                coland_storage::ConflictCode::ForkQuarantine
            )));
        }
        let outcome = {
            let mut conn = pg_conn(&self.pool).await?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                replica::install_committed_replica_in_connection(conn, replica).await
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        };
        self.persist_equivocation_on_quarantine(&outcome, &replica.commit)
            .await?;
        outcome
    }

    async fn install_committed_peer_replica(
        &self,
        replica: &coland_storage::CommittedReplica,
        receipt: Option<&coland_storage::IdempotencyRecord>,
    ) -> PersistenceResult<(coland_storage::CommittedReplicaOutcome, bool)> {
        if self
            .is_stream_quarantined(&replica.commit.stream_ref)
            .await?
        {
            return Err(PersistenceError::Conflict(format!(
                "{}: stream is frozen due to persisted federation equivocation evidence",
                coland_storage::ConflictCode::ForkQuarantine
            )));
        }
        let outcome = {
            let mut conn = pg_conn(&self.pool).await?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                replica::install_committed_peer_replica_in_connection(conn, replica, receipt).await
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        };
        self.persist_equivocation_on_quarantine(&outcome, &replica.commit)
            .await?;
        outcome
    }

    async fn is_stream_quarantined(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> PersistenceResult<bool> {
        let mut conn = pg_conn(&self.pool).await?;
        replica::is_stream_quarantined_in_connection(&mut conn, stream)
            .await
            .map_err(PgTransactionError::into_persistence)
    }

    async fn equivocating_commit_at_coordinate(
        &self,
        stream: &arkret_wire::StreamRef,
        governance_generation: u64,
        stream_position: u64,
        candidate_commit_id: &arkret_wire::StreamCommitId,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
        let mut conn = pg_conn(&self.pool).await?;
        replica::equivocating_commit_at_coordinate_in_connection(
            &mut conn,
            stream,
            governance_generation,
            stream_position,
            candidate_commit_id,
        )
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn record_stream_equivocation_quarantine(
        &self,
        first: &arkret_wire::StreamCommit,
        conflicting: &arkret_wire::StreamCommit,
    ) -> PersistenceResult<()> {
        replica::record_equivocation_quarantine_independent(&self.pool, first, conflicting).await
    }

    async fn queue_replicated_welcomes(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        genesis_event_ref: Option<&arkret_wire::EventId>,
        welcomes: &[coland_storage::VerifiedMlsWelcome],
        at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::CommittedReplicaOutcome> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            replica::queue_welcomes_of_held_replica_in_connection(
                conn,
                event,
                commit,
                genesis_event_ref,
                welcomes,
                at,
            )
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn install_committed_chain_node(
        &self,
        node: &coland_storage::CommittedChainNode,
    ) -> PersistenceResult<coland_storage::CommittedReplicaOutcome> {
        if self.is_stream_quarantined(&node.commit.stream_ref).await? {
            return Err(PersistenceError::Conflict(format!(
                "{}: stream is frozen due to persisted federation equivocation evidence",
                coland_storage::ConflictCode::ForkQuarantine
            )));
        }
        let outcome = {
            let mut conn = pg_conn(&self.pool).await?;
            conn.transaction::<_, PgTransactionError, _>(async move |conn| {
                replica::install_committed_chain_node_in_connection(conn, node).await
            })
            .await
            .map_err(PgTransactionError::into_persistence)
        };
        self.persist_equivocation_on_quarantine(&outcome, &node.commit)
            .await?;
        outcome
    }

    async fn replica_stream_anchor(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        let mut conn = pg_conn(&self.pool).await?;
        replica::replica_stream_anchor_in_connection(&mut conn, realm_id)
            .await
            .map_err(PgTransactionError::into_persistence)
    }

    async fn replica_anchor_for_stream(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> PersistenceResult<Option<coland_storage::ReplicaStreamAnchor>> {
        let mut conn = pg_conn(&self.pool).await?;
        replica::replica_anchor_for_stream_in_connection(&mut conn, stream)
            .await
            .map_err(PgTransactionError::into_persistence)
    }

    async fn can_confirm_own_membership_submission(
        &self,
        commit: &arkret_wire::StreamCommit,
        actor: &arkret_wire::ActorId,
        is_leave: bool,
    ) -> PersistenceResult<bool> {
        #[derive(QueryableByName)]
        struct ResultCut {
            #[diesel(sql_type = Bool)]
            conflict: bool,
            #[diesel(sql_type = Bool)]
            requires_replica: bool,
        }
        let mut conn = pg_conn(&self.pool).await?;
        let row = sql_query(
            "WITH held AS (
                SELECT stream_position, commit_id, previous_commit_ref FROM stream_commits
                WHERE stream_key=$1 AND stream_position BETWEEN $2-1 AND LEAST($2::numeric+1,9223372036854775807)::bigint
                UNION ALL
                SELECT stream_position,commit_id,commit_json->>'previous_commit_id'
                FROM own_membership_terminal_originals WHERE stream_key=$1 AND stream_position BETWEEN $2-1 AND LEAST($2::numeric+1,9223372036854775807)::bigint
                UNION ALL
                SELECT (f.terminal_outcome_json->'commit'->>'stream_position')::bigint,
                       f.terminal_outcome_json->'commit'->>'commit_id',
                       f.terminal_outcome_json->'commit'->>'previous_commit_id'
                FROM authority_forward_attempts f JOIN canonical_events e ON e.pk=f.event_pk
                WHERE e.realm_id=$8 AND f.terminal_outcome_json->'commit'->'stream_ref'=$1::text::jsonb)
             SELECT EXISTS (SELECT 1 FROM held c WHERE
                ((c.stream_position=$2 AND c.commit_id<>$3) OR
                 (c.stream_position=$2-1 AND c.commit_id IS DISTINCT FROM $4) OR
                 (c.stream_position-1=$2 AND c.previous_commit_ref IS DISTINCT FROM $3))) AS conflict,
             EXISTS (SELECT 1 FROM replica_stream_anchors a
                LEFT JOIN member_state_current_states m ON m.realm_id=a.realm_id AND m.member_id=$5
                LEFT JOIN LATERAL (
                    SELECT CASE WHEN e.kind='ak.member.state' THEN e.envelope->'payload'->>'membership'
                                ELSE 'join' END AS membership
                    FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                    WHERE c.stream_key=a.stream_key AND c.stream_position<$2 AND e.state='committed'
                      AND ((e.kind='ak.member.state' AND e.envelope->'payload'->'member_actor_id'=$7)
                        OR (e.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND e.envelope->'actor_id'=$7))
                    ORDER BY c.stream_position DESC LIMIT 1) prior ON true
                WHERE a.stream_key=$1 AND (
                    (a.anchor_commit_id IS NULL AND a.member_account_id=$6) OR
                    (a.anchor_commit_id IS NOT NULL AND (
                       (m.member_id IS NULL AND a.member_account_id=$6) OR
                       (m.membership='join' AND m.current_stream_position<$2) OR
                       ((m.current_commit_id=$3 OR EXISTS (SELECT 1 FROM stream_commits c WHERE c.commit_id=$3))
                           AND prior.membership IS DISTINCT FROM 'knock'))))) AS requires_replica")
            .bind::<Text,_>(stream_key(&commit.stream_ref)?)
            .bind::<BigInt,_>(to_i64(commit.stream_position, "membership result position")?)
            .bind::<Text,_>(commit.commit_id.as_str())
            .bind::<Nullable<Text>,_>(commit.previous_commit_ref.as_ref().map(|id|id.as_str()))
            .bind::<Text,_>(actor.to_string())
            .bind::<Jsonb,_>(serde_json::to_value(actor.as_account_id()).map_err(PersistenceError::database)?)
            .bind::<Jsonb,_>(serde_json::to_value(actor).map_err(PersistenceError::database)?)
            .bind::<Text,_>(commit.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
            .get_result::<ResultCut>(&mut conn).await.map_err(PersistenceError::database)?;
        if row.conflict {
            return Err(PersistenceError::Conflict(
                "fork_quarantine: conflicting own membership result".into(),
            ));
        }
        Ok(!is_leave || !row.requires_replica)
    }

    async fn accepted_own_leave_bound_result(
        &self,
        event: &arkret_wire::Event,
        commit: &arkret_wire::StreamCommit,
        account: &arkret_wire::AccountId,
        local_service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<bool> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        use arkret_models_kernel::authority_commit::{
            AccountDeviceHistoricalSignerFact, SelfAuthoritySubmitRequestBody,
        };
        use arkret_models_kernel::governance::membership_invite::{
            MembershipPayload, MembershipPayloadState,
        };
        let actor = arkret_wire::ActorId::account(account.clone());
        let stream = match (&event.kind, &event.scope_ref) {
            (arkret_wire::EventKind::MemberState, arkret_wire::ScopeRef::Realm { realm_id })
                if realm_id == &event_realm_id =>
            {
                arkret_wire::StreamRef::Realm {
                    realm_id: realm_id.clone(),
                }
            }
            _ => return Ok(false),
        };
        if event.actor_id != actor
            || event.executed_by.is_some()
            || account.station_id != *local_service
            || commit.stream_ref != stream
            || *commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != event_realm_id
            || commit.event_ref != event.event_id
            || event.account_device_producer().map_err(invalid)?.is_none()
        {
            return Ok(false);
        }
        let payload: MembershipPayload = serde_json::from_value(
            serde_json::to_value(&event.payload).map_err(PersistenceError::database)?,
        )
        .map_err(invalid)?;
        if payload.membership != MembershipPayloadState::Leave
            || payload.member_id != actor
            || payload
                .realm_id
                .as_ref()
                .is_some_and(|realm| realm != &event_realm_id)
        {
            return Ok(false);
        }
        event
            .verify_event_id_matches_content_with_digest_suite(
                event.event_id.digest_suite_code().digest_suite(),
            )
            .map_err(invalid)?;
        commit.validate_shape().map_err(invalid)?;
        commit.validate_content_address().map_err(invalid)?;
        #[derive(QueryableByName)]
        struct BoundLeaveRow {
            #[diesel(sql_type=Jsonb)]
            envelope: Value,
            #[diesel(sql_type=Jsonb)]
            commit_json: Value,
            #[diesel(sql_type=Jsonb)]
            submission_json: Value,
            #[diesel(sql_type=Jsonb)]
            accepted_json: Value,
            #[diesel(sql_type=Jsonb)]
            fact_json: Value,
            #[diesel(sql_type=Jsonb)]
            member_value: Value,
            #[diesel(sql_type=Jsonb)]
            join_envelope: Value,
            #[diesel(sql_type=Jsonb)]
            join_commit_json: Value,
        }
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *conn).await?;
            // The durable opening member proves the Station's prefix, not the
            // identity of every later hosted submitter. Bind the own leave to
            // that Account's latest accepted membership predecessor instead.
            let row = sql_query(
                "SELECT e.envelope,c.commit_json,f.original_submission_json AS submission_json, \
                 f.terminal_outcome_json->'commit' AS accepted_json,k.producer_source_fact AS fact_json, \
                 m.value AS member_value,j.envelope AS join_envelope,jc.commit_json AS join_commit_json \
                 FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk \
                 JOIN authority_forward_attempts f ON f.event_pk=e.pk \
                 JOIN (SELECT realm_id,member_id,membership,current_commit_id,current_stream_position,value, \
                       jsonb_build_object('kind','realm','realm_id',realm_id) AS source_stream_ref \
                       FROM member_state_current_states) m \
                   ON m.realm_id=c.realm_id AND m.member_id=$2 AND m.source_stream_ref=c.stream_ref \
                 JOIN replica_stream_anchors a ON a.realm_id=c.realm_id AND a.stream_key=c.stream_key \
                 JOIN stream_commits opening ON opening.commit_id=a.join_commit_id \
                 JOIN canonical_events oe ON oe.pk=opening.event_pk AND oe.state='committed' \
                 JOIN LATERAL (SELECT prior.* FROM stream_commits prior \
                   JOIN canonical_events pe ON pe.pk=prior.event_pk AND pe.state='committed' \
                   WHERE prior.realm_id=c.realm_id AND prior.stream_key=c.stream_key AND prior.stream_ref=c.stream_ref \
                     AND prior.stream_position<c.stream_position \
                     AND ((pe.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND pe.envelope->'actor_id'=$8) \
                       OR (pe.kind='ak.member.state' \
                           AND pe.envelope->'payload'->'member_actor_id'=$8)) \
                   ORDER BY prior.stream_position DESC LIMIT 1) jc ON true \
                 JOIN canonical_events j ON j.pk=jc.event_pk \
                 JOIN producer_signer_keys k ON k.commit_id=c.commit_id \
                 WHERE e.id=$1 AND e.state='committed' AND j.state='committed' \
                   AND c.commit_id=$3 AND c.realm_id=$4 AND c.stream_ref=$5 AND c.stream_position=$6 \
                   AND m.membership='leave' AND m.current_commit_id=c.commit_id \
                   AND m.current_stream_position=c.stream_position \
                   AND a.member_account_id->>'station_id'=$7::jsonb->>'station_id' AND a.anchor_commit_id IS NOT NULL \
                   AND opening.realm_id=c.realm_id AND opening.stream_key=c.stream_key AND opening.stream_ref=c.stream_ref \
                   AND opening.stream_position<=jc.stream_position \
                   AND ((oe.kind IN ('ak.invite.accept','ak.realm_invite_link.accept') AND c.stream_ref->>'kind'='realm' \
                       AND oe.envelope->'actor_id'=jsonb_build_object('kind','account','account_id',a.member_account_id)) \
                     OR (oe.kind='ak.member.state' \
                       AND oe.envelope->'payload'->>'membership'='join' \
                       AND oe.envelope->'payload'->'member_actor_id'=jsonb_build_object('kind','account','account_id',a.member_account_id))) \
                   AND jc.realm_id=c.realm_id AND jc.stream_key=c.stream_key AND jc.stream_ref=c.stream_ref \
                   AND jc.stream_position<c.stream_position \
                   AND f.original_submission_json IS NOT NULL AND f.terminal_outcome_json->'commit' IS NOT NULL \
                   AND k.producer_source_fact IS NOT NULL"
            ).bind::<Binary,_>(event.event_id.token_bytes().to_vec())
             .bind::<Text,_>(actor.to_string()).bind::<Text,_>(commit.commit_id.as_str())
             .bind::<Text,_>(event_realm_id.as_str()).bind::<Jsonb,_>(serde_json::to_value(&stream).map_err(PersistenceError::database)?)
             .bind::<BigInt,_>(i64::try_from(commit.stream_position).map_err(PersistenceError::database)?)
             .bind::<Jsonb,_>(serde_json::to_value(account).map_err(PersistenceError::database)?)
             .bind::<Jsonb,_>(serde_json::to_value(&actor).map_err(PersistenceError::database)?)
             .get_result::<BoundLeaveRow>(&mut *conn).await.optional()?;
            let Some(row) = row else { return Ok(false); };
            let held_event: arkret_wire::Event = decode_json(row.envelope, "bound leave Event")?;
            let held_commit: arkret_wire::StreamCommit = decode_json(row.commit_json, "bound leave Commit")?;
            let accepted: arkret_wire::StreamCommit = decode_json(row.accepted_json, "bound leave accepted witness")?;
            let submission: SelfAuthoritySubmitRequestBody = decode_json(row.submission_json, "bound leave original intent")?;
            let fact: AccountDeviceHistoricalSignerFact = decode_json(row.fact_json, "bound leave original fact")?;
            let join_event: arkret_wire::Event = decode_json(row.join_envelope, "bound leave opening Event")?;
            let join_commit: arkret_wire::StreamCommit = decode_json(row.join_commit_json, "bound leave opening Commit")?;
            let SelfAuthoritySubmitRequestBody::Event(submitted) = submission else { return Ok(false); };
            if held_event != *event || held_commit != *commit || accepted != *commit || submitted.event != *event
                || join_event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)? != event_realm_id
                || join_event.scope_ref != event.scope_ref || join_commit.event_ref != join_event.event_id
                || join_commit.stream_ref != stream
            { return Ok(false); }
            let member: arkret_wire::MemberStateValue = decode_json(row.member_value, "bound leave effective membership")?;
            if member != (arkret_wire::MemberStateValue { membership: arkret_wire::MembershipState::Leave }) { return Ok(false); }
            let own_join = match join_event.kind {
                arkret_wire::EventKind::InviteAccept | arkret_wire::EventKind::RealmInviteLinkAccept => join_event.actor_id == actor,
                arkret_wire::EventKind::MemberState => {
                    let value: MembershipPayload = serde_json::from_value(serde_json::to_value(&join_event.payload)
                        .map_err(PersistenceError::database)?).map_err(invalid)?;
                    value.membership == MembershipPayloadState::Join && value.member_id == actor
                        && value.realm_id.as_ref().is_none_or(|realm| realm == &event_realm_id)
                }
                _ => false,
            };
            if !own_join { return Ok(false); }
            join_event.verify_event_id_matches_content_with_digest_suite(join_event.event_id.digest_suite_code().digest_suite()).map_err(invalid)?;
            join_commit.validate_shape().map_err(invalid)?;
            join_commit.validate_content_address().map_err(invalid)?;
            fact.validate_commit_binding(&arkret_wire::CommittedEventFullView { event: held_event, commit: held_commit },
                event.event_id.digest_suite_code().digest_suite()).map_err(invalid)?;
            Ok(true)
        }).await.map_err(PgTransactionError::into_persistence)
    }

    async fn replica_authorization_head(
        &self,
        stream: &arkret_wire::StreamRef,
    ) -> PersistenceResult<Option<arkret_wire::CommitStreamHead>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                .execute(&mut *conn)
                .await?;

            crate::replica_authorization::verified_head(conn, stream)
                .await
                .map_err(Into::into)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn replica_bootstrap_readers(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Vec<(arkret_wire::AccountId, arkret_wire::StreamCommit)>> {
        let mut conn = pg_conn(&self.pool).await?;
        replica::bootstrap_readers_in_connection(&mut conn, stream, local_service, false)
            .await
            .map_err(PgTransactionError::into_persistence)
    }

    async fn pending_replica_streams(&self) -> PersistenceResult<Vec<arkret_wire::StreamRef>> {
        #[derive(QueryableByName)]
        struct StreamRow {
            #[diesel(sql_type=Jsonb)]
            stream_ref: serde_json::Value,
        }
        let mut conn = pg_conn(&self.pool).await?;
        sql_query("SELECT c.stream_ref FROM replica_stream_anchors a JOIN stream_commits c ON c.commit_id=a.join_commit_id WHERE a.anchor_commit_id IS NULL OR a.pin_refresh_pending OR NOT EXISTS(SELECT 1 FROM replica_authorization_cuts cut WHERE cut.realm_id=a.realm_id AND cut.source_stream_ref=jsonb_build_object('kind','realm','realm_id',a.realm_id)) ORDER BY a.stream_key")
            .load::<StreamRow>(&mut conn).await.map_err(PersistenceError::database)?.into_iter().map(|row| decode_json(row.stream_ref, "pending replica stream")).collect()
    }

    async fn pending_replica_stream_anchors(&self) -> PersistenceResult<Vec<arkret_wire::RealmId>> {
        #[derive(QueryableByName)]
        struct RealmRow {
            #[diesel(sql_type = Text)]
            realm_id: String,
        }
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT realm_id FROM replica_stream_anchors \
             WHERE anchor_commit_id IS NULL ORDER BY realm_id",
        )
        .load::<RealmRow>(&mut conn)
        .await
        .map_err(PersistenceError::database)?
        .into_iter()
        .map(|row| decode_text(row.realm_id, "pending replica Realm id"))
        .collect()
    }

    async fn install_replica_anchor(
        &self,
        install: &coland_storage::ReplicaAnchorInstall,
    ) -> PersistenceResult<()> {
        let mut conn = crate::issued_realm_snapshots::SnapshotIssuanceConnection::acquire(
            &self.pool,
            &install.realm_id,
        )
        .await?;
        let result = conn
            .transaction::<_, PgTransactionError, _>(async move |conn| {
                replica::install_replica_anchor_in_connection(conn, install).await
            })
            .await
            .map_err(PgTransactionError::into_persistence);
        conn.finish(result).await
    }

    async fn install_replica_bootstrap(
        &self,
        install: &coland_storage::ReplicaBootstrapInstall,
    ) -> PersistenceResult<()> {
        let mut conn = crate::issued_realm_snapshots::SnapshotIssuanceConnection::acquire(
            &self.pool,
            &install.anchor.realm_id,
        )
        .await?;
        let result = conn
            .transaction::<_, PgTransactionError, _>(async move |conn| {
                replica::install_replica_bootstrap_in_connection(conn, install).await
            })
            .await
            .map_err(PgTransactionError::into_persistence);
        conn.finish(result).await
    }

    async fn held_stream_head_commit(
        &self,
        stream_ref: &arkret_wire::StreamRef,
    ) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
        let key = stream_key(stream_ref)?;
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT commit_json FROM stream_commits \
             WHERE stream_key = $1 ORDER BY stream_position DESC LIMIT 1",
        )
        .bind::<Text, _>(key)
        .get_result::<CommitRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .map(|row| decode_json(row.commit_json, "held stream head"))
        .transpose()
    }

    async fn current_authority(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<CurrentRealmAuthority>> {
        let mut conn = pg_conn(&self.pool).await?;
        let row = sql_query(
            "SELECT realm_id, generation, service_id, authority_ref, last_handoff_ref \
             FROM realm_authorities WHERE realm_id = $1",
        )
        .bind::<Text, _>(realm_id.as_str())
        .get_result::<AuthorityRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        let current = row.map(authority_from_row).transpose()?;
        if let Some(current) = &current {
            crate::pcr_private_authority::validate_agent_current(&mut conn, current).await?;
        }
        Ok(current)
    }

    async fn replica_stream_has_hosted_member(
        &self,
        stream: &arkret_wire::StreamRef,
        local_service_id: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<Option<bool>> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(conn)
                .await?;
            let anchor = replica::replica_anchor_for_stream_in_connection(conn, stream).await?;
            let Some(anchor) = anchor else {
                return Ok(None);
            };
            Ok(Some(
                anchor.anchored_head.is_some()
                    && replica::hosts_joined_member_in_snapshot(conn, stream, local_service_id)
                        .await?,
            ))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn require_held_replica_write_lifecycle(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<()> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(conn)
                .await?;
            let parent = arkret_wire::StreamRef::Realm {
                realm_id: event_realm_id.clone(),
            };
            if replica::replica_anchor_for_stream_in_connection(conn, &parent)
                .await?
                .is_some()
            {
                crate::realm_lifecycle_current_states::require_replica_live_in_connection(
                    conn, event,
                )
                .await?;
            }
            Ok(())
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}
