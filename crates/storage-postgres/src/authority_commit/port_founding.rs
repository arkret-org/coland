use super::*;

#[async_trait]
impl FoundingPort for PgAuthorityCommitStore {
    async fn ordinary_realm_bootstrap_replay(
        &self,
        submission: &arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapUnitSubmission,
        exact_request_body: &[u8],
    ) -> PersistenceResult<Option<Vec<arkret_wire::StreamCommit>>> {
        submission.validate().map_err(invalid)?;
        match serde_json::from_slice::<arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody>(exact_request_body) {
            Ok(arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody::OrdinaryRealmBootstrap(parsed)) if *parsed == submission.http_body() => {},
            _ => return Err(invalid("ordinary Realm bootstrap exact body differs")),
        }
        let mut conn = crate::pg_db(&self.pool);
        let existing = sql_query("SELECT idempotency_key,exact_request_body,commits_json FROM ordinary_realm_bootstrap_units WHERE realm_id=$1 OR idempotency_key=$2")
            .bind::<Text,_>(submission.events[0].event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str())
            .bind::<Text,_>(submission.idempotency_key.as_uuid().to_string())
            .load::<OrdinaryBootstrapUnitRow>(&mut conn).await.map_err(PersistenceError::database)?;
        if existing.is_empty() {
            return Ok(None);
        }
        if existing.len() != 1
            || existing[0].idempotency_key != submission.idempotency_key.as_uuid().to_string()
            || existing[0].exact_request_body != exact_request_body
        {
            return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()));
        }
        let commits: Vec<arkret_wire::StreamCommit> = decode_json(
            existing[0].commits_json.clone(),
            "ordinary bootstrap exact replay",
        )?;
        if commits.len() != submission.events.len()
            || commits
                .iter()
                .zip(&submission.events)
                .any(|(commit, item)| {
                    commit.event_ref != item.event.event_id
                        || commit.realm_id().cloned() != item.event.realm_id()
                })
        {
            return Err(PersistenceError::Internal(
                "stored ordinary bootstrap outcome differs from its exact unit".to_owned(),
            ));
        }
        arkret_models_kernel::authority_commit::OrdinaryRealmBootstrapAcceptanceOutcome {
            unit_kind: submission.unit_kind,
            status: arkret_models_kernel::authority_commit::AggregateAcceptanceStatus::Duplicate,
            commits: commits.clone(),
        }
        .validate()
        .map_err(invalid)?;
        Ok(Some(commits))
    }

    async fn admit_accepted_device_authorization(
        &self,
        transaction: &AuthorityCommitTransaction,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<AcceptedDeviceAuthorizationOutcome> {
        transaction.validate().map_err(invalid)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            crate::pcr_accepted_device_unit::admit_accepted_device_unit_in_connection(
                conn,
                transaction,
                queued_at,
            )
            .await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn pcr_genesis_replay(
        &self,
        submission: &arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput,
        exact_request_body: &[u8],
    ) -> PersistenceResult<
        Option<arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody>,
    > {
        use arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody;

        let mut conn = pg_conn(&self.pool).await?;
        let key = submission.idempotency_key.to_string();
        let existing = sql_query(
            "SELECT realm_id,idempotency_key,exact_request_body,registration_evidence_digest,result_json \
             FROM pcr_genesis_units WHERE realm_id=$1 OR idempotency_key=$2 OR (principal_id=$3 AND station_id=$4) \
             ORDER BY (idempotency_key=$2) DESC LIMIT 1",
        )
        .bind::<Text, _>(submission.pcr_realm_id.as_str())
        .bind::<Text, _>(&key)
        .bind::<Text, _>(submission.principal_id.as_str())
        .bind::<Text, _>(submission.account_authority_id.as_str())
        .get_result::<PcrGenesisUnitRow>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        if existing.idempotency_key != key {
            return Err(PersistenceError::Conflict(
                "pcr_genesis_conflict".to_owned(),
            ));
        }
        if existing.realm_id != submission.pcr_realm_id.as_str()
            || existing.exact_request_body != exact_request_body
        {
            return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()));
        }
        if existing.registration_evidence_digest
            != arkret_canonical::canonical_sha256(&submission.registration_did_evidence)
                .map_err(invalid)?
        {
            return Err(PersistenceError::Internal(
                "stored PCR registration evidence digest mismatch".into(),
            ));
        }
        let stored: PcrGenesisAdmissionResponseBody =
            decode_json(existing.result_json, "PCR genesis result")?;
        stored.validate_against(submission).map_err(invalid)?;
        Ok(Some(stored))
    }

    async fn admit_pcr_genesis_unit(
        &self,
        unit: &PcrGenesisCommitUnit,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<PcrGenesisCommitOutcome> {
        use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
        use arkret_models_kernel::principal_operations::PcrGenesisAdmissionResponseBody;

        unit.validate().map_err(invalid)?;
        let submission = &unit.submission;
        let authority = &unit.transactions[0].expected_authority;
        let evidence_digest =
            arkret_canonical::canonical_sha256(&submission.registration_did_evidence)
                .map_err(invalid)?;
        let realm_id = submission.pcr_realm_id.as_str();
        let key = submission.idempotency_key.to_string();
        let authorize_payload: DeviceAuthorizePayload = serde_json::from_value(Value::Object(
            unit.transactions[1]
                .event
                .payload
                .clone()
                .into_iter()
                .collect(),
        ))
        .map_err(|error| invalid(format!("founding device payload is invalid: {error}")))?;
        let commits = unit
            .transactions
            .clone()
            .map(|transaction| transaction.commit);
        let result = PcrGenesisAdmissionResponseBody {
            principal_id: submission.principal_id.clone(),
            pcr_realm_id: submission.pcr_realm_id.clone(),
            accepted_device_id: authorize_payload.device_id.clone(),
            resolution: arkret_models_identity::PrincipalResolutionProjection {
                did: submission.did.clone(),
                method_history_head: submission
                    .registration_did_evidence
                    .method_history_head
                    .clone(),
                version_id: submission.did_version_id.clone(),
                resolution_event_ref: unit.transactions[0].event.event_id.to_string(),
                updated_at: unit.transactions[0].event.created_at,
            },
            commits,
        };
        result.validate_against(submission).map_err(invalid)?;
        let result_json = serde_json::to_value(&result).map_err(PersistenceError::database)?;
        let commits_json =
            serde_json::to_value(&result.commits).map_err(PersistenceError::database)?;
        let resolution_json =
            serde_json::to_value(&result.resolution).map_err(PersistenceError::database)?;
        let create_json = serde_json::to_value(&unit.transactions[0].event)
            .map_err(PersistenceError::database)?;
        let authorization_ref = arkret_wire::CommittedEventRef {
            event_id: unit.transactions[1].event.event_id.clone(),
            commit_id: result.commits[1].commit_id.clone(),
            stream_ref: result.commits[1].stream_ref.clone(),
            stream_position: result.commits[1].stream_position,
        };
        let mut device_json =
            serde_json::to_value(&authorize_payload).map_err(PersistenceError::database)?;
        let device_fields = device_json
            .as_object_mut()
            .ok_or_else(|| invalid("founding device payload must be a JSON object"))?;
        device_fields.insert(
            "device_authorization_ref".to_owned(),
            serde_json::to_value(&authorization_ref).map_err(PersistenceError::database)?,
        );
        device_fields.insert(
            "device_authorize_event_id".to_owned(),
            serde_json::to_value(&unit.transactions[1].event.event_id)
                .map_err(PersistenceError::database)?,
        );
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async move |conn| {
            let inserted = sql_query(
                "INSERT INTO pcr_genesis_units \
                 (realm_id,principal_id,station_id,idempotency_key,exact_request_body,commits_json,\
                  result_json,committed_at,registration_evidence_digest) \
                 VALUES ($1,$2,$3,$4,$5,'[]'::jsonb,'{}'::jsonb,$6,$7) ON CONFLICT DO NOTHING",
            )
            .bind::<Text, _>(realm_id)
            .bind::<Text, _>(submission.principal_id.as_str())
            .bind::<Text, _>(submission.account_authority_id.as_str())
            .bind::<Text, _>(&key)
            .bind::<Binary, _>(&unit.exact_request_body)
            .bind::<Timestamptz, _>(queued_at)
            .bind::<Text, _>(&evidence_digest)
            .execute(&mut *conn)
            .await?;
            if inserted == 0 {
                let existing = sql_query(
                    "SELECT realm_id,idempotency_key,exact_request_body,registration_evidence_digest,result_json \
                     FROM pcr_genesis_units WHERE realm_id=$1 OR idempotency_key=$2 OR (principal_id=$3 AND station_id=$4) \
                     ORDER BY (idempotency_key=$2) DESC LIMIT 1 FOR UPDATE",
                )
                .bind::<Text, _>(realm_id)
                .bind::<Text, _>(&key)
                .bind::<Text, _>(submission.principal_id.as_str())
                .bind::<Text, _>(submission.account_authority_id.as_str())
                .get_result::<PcrGenesisUnitRow>(&mut *conn)
                .await
                .optional()?;
                let Some(existing) = existing else {
                    return Err(PersistenceError::Conflict("pcr_genesis_conflict".to_owned()).into());
                };
                if existing.idempotency_key != key {
                    return Err(PersistenceError::Conflict("pcr_genesis_conflict".to_owned()).into());
                }
                if existing.realm_id != realm_id || existing.exact_request_body != unit.exact_request_body {
                    return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()).into());
                }
                if existing.registration_evidence_digest != evidence_digest {
                    return Err(PersistenceError::Internal("stored PCR registration evidence digest mismatch".into()).into());
                }
                let stored: PcrGenesisAdmissionResponseBody = decode_json(existing.result_json, "PCR genesis result")?;
                stored.validate_against(submission).map_err(invalid)?;
                return Ok(PcrGenesisCommitOutcome::Duplicate(stored));
            }
            let authority_inserted = sql_query(
                "INSERT INTO realm_authorities \
                 (realm_id,generation,service_id,authority_ref,last_handoff_ref) \
                 VALUES ($1,0,$2,$3,NULL) ON CONFLICT (realm_id) DO NOTHING",
            )
            .bind::<Text, _>(realm_id)
            .bind::<Text, _>(authority.service_id.as_str())
            .bind::<Jsonb, _>(serde_json::to_value(&authority.authority_ref).map_err(PersistenceError::database)?)
            .execute(&mut *conn)
            .await?;
            if authority_inserted != 1 {
                return Err(PersistenceError::Conflict("pcr_genesis_conflict".to_owned()).into());
            }
            for transaction in &unit.transactions {
                queue_event_in_connection(conn, &transaction.event, queued_at).await?;
                match commit_verified_pcr_device_transaction_in_connection(conn, transaction).await? {
                    AuthorityCommitWriteOutcome::Committed => {}
                    AuthorityCommitWriteOutcome::Duplicate => {
                        return Err(PersistenceError::Conflict("duplicate_conflict".to_owned()).into());
                    }
                    AuthorityCommitWriteOutcome::StaleAuthority(_) => {
                        return Err(PersistenceError::Conflict("stale_realm_authority".to_owned()).into());
                    }
                }
                commit_realm_authority_root_current_state_in_connection(conn, &transaction.event, &transaction.commit).await?;
                crate::realm_bootstrap_current_states::commit_ordinary_bootstrap_singleton_current_state_in_connection(
                    conn, &transaction.event, &transaction.commit,
                ).await?;
                commit_capability_grant_current_state_in_connection(conn, &transaction.event, &transaction.commit, None).await?;
                if transaction.event.kind==arkret_wire::EventKind::DeviceAuthorize{
                crate::endpoint_authority::authorize_device(conn,&transaction.event,transaction.commit.committed_at,Some(&submission.principal_registration_anchor)).await?;
                }
                crate::pcr_device_current_states::project_pcr_device_current_in_connection(
                    conn,
                    &transaction.event,
                    &transaction.commit,
                    Some(&arkret_wire::AccountId::new(
                        submission.principal_id.clone(),
                        submission.account_authority_id.clone(),
                    )),
                )
                .await?;
            }
            let resolution_inserted = sql_query(
                "WITH inserted AS ( \
                   INSERT INTO principal_resolutions \
                     (principal_id,station_id,pcr_realm_id,genesis_event_id,current_event_id,projection,updated_at) \
                   VALUES ($1,$2,$3,$4,$4,$5,$6) ON CONFLICT DO NOTHING \
                   RETURNING principal_id,station_id \
                 ), inserted_event AS ( \
                   INSERT INTO principal_resolution_events \
                     (principal_id,station_id,event_id,previous_event_id,method_history_head,event_json,created_at) \
                   SELECT principal_id,station_id,$4,NULL,$7,$8,$6 FROM inserted \
                 ) SELECT EXISTS(SELECT 1 FROM inserted) AS present",
            )
            .bind::<Text, _>(submission.principal_id.as_str())
            .bind::<Text, _>(submission.account_authority_id.as_str())
            .bind::<Text, _>(realm_id)
            .bind::<Text, _>(unit.transactions[0].event.event_id.as_str())
            .bind::<Jsonb, _>(&resolution_json)
            .bind::<Timestamptz, _>(result.resolution.updated_at)
            .bind::<Text, _>(&result.resolution.method_history_head)
            .bind::<Jsonb, _>(&create_json)
            .get_result::<PresenceRow>(&mut *conn)
            .await?;
            if !resolution_inserted.present {
                return Err(PersistenceError::Conflict("principal_resolution_already_exists".to_owned()).into());
            }
            crate::principal_resolution_unit::initialize_in_connection(
                conn,
                &arkret_wire::AccountId::new(submission.principal_id.clone(),submission.account_authority_id.clone()),
                &unit.transactions[0].event,&result.commits[0],&result.resolution,
            ).await?;
            let device_inserted = sql_query(
                "INSERT INTO devices \
                 (id,station_id,actor_id,device_id,device_key,verification_state,payload,created_at,updated_at) \
                 VALUES ($1,$2,$3,$4,$5,'verified',$6,$7,$7) \
                 ON CONFLICT(actor_id,device_id) DO NOTHING",
            )
            .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::now_v7())
            .bind::<Text, _>(submission.account_authority_id.as_str())
            .bind::<Text, _>(submission.principal_id.as_str())
            .bind::<Text, _>(result.accepted_device_id.as_str())
            .bind::<Text, _>(authorize_payload.device_public_key_did.as_str())
            .bind::<Jsonb, _>(&device_json)
            .bind::<Timestamptz, _>(result.commits[1].committed_at)
            .execute(&mut *conn)
            .await?;
            if device_inserted != 1 {
                return Err(PersistenceError::Conflict("founding_device_already_exists".to_owned()).into());
            }
            sql_query("UPDATE pcr_genesis_units SET commits_json=$2,result_json=$3 WHERE realm_id=$1")
                .bind::<Text, _>(realm_id)
                .bind::<Jsonb, _>(&commits_json)
                .bind::<Jsonb, _>(&result_json)
                .execute(&mut *conn)
                .await?;
            Ok(PcrGenesisCommitOutcome::Committed(result))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn admit_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<OrdinaryRealmBootstrapCommitOutcome> {
        self.admit_ordinary_realm_bootstrap_unit_inner(unit, None, queued_at)
            .await
    }

    async fn admit_self_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        producer_guards: &[SelfProducerCommitGuard; 4],
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        crate::direct_conversation_founding::admit_self_direct_conversation_founding_unit(
            &self.pool,
            unit,
            crate::direct_conversation_founding::Origin::Local(producer_guards),
            queued_at,
        )
        .await
    }

    async fn direct_forward_intent(
        &self,
        intent: &coland_storage::DirectForwardKey,
        candidate: Option<&[u8]>,
    ) -> PersistenceResult<Option<Vec<u8>>> {
        crate::direct_conversation_founding::forward_intent(&self.pool, intent, candidate).await
    }

    async fn direct_forward_replay(
        &self,
        origin: &coland_storage::DirectForwardKey,
    ) -> PersistenceResult<Option<[arkret_wire::StreamCommit; 4]>> {
        crate::direct_conversation_founding::forward_replay(
            &mut *crate::pg_conn(&self.pool).await?,
            origin,
        )
        .await
    }

    async fn admit_forwarded_direct_founding(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        admission: &coland_storage::DirectForwardAdmission,
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<coland_storage::DirectConversationFoundingCommitOutcome> {
        crate::direct_conversation_founding::admit_self_direct_conversation_founding_unit(
            &self.pool,
            unit,
            crate::direct_conversation_founding::Origin::Forwarded(admission),
            queued_at,
        )
        .await
    }

    async fn materialize_peer_direct_conversation_founding_unit(
        &self,
        unit: &coland_storage::DirectConversationFoundingCommitUnit,
        evidence: &arkret_models_collaboration::objects::direct_conversation::DirectConversationFoundingAuthorityEvidence,
        bundles: &[arkret_wire::EndpointAuthBundleEntry],
        local_station: &arkret_wire::DidCoreId,
        received_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<arkret_models_kernel::authority_commit::AggregateAcceptanceStatus> {
        crate::direct_conversation_founding::materialize_peer_direct_conversation_founding_unit(
            &self.pool,
            unit,
            evidence,
            bundles,
            local_station,
            received_at,
        )
        .await
    }

    async fn direct_conversation_admission(
        &self,
        event: &arkret_wire::Event,
    ) -> PersistenceResult<coland_storage::DirectConversationAdmissionCut> {
        let event_realm_id = event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?;
        let mut conn = pg_conn(&self.pool).await?;
        // One snapshot, not read-only: the table share-locks the rows it
        // reads, exactly as inside the accepting transaction.
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                .execute(&mut *conn)
                .await?;
            if event.kind == arkret_wire::EventKind::RealmGovernanceStationChange {
                replica::require_replica_governance_eligibility(conn, event).await?;
            }
            if crate::direct_conversation_admission::direct_conversation_realm_in_connection(
                conn,
                &event_realm_id,
            )
            .await?
            .is_none()
            {
                return Ok(coland_storage::DirectConversationAdmissionCut::NotDirectConversation);
            }
            Ok(
                match crate::direct_conversation_admission::admission_refusal_in_connection(
                    conn, event,
                )
                .await?
                {
                    Some(code) => coland_storage::DirectConversationAdmissionCut::Refused(code),
                    None => coland_storage::DirectConversationAdmissionCut::Passed,
                },
            )
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    async fn direct_conversation_pending_peer_claim_query(
        &self,
        realm_id: &arkret_wire::RealmId,
    ) -> PersistenceResult<Option<coland_storage::DirectConversationPendingPeerClaimQuery>> {
        #[derive(QueryableByName)]
        struct Row {
            #[diesel(sql_type = Text)]
            peer_id: String,
            #[diesel(sql_type = Text)]
            original_request_body: String,
            #[diesel(sql_type = Text)]
            claim_request_token: String,
            #[diesel(sql_type = Text)]
            request_digest: String,
        }
        let mut conn = pg_conn(&self.pool).await?;
        // A repaired leaf can have a different winning Add from the immutable
        // founding reference. Select only an occupied peer leaf and its own
        // Welcome, then pair both inside the same delivered replication.
        let scope = arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone(),
        };
        let scope_key = String::from_utf8(
            arkret_canonical::canonical_json_bytes(&scope).map_err(PersistenceError::database)?,
        )
        .map_err(PersistenceError::database)?;
        let row = sql_query(
            "SELECT o.peer_id, o.payload_json AS original_request_body, \
                    c.claim_request_token, c.request_digest \
             FROM mls_consumed_proposal_provenance p \
             JOIN direct_conversation_founding_slots f ON f.realm_id=p.realm_id \
             JOIN mls_welcome_provenance att ON att.scope_key=p.scope_key \
               AND att.commit_event_ref=p.commit_event_ref \
               AND convert_from(att.delivery_canonical_json,'UTF8')::jsonb->'recipient_actor_id'=p.target_after_actor_id \
             JOIN federation_outbox fan ON fan.endpoint='/_arkret/peer/events' \
               AND fan.peer_id=att.recipient_station_id AND fan.state='delivered' \
             CROSS JOIN LATERAL jsonb_array_elements(fan.payload_json::jsonb->'replications') replication(value) \
             CROSS JOIN LATERAL jsonb_array_elements(replication.value->'welcomes') welcome(value) \
             JOIN peer_keypackage_claims c ON c.state IN ('claimed','last_resort_claimed') \
               AND c.outcome #>> '{claim_receipt,destination_id}'=att.recipient_station_id \
               AND EXISTS(SELECT 1 FROM jsonb_array_elements(c.outcome->'claims') item(value) \
                          WHERE item.value->>'claim_id'=att.claim_id) \
             JOIN federation_outbox o ON o.idempotency_key=c.claim_request_token \
               AND o.endpoint='/_arkret/peer/keys/keypackages/claim' AND o.peer_id=fan.peer_id \
             WHERE p.scope_key=$1 AND p.proposal_type=1 AND p.target_after_actor_id=f.peer_id::jsonb \
               AND replication.value #>> '{source_commit,event_id}'=p.commit_event_ref \
               AND welcome.value->>'welcome_id'=att.welcome_id \
               AND welcome.value->>'keypackage_claim_id'=att.claim_id \
               AND NOT EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance removed \
                 WHERE removed.scope_key=p.scope_key AND removed.proposal_type=3 \
                   AND removed.target_before_leaf_index=p.target_after_leaf_index \
                   AND removed.commit_stream_position>p.commit_stream_position) \
             ORDER BY p.commit_stream_position DESC, att.claim_id LIMIT 1",
        )
        .bind::<Text, _>(&scope_key)
        .get_result::<Row>(&mut conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
        Ok(row.map(
            |row| coland_storage::DirectConversationPendingPeerClaimQuery {
                peer_id: row.peer_id,
                original_request_body: row.original_request_body,
                claim_request_token: row.claim_request_token,
                request_digest: row.request_digest,
            },
        ))
    }

    async fn admit_self_ordinary_realm_bootstrap_unit(
        &self,
        unit: &OrdinaryRealmBootstrapCommitUnit,
        producer_guards: &[SelfProducerCommitGuard],
        queued_at: arkret_canonical::Timestamp,
    ) -> PersistenceResult<OrdinaryRealmBootstrapCommitOutcome> {
        self.admit_ordinary_realm_bootstrap_unit_inner(unit, Some(producer_guards), queued_at)
            .await
    }
}
