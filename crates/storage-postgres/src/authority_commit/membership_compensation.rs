//! Private source lookup and admission at the current governor.
use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, AuthorityForwardBranch, CompensationExecutorSignerFact,
    CompensationStationSigner, HistoricalProducerSignerFact,
    MembershipCompensationAcceptanceOutcome, MembershipCompensationOpening,
    MembershipCompensationSignerFact, MembershipCompensationUnitSubmission,
    PeerAuthorityForwardCompensationRequestBody, authority_forward_body_digest,
};
use arkret_wire::{ActorId, CommittedEventFullView, StreamCommitId};
use coland_storage::{
    MembershipCompensationActivation, MembershipCompensationExecutorSource,
    MembershipCompensationSigner,
};

use super::*;

fn inconsistent() -> PersistenceError {
    PersistenceError::Conflict(
        "membership_compensation_conflict: original admission or membership has changed".into(),
    )
}

impl crate::PgAuthorityCommitStore {
    /// The issuer evidence is resolved by the Station itself. Persist it
    /// alongside the authorization so a private handoff retains the original.
    pub async fn escrow_join_compensation(
        &self,
        submission: &arkret_wire::EventAdmissionSubmission,
        claim: &arkret_wire::KeyPackageClaimAttestation,
        history: &arkret_models_identity::AuthenticatedServiceResolution,
        local: &arkret_wire::DidCoreId,
    ) -> PersistenceResult<arkret_wire::StreamCommit> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            Box::pin(escrow(conn, submission, claim, history, local)).await
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

async fn escrow(
    conn: &mut AsyncPgConnection,
    submission: &arkret_wire::EventAdmissionSubmission,
    claim: &arkret_wire::KeyPackageClaimAttestation,
    history: &arkret_models_identity::AuthenticatedServiceResolution,
    local: &arkret_wire::DidCoreId,
) -> Result<arkret_wire::StreamCommit, PgTransactionError> {
    submission.validate().map_err(|_| inconsistent())?;
    if submission.post_join_claim_attestation.as_deref() != Some(claim) {
        return Err(inconsistent().into());
    }
    let comp = submission
        .mls_join_timeout_compensation
        .as_deref()
        .ok_or_else(inconsistent)?;
    let receipt = submission
        .mls_join_admission_receipt
        .as_deref()
        .ok_or_else(inconsistent)?;
    let reservation = &receipt.reservation;
    let mut original = submission.clone();
    original.mls_join_timeout_compensation = None;
    original.post_join_claim_attestation = None;
    let digest = arkret_canonical::canonical_sha256(&original).map_err(invalid)?;
    let realm = &comp.realm_id;
    let join = &comp.join_commit_id;
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, realm).await?;
    let authority = locked_authority(conn, realm)
        .await?
        .filter(|a| &a.service_id == local)
        .ok_or_else(inconsistent)?;
    let row = sql_query(
        "SELECT jsonb_build_object('delegation',a.delegation,'commit',c.commit_json,
            'claim',a.claim_attestation,'won',a.winning_add IS NOT NULL,'current',m.current_commit_id) AS payload
         FROM mls_join_activations a
         JOIN stream_commits c ON c.commit_id=a.join_commit_id AND c.realm_id=a.realm_id
         JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
         LEFT JOIN member_state_current_states m ON m.realm_id=a.realm_id AND m.member_id=$5 AND m.membership='join'
         WHERE a.realm_id=$1 AND a.join_commit_id=$2 AND a.submission_digest=$3 AND e.envelope=$4
         FOR UPDATE OF a",
    )
    .bind::<Text,_>(realm.as_str())
    .bind::<Text,_>(join.as_str())
    .bind::<Text,_>(&digest)
    .bind::<Jsonb,_>(serde_json::to_value(&submission.event).map_err(invalid)?)
    .bind::<Text,_>(reservation.target.actor_id.to_string())
    .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional()?.ok_or_else(inconsistent)?.payload;
    let commit: arkret_wire::StreamCommit =
        decode_json(row["commit"].clone(), "membership Commit")?;
    let value = serde_json::to_value(comp).map_err(invalid)?;
    let proof = serde_json::to_value(claim).map_err(invalid)?;
    if !row["delegation"].is_null() {
        if row["delegation"] != value || row["claim"] != proof {
            return Err(inconsistent().into());
        }
        return Ok(commit);
    }
    if row["won"] == true
        || row["current"].as_str() != Some(join.as_str())
        || authority.generation != reservation.governance_generation
        || commit.commit_id != *join
        || commit.event_ref != submission.event.event_id
    {
        return Err(inconsistent().into());
    }
    let fact = crate::producer_signer_keys::producer_source_for_commit_in_connection(
        conn,
        &submission.event,
        &commit,
    )
    .await?
    .ok_or_else(inconsistent)?;
    fact.validate_commit_binding(
        &CommittedEventFullView {
            event: submission.event.clone(),
            commit: commit.clone(),
        },
        realm.digest_suite_code().digest_suite(),
    )
    .map_err(|_| inconsistent())?;
    let signer = fact
        .as_account_device()
        .filter(|f| f.verification_method == comp.verification_method)
        .ok_or_else(inconsistent)?;
    let key: [u8; 32] =
        arkret_canonical::base64url_decode(signer.key.public_key_base64url.as_str())
            .map_err(invalid)?
            .try_into()
            .map_err(|_| inconsistent())?;
    let scope = crate::mls_group_current_states::scope_key(&reservation.effective_scope)?;
    let group = crate::mls_group_current_states::locked_group(conn, &scope)
        .await?
        .ok_or_else(inconsistent)?;
    if group.value.current_mls_commit_event_ref != reservation.base_group_state_ref
        || group.value.epoch != reservation.previous_epoch
        || group.value.current_key_access_revision != reservation.key_access_revision
    {
        return Err(inconsistent().into());
    }
    let group_id = reservation
        .effective_scope
        .canonical_mls_group_id()
        .map_err(invalid)?;
    let leaves = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        group_id.as_str(),
        group.value.epoch,
    )
    .and_then(|tracker| tracker.leaves())
    .map_err(invalid)?;
    let occupied = leaves
        .iter()
        .map(|leaf| u64::from(leaf.leaf_index))
        .collect::<std::collections::BTreeSet<_>>();
    let vacant = (0..=occupied.len() as u64)
        .find(|i| !occupied.contains(i))
        .ok_or_else(inconsistent)?;
    let index = u32::try_from(vacant).map_err(|_| inconsistent())?;
    comp.verify_remove_proposal(index)
        .map_err(|_| inconsistent())?;
    #[derive(QueryableByName)]
    struct Cut {
        #[diesel(sql_type=Timestamptz)]
        committed_at: arkret_canonical::Timestamp,
    }
    let cut = sql_query("SELECT committed_at FROM stream_commits WHERE stream_key=$1 ORDER BY stream_position DESC LIMIT 1")
        .bind::<Text,_>(stream_key(&commit.stream_ref)?)
        .get_result::<Cut>(&mut *conn).await?;
    let now = arkret_canonical::Timestamp::now().max(cut.committed_at);
    arkret_identity::mls_join_delegation::verify_mls_join_delegation_author(submission, &key, now)
        .map_err(|_| inconsistent())?;
    let issuer = &reservation
        .target
        .actor_id
        .as_account_id()
        .ok_or_else(inconsistent)?
        .station_id;
    if claim.claimed_at < commit.committed_at {
        return Err(inconsistent().into());
    }
    comp.verify_post_join_claim(receipt, &commit.commit_id, claim, now)
        .map_err(|_| inconsistent())?;
    arkret_identity::keypackage_claim_receipt::verify_keypackage_claim_attestation(
        claim, issuer, history,
    )
    .map_err(|_| inconsistent())?;
    crate::realm_management_archive::require_unfrozen(conn, realm).await?;
    let updated = sql_query(
        "UPDATE mls_join_activations SET delegation=$3,delegation_id=$4,claim_attestation=$5,claim_issuer_resolution=$6
        WHERE realm_id=$1 AND join_commit_id=$2 AND delegation IS NULL AND winning_add IS NULL",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(join.as_str())
    .bind::<Jsonb, _>(value)
    .bind::<Text, _>(arkret_canonical::canonical_sha256(comp).map_err(invalid)?)
    .bind::<Jsonb,_>(proof)
    .bind::<Jsonb,_>(serde_json::to_value(history).map_err(invalid)?)
    .execute(&mut *conn)
    .await?;
    if updated != 1 {
        return Err(inconsistent().into());
    }
    Ok(commit)
}

pub(super) async fn activation(
    conn: &mut AsyncPgConnection,
    realm: &arkret_wire::RealmId,
    join: &StreamCommitId,
) -> PersistenceResult<Option<MembershipCompensationActivation>> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Jsonb)]
        receipt: Value,
        #[diesel(sql_type=Jsonb)]
        delegation: Value,
        #[diesel(sql_type=Jsonb)]
        envelope: Value,
        #[diesel(sql_type=Jsonb)]
        commit_json: Value,
    }
    let source = sql_query(
        "SELECT a.receipt,a.delegation,e.envelope,c.commit_json FROM mls_join_activations a
        JOIN stream_commits c ON c.commit_id=a.join_commit_id AND c.realm_id=a.realm_id
        JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed'
        WHERE a.realm_id=$1 AND a.join_commit_id=$2 AND a.delegation IS NOT NULL AND a.winning_add IS NULL",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(join.as_str())
    .get_result::<Row>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    source
        .map(|row| {
            Ok(MembershipCompensationActivation {
                receipt: decode_json(row.receipt, "admission receipt")?,
                delegation: decode_json(row.delegation, "activated delegation")?,
                join: coland_storage::CommittedEventRecord {
                    event: decode_json(row.envelope, "original member Event")?,
                    commit: decode_json(row.commit_json, "original membership Commit")?,
                },
            })
        })
        .transpose()
}

pub(super) async fn accepted(
    conn: &mut AsyncPgConnection,
    unit: &MembershipCompensationUnitSubmission,
) -> PersistenceResult<Option<arkret_wire::StreamCommit>> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Binary)]
        canonical_bytes: Vec<u8>,
        #[diesel(sql_type=Jsonb)]
        commit_json: Value,
    }
    let comp = &unit
        .membership_compensation_evidence
        .mls_join_timeout_compensation;
    let compensation_id = arkret_canonical::canonical_sha256(comp).map_err(invalid)?;
    let original = sql_query(
        "SELECT b.canonical_bytes,c.commit_json FROM membership_compensation_evidence b
        JOIN stream_commits c ON c.event_pk=b.event_pk WHERE c.realm_id=$1 AND b.delegation_id=$2",
    )
    .bind::<Text, _>(
        unit.event_submission
            .event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            .as_str(),
    )
    .bind::<Text, _>(&compensation_id)
    .get_result::<Row>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    original
        .map(|row| {
            if row.canonical_bytes
                != arkret_canonical::canonical_json_bytes(unit).map_err(invalid)?
            {
                return Err(inconsistent());
            }
            decode_json(row.commit_json, "accepted compensation")
        })
        .transpose()
}

async fn executor(
    conn: &mut AsyncPgConnection,
    unit: &MembershipCompensationUnitSubmission,
    source: &MembershipCompensationExecutorSource,
    local: &arkret_wire::DidCoreId,
    at: arkret_canonical::Timestamp,
) -> PersistenceResult<CompensationExecutorSignerFact> {
    let event = &unit.event_submission.event;
    let executor_actor = event.executed_by.as_ref().ok_or_else(inconsistent)?;
    let proof = event.producer_proof.as_ref().ok_or_else(inconsistent)?;
    match source {
        MembershipCompensationExecutorSource::Station(history) => {
            let ActorId::Service {
                service_id: executor_service_id,
            } = executor_actor
            else {
                return Err(inconsistent());
            };
            if history.service_kind != "station" {
                return Err(inconsistent());
            }
            let document = arkret_identity::authenticated_service_document_at(
                history,
                executor_service_id,
                proof.created_at,
            )
            .map_err(invalid)?;
            arkret_identity::validate_verification_method_relationship(
                &document,
                &proof.verification_method,
                &document.id,
                arkret_identity::DidVerificationRelationship::AssertionMethod,
            )
            .map_err(invalid)?;
            let key = arkret_identity::public_key_material_from_document(
                &document,
                &proof.verification_method,
            )
            .map_err(invalid)?
            .ed25519_bytes()
            .map_err(invalid)?;
            Ok(CompensationExecutorSignerFact::Station(
                CompensationStationSigner {
                    event_id: event.event_id.clone(),
                    actor: executor_actor.clone(),
                    verification_method: proof.verification_method.clone(),
                    public_key_base64url: arkret_wire::Base64UrlString::new(
                        arkret_canonical::base64url_encode(key),
                    )
                    .map_err(invalid)?,
                    accepted_at: at,
                },
            ))
        }
        MembershipCompensationExecutorSource::LocalDevice(guard) => {
            let f = crate::producer_signer_keys::prepare_account_device_source_in_connection(
                conn, event, at, guard,
            )
            .await?;
            let executor_service_id = executor_actor
                .as_account_id()
                .map(|account| &account.station_id)
                .ok_or_else(inconsistent)?;
            if &guard.station_id != local || executor_service_id != local {
                return Err(inconsistent());
            }
            Ok(CompensationExecutorSignerFact::AccountDevice(f))
        }
        MembershipCompensationExecutorSource::ForwardedDevice(
            device,
            resolutions,
            bundles,
            empty_sources_present,
            session_anchor_at,
        ) => {
            let executor_service_id = executor_actor
                .as_account_id()
                .map(|account| &account.station_id)
                .ok_or_else(inconsistent)?;
            let digest =
                authority_forward_body_digest(&PeerAuthorityForwardCompensationRequestBody {
                    session_anchor_at: *session_anchor_at,
                    endpoint_auth_bundles: bundles.clone(),
                    branch: AuthorityForwardBranch::AuthorityForward,
                    atomic_submission: unit.clone(),
                    content_backup_sources: empty_sources_present.then(Vec::new),
                    producer_device_evidence: None,
                    service_resolutions: resolutions.clone(),
                })
                .map_err(invalid)?;
            let f = arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_signer_fact(
                (device, resolutions, bundles),event,executor_service_id,local,&digest,event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.digest_suite_code().digest_suite(),at,
            ).map_err(invalid)?;
            Ok(CompensationExecutorSignerFact::AccountDevice(f.into_fact()))
        }
    }
}

pub(super) async fn commit(
    conn: &mut AsyncPgConnection,
    unit: &MembershipCompensationUnitSubmission,
    source: &MembershipCompensationExecutorSource,
    local: &arkret_wire::DidCoreId,
    sign: MembershipCompensationSigner<'_>,
    operation: &arkret_wire::LocalOperationId,
) -> Result<MembershipCompensationAcceptanceOutcome, PgTransactionError> {
    let event = &unit.event_submission.event;
    let comp = &unit
        .membership_compensation_evidence
        .mls_join_timeout_compensation;
    crate::unit_of_work::advisory_lock(
        conn,
        format!(
            "realm-snapshot-capacity:{}",
            event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
        ),
    )
    .await?;
    crate::realm_authorization_cut::lock_realm_authorization_cut(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?;
    let authority = locked_authority(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    )
    .await?
    .filter(|a| &a.service_id == local)
    .ok_or_else(inconsistent)?;
    if let Some(commit) = accepted(conn, unit).await? {
        return Ok(MembershipCompensationAcceptanceOutcome {
            unit_kind: unit.unit_kind,
            status: AggregateAcceptanceStatus::Duplicate,
            commit,
        });
    }
    crate::realm_management_archive::require_unfrozen(conn, &comp.realm_id).await?;
    let join = &comp.join_commit_id;
    let activation = activation(
        conn,
        &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
        join,
    )
    .await?
    .ok_or_else(inconsistent)?;
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?,
    };
    #[derive(QueryableByName)]
    struct CompensationHeadRow {
        #[diesel(sql_type = Jsonb)]
        stream_ref: Value,
        #[diesel(sql_type = BigInt)]
        stream_position: i64,
        #[diesel(sql_type = Text)]
        commit_id: String,
        #[diesel(sql_type = Timestamptz)]
        committed_at: arkret_canonical::Timestamp,
    }
    let head_row = sql_query(
        "SELECT stream_ref,stream_position,commit_id,committed_at \
         FROM stream_commits WHERE stream_key=$1 ORDER BY stream_position DESC LIMIT 1 FOR UPDATE",
    )
    .bind::<Text, _>(stream_key(&stream)?)
    .get_result::<CompensationHeadRow>(&mut *conn)
    .await?;
    let head_committed_at = head_row.committed_at;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: decode_json(head_row.stream_ref, "membership stream")?,
        stream_position: to_u64(head_row.stream_position, "membership head")?,
        commit_id: decode_text(head_row.commit_id, "membership head id")?,
    };
    let at = coland_storage::clamp_monotonic_committed_at(
        arkret_canonical::Timestamp::now(),
        Some(head_committed_at),
    )?;
    if head_committed_at.max(arkret_canonical::Timestamp::now()) < comp.expires_at
        || comp != &activation.delegation
        || event
            .producer_proof
            .as_ref()
            .is_none_or(|p| p.created_at > at)
        || !matches!(&event.scope_ref,arkret_wire::ScopeRef::Realm { realm_id } if realm_id == &event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?)
    {
        return Err(inconsistent().into());
    }
    let target_subject = activation.receipt.reservation.target.actor_id.clone();
    let admission_id = activation.receipt.reservation.admission_id.clone();
    let compensation_id = arkret_canonical::canonical_sha256(comp).map_err(invalid)?;
    let position = to_i64(
        activation.join.commit.stream_position,
        "join stream position",
    )?;
    let scope = crate::mls_group_current_states::scope_key(
        &activation.receipt.reservation.effective_scope,
    )?;
    #[derive(QueryableByName)]
    struct Cut {
        #[diesel(sql_type=Bool)]
        eligible: bool,
    }
    let cut = sql_query("SELECT EXISTS(SELECT 1 FROM member_state_current_states m WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND m.current_commit_id=$3)
        AND NOT EXISTS(SELECT 1 FROM mls_consumed_proposal_provenance WHERE realm_id=$1 AND scope_key=$4 AND commit_stream_position>$5 AND proposal_type=1 AND target_after_actor_id=$6) AS eligible")
        .bind::<Text,_>(event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(target_subject.to_string()).bind::<Text,_>(join.as_str())
        .bind::<Text,_>(scope).bind::<BigInt,_>(position).bind::<Jsonb,_>(serde_json::to_value(&target_subject).map_err(invalid)?)
        .get_result::<Cut>(&mut *conn).await?;
    if !cut.eligible {
        return Err(inconsistent().into());
    }
    let opening = MembershipCompensationOpening {
        nonce: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            rand::random::<[u8; 32]>(),
        ))
        .map_err(invalid)?,
        join_commit_ref: join.clone(),
        member_event: activation.join.event,
        mls_join_admission_receipt: activation.receipt,
        compensation_submission: unit.clone(),
    };
    let fact =
        HistoricalProducerSignerFact::MembershipCompensation(MembershipCompensationSignerFact {
            compensation_basis_digest: opening.basis_digest().map_err(invalid)?,
            executor_signer_fact: executor(conn, unit, source, local, at).await?,
        });
    if let MembershipCompensationExecutorSource::ForwardedDevice(_, _, bundles, ..) = source {
        arkret_wire::validate_endpoint_auth_dictionary(bundles, fact.user_bundle_id())
            .map_err(invalid)?;
        crate::endpoint_authority::verify_replica_endpoint(conn, Some(&fact), bundles.first(), at)
            .await?;
    }
    let commit = sign(&authority, Some(&head), &fact, at)?;
    let full = CommittedEventFullView {
        event: event.clone(),
        commit: commit.clone(),
    };
    let suite = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?
        .digest_suite_code()
        .digest_suite();
    fact.validate_commit_binding(&full, suite)
        .map_err(invalid)?;
    arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
        event, &fact, suite,
    )
    .map_err(invalid)?;
    queue_event_in_connection(conn, event, at).await?;
    sql_query("INSERT INTO membership_compensation_evidence(event_pk,admission_id,delegation_id,canonical_bytes,evidence,accepted_at)
        SELECT pk,$2,$3,$4,$5,$6 FROM canonical_events WHERE id=$1")
        .bind::<Binary,_>(ids::parse_event_id(event.event_id.as_str()).ok_or_else(inconsistent)?.to_vec())
        .bind::<Text,_>(&admission_id).bind::<Text,_>(&compensation_id)
        .bind::<Binary,_>(arkret_canonical::canonical_json_bytes(unit).map_err(invalid)?)
        .bind::<Jsonb,_>(serde_json::to_value(&opening).map_err(invalid)?).bind::<Timestamptz,_>(at)
        .execute(&mut *conn).await?;
    let tx = AuthorityCommitTransaction {
        expected_authority: authority,
        event: event.clone(),
        commit: commit.clone(),
        producer_signer_fact: Some(fact),
        content_backup_source: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    };
    let request = coland_storage::EventCommitRequest {
        authority_commit: tx,
        verified_media_participant: None,
        verified_livekit_stop: None,
        self_producer_guard: None,
        applet_producer_guard: None,
        widget_token_gate: None,
        agent_grant_scope_evidence: None,
        forwarded_producer_evidence: None,
        owner_transfer_successor: None,
        forwarded_agent_producer: None,
        agent_deployment_ceiling: Default::default(),
        parent_membership_admission: None,
        verified_join_proofs: None,
        contact_projection: None,
        device_revocation_transition: None,
        device_revocation_gate: None,
        idempotency: None,
        outbox: Vec::new(),
        realm_fanout_source: Some(unit.event_submission.clone()),
        event: coland_storage::CanonicalEventRecord {
            event_id: event.event_id.to_string(),
            actor_id: event.actor_id.to_string(),
            realm_id: Some(
                event
                    .require_realm_id()
                    .map_err(coland_storage::PersistenceError::wire_validation)?
                    .to_string(),
            ),
            kind: event.kind.as_str().into(),
            schema_id: arkret_wire::SchemaId::EVENT_V1.into(),
            digest_suite: suite,
            canonical_digest: event
                .event_digest_with_digest_suite(suite)
                .map_err(invalid)?,
            canonical_bytes: arkret_canonical::canonical_json_bytes(
                &event.digest_payload().map_err(invalid)?,
            )
            .map_err(invalid)?,
            envelope: serde_json::to_value(event).map_err(invalid)?,
            received_at: at,
        },
        projections: vec![coland_storage::ProjectionEventRecord {
            event_id: event.event_id.to_string(),
            realm_id: event
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                .to_string(),
            event_kind: event.kind.as_str().into(),
            operation_kind: "create".into(),
            operation_id: Some(operation.to_string()),
            sender: Some(event.actor_id.to_string()),
            payload: serde_json::to_value(&event.payload).map_err(invalid)?,
            created_at: event.created_at,
            received_at: at,
        }],
    };
    crate::unit_of_work::commit_batch_in_connection(
        conn,
        coland_storage::EventBatchCommitRequest {
            events: vec![request],

            realm_organization_proof: None,
            event_approvals: None,
            mimi_mapping: None,
            applet_authoring_preview: None,
            agent_membership_cascade: None,
        },
    )
    .await?;
    Ok(MembershipCompensationAcceptanceOutcome {
        unit_kind: unit.unit_kind,
        status: AggregateAcceptanceStatus::Committed,
        commit,
    })
}

pub(crate) async fn require_private_opening(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
    fact: &MembershipCompensationSignerFact,
) -> PersistenceResult<()> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Jsonb)]
        evidence: Value,
    }
    let row = sql_query("SELECT b.evidence FROM membership_compensation_evidence b JOIN canonical_events e ON e.pk=b.event_pk WHERE e.id=$1")
        .bind::<Binary,_>(ids::parse_event_id(event.event_id.as_str()).ok_or_else(inconsistent)?.to_vec())
        .get_result::<Row>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(inconsistent)?;
    let opening: MembershipCompensationOpening =
        decode_json(row.evidence, "private compensation opening")?;
    if opening.compensation_submission.event_submission.event != *event
        || opening.basis_digest().map_err(invalid)? != fact.compensation_basis_digest
        || commit.producer_signer_fact_digest.as_ref() != Some(&fact.digest().map_err(invalid)?)
    {
        return Err(inconsistent());
    }
    Ok(())
}
