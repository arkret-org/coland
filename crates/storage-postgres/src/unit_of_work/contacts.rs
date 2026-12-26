use super::*;

fn contact_event_ref(
    value: Option<&arkret_identifiers::EventId>,
) -> PersistenceResult<Option<Vec<u8>>> {
    value
        .map(|value| {
            ids::event_token_part_or_schema_violation(value.as_str(), "event")
                .map(|token| token.to_vec())
        })
        .transpose()
}

/// Install one committed Contact mutation, its verified request mirror, and the
/// holder-private invite policy the same command decided.
///
/// A command's completion intent is staged only after its request-slot CAS is
/// recomputed from the pair row this transaction locks at the planned
/// revision, so the signed slot transcript is exactly the accepting cut.
pub(crate) async fn commit_contact_projection(
    conn: &mut AsyncPgConnection,
    committed_ref: Option<&arkret_wire::CommittedEventRef>,
    mut commit: coland_storage::ContactProjectionCommit,
) -> PersistenceResult<()> {
    if let Some(intent) = commit.completion_intent.as_mut() {
        let committed_ref = committed_ref.ok_or_else(|| {
            PersistenceError::SchemaViolation(
                "a Contact completion intent needs its accepting Commit".to_owned(),
            )
        })?;
        intent.validate_event_binding()?;
        if intent.plan.event.event_id != committed_ref.event_id {
            return Err(PersistenceError::SchemaViolation(
                "Contact delivery intent does not bind the committed Event".to_owned(),
            ));
        }
        let pre_state = match commit.expected_updated_at {
            Some(_) => Some(
                crate::contacts::lock_pair_contact_in_connection(
                    conn,
                    &commit.record.requester_id,
                    &commit.record.target_id,
                )
                .await?
                .ok_or_else(|| conflict(commit.conflict_code.clone()))?,
            ),
            None => None,
        };
        if let (Some(expected), Some(current)) = (commit.expected_updated_at, pre_state.as_ref())
            && current.updated_at != expected
        {
            // The signed lifetime slot still matches. A refreshed projection
            // needs a new plan for the same Event, never a stale overwrite.
            if current.updated_at > expected
                && intent
                    .validate_slot_cas(pre_state.as_ref(), &commit.record)
                    .is_ok()
            {
                return Err(conflict(format!(
                    "{}: Contact projection advanced before the accepting transaction",
                    coland_storage::ConflictCode::TemporarilyUnavailable.as_str(),
                )));
            }
            return Err(conflict(commit.conflict_code.clone()));
        }
        intent.validate_slot_cas(pre_state.as_ref(), &commit.record)?;
        if let Some(quota) = intent.local_request_quota.take() {
            let target = commit.record.target_id.as_account_id().ok_or_else(|| {
                PersistenceError::SchemaViolation("Contact local target must be an Account".into())
            })?;
            if intent.plan.event.kind != arkret_wire::EventKind::ContactRequested
                || intent.requires_delivery()
                || intent
                    .plan
                    .target
                    .contact_address
                    .recipient
                    .contact_actor_id()
                    != commit.record.target_id
                || intent.plan.local_mirror_target.as_deref() != Some(target.principal_id.as_str())
            {
                return Err(PersistenceError::SchemaViolation(
                    "Contact local quota target mismatch".into(),
                ));
            }
            crate::pcr_private_authority::lock_holder(conn, target, Some(&target.station_id))
                .await?;
            let digest = crate::invite_new_source_ledger::source_digest_in_connection(
                conn,
                target,
                intent
                    .plan
                    .event
                    .actor_id
                    .require_signing_principal_id()
                    .map_err(PersistenceError::wire_validation)?,
            )
            .await?;
            commit.record.pending_incoming_admitted =
                crate::invite_new_source_ledger::admit_in_connection(
                    conn,
                    target,
                    &digest,
                    intent.accepted_at()?,
                    &quota,
                )
                .await?
                    != coland_storage::NewSourceAdmission::Denied;
            if !commit.record.pending_incoming_admitted {
                intent.plan.local_mirror_target = None;
            }
        }
        crate::contacts::completion::stage_in_transaction(conn, committed_ref, intent).await?;
    }
    let conflict_code = commit.conflict_code;
    let invite_policy = commit.invite_policy;
    let verified_mirror = commit.verified_mirror;
    let record = *commit.record;
    let request_slot_states =
        serde_json::to_value(&record.request_slot_states).map_err(|error| {
            PersistenceError::Internal(format!(
                "cannot encode Contact request-slot states: {error}"
            ))
        })?;
    let request_receipts = serde_json::to_value(&record.request_receipts).map_err(|error| {
        PersistenceError::Internal(format!("cannot encode Contact request receipts: {error}"))
    })?;
    let request_mirror_receipts =
        serde_json::to_value(&record.request_mirror_receipts).map_err(|error| {
            PersistenceError::Internal(format!("cannot encode Contact mirror receipts: {error}"))
        })?;
    let contact_round_evidence = record
        .contact_round_evidence
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| {
            PersistenceError::Internal(format!("cannot encode Contact round evidence: {error}"))
        })?;
    let current_state = serde_json::to_value(&record.current_state).map_err(|error| {
        PersistenceError::Internal(format!("cannot encode Contact current state: {error}"))
    })?;
    let request_event_ref = contact_event_ref(record.request_event_ref.as_ref())?;
    let response_event_ref = contact_event_ref(record.response_event_ref.as_ref())?;
    let tombstone_event_ref = contact_event_ref(record.tombstone_event_ref.as_ref())?;

    let affected = if let Some(expected_updated_at) = commit.expected_updated_at {
        if record.updated_at <= expected_updated_at {
            return Err(conflict(conflict_code));
        }
        sql_query(
            "UPDATE contacts SET requester_id = $1, target_id = $2, \
                contact_round_digest = $3, granted_to_target_scopes = $4, \
                granted_to_requester_scopes = $5, status = $6, pending_incoming_admitted = $7, request_event_ref = $8, \
                request_slot_states = $9, request_receipts = $10, request_mirror_receipts = $11, \
                contact_round_evidence = $12, current_state = $13, \
                response_event_ref = $14, tombstone_event_ref = $15, \
                message = $16, peer_id = $17, peer_service_resolution = $18, updated_at = $19 \
             WHERE ((requester_id = $1 AND target_id = $2) OR \
                    (requester_id = $2 AND target_id = $1)) AND updated_at = $20",
        )
        .bind::<Text, _>(record.requester_id.to_string())
        .bind::<Text, _>(record.target_id.to_string())
        .bind::<Nullable<Text>, _>(record.contact_round_digest.as_ref())
        .bind::<Array<Text>, _>(&record.granted_to_target_scopes)
        .bind::<Array<Text>, _>(&record.granted_to_requester_scopes)
        .bind::<Text, _>(&record.status)
        .bind::<Bool, _>(record.pending_incoming_admitted)
        .bind::<Nullable<Binary>, _>(request_event_ref)
        .bind::<Jsonb, _>(&request_slot_states)
        .bind::<Jsonb, _>(&request_receipts)
        .bind::<Jsonb, _>(&request_mirror_receipts)
        .bind::<Nullable<Jsonb>, _>(contact_round_evidence.as_ref())
        .bind::<Jsonb, _>(&current_state)

        .bind::<Nullable<Binary>, _>(response_event_ref)
        .bind::<Nullable<Binary>, _>(tombstone_event_ref)
        .bind::<Nullable<Text>, _>(record.message.as_deref())
        .bind::<Nullable<Text>, _>(record.peer_host_id.as_ref())
        .bind::<Nullable<Jsonb>, _>(record.peer_service_resolution.as_ref())
        .bind::<Timestamptz, _>(record.updated_at)
        .bind::<Timestamptz, _>(expected_updated_at)
        .execute(&mut *conn)
        .await
        .map_err(crate::persistence_query_error)?
    } else {
        sql_query(
            "INSERT INTO contacts \
             (id, requester_id, target_id, contact_round_digest, granted_to_target_scopes, granted_to_requester_scopes, status, pending_incoming_admitted, request_event_ref, request_slot_states, request_receipts, request_mirror_receipts, contact_round_evidence, current_state, response_event_ref, tombstone_event_ref, message, peer_id, peer_service_resolution, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21) \
             ON CONFLICT DO NOTHING",
        )
        .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::now_v7())
        .bind::<Text, _>(record.requester_id.to_string())
        .bind::<Text, _>(record.target_id.to_string())
        .bind::<Nullable<Text>, _>(record.contact_round_digest.as_ref())
        .bind::<Array<Text>, _>(&record.granted_to_target_scopes)
        .bind::<Array<Text>, _>(&record.granted_to_requester_scopes)
        .bind::<Text, _>(&record.status)
        .bind::<Bool, _>(record.pending_incoming_admitted)
        .bind::<Nullable<Binary>, _>(request_event_ref)
        .bind::<Jsonb, _>(&request_slot_states)
        .bind::<Jsonb, _>(&request_receipts)
        .bind::<Jsonb, _>(&request_mirror_receipts)
        .bind::<Nullable<Jsonb>, _>(contact_round_evidence.as_ref())
        .bind::<Jsonb, _>(&current_state)

        .bind::<Nullable<Binary>, _>(response_event_ref)
        .bind::<Nullable<Binary>, _>(tombstone_event_ref)
        .bind::<Nullable<Text>, _>(record.message.as_deref())
        .bind::<Nullable<Text>, _>(record.peer_host_id.as_ref())
        .bind::<Nullable<Jsonb>, _>(record.peer_service_resolution.as_ref())
        .bind::<Timestamptz, _>(record.created_at)
        .bind::<Timestamptz, _>(record.updated_at)
        .execute(&mut *conn)
        .await
        .map_err(crate::persistence_query_error)?
    };
    if affected != 1 {
        return Err(conflict(conflict_code));
    }
    if let Some(mirror) = verified_mirror
        && crate::contacts::private_mirror_allowed(conn, &mirror).await?
    {
        let source_receipt = serde_json::to_value(&mirror.source_receipt).map_err(|error| {
            PersistenceError::SchemaViolation(format!(
                "Contact request receipt encode failed: {error}"
            ))
        })?;
        let committed = sql_query(
            "INSERT INTO contact_verified_mirrors \
             (target_holder_principal_id, request_event_id, request_digest, canonical_event_bytes, source_receipt, issuer_id, verified_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (target_holder_principal_id, request_event_id) DO UPDATE \
             SET verified_at = contact_verified_mirrors.verified_at \
             WHERE contact_verified_mirrors.request_digest = EXCLUDED.request_digest \
               AND contact_verified_mirrors.canonical_event_bytes = EXCLUDED.canonical_event_bytes \
               AND contact_verified_mirrors.source_receipt = EXCLUDED.source_receipt \
               AND contact_verified_mirrors.issuer_id = EXCLUDED.issuer_id \
             RETURNING target_holder_principal_id",
        )
        .bind::<Text, _>(&mirror.target_holder_principal_id)
        .bind::<Text, _>(&mirror.request_event_id)
        .bind::<Text, _>(&mirror.request_digest)
        .bind::<Binary, _>(&mirror.canonical_event_bytes)
        .bind::<Jsonb, _>(&source_receipt)
        .bind::<Text, _>(&mirror.issuer_id)
        .bind::<Timestamptz, _>(mirror.verified_at)
        .get_result::<ContactMirrorCommitRow>(&mut *conn)
        .await
        .optional()
        .map_err(crate::persistence_query_error)?;
        if committed
            .as_ref()
            .is_none_or(|row| row.target_holder_principal_id != mirror.target_holder_principal_id)
        {
            return Err(conflict("contact_verified_mirror_conflict"));
        }
    }
    if let Some((account_id, policy)) = invite_policy {
        crate::contacts::put_invite_receive_policy(conn, &account_id, &policy).await?;
    }
    Ok(())
}
