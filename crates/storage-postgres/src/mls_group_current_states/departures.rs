//! Realm membership loss, scoped admission fences and the first Add after rejoin.
use super::*;

/// Decide loss of access at the membership Commit, under the same Realm lock
/// that serializes Add, Remove and application admission.
pub(crate) async fn advance_key_access_revision_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::RealmCommit,
) -> PersistenceResult<()> {
    use arkret_models_collaboration::governance::membership_invite::MembershipPayloadState;
    if event.kind != EventKind::MemberState {
        return Ok(());
    }
    let p = event
        .as_member_state()
        .map_err(PersistenceError::database)?;
    if !matches!(
        p.membership,
        MembershipPayloadState::Leave | MembershipPayloadState::Ban
    ) {
        return Ok(());
    }
    let key = scope_key(&event.scope_ref)?;
    let Some(current) = locked_group(conn, &key).await? else {
        return Ok(());
    };
    // The writer runs before the new membership row is installed. Only a
    // previously joined member has a membership incarnation to close.
    if crate::member_state_admission::locked_membership(conn, &event.realm_id, &p.member_id).await? != "join" {
        return Ok(());
    }
    let actor = p.member_id.to_string();
    let group_id = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let leaves = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        group_id.as_str(),
        current.value.epoch,
    )
    .ok()
    .and_then(|tree| {
        let bytes = tree.ratchet_tree_bytes().ok()?;
        if arkret_wire::BlobRef::from_bytes(&bytes) != current.value.public_tree_ref {
            return None;
        }
        tree.leaves().ok()
    });
    let access = match leaves {
        Some(leaves) if leaves.iter().any(|leaf| leaf.actor_id == p.member_id) => "held",
        Some(_) => "absent",
        None => "unknown",
    };
    let mut value = current.value;
    let already_excluded = if access != "absent" {
        sql_query(
            "SELECT 1::bigint AS pk FROM mls_membership_departures d
            JOIN member_state_current_states m ON m.realm_id=$2 AND m.member_id=d.member_id
            WHERE d.scope_key=$1 AND d.member_id=$3 AND m.membership IN ('leave','ban')
            AND d.access_at_departure <> 'absent' AND d.key_access_revision>$4 LIMIT 1",
        )
        .bind::<Text, _>(&key)
        .bind::<Text, _>(event.realm_id.as_str())
        .bind::<Text, _>(&actor)
        .bind::<BigInt, _>(position(value.covered_key_access_revision)?)
        .get_result::<EventPkRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .is_some()
    } else {
        false
    };
    let revision = if access == "absent" || already_excluded {
        value.current_key_access_revision
    } else {
        value
            .current_key_access_revision
            .checked_add(1)
            .ok_or_else(|| {
                PersistenceError::SchemaViolation("MLS key-access revision overflow".into())
            })?
    };
    let inserted = sql_query(
        "INSERT INTO mls_membership_departures
         (scope_key,member_id,membership_commit_id,stream_position,mls_event_ref,epoch,
          public_tree_ref,access_at_departure,key_access_revision)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",
    )
    .bind::<Text, _>(&key)
    .bind::<Text, _>(actor)
    .bind::<Text, _>(commit.commit_id.as_str())
    .bind::<BigInt, _>(position(commit.stream_position)?)
    .bind::<Text, _>(value.current_mls_commit_event_ref.as_str())
    .bind::<BigInt, _>(position(value.epoch)?)
    .bind::<Text, _>(value.public_tree_ref.as_str())
    .bind::<Text, _>(access)
    .bind::<BigInt, _>(position(revision)?)
    .execute(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if inserted == 0 || revision == value.current_key_access_revision {
        return Ok(());
    }
    value.current_key_access_revision = revision;
    write_group(
        conn,
        &key,
        &event.realm_id,
        &value,
        &current.public_state,
        commit,
    )
    .await
}

/// A covering Commit must remove the actors whose departure is still uncovered.
pub(super) async fn require_exclusion(
    conn: &mut AsyncPgConnection,
    scope: &str,
    group: &MlsGroupValue,
    transaction: &AuthorityCommitTransaction,
    installation: &coland_storage::MlsStateInstallation,
) -> PersistenceResult<()> {
    if !transaction.welcomes.is_empty() {
        return Err(failed_precondition(
            "ordinary Add must wait for the pending exclusion",
        ));
    }
    let proposed_members: Vec<String> = installation
        .member_principals
        .iter()
        .map(ToString::to_string)
        .collect();
    let retained = sql_query(
        "SELECT 1::bigint AS pk FROM mls_membership_departures
                     WHERE scope_key=$1 AND access_at_departure <> 'absent'
                     AND key_access_revision>$2 AND member_id=ANY($3) LIMIT 1",
    )
    .bind::<Text, _>(scope)
    .bind::<BigInt, _>(position(group.covered_key_access_revision)?)
    .bind::<diesel::sql_types::Array<Text>, _>(proposed_members)
    .get_result::<EventPkRow>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if retained.is_some() {
        return Err(failed_precondition(
            "the proposed tree retains an excluded member",
        ));
    }
    Ok(())
}

/// A joined recipient with a previous departure must have fresh native claim
/// evidence from this admission. A bare remote id cannot revive an old path.
pub(super) async fn rejoined_claim_deadline(
    conn: &mut AsyncPgConnection,
    scope: &str,
    transaction: &AuthorityCommitTransaction,
    welcome: &coland_storage::VerifiedMlsWelcome,
) -> PersistenceResult<Option<chrono::DateTime<chrono::Utc>>> {
    #[derive(QueryableByName)]
    struct Rejoin {
        #[diesel(sql_type = Nullable<Timestamptz>)]
        joined_at: Option<chrono::DateTime<chrono::Utc>>,
    }
    let member = welcome.delivery.recipient_actor_id.to_string();
    let event = &transaction.event;
    let rejoin = sql_query(
        "SELECT (SELECT c.committed_at FROM member_state_current_states m
        JOIN realm_commits c ON c.commit_id=m.current_commit_id
        WHERE m.realm_id=$3 AND m.member_id=d.member_id AND m.membership='join'
        AND m.current_stream_position>d.stream_position) AS joined_at
        FROM mls_membership_departures d WHERE scope_key=$1 AND member_id=$2
        ORDER BY stream_position DESC LIMIT 1",
    )
    .bind::<Text, _>(scope)
    .bind::<Text, _>(member)
    .bind::<Text, _>(event.realm_id.as_str())
    .get_result::<Rejoin>(&mut *conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    let Some(rejoin) = rejoin else {
        return Ok(None);
    };
    let joined_at = rejoin
        .joined_at
        .ok_or_else(|| failed_precondition("the Welcome recipient has left"))?;
    #[derive(QueryableByName)]
    struct Evidence {
        #[diesel(sql_type = Jsonb)]
        request: serde_json::Value,
        #[diesel(sql_type = Jsonb)]
        outcome: serde_json::Value,
    }
    // Each branch holds an original native command and its authenticated result.
    // The local time of first observation also fences commands pending before rejoin.
    let claim_ref =
        serde_json::json!({"claims":[{"claim_id":welcome.delivery.keypackage_claim_ref.as_str()}]});
    let evidence = sql_query(
        "WITH sources AS (
        SELECT s.request_body AS request, c.outcome FROM peer_keypackage_claims c
        JOIN keypackage_claim_sources s USING(source_id,claim_request_id,request_digest)
        JOIN keypackage_claim_attempts a USING(source_id,claim_request_id,request_digest)
        WHERE c.outcome @> $1 AND c.state IN ('claimed','last_resort_claimed') AND a.attempted_at>$2
        UNION ALL
        SELECT s.request_body, c.outcome FROM ordinary_keypackage_claim_sources s
        JOIN peer_keypackage_claims c USING(source_id,claim_request_id,request_digest)
        WHERE c.outcome @> $1 AND c.state IN ('claimed','last_resort_claimed') AND s.recorded_at>$2
        UNION ALL
        SELECT s.request_body, s.result->'claim_outcome' FROM realm_keypackage_claim_sources s
        WHERE s.result->'claim_outcome' @> $1 AND s.result->>'state'='claimed' AND s.recorded_at>$2
    ) SELECT DISTINCT request,outcome FROM sources
      WHERE (request#>>'{requester_authorization,signed_at}')::timestamptz>$2
      AND (outcome#>>'{claim_receipt,claimed_at}')::timestamptz>$2 LIMIT 2",
    )
    .bind::<Jsonb, _>(claim_ref)
    .bind::<Timestamptz, _>(joined_at)
    .get_results::<Evidence>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    let [evidence] = evidence.as_slice() else {
        return Err(failed_precondition(
            "the rejoined recipient needs a verified fresh claim",
        ));
    };
    let request: arkret_models_crypto::KeyPackagesClaimRequestBody =
        serde_json::from_value(evidence.request.clone()).map_err(PersistenceError::database)?;
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(evidence.outcome.clone()).map_err(PersistenceError::database)?;
    use arkret_models_crypto::PeerKeyPackageRequesterAuthorization;
    let requester = match &request.requester_authorization {
        PeerKeyPackageRequesterAuthorization::Device { .. } => request
            .requester_account_id
            .clone()
            .map(arkret_wire::ActorId::account),
        PeerKeyPackageRequesterAuthorization::RealmDevice { .. } => {
            request.requester_actor_id.clone()
        }
        PeerKeyPackageRequesterAuthorization::Agent {
            requester_agent_id, ..
        } => Some(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            requester_agent_id.clone(),
            request.service_binding.source_id.clone(),
        ))),
    };
    if requester.as_ref() != Some(&event.actor_id)
        || request.effective_scope != event.scope_ref
        || request.intended_realm_id != event.realm_id
        || request.mls_group_id
            != event
                .scope_ref
                .canonical_mls_group_id()
                .map_err(PersistenceError::database)?
        || request.unsigned_request() != outcome.claim_receipt.request
        || arkret_canonical::canonical_sha256(&request).map_err(PersistenceError::database)?
            != outcome.claim_receipt.request_digest.as_str()
    {
        return Err(failed_precondition(
            "the fresh claim has another committer, scope or original request",
        ));
    }
    checked_claim_deadline(conn, transaction, welcome, &request, &outcome)
        .await
        .map(Some)
}
