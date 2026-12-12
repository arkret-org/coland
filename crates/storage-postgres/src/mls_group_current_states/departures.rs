//! Realm membership loss, scoped admission fences and the first Add after rejoin.
use arkret_models_collaboration::events_payloads::realm::RealmPurpose;
use arkret_wire::{EndpointId, ScopeRef};

use super::*;

/// Decide loss of access at the membership Commit, under the same Realm lock
/// that serializes Add, Remove and application admission.
pub(crate) async fn advance_key_access_revision_in_connection(
    conn: &mut AsyncPgConnection,
    event: &arkret_wire::Event,
    commit: &arkret_wire::StreamCommit,
) -> PersistenceResult<()> {
    let event_realm_id = event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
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
    if crate::member_state_admission::locked_membership(conn, &event_realm_id, &p.member_id).await?
        != "join"
    {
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
        .bind::<Text, _>(event_realm_id.as_str())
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
    write_group(conn, &key, &value, &current.public_state, commit).await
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

/// Require the current join for an ordinary Human Add or a recipient with a
/// prior departure. Claims are causal originals, including after a handoff.
pub(super) async fn require_current_claim_generation(
    conn: &mut AsyncPgConnection,
    scope: &str,
    transaction: &AuthorityCommitTransaction,
    welcome: &coland_storage::VerifiedMlsWelcome,
) -> PersistenceResult<()> {
    let actor = welcome.delivery.recipient_actor_id.to_string();
    let realm = &transaction
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let generation = sql_query("SELECT jsonb_build_object(
          'departed', EXISTS(SELECT 1 FROM mls_membership_departures WHERE scope_key=$1 AND member_id=$2),
          'current', (SELECT current_commit_id FROM member_state_current_states
                      WHERE realm_id=$3 AND member_id=$2 AND membership='join')) AS payload")
        .bind::<Text,_>(scope).bind::<Text,_>(actor).bind::<Text,_>(realm.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let proof = welcome.claim_source.as_ref().map(|s| &s.claim_attestation);
    let sender = transaction
        .producer_signer_fact
        .as_ref()
        .and_then(|fact| fact.as_account_device());
    let ordinary_device_add = if sender.is_some()
        && matches!(transaction.event.scope_ref, ScopeRef::Realm { .. })
        && welcome
            .delivery
            .recipient_actor_id
            .as_account_id()
            .is_some()
        && matches!(
            welcome.delivery.recipient_endpoint,
            EndpointId::Device { .. }
        ) {
        crate::account_stream_scan::realm_purpose(conn, realm)
            .await?
            .ok_or_else(|| failed_precondition("missing authoritative Realm profile for Add"))?
            == RealmPurpose::Collaboration
    } else {
        false
    };
    let claimed_join = proof.and_then(|p| p.target_membership_commit_id.as_ref());
    if claimed_join.is_none() && !ordinary_device_add && generation.payload["departed"] != true {
        return Ok(());
    }
    let join = claimed_join
        .ok_or_else(|| failed_precondition("recipient needs a claim for its current join"))?;
    if generation.payload["current"].as_str() != Some(join.as_str()) {
        return Err(failed_precondition(
            "the claim belongs to a different member generation",
        ));
    }
    if ordinary_device_add
        && let (Some(sender), Some(source)) = (sender, &welcome.claim_source)
        && source.leaf_allocation.is_none()
    {
        let original = sql_query(
            "SELECT receipt->'commitment'->'reservation' AS payload
            FROM mls_join_activations WHERE realm_id=$1 AND join_commit_id=$2",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(join.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| {
            failed_precondition("ordinary Add has no winning reservation or leaf grant")
        })?;
        let reservation: arkret_wire::MlsJoinReservation =
            serde_json::from_value(original.payload).map_err(PersistenceError::database)?;
        let proof = &source.claim_attestation;
        let approved_device = [&reservation.committer, &reservation.successor].into_iter().any(|approved| {
            approved.actor_id == sender.actor
                && approved.verification_method == sender.verification_method
                && approved.authorization_event_ref == sender.key.authorization_ref.event_id
                && matches!(&approved.endpoint, EndpointId::Device { device_id } if device_id == &sender.device_id)
        });
        if reservation.post_join_claim_max_count != Some(1)
            || reservation.effective_scope != proof.intended_scope
            || reservation.mls_group_id != proof.mls_group_id
            || reservation.issuer_station_id != proof.source_station_id
            || reservation.target.actor_id != proof.actor_id
            || reservation.target.endpoint != proof.endpoint
            || reservation.target.authorization_event_ref != proof.authorization_event_ref
            || reservation.committer.actor_id != proof.requester_actor_id
            || sender.actor != proof.requester_actor_id
            || !approved_device
        {
            return Err(failed_precondition(
                "Add differs from the winning join reservation",
            ));
        }
    }
    Ok(())
}
