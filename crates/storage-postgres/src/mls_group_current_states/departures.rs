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
    if crate::member_state_admission::locked_membership(conn, &event.realm_id, &p.member_id).await?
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
    let actor = welcome.delivery.recipient_actor_id.to_string();
    let realm = &transaction.event.realm_id;
    let generation = sql_query("SELECT jsonb_build_object(
          'departed', EXISTS(SELECT 1 FROM mls_membership_departures WHERE scope_key=$1 AND member_id=$2),
          'current', (SELECT current_commit_id FROM member_state_current_states
                      WHERE realm_id=$3 AND member_id=$2 AND membership='join')) AS payload")
        .bind::<Text,_>(scope).bind::<Text,_>(actor).bind::<Text,_>(realm.as_str())
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let proof = welcome.claim_source.as_ref().map(|s| &s.claim_attestation);
    let claimed_join = proof.and_then(|p| p.target_membership_commit_id.as_ref());
    if claimed_join.is_none() && generation.payload["departed"] != true {
        return Ok(None);
    }
    let join = claimed_join.ok_or_else(|| {
        failed_precondition("rejoined recipient needs a claim for its current join")
    })?;
    if generation.payload["current"].as_str() != Some(join.as_str()) {
        return Err(failed_precondition(
            "the claim belongs to a different member generation",
        ));
    }
    Ok(proof.map(|p| p.expires_at))
}
