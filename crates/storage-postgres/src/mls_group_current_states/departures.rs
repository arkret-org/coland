//! Realm membership loss, scoped admission fences and the first Add after rejoin.
use arkret_models_kernel::events_payloads::realm::RealmPurpose;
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
    use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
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
    phase: FirstAddPhase,
) -> PersistenceResult<Option<arkret_canonical::Timestamp>> {
    let actor = welcome.delivery.recipient_actor_id.to_string();
    let realm = &transaction
        .event
        .require_realm_id()
        .map_err(coland_storage::PersistenceError::wire_validation)?;
    let generation = sql_query("SELECT jsonb_build_object(
          'reserved', EXISTS(SELECT 1 FROM mls_join_activations a
              JOIN member_state_current_states m ON m.realm_id=a.realm_id AND m.current_commit_id=a.join_commit_id
              WHERE m.realm_id=$3 AND m.member_id=$2 AND m.membership='join' AND a.winning_add IS NULL),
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
    if generation.payload["reserved"] == true
        && (!ordinary_device_add
            || welcome
                .claim_source
                .as_ref()
                .is_none_or(|s| s.leaf_allocation.is_some()))
    {
        return Err(failed_precondition(
            "an outstanding first join cannot use another leaf allocation",
        ));
    }
    if claimed_join.is_none() && !ordinary_device_add && generation.payload["departed"] != true {
        return Ok(None);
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
            "SELECT receipt->'reservation' AS payload
            FROM mls_join_activations WHERE realm_id=$1 AND join_commit_id=$2 FOR UPDATE",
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
        if reservation.timeout_authorization.is_none()
            || reservation.post_join_claim_max_count != Some(1)
            || reservation.effective_scope != proof.intended_scope
            || reservation
                .effective_scope
                .canonical_mls_group_id()
                .ok()
                .as_ref()
                != Some(&proof.mls_group_id)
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
        // Derive the winning leaf from the installed RFC 9420 state; an
        // escrowed coordinate is never evidence that a claim actually won.
        let installed = transaction
            .mls_state
            .as_ref()
            .ok_or_else(|| failed_precondition("winning Add requires verified public state"))?;
        let leaves = arkret_mls::MlsPublicGroupTracker::restore(
            &installed.public_state,
            proof.mls_group_id.as_str(),
            installed.epoch,
        )
        .and_then(|tracker| tracker.leaves())
        .map_err(PersistenceError::database)?;
        let leaf = leaves
            .iter()
            .find(|leaf| {
                leaf.actor_id == proof.actor_id
                    && leaf.signature_key == proof.leaf_signature_key_base64url
            })
            .ok_or_else(|| failed_precondition("winning Add has no exact RFC leaf"))?;
        let now = arkret_canonical::Timestamp::now().max(transaction.commit.committed_at);
        if now >= proof.expires_at || now >= reservation.expires_at {
            return Err(failed_precondition(
                "first Add requires a live reservation and claim",
            ));
        }
        let binding = serde_json::json!({
            "claim_id": proof.claim_id,
            "keypackage_ref": proof.keypackage_ref,
            "allocated_leaf_index": leaf.leaf_index,
        });
        let winner = serde_json::json!({
            "commit_id": transaction.commit.commit_id,
            "binding": binding,
        });
        require_first_add_winner(
            conn,
            phase,
            realm.as_str(),
            join.as_str(),
            winner,
            serde_json::json!(proof),
            serde_json::to_value(&source.claim_issuer_resolution)
                .map_err(PersistenceError::database)?,
        )
        .await?;
        return Ok(Some(reservation.expires_at));
    }
    Ok(None)
}

async fn require_first_add_winner(
    conn: &mut AsyncPgConnection,
    phase: FirstAddPhase,
    realm: &str,
    join: &str,
    winner: serde_json::Value,
    proof: serde_json::Value,
    issuer: serde_json::Value,
) -> PersistenceResult<()> {
    let statement = match phase {
        FirstAddPhase::Bind => {
            "UPDATE mls_join_activations SET winning_add=$3,claim_attestation=$4,claim_issuer_resolution=$5
             WHERE realm_id=$1 AND join_commit_id=$2 AND winning_add IS NULL
               AND delegation IS NULL AND terminal_receipt IS NULL RETURNING 1::bigint AS pk"
        }
        FirstAddPhase::Verify => {
            "SELECT 1::bigint AS pk FROM mls_join_activations
             WHERE realm_id=$1 AND join_commit_id=$2 AND winning_add=$3
               AND claim_attestation=$4 AND claim_issuer_resolution=$5
               AND delegation IS NULL AND terminal_receipt IS NULL FOR UPDATE"
        }
    };
    sql_query(statement)
        .bind::<Text, _>(realm)
        .bind::<Text, _>(join)
        .bind::<Jsonb, _>(winner)
        .bind::<Jsonb, _>(proof)
        .bind::<Jsonb, _>(issuer)
        .get_result::<EventPkRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| failed_precondition("Add conflicts with the reserved claim or terminal"))?;
    Ok(())
}

/// Exclusions are identified by accepted membership/authorization facts.
/// A station being offline is never such a fact.
pub(crate) async fn excluded_members(
    conn: &mut AsyncPgConnection,
    key: &str,
    realm: &arkret_wire::RealmId,
    covered: u64,
) -> PersistenceResult<std::collections::BTreeSet<String>> {
    #[derive(QueryableByName)]
    struct Row {
        #[diesel(sql_type=Text)]
        member_id: String,
    }
    let rows=sql_query("SELECT member_id FROM mls_membership_departures
        WHERE scope_key=$1 AND access_at_departure<>'absent' AND key_access_revision>$2
        UNION SELECT m.member_id FROM member_state_current_states m
        WHERE m.realm_id=$3 AND m.membership='join' AND NOT member_join_eligible(m.realm_id,m.member_id,m.current_commit_id)")
        .bind::<Text,_>(key).bind::<BigInt,_>(position(covered)?).bind::<Text,_>(realm.as_str())
        .get_results::<Row>(conn).await.map_err(PersistenceError::database)?;
    Ok(rows.into_iter().map(|r| r.member_id).collect())
}

pub(super) async fn require_eligible_leaves(
    conn: &mut AsyncPgConnection,
    group: &MlsGroupValue,
    public: &[u8],
) -> PersistenceResult<()> {
    let ScopeRef::Realm { realm_id } = &group.effective_scope else {
        return Ok(());
    };
    let key = scope_key(&group.effective_scope)?;
    let excluded =
        excluded_members(conn, &key, realm_id, group.covered_key_access_revision).await?;
    let managed = crate::security_transactions::rekey_exclusions::managed_exclusions(
        conn,
        &key,
        &group.current_mls_commit_event_ref,
    )
    .await?;
    if excluded.is_empty() && managed.is_empty() {
        return Ok(());
    }
    let id = group
        .effective_scope
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(public, id.as_str(), group.epoch)
        .map_err(PersistenceError::database)?;
    if tracker
        .leaves()
        .map_err(PersistenceError::database)?
        .iter()
        .any(|leaf| {
            excluded.contains(&leaf.actor_id.to_string()) || managed.contains(&leaf.leaf_index)
        })
    {
        return Err(coland_storage::MlsSendGateRefusal::EpochUpdateRequired.into_conflict());
    }
    Ok(())
}

/// Reconstruct the exact repair from the locked tree. A false result
/// delegates an ordinary Commit to the existing high-risk authorization.
pub(super) async fn repair(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
    installation: &coland_storage::MlsStateInstallation,
) -> PersistenceResult<bool> {
    let event = &tx.event;
    let ScopeRef::Realm { realm_id } = &event.scope_ref else {
        return Ok(false);
    };
    if event.kind != EventKind::MlsCommit {
        return Ok(false);
    }
    let key = scope_key(&event.scope_ref)?;
    let Some(current) = locked_group(conn, &key).await? else {
        return Ok(false);
    };
    let group = &current.value;
    let members = excluded_members(conn, &key, realm_id, group.covered_key_access_revision).await?;
    let endpoints = crate::security_transactions::rekey_exclusions::pending_leaves(
        conn,
        &key,
        &group.current_mls_commit_event_ref,
    )
    .await?;
    if members.is_empty() && endpoints.is_empty() {
        return Ok(false);
    }
    let gid = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let mut tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &current.public_state,
        gid.as_str(),
        group.epoch,
    )
    .map_err(PersistenceError::database)?;
    let mut wanted: Vec<_> = tracker
        .leaves()
        .map_err(PersistenceError::database)?
        .into_iter()
        .filter(|leaf| {
            members.contains(&leaf.actor_id.to_string()) || endpoints.contains(&leaf.leaf_index)
        })
        .map(|leaf| leaf.leaf_index)
        .collect();
    if wanted.is_empty() {
        return Ok(false);
    }
    let refuse = || failed_precondition("MLS repair must exactly remove the accepted exclusions");
    if !matches!(
        crate::account_stream_scan::realm_purpose(conn, realm_id).await?,
        Some(RealmPurpose::Collaboration | RealmPurpose::DirectConversation)
    ) || !tx.welcomes.is_empty()
        || event.executed_by.is_some()
        || event.actual_signer() != &event.actor_id
    {
        return Err(refuse());
    }
    let cut =
        crate::realm_authorization_cut::RealmAuthorizationCut::read_for_event(conn, event).await?;
    cut.require_open_content_read()?;
    if !cut.actor_is_joined()
        || crate::direct_conversation_admission::admission_refusal_in_connection(conn, event)
            .await?
            .is_some()
    {
        return Err(refuse());
    }
    let payload = event.as_mls_commit().map_err(|_| refuse())?;
    let bytes =
        arkret_canonical::base64url_decode(payload.commit_base64url()).map_err(|_| refuse())?;
    let arkret_mls::MlsPublicHandshakeTransition::Commit {
        pure_removals: Some(mut removed),
        sender_leaf: Some(sender),
        ..
    } = tracker
        .process_public_handshake(&bytes)
        .map_err(|_| refuse())?
    else {
        return Err(refuse());
    };
    let endpoint =
        crate::content_endpoint_bindings::current_producer_in_connection(conn, tx, group).await?;
    wanted.sort_unstable();
    removed.sort_unstable();
    if wanted != removed
        || wanted.contains(&sender.leaf_index)
        || sender.actor_id != event.actor_id
        || sender.signature_key.as_str() != endpoint.signature_key_base64url
        || tracker.leaves().map_err(|_| refuse())?
            != arkret_mls::MlsPublicGroupTracker::restore(
                &installation.public_state,
                gid.as_str(),
                installation.epoch,
            )
            .and_then(|next| next.leaves())
            .map_err(|_| refuse())?
    {
        return Err(refuse());
    }
    Ok(true)
}

#[cfg(test)]
mod first_add_tests {
    use super::*;

    #[tokio::test]
    async fn first_add_binds_once_and_verifies_only_the_same_nonterminal_winner() {
        use FirstAddPhase::{Bind, Verify};

        let database = crate::test_database::TestDatabase::lease().await;
        let mut conn = database.pool().get().await.unwrap();
        sql_query(
            "INSERT INTO mls_join_winning_receipts VALUES ('realm','join','station','digest')",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        sql_query(
            "INSERT INTO mls_join_activations
            (realm_id,join_commit_id,issuer_station_id,admission_id,submission_digest,receipt)
            VALUES ('realm','join','station','admission','digest','{}')",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        for (phase, commit, claim, issuer, accepted) in [
            (Verify, 1, 1, 1, false),
            (Bind, 1, 1, 1, true),
            (Verify, 1, 1, 1, true),
            (Bind, 1, 1, 1, false),
            (Bind, 2, 1, 1, false),
            (Verify, 2, 1, 1, false),
            (Verify, 1, 2, 1, false),
            (Verify, 1, 1, 2, false),
            (Verify, 1, 1, 1, true),
        ] {
            let result = require_first_add_winner(
                &mut conn,
                phase,
                "realm",
                "join",
                serde_json::json!({"commit": commit}),
                serde_json::json!({"claim": claim}),
                serde_json::json!({"issuer": issuer}),
            )
            .await;
            assert_eq!(result.is_ok(), accepted, "{result:?}");
        }
        sql_query(
            "UPDATE mls_join_activations SET terminal_receipt='{}', terminal_generation=1
            WHERE realm_id='realm' AND join_commit_id='join'",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        assert!(
            require_first_add_winner(
                &mut conn,
                Verify,
                "realm",
                "join",
                serde_json::json!({"commit": 1}),
                serde_json::json!({"claim": 1}),
                serde_json::json!({"issuer": 1}),
            )
            .await
            .is_err()
        );
    }
}
