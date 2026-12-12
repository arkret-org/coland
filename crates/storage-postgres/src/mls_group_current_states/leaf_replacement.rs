//! G checks the authorization against the locked pre-Commit group. An Update
//! preserves the original creation even when it changes the current leaf key.
use arkret_models_collaboration::mls_roster_authority::{
    MlsRosterAuthorityReadRequestBody, MlsRosterRecord,
};
use arkret_wire::{MlsLeafAllocation, MlsReplacedLeaf};
use coland_storage::{MlsRosterAuthorityRead, MlsStateInstallation};

use super::*;

struct Creation {
    reference: MlsReplacedLeaf,
    original_key: String,
}

fn matching_creation(
    record: &MlsRosterRecord,
    grant: &MlsLeafAllocation,
    genesis_position: u64,
    join_position: u64,
) -> Option<Creation> {
    let (actor, endpoint, auth, position, event, ordinal, key) = match record {
        MlsRosterRecord::Genesis {
            genesis_event_ref,
            actor_id,
            endpoint,
            authorization_event_ref,
            leaf_signature_key_base64url,
        } => (
            actor_id,
            endpoint,
            authorization_event_ref,
            genesis_position,
            genesis_event_ref,
            None,
            leaf_signature_key_base64url.as_str(),
        ),
        MlsRosterRecord::Add {
            claim_attestation: p,
            commit_stream_position,
            commit_event_ref,
            consumed_proposal_ordinal,
            ..
        } => (
            &p.actor_id,
            &p.endpoint,
            &p.authorization_event_ref,
            *commit_stream_position,
            commit_event_ref,
            Some(*consumed_proposal_ordinal),
            p.leaf_signature_key_base64url.as_str(),
        ),
        MlsRosterRecord::Recovery {
            covering_commit,
            commit_event,
            recovery_source,
            ..
        } => {
            let p = &recovery_source.attestation.replacement;
            (
                &p.actor_id,
                &p.endpoint,
                &p.authorization_event_ref,
                covering_commit.stream_position,
                &commit_event.event_id,
                None,
                p.signature_key_base64url.as_str(),
            )
        }
    };
    (position >= join_position
        && actor == &grant.target.actor_id
        && endpoint == &grant.target.endpoint
        && auth == &grant.target.authorization_event_ref)
        .then(|| Creation {
            reference: MlsReplacedLeaf {
                commit_event_ref: event.clone(),
                consumed_proposal_ordinal: ordinal,
            },
            original_key: key.to_owned(),
        })
}

pub(super) async fn check_grants(
    conn: &mut AsyncPgConnection,
    tx: &AuthorityCommitTransaction,
    installation: &MlsStateInstallation,
    group: &MlsGroupValue,
    scope: &str,
) -> PersistenceResult<()> {
    let mut slots = std::collections::BTreeSet::new();
    for source in tx.welcomes.iter().filter_map(|w| w.claim_source.as_ref()) {
        let Some(grant) = source.leaf_allocation.as_deref() else {
            continue;
        };
        if grant.genesis_event_ref != group.genesis_event_ref {
            return Err(failed_precondition(
                "leaf allocation names a different Genesis",
            ));
        }
        let slot = arkret_canonical::canonical_json_bytes(&(
            &grant.target_membership_commit_id,
            &grant.target.actor_id,
            &grant.target.endpoint,
            &grant.target.authorization_event_ref,
            &grant.replaced_leaf,
        ))
        .map_err(PersistenceError::database)?;
        if !slots.insert(slot) {
            return Err(failed_precondition(
                "the Commit contains two allocations for one endpoint slot",
            ));
        }
        let positions=sql_query("SELECT jsonb_build_array(j.stream_position,g.stream_position) AS payload
            FROM member_state_current_states m JOIN stream_commits j ON j.commit_id=m.current_commit_id
            JOIN stream_commits g ON g.stream_key=j.stream_key AND g.commit_json->>'event_ref'=$4
            WHERE m.realm_id=$1 AND m.member_id=$2 AND m.membership='join' AND m.current_commit_id=$3")
            .bind::<Text,_>(tx.event.require_realm_id().map_err(coland_storage::PersistenceError::wire_validation)?.as_str()).bind::<Text,_>(grant.target.actor_id.to_string())
            .bind::<Text,_>(grant.target_membership_commit_id.as_str()).bind::<Text,_>(grant.genesis_event_ref.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||failed_precondition("leaf allocation requires the current accepted join and Genesis"))?;
        let [join, genesis]: [u64; 2] =
            serde_json::from_value(positions.payload).map_err(PersistenceError::database)?;
        let selector = MlsRosterAuthorityReadRequestBody {
            installation_nonce: None,
            full_manifest_digest: None,
            effective_scope: group.effective_scope.clone(),
            mls_group_id: grant.mls_group_id.clone(),
            genesis_event_ref: group.genesis_event_ref.clone(),
            target_commit_event_ref: group.current_mls_commit_event_ref.clone(),
            target_epoch: group.epoch,
            caller_actor_id: tx.event.actor_id.clone(),
            cursor: None,
        };
        let MlsRosterAuthorityRead::Authorized { facts: Some(facts) } =
            crate::mls_roster_authority_read::read_in_connection(
                conn,
                &selector,
                &tx.expected_authority.service_id,
                None,
            )
            .await?
        else {
            return Err(failed_precondition(
                "complete accepted leaf history is unavailable",
            ));
        };
        let latest = facts
            .records
            .iter()
            .rev()
            .find_map(|record| matching_creation(record, grant, genesis, join));
        if latest.as_ref().map(|v| &v.reference) != grant.replaced_leaf.as_ref()
            || (latest.is_none() && join >= genesis)
        {
            return Err(failed_precondition(
                "leaf allocation does not identify this endpoint's latest creation",
            ));
        }
        let Some(latest) = latest else { continue };
        let active=sql_query("SELECT jsonb_build_array(leaf_index, leaf_signature_key, actor_id) AS payload
            FROM mls_endpoint_current_bindings WHERE scope_key=$1 AND origin_event_ref=$2 AND origin_signature_key=$3 FOR UPDATE")
            .bind::<Text,_>(scope).bind::<Text,_>(latest.reference.commit_event_ref.as_str()).bind::<Text,_>(&latest.original_key)
            .get_results::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if active.is_empty() {
            let prior = sql_query(
                "SELECT to_jsonb(removal_event_ref) AS payload FROM mls_removed_leaf_origins
                WHERE scope_key=$1 AND origin_event_ref=$2 AND origin_signature_key=$3",
            )
            .bind::<Text, _>(scope)
            .bind::<Text, _>(latest.reference.commit_event_ref.as_str())
            .bind::<Text, _>(&latest.original_key)
            .get_result::<crate::JsonPayloadRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?;
            if prior.is_none() {
                return Err(failed_precondition(
                    "prior removal of this exact leaf creation is unproven",
                ));
            }
        }
        for old in active {
            let (index, key, actor): (u32, String, arkret_wire::ActorId) =
                serde_json::from_value(old.payload).map_err(PersistenceError::database)?;
            if actor != grant.target.actor_id
                || !installation.consumed_proposals.iter().any(|p| {
                    p.proposal_type == 3
                        && p.target_before.as_ref().is_some_and(|before| {
                            before.leaf_index == index
                                && before.actor_id == actor
                                && before.signature_key.as_str() == key
                        })
                })
            {
                return Err(failed_precondition(
                    "replacement requires Remove of the exact pre-Commit leaf",
                ));
            }
        }
        let inserted = sql_query(
            "INSERT INTO mls_leaf_replacements(scope_key,predecessor,successor_event_ref,claim_id)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind::<Text, _>(scope)
        .bind::<Jsonb, _>(serde_json::json!(latest.reference))
        .bind::<Text, _>(tx.event.event_id.as_str())
        .bind::<Text, _>(source.claim_attestation.claim_id.as_str())
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        if inserted != 1 {
            return Err(failed_precondition(
                "the named old leaf already has an accepted replacement",
            ));
        }
    }
    Ok(())
}
