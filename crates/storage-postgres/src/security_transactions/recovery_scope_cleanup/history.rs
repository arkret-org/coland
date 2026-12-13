//! Governor-local archival originals and current RFC state; none leave G.
use arkret_models_collaboration::mls_roster_authority::{
    MlsRosterAuthorityReadRequestBody, MlsRosterRecord,
};
use arkret_models_crypto::{ContentEndpoint, ContentRecoveryInventoryEntry};
use arkret_wire::{CommittedEventRef, EventId, StreamCommit};
use coland_storage::{MlsGroupCurrentRecord, MlsRosterAuthorityRead, PersistenceResult};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::{Value, json};

use super::super::content_recovery_source::original_in_scope;
use super::unavailable;
use crate::{AsyncPgConnection, JsonPayloadRow};

pub(super) struct History {
    pub(super) excluded: Vec<ContentEndpoint>,
    pub(super) admissions: Vec<(EventId, ContentEndpoint)>,
    pub(super) evidence: Value,
    pub(super) current_cut: CommittedEventRef,
    pub(super) old_leaf_present: bool,
}

pub(super) struct Participation {
    head_commit: StreamCommit,
    admissions: Vec<(EventId, ContentEndpoint)>,
    records: Value,
}

pub(super) async fn participation(
    conn: &mut AsyncPgConnection,
    entry: &ContentRecoveryInventoryEntry,
    actor: &arkret_wire::ActorId,
    group: &MlsGroupCurrentRecord,
) -> PersistenceResult<Participation> {
    let scope = &entry.effective_scope;
    if group.value.effective_scope != *scope
        || group.value.genesis_event_ref != entry.genesis_event_ref
    {
        return Err(unavailable(
            "scope and Genesis differ from the governed group",
        ));
    }
    let (genesis, _) = original_in_scope(conn, &entry.genesis_event_ref, scope).await?;
    let (head, head_commit) =
        original_in_scope(conn, &group.value.current_mls_commit_event_ref, scope).await?;
    let group_id = scope.canonical_mls_group_id().map_err(unavailable)?;
    let selector = MlsRosterAuthorityReadRequestBody {
        installation_nonce: None,
        full_manifest_digest: None,
        effective_scope: scope.clone(),
        mls_group_id: group_id.clone(),
        genesis_event_ref: genesis.event_id.clone(),
        target_commit_event_ref: head.event_id.clone(),
        target_epoch: group.value.epoch,
        caller_actor_id: actor.clone(),
        cursor: None,
    };
    let MlsRosterAuthorityRead::Authorized { facts: Some(facts) } =
        crate::mls_roster_authority_read::original_facts(conn, &selector, &genesis).await?
    else {
        return Err(unavailable("governor lacks complete original admissions"));
    };
    let mut admissions = Vec::new();
    for record in &facts.records {
        let (endpoint, position, origin) = match record {
            MlsRosterRecord::Genesis {
                genesis_event_ref,
                actor_id,
                endpoint,
                authorization_event_ref,
                leaf_signature_key_base64url,
                ..
            } => (
                ContentEndpoint {
                    actor_id: actor_id.clone(),
                    endpoint: endpoint.clone(),
                    authorization_event_ref: authorization_event_ref.clone(),
                    signature_key_base64url: leaf_signature_key_base64url.to_string(),
                },
                0,
                genesis_event_ref,
            ),
            MlsRosterRecord::Add {
                claim_attestation: claim,
                commit_event_ref,
                commit_stream_position,
                ..
            } => (
                ContentEndpoint {
                    actor_id: claim.actor_id.clone(),
                    endpoint: claim.endpoint.clone(),
                    authorization_event_ref: claim.authorization_event_ref.clone(),
                    signature_key_base64url: claim.leaf_signature_key_base64url.to_string(),
                },
                *commit_stream_position,
                commit_event_ref,
            ),
            MlsRosterRecord::Recovery {
                recovery_source,
                commit_event,
                covering_commit,
                ..
            } => (
                recovery_source.attestation.replacement.clone(),
                covering_commit.stream_position,
                &commit_event.event_id,
            ),
        };
        if &endpoint.actor_id == actor && position <= head_commit.stream_position {
            endpoint.validate().map_err(unavailable)?;
            admissions.push((origin.clone(), endpoint));
        }
    }
    Ok(Participation {
        head_commit,
        admissions,
        records: json!(facts.records),
    })
}

pub(super) async fn read(
    conn: &mut AsyncPgConnection,
    replacement: &ContentEndpoint,
    manifest: Option<&[arkret_models_crypto::ContentSupersededEndpoint]>,
    group: &MlsGroupCurrentRecord,
    participation: Participation,
) -> PersistenceResult<History> {
    let scope = &group.value.effective_scope;
    let actor = &replacement.actor_id;
    let group_id = scope.canonical_mls_group_id().map_err(unavailable)?;
    let Participation {
        head_commit,
        admissions: all,
        records,
    } = participation;
    let mut admissions = Vec::new();
    let mut excluded = Vec::new();
    for (origin, endpoint) in all {
        let replaced = if let Some(items) = manifest {
            if items.iter().any(|item| {
                item.authorization_event_ref == endpoint.authorization_event_ref
                    && item.endpoint != endpoint.endpoint
            }) {
                return Err(unavailable("signed endpoint conflicts with its admission"));
            }
            items.iter().any(|item| {
                item.endpoint == endpoint.endpoint
                    && item.authorization_event_ref == endpoint.authorization_event_ref
            })
        } else {
            super::super::rekey_exclusions::replaced(conn, &endpoint, replacement, &[]).await?
        };
        if replaced {
            if !excluded.contains(&endpoint) {
                excluded.push(endpoint.clone());
            }
            admissions.push((origin, endpoint));
        }
    }
    // An Update may have replaced the leaf key since its verified admission.
    // Match the original authorization as well as the current RFC leaf.
    let key = crate::mls_group_current_states::scope_key(scope)?;
    let tracker = arkret_mls::MlsPublicGroupTracker::restore(
        &group.public_state,
        group_id.as_str(),
        group.value.epoch,
    )
    .map_err(unavailable)?;
    let leaves =
        super::super::recovery_inventory::verified_leaves(&tracker, &group.value.public_tree_ref)?;
    let mut old_leaf_present = false;
    for leaf in leaves.iter().filter(|leaf| &leaf.actor_id == actor) {
        let row = sql_query("SELECT jsonb_build_array(binding,origin_signature_key) AS payload FROM mls_endpoint_current_bindings
            WHERE scope_key=$1 AND leaf_index=$2 AND actor_id=$3 AND leaf_signature_key=$4 AND current_event_ref=$5 AND binding IS NOT NULL FOR SHARE")
            .bind::<Text,_>(&key).bind::<BigInt,_>(i64::from(leaf.leaf_index)).bind::<Jsonb,_>(json!(actor))
            .bind::<Text,_>(leaf.signature_key.as_str()).bind::<Text,_>(head_commit.event_ref.as_str())
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(coland_storage::PersistenceError::database)?
            .ok_or_else(|| unavailable("missing provenance of an occupied RFC leaf"))?;
        let (bound, original_key): (ContentEndpoint, String) =
            serde_json::from_value(row.payload).map_err(unavailable)?;
        if bound.actor_id != *actor
            || manifest.is_some_and(|items| {
                items.iter().any(|item| {
                    item.endpoint == bound.endpoint
                        && item.authorization_event_ref == bound.authorization_event_ref
                })
            }) && !excluded.iter().any(|e| {
                e.endpoint == bound.endpoint
                    && e.authorization_event_ref == bound.authorization_event_ref
                    && e.signature_key_base64url == original_key
            })
        {
            return Err(unavailable("occupied leaf lacks its original admission"));
        }
        if excluded.iter().any(|e| {
            e.actor_id == bound.actor_id
                && e.endpoint == bound.endpoint
                && e.authorization_event_ref == bound.authorization_event_ref
                && e.signature_key_base64url == original_key
        }) {
            old_leaf_present = true;
            let mut current = bound;
            current.signature_key_base64url = leaf.signature_key.to_string();
            if !excluded.contains(&current) {
                excluded.push(current);
            }
        }
    }
    // A departure advances key_access_revision at the membership Commit without
    // changing the RFC tree, MLS epoch or current_mls_commit_event_ref.
    let projection = if head_commit.commit_id == group.current_commit_id {
        head_commit.clone()
    } else {
        let projected = sql_query(
            "SELECT commit_json->'event_ref' AS payload FROM stream_commits
            WHERE commit_id=$1 AND stream_ref=$2",
        )
        .bind::<Text, _>(group.current_commit_id.as_str())
        .bind::<Jsonb, _>(serde_json::json!(head_commit.stream_ref))
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(coland_storage::PersistenceError::database)?
        .ok_or_else(|| unavailable("group projection has no covering original"))?;
        let id: EventId = serde_json::from_value(projected.payload).map_err(unavailable)?;
        let (_, covered) = original_in_scope(conn, &id, scope).await?;
        covered
    };
    if projection.commit_id != group.current_commit_id
        || projection.stream_position != group.current_stream_position
        || projection.stream_ref != head_commit.stream_ref
        || projection.stream_position < head_commit.stream_position
    {
        return Err(unavailable(
            "group projection differs from its independently accepted cut",
        ));
    }
    let evidence = json!({"genesis":group.value.genesis_event_ref,"basis":head_commit,"head":head_commit,
        "projection":projection,"records":records,"public_tree_ref":group.value.public_tree_ref});
    let current_cut = CommittedEventRef {
        event_id: projection.event_ref,
        commit_id: projection.commit_id,
        stream_ref: projection.stream_ref,
        stream_position: projection.stream_position,
    };
    Ok(History {
        excluded,
        admissions,
        evidence,
        current_cut,
        old_leaf_present,
    })
}
