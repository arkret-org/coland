//! Durable exclusion facts from the governor's verified recovery transition.
use arkret_models_crypto::{ContentEndpoint, ContentRecoveryOldLeaf};
use arkret_wire::EventKind;
use coland_storage::{
    AuthorityCommitTransaction, MlsStateInstallation, PersistenceError, PersistenceResult,
};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};

use crate::{AsyncPgConnection, JsonPayloadRow};

/// Freeze the authorization's original admission key as well as the key on its
/// current leaf. An intervening MLS Update can have changed the latter.
pub(super) async fn accepted_endpoints(
    conn: &mut AsyncPgConnection,
    scope: &str,
    head: &arkret_wire::EventId,
    leaves: &[ContentRecoveryOldLeaf],
) -> PersistenceResult<Vec<ContentEndpoint>> {
    let mut endpoints = Vec::new();
    for leaf in leaves {
        let row = sql_query(
            "SELECT to_jsonb(origin_signature_key) AS payload FROM mls_endpoint_current_bindings
            WHERE scope_key=$1 AND current_event_ref=$2 AND leaf_index=$3 AND binding=$4 FOR SHARE",
        )
        .bind::<Text, _>(scope)
        .bind::<Text, _>(head.as_str())
        .bind::<BigInt, _>(i64::from(leaf.leaf_index))
        .bind::<Jsonb, _>(serde_json::json!(leaf.endpoint))
        .get_result::<JsonPayloadRow>(&mut *conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "temporarily_unavailable: missing original excluded endpoint binding".into(),
            )
        })?;
        let mut original = leaf.endpoint.clone();
        original.signature_key_base64url =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        endpoints.push(leaf.endpoint.clone());
        if original != leaf.endpoint {
            endpoints.push(original);
        }
    }
    Ok(endpoints)
}

/// Each row belongs to a winning recovery for this scope. Current endpoint
/// bindings may be replaced at every Commit; the excluded authorization cannot be.
pub(crate) async fn guard_transition(
    conn: &mut AsyncPgConnection,
    transaction: &AuthorityCommitTransaction,
    installation: &MlsStateInstallation,
) -> PersistenceResult<()> {
    let event = &transaction.event;
    if event.kind != EventKind::MlsCommit {
        return Ok(());
    }
    let scope = crate::mls_group_current_states::scope_key(&event.scope_ref)?;
    let terminal = sql_query(
        "SELECT to_jsonb(EXISTS(SELECT 1 FROM content_recovery_scope_obligations
        WHERE scope_key=$1 AND retirement_proof->>'state'='terminated')) AS payload",
    )
    .bind::<Text, _>(&scope)
    .get_result::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if terminal.payload == true {
        return Err(PersistenceError::Conflict(
            "failed_precondition: the original MLS group is permanently terminated".into(),
        ));
    }
    let rows = sql_query(
        "SELECT excluded_endpoints AS payload FROM content_recovery_group_commits
         WHERE scope_key=$1 AND step='external' AND excluded_endpoints <> '[]'::jsonb
         UNION ALL SELECT excluded_endpoints AS payload FROM content_recovery_scope_obligations
         WHERE scope_key=$1",
    )
    .bind::<Text, _>(&scope)
    .get_results::<JsonPayloadRow>(&mut *conn)
    .await
    .map_err(PersistenceError::database)?;
    if rows.is_empty() {
        return Ok(());
    }
    let base = crate::mls_group_current_states::locked_group(conn, &scope)
        .await?
        .ok_or_else(|| {
            PersistenceError::Conflict(
                "temporarily_unavailable: missing recovery group base".into(),
            )
        })?;
    let group_id = event
        .scope_ref
        .canonical_mls_group_id()
        .map_err(PersistenceError::database)?;
    let previous = arkret_mls::MlsPublicGroupTracker::restore(
        &base.public_state,
        group_id.as_str(),
        base.value.epoch,
    )
    .and_then(|tree| tree.leaves())
    .map_err(PersistenceError::database)?;
    let next = arkret_mls::MlsPublicGroupTracker::restore(
        &installation.public_state,
        group_id.as_str(),
        installation.epoch,
    )
    .and_then(|tree| tree.leaves())
    .map_err(PersistenceError::database)?;
    for row in rows {
        let excluded: Vec<ContentEndpoint> =
            serde_json::from_value(row.payload).map_err(PersistenceError::database)?;
        for old in excluded {
            // An External Commit deliberately retains the old leaf until a Remove.
            // A new leaf, an Update or an inline Add cannot install its old signing key again.
            let reintroduced = next.iter().any(|l| {
                l.signature_key.as_str() == old.signature_key_base64url
                    && (!previous.contains(l)
                        || installation.consumed_proposals.iter().any(|p| {
                            p.proposal_type == 1
                                && p.target_after
                                    .as_ref()
                                    .is_some_and(|added| added.leaf_index == l.leaf_index)
                        }))
            });
            if reintroduced {
                return Err(PersistenceError::Conflict(
                    "failed_precondition: excluded recovery leaf signing key".into(),
                ));
            }
            for welcome in &transaction.welcomes {
                if welcome.delivery.recipient_actor_id != old.actor_id
                    || welcome.delivery.recipient_endpoint != old.endpoint
                {
                    continue;
                }
                // The governor holds the authority attached to the consumed Add, including
                // when the package and its private delivery ledger live at another Station.
                let authority = welcome.claim_source.as_ref().ok_or_else(|| {
                    PersistenceError::Conflict(
                        "revision_unavailable: missing authority for fenced endpoint admission"
                            .into(),
                    )
                })?;
                let attestation = &authority.claim_attestation;
                if attestation.actor_id != old.actor_id
                    || attestation.endpoint != old.endpoint
                    || attestation.claim_id != welcome.delivery.keypackage_claim_ref
                    || attestation.authorization_event_ref == old.authorization_event_ref
                {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: excluded recovery endpoint authorization".into(),
                    ));
                }
                let Some(claim) = &welcome.claim else {
                    continue;
                };
                let outcome = sql_query("SELECT outcome AS payload FROM peer_keypackage_claims
                    WHERE source_id=$1 AND claim_request_id=$2 AND request_digest=$3 AND outcome IS NOT NULL")
                    .bind::<Text,_>(&claim.source_id).bind::<Text,_>(&claim.claim_request_id).bind::<Text,_>(&claim.request_digest)
                    .get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
                    serde_json::from_value(outcome.payload).map_err(PersistenceError::database)?;
                let fresh = outcome
                    .claims
                    .iter()
                    .find(|c| {
                        c.claim_id == welcome.delivery.keypackage_claim_ref.as_str()
                            && c.actor_id == old.actor_id
                    })
                    .and_then(|c| c.device_authorize_event_id.as_ref());
                if fresh.is_none_or(|auth| auth == &old.authorization_event_ref) {
                    return Err(PersistenceError::Conflict(
                        "failed_precondition: excluded recovery endpoint authorization".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The caller has installed every occupied leaf of the verified RFC tree under
/// the locked scope. A subsequent ordinary Remove can finish the same exclusion.
pub(crate) async fn record_isolation(
    conn: &mut AsyncPgConnection,
    key: &str,
) -> PersistenceResult<()> {
    sql_query(
        "UPDATE content_recovery_group_commits x SET isolation_commit_id=c.commit_id
         FROM mls_group_current_states g
         JOIN canonical_events e ON e.envelope->>'event_id'=g.value->>'current_mls_commit_event_ref'
             AND e.kind='ak.mls.commit' AND e.state='committed'
         JOIN realm_commits c ON c.event_pk=e.pk AND c.realm_id=g.realm_id
         WHERE g.scope_key=$1 AND x.scope_key=g.scope_key AND x.step='external' AND x.isolation_commit_id IS NULL
           AND NOT EXISTS (
               SELECT 1 FROM jsonb_array_elements(x.excluded_endpoints) old_endpoint
               JOIN mls_endpoint_current_bindings b ON b.scope_key=$1 AND
                   (b.leaf_signature_key=old_endpoint->>'signature_key_base64url' OR
                    (b.actor_id=old_endpoint->'actor_id' AND
                     (b.binding IS NULL OR b.binding->>'authorization_event_ref'=old_endpoint->>'authorization_event_ref')))
           )",
    )
    .bind::<Text,_>(key)
    .execute(conn).await.map_err(PersistenceError::database)?;
    Ok(())
}
