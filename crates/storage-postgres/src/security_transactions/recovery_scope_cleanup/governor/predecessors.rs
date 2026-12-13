//! An accepted later retirement can discharge an older obligation only with
//! the original signed causal link and coverage at the later winner's exact cut.
use arkret_models_crypto::{ContentEndpoint, ContentRetiredScopeCleanup};
use coland_storage::{PersistenceError, PersistenceResult, RecoveryScopeCleanupSource as Source};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Jsonb, Text};
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::{Value, json};

use super::{admissions_closed, unavailable};
use crate::{AsyncPgConnection, JsonPayloadRow};

pub(super) async fn original_source(
    conn: &mut AsyncPgConnection,
    digest: &str,
    actor: &arkret_wire::ActorId,
    scope: &arkret_wire::ScopeRef,
    genesis: &arkret_wire::EventId,
) -> PersistenceResult<Option<Value>> {
    let row=sql_query("SELECT jsonb_build_object('source',convert_from(o.retirement_source,'UTF8')::jsonb,
        'proof',o.retirement_proof,'evidence',o.retirement_evidence,'method',o.retirement_resolution) AS payload
        FROM content_recovery_cleanup_intents i JOIN content_recovery_scope_obligations o ON o.intent_id=i.id
        WHERE i.custodian='governor' AND i.request_digest=$1 AND i.actor_id=$2 AND i.effective_scope=$3
        AND i.genesis_event_ref=$4 AND o.retirement_proof IS NOT NULL FOR SHARE OF o,i")
        .bind::<Text,_>(digest).bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(genesis.as_str())
        .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let Some(row) = row else { return Ok(None) };
    super::proof::verify_held(conn, &row.payload).await?;
    Ok(Some(row.payload))
}

fn verified_source(value: &Value) -> PersistenceResult<Source> {
    let source: Source = serde_json::from_value(value.clone()).map_err(unavailable)?;
    let a = &source.attestation;
    let owner = a
        .replacement
        .actor_id
        .as_account_id()
        .ok_or_else(|| unavailable("missing source Station"))?;
    arkret_identity::content_scope_cleanup::verify_content_recovery_scope_cleanup_source(
        &source,
        &owner.station_id,
        &a.destination_service_id,
        a.attested_at,
    )
    .map_err(unavailable)?;
    Ok(source)
}

fn contains_fences(older: &Value, later: &Value) -> PersistenceResult<bool> {
    let older: Vec<ContentEndpoint> = serde_json::from_value(older.clone()).map_err(unavailable)?;
    let later: Vec<ContentEndpoint> = serde_json::from_value(later.clone()).map_err(unavailable)?;
    Ok(!older.is_empty() && older.iter().all(|e| later.contains(e)))
}

pub(super) async fn settle(
    conn: &mut AsyncPgConnection,
    source: &Source,
    cleanup: &ContentRetiredScopeCleanup,
    evidence: &Value,
    new_winner: bool,
) -> PersistenceResult<()> {
    let a = &source.attestation;
    let actor = &a.replacement.actor_id;
    let scope = &a.inventory_entry.effective_scope;
    let genesis = &a.inventory_entry.genesis_event_ref;
    let auth = &a.replacement.authorization_event_ref;
    let refs: Vec<_> = a
        .predecessor_authorization_event_refs
        .iter()
        .map(|id| id.as_str())
        .collect();
    let missing=sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM content_recovery_cleanup_intents i JOIN content_recovery_scope_obligations o ON i.id=o.intent_id
        WHERE i.custodian='governor' AND i.actor_id=$1 AND i.effective_scope=$2 AND i.genesis_event_ref=$3
        AND i.authorization_event_ref<>$4 AND NOT i.authorization_event_ref=ANY($5) AND o.retirement_proof IS NULL
        AND o.satisfaction IS NULL AND NOT $4=ANY(i.predecessor_authorization_event_refs))) AS payload")
        .bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(genesis.as_str())
        .bind::<Text,_>(auth.as_str()).bind::<Array<Text>,_>(&refs).get_result::<JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    if missing.payload != false {
        return Err(unavailable(
            "origin omitted an outstanding local predecessor",
        ));
    }
    let key = crate::mls_group_current_states::scope_key(scope)?;
    for prior in refs {
        let row=sql_query("SELECT jsonb_build_object('id',i.id,'intent',i.request_digest,'replacement',i.replacement,
            'inventory',i.inventory_digest,'entry',i.inventory_entry,'nonce',i.nonce_base64url,'refs',i.predecessor_authorization_event_refs,'superseded',i.superseded_endpoints,
            'source',convert_from(c.source_bytes,'UTF8')::jsonb,'excluded',o.excluded_endpoints,'evidence',o.first_native_evidence,
            'satisfied',o.satisfaction,'proof',o.retirement_proof) AS payload
            FROM content_recovery_cleanup_intents i JOIN content_recovery_scope_obligations o ON i.id=o.intent_id
            JOIN content_recovery_cleanup_challenges c ON c.intent_id=o.intent_id AND c.challenge_base64url=o.first_challenge
            WHERE i.custodian='governor' AND i.actor_id=$1 AND i.effective_scope=$2 AND i.genesis_event_ref=$3
            AND i.authorization_event_ref=$4 FOR UPDATE OF o")
            .bind::<Jsonb,_>(json!(actor)).bind::<Jsonb,_>(json!(scope)).bind::<Text,_>(genesis.as_str()).bind::<Text,_>(prior)
            .get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?
            .ok_or_else(||unavailable("linked predecessor has no original governor obligation"))?;
        let held = row.payload;
        let first = verified_source(&held["source"])?;
        if first
            .attestation
            .replacement
            .authorization_event_ref
            .as_str()
            != prior
            || json!(first.attestation.replacement) != held["replacement"]
            || json!(first.attestation.inventory_entry) != held["entry"]
            || json!(first.attestation.inventory_digest) != held["inventory"]
            || json!(first.attestation.nonce_base64url) != held["nonce"]
            || json!(first.attestation.predecessor_authorization_event_refs) != held["refs"]
            || json!(first.attestation.superseded_endpoints) != held["superseded"]
            || json!(first.attestation.intent_digest().map_err(unavailable)?) != held["intent"]
        {
            return Err(unavailable("changed original predecessor intent"));
        }
        if !admissions_closed(conn, &first, &key).await? {
            return Err(unavailable("predecessor has an open admission"));
        }
        if !held["proof"].is_null() {
            let prior_winner = original_source(
                conn,
                first
                    .attestation
                    .intent_digest()
                    .map_err(unavailable)?
                    .as_str(),
                actor,
                scope,
                genesis,
            )
            .await?
            .ok_or_else(|| unavailable("original predecessor retirement is missing"))?;
            if prior_winner["proof"] != held["proof"]
                || !contains_fences(&held["excluded"], &prior_winner["evidence"]["excluded"])?
            {
                return Err(unavailable(
                    "original predecessor fence or proof is incomplete",
                ));
            }
            continue;
        }
        let prior_fact = json!({"intent":held["intent"],"replacement":held["replacement"],"entry":held["entry"],
            "inventory":held["inventory"],"nonce":held["nonce"],"refs":held["refs"],"source":held["source"],
            "fences":held["excluded"],"evidence":held["evidence"]});
        if !held["satisfied"].is_null() {
            let saved = &held["satisfied"];
            let lookup = saved["winner_intent"]
                .as_str()
                .ok_or_else(|| unavailable("missing satisfaction source"))?;
            let winner = original_source(conn, lookup, actor, scope, genesis)
                .await?
                .ok_or_else(|| unavailable("satisfaction source was not imported"))?;
            let linked = verified_source(&winner["source"])?;
            if saved["prior"] != prior_fact
                || saved["winner"] != winner
                || !linked
                    .attestation
                    .predecessor_authorization_event_refs
                    .iter()
                    .any(|id| id.as_str() == prior)
                || !contains_fences(&held["excluded"], &winner["evidence"]["excluded"])?
            {
                return Err(unavailable(
                    "original satisfaction differs from retained scope coverage",
                ));
            }
            continue;
        }
        if !new_winner || !contains_fences(&held["excluded"], &evidence["excluded"])? {
            return Err(unavailable(
                "original winning cut has no complete predecessor coverage",
            ));
        }
        let digest = a.intent_digest().map_err(unavailable)?;
        let winner = original_source(conn, digest.as_str(), actor, scope, genesis)
            .await?
            .ok_or_else(|| unavailable("missing successor result at acceptance"))?;
        if winner["proof"] != json!(cleanup)
            || winner["evidence"] != *evidence
            || winner["source"] != json!(source)
        {
            return Err(unavailable(
                "successor source differs from first terminal original",
            ));
        }
        let id = held["id"]
            .as_i64()
            .ok_or_else(|| unavailable("missing predecessor obligation"))?;
        let saved = json!({"prior":prior_fact,"winner_intent":digest,"winner":winner});
        let count=sql_query("UPDATE content_recovery_scope_obligations SET satisfaction=$2 WHERE intent_id=$1 AND satisfaction IS NULL AND retirement_proof IS NULL")
            .bind::<BigInt,_>(id).bind::<Jsonb,_>(saved).execute(&mut *conn).await.map_err(PersistenceError::database)?;
        if count != 1 {
            return Err(PersistenceError::Conflict(
                "duplicate_conflict: original satisfaction already settled".into(),
            ));
        }
    }
    Ok(())
}
