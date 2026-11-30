//! C's two-stage private join journal. All fresh writes use the same admission slot.
use arkret_wire::{MlsJoinReceiptIssueRequestBody as Request, MlsJoinReceiptIssueResponseBody as Response};
use coland_storage::PersistenceError;
use diesel::sql_types::{Jsonb, Text};
use diesel::sql_query;
use diesel_async::AsyncPgConnection;
use horme::{OptionalExtension as _, RunQueryDsl as _};
use serde_json::{Value, json};
use crate::PgTransactionError;

fn refused(reason: &str) -> PgTransactionError {
    PersistenceError::Conflict(format!("failed_precondition: {reason}")).into()
}

pub(crate) async fn stage(conn: &mut AsyncPgConnection, command: &Request,
    verified: Option<(&Value, &Response)>,
) -> Result<Option<Response>, PgTransactionError> {
    let (event,r) = command.originals();
    crate::realm_authorization_cut::lock_realm_authorization_cut(conn, &event.realm_id).await?;
    let original = sql_query("SELECT to_jsonb(j) AS payload FROM mls_join_receipt_journals j
        WHERE issuer_station_id=$1 AND admission_id=$2 FOR UPDATE")
        .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
        .get_result::<crate::JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let conflict = || PersistenceError::Conflict("duplicate_conflict: join journal has another original".into());
    if let Some(row) = &original {
        let saved = &row.payload["reservation_request"];
        if saved["event"] != json!(event) || saved["reservation"] != json!(r) { return Err(conflict().into()) }
        match command {
            Request::Reserve {claim_request_id,..} => {
                let attempts = sql_query("SELECT jsonb_build_object('id',a.claim_request_id,'negative',
                    (p.state='claim_failed' AND p.terminal_receipt->>'terminal_state'='never_claimed'
                      AND p.terminal_receipt->>'request_digest'=o.request_digest),'closed',p.updated_at)
                    AS payload FROM mls_join_receipt_attempts a LEFT JOIN ordinary_keypackage_claim_sources o
                    ON o.source_id=a.issuer_station_id AND o.claim_request_id=a.claim_request_id
                    LEFT JOIN peer_keypackage_claims p ON p.source_id=o.source_id AND p.claim_request_id=o.claim_request_id AND p.request_digest=o.request_digest
                    WHERE a.issuer_station_id=$1 AND a.admission_id=$2 ORDER BY a.registered_at DESC,a.claim_request_id DESC")
                    .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                    .get_results::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
                if attempts.iter().any(|a| a.payload["id"] == claim_request_id.as_str()) {
                    return Ok(Some(Response::Reserved {reservation:Box::new(r.clone())}));
                }
                let last = attempts.first().ok_or_else(|| refused("reservation attempt unavailable"))?;
                let backoff = 60_i64.saturating_mul(1_i64 << (attempts.len()-1).min(56));
                if last.payload["negative"] != true || !last.payload["closed"].as_i64().is_some_and(|at|
                    chrono::Utc::now().timestamp() > at.saturating_add(backoff)) {return Err(refused("reservation attempt unresolved or in backoff"))}

            }
            Request::Issue {..} if !row.payload["issue_request"].is_null() => {
                if row.payload["issue_request"] != json!(command) { return Err(conflict().into()) }
                let receipt = serde_json::from_value(row.payload["receipt"].clone()).map_err(PersistenceError::database)?;
                return Ok(Some(Response::Issued {admission_receipt:receipt}));
            }
            _ => {}
        }
    } else if matches!(command, Request::Issue {..}) {
        return Err(refused("original reservation not registered"));
    }
    let Some((evidence, result)) = verified else { return Ok(None) };
    let group = crate::mls_group_current_states::held_current_value_in_connection(conn, &r.effective_scope,None)
        .await?.ok_or_else(|| refused("current group unavailable"))?;
    let at = chrono::Utc::now();
    if at < r.issued_at || at >= r.expires_at || group.epoch != r.previous_epoch
        || group.current_mls_commit_event_ref != r.base_group_state_ref || group.current_key_access_revision != r.key_access_revision
        || group.cipher_suite != r.cipher_suite || group.covered_key_access_revision != group.current_key_access_revision {
        return Err(refused("reservation refers to another group cut or expired"));
    }
    let authority = crate::authority_commit::locked_authority(conn,&event.realm_id).await?
        .ok_or_else(|| refused("group authority unavailable"))?;
    if authority.generation != r.governance_generation { return Err(refused("group authority changed")) }
    let scope = crate::mls_group_current_states::scope_key(&r.effective_scope)?;
    for holder in [&r.committer,&r.successor] {
        let found = sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM mls_endpoint_current_bindings
            WHERE scope_key=$1 AND current_event_ref=$2 AND binding->'actor_id'=$3 AND binding->'endpoint'=$4
            AND binding->>'authorization_event_ref'=$5)) AS payload")
            .bind::<Text,_>(&scope).bind::<Text,_>(r.base_group_state_ref.as_str()).bind::<Jsonb,_>(json!(holder.actor_id))
            .bind::<Jsonb,_>(json!(holder.endpoint)).bind::<Text,_>(holder.authorization_event_ref.as_str())
            .get_result::<crate::JsonPayloadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
        if found.payload != true { return Err(refused("reservation needs an authorized current committer and successor leaf")) }
    }
    match (command,result) {
        (Request::Reserve {claim_request_id,..}, Response::Reserved {..}) => {
            sql_query("INSERT INTO mls_join_receipt_journals(issuer_station_id,admission_id,reservation_request,reservation_evidence)
                VALUES ($1,$2,$3,$4) ON CONFLICT (issuer_station_id,admission_id) DO NOTHING").bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Jsonb,_>(json!(command)).bind::<Jsonb,_>(evidence).execute(&mut *conn).await.map_err(PersistenceError::database)?;
            sql_query("INSERT INTO mls_join_receipt_attempts(issuer_station_id,admission_id,claim_request_id,checked_evidence)
                VALUES ($1,$2,$3,$4)").bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id)
                .bind::<Text,_>(claim_request_id.as_str()).bind::<Jsonb,_>(evidence).execute(&mut *conn).await.map_err(PersistenceError::database)?;

        }
        (Request::Issue {..}, Response::Issued {admission_receipt}) => {
            sql_query("UPDATE mls_join_receipt_journals SET issue_request=$3,issue_evidence=$4,receipt=$5
                WHERE issuer_station_id=$1 AND admission_id=$2 AND receipt IS NULL")
                .bind::<Text,_>(r.issuer_station_id.as_str()).bind::<Text,_>(&r.admission_id).bind::<Jsonb,_>(json!(command))
                .bind::<Jsonb,_>(evidence).bind::<Jsonb,_>(json!(admission_receipt)).execute(conn).await.map_err(PersistenceError::database)?;
        }
        _ => return Err(refused("inconsistent journal stage")),
    }
    Ok(Some(result.clone()))
}
