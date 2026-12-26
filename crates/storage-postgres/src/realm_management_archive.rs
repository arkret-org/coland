//! Private operational migration of Realm actor control and management ledgers.
//! Ordinary Realm originals and projections must be installed independently.
//! This module is deliberately absent from member and peer read surfaces.

use arkret_models_kernel::authority_commit::PrivateHandoffManifest;
use arkret_wire::{Hash, RealmId};
use coland_storage::{PersistenceError, PersistenceResult};
use diesel::sql_types::{Array, BigInt, Jsonb, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::{AsyncConnection as _, AsyncPgConnection};
use horme::{OptionalExtension as _, RunQueryDsl};
use serde_json::{Value, json};

use crate::{PgAuthorityCommitStore, PgTransactionError, pg_conn};

mod owner_transfer;
mod recipient_pages;
mod recovery_scope;

// Personal Sidecars stay at their controller. Their embedded Realm id alone
// never makes their private admission records eligible for a project handoff.
// Dedicated Call groups have their own scope keys. Require the exact public
// group installed by the ordinary transfer, not just a matching nested ID.
const REALM_MLS_SCOPE: &str = "(
    t.scope_key::jsonb=jsonb_build_object('kind','realm','realm_id',$1::text)
    OR EXISTS (
        SELECT 1 FROM mls_group_current_states g
        WHERE g.scope_key=t.scope_key AND g.realm_id=$1
          AND g.value->'effective_scope'=t.scope_key::jsonb
          AND g.value#>>'{effective_scope,kind}'='call'
          AND g.value#>'{effective_scope,parent_scope}'=jsonb_build_object('kind','realm','realm_id',$1::text)
          AND NOT EXISTS (SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=$1)
    )
)";

// Predicates are static SQL. Every exported row must survive the same scoped
// query after import; unknown tables, columns and out-of-scope rows are rejected.
const TABLES: &[(&str, &str)] = &[
    // Personal Sidecar inventory stays at the account home Station.
    (
        "canonical_events",
        "t.realm_id=$1 AND (t.scope_ref->>'kind'='realm_control' OR (t.kind='ak.policy.set' AND t.state='committed' AND t.envelope#>>'{payload,value,policy_kind}' IN ('agent','applet')) OR (NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=t.realm_id) AND t.kind='ak.mls.commit' AND t.state<>'committed' AND EXISTS(SELECT 1 FROM idempotency_keys k WHERE k.source_event_pk=t.pk)))",
    ),
    (
        "idempotency_keys",
        "EXISTS(SELECT 1 FROM canonical_events e WHERE e.pk=t.source_event_pk AND e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=e.realm_id) AND e.kind='ak.mls.commit')",
    ),
    (
        "stream_commits",
        "t.realm_id=$1 AND (t.stream_ref->>'kind'='realm_control' OR EXISTS(SELECT 1 FROM canonical_events e WHERE e.pk=t.event_pk AND e.realm_id=t.realm_id AND e.kind='ak.policy.set' AND e.state='committed' AND e.envelope#>>'{payload,value,policy_kind}' IN ('agent','applet')))",
    ),
    (
        "content_originals",
        "EXISTS(SELECT 1 FROM canonical_events e WHERE e.pk=t.event_pk AND e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=e.realm_id) AND e.state='committed')",
    ),
    (
        "content_original_roots",
        "EXISTS(SELECT 1 FROM content_originals o JOIN canonical_events e ON e.pk=o.event_pk WHERE o.event_id=t.event_id AND e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=e.realm_id) AND e.state='committed')",
    ),
    (
        "content_original_blobs",
        "EXISTS(SELECT 1 FROM content_originals o JOIN canonical_events e ON e.pk=o.event_pk WHERE o.event_id=t.event_id AND e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=e.realm_id) AND e.state='committed')",
    ),
    (
        "content_key_domains",
        "EXISTS(SELECT 1 FROM content_originals o JOIN canonical_events e ON e.pk=o.event_pk WHERE o.event_id=t.event_id AND e.realm_id=$1 AND NOT EXISTS(SELECT 1 FROM sidecar_current_states sc WHERE sc.sidecar_id=e.realm_id) AND e.state='committed')",
    ),
    (
        "producer_signer_keys",
        "EXISTS(SELECT 1 FROM stream_commits c WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm_control' AND c.commit_id=t.commit_id)",
    ),
    (
        "realm_account_device_evidence",
        "EXISTS(SELECT 1 FROM stream_commits c WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm_control' AND c.commit_id=t.commit_id)",
    ),
    (
        "forwarded_producer_device_evidence",
        "EXISTS(SELECT 1 FROM stream_commits c WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm_control' AND c.commit_id=t.commit_id)",
    ),
    (
        "applet_managed_creation_service_sources",
        "EXISTS(SELECT 1 FROM canonical_events e WHERE e.realm_id=$1 AND e.scope_ref->>'kind'='realm_control' AND e.pk=t.provision_event_pk)",
    ),
    ("realm_actor_creations", "t.realm_id=$1"),
    ("applet_configurations", "t.realm_id=$1"),
    ("realm_actor_current_states", "t.realm_id=$1"),
    ("realm_actor_private_signer_facts", "t.realm_id=$1"),
    ("realm_ghost_current_states", "t.realm_id=$1"),
    ("realm_ghost_private_signer_facts", "t.realm_id=$1"),
    ("management_private_handoff_imports", "t.realm_id=$1"),
    ("agent_action_request_terminals", "t.realm_id=$1"),
    (
        "policy_current_states",
        "t.realm_id=$1 AND t.value->>'policy_kind' IN ('agent','applet')",
    ),
    ("agent_action_approval_current_states", "t.realm_id=$1"),
    ("realm_actor_operation_outcomes", "t.realm_id=$1"),
    (
        "realm_actor_blob_uploads",
        "t.effective_scope->>'realm_id'=$1",
    ),
    ("applet_registration_instances", "t.realm_id=$1"),
    ("applet_registration_current_states", "t.realm_id=$1"),
    ("applet_grant_registration_sources", "t.realm_id=$1"),
    (
        "applet_managed_identities",
        "EXISTS(SELECT 1 FROM applet_registration_instances r WHERE r.realm_id=$1 AND r.applet_id=t.applet_id)",
    ),
    (
        "applet_namespace_claims",
        "EXISTS(SELECT 1 FROM applet_registration_instances r JOIN stream_commits c ON c.commit_id=r.accepted_commit_id JOIN canonical_events e ON e.pk=c.event_pk WHERE r.realm_id=$1 AND r.applet_id=t.applet_id AND e.envelope#>>'{payload,service_id}'=t.service_id)",
    ),
    (
        "applet_installations",
        "t.record#>>'{effective_scope,realm_id}'=$1",
    ),
    (
        "applet_widget_tokens",
        "t.record#>>'{install,effective_scope,realm_id}'=$1",
    ),
    (
        "applet_authoring_previews",
        "t.signed_request#>>'{basis,effective_scope,realm_id}'=$1",
    ),
    ("applet_authoring_completions", "t.realm_id=$1"),
    (
        "applet_authoring_units",
        "EXISTS(SELECT 1 FROM jsonb_array_elements(t.committed_event_refs) r WHERE r#>>'{stream_ref,realm_id}'=$1)",
    ),
    ("event_approval_private_audit", "t.realm_id=$1"),
    (
        "capability_quota_counters",
        "EXISTS(SELECT 1 FROM capability_grant_current_states g WHERE g.realm_id=$1 AND g.grant_id=t.grant_id)",
    ),
    (
        "capability_quota_buckets",
        "EXISTS(SELECT 1 FROM capability_grant_current_states g WHERE g.realm_id=$1 AND g.grant_id=t.grant_id)",
    ),
    (
        "capability_quota_consumptions",
        "EXISTS(SELECT 1 FROM capability_grant_current_states g WHERE g.realm_id=$1 AND g.grant_id=t.grant_id)",
    ),
    (
        "mls_key_packages",
        "t.owner_actor_id#>>'{realm_actor_id,realm_id}'=$1",
    ),
    ("keypackage_claim_sources", "t.governing_realm_id=$1"),
    ("realm_keypackage_claim_sources", "t.governing_realm_id=$1"),
    (
        "keypackage_claim_attempts",
        "EXISTS(SELECT 1 FROM keypackage_claim_sources s WHERE s.governing_realm_id=$1 AND s.source_id=t.source_id AND s.claim_request_token=t.claim_request_token)",
    ),
    (
        "peer_keypackage_claims",
        "EXISTS(SELECT 1 FROM keypackage_claim_sources s WHERE s.governing_realm_id=$1 AND s.source_id=t.source_id AND s.claim_request_token=t.claim_request_token) OR EXISTS(SELECT 1 FROM mls_key_packages k WHERE k.owner_actor_id#>>'{realm_actor_id,realm_id}'=$1 AND k.id=t.keypackage_id)",
    ),
    (
        "keypackage_claim_welcome_bindings",
        "EXISTS(SELECT 1 FROM peer_keypackage_claims c JOIN mls_key_packages k ON k.id=c.keypackage_id WHERE k.owner_actor_id#>>'{realm_actor_id,realm_id}'=$1 AND c.source_id=t.source_id AND c.claim_request_token=t.claim_request_token)",
    ),
    (
        "mls_recipient_claim_winners",
        "EXISTS(SELECT 1 FROM keypackage_claim_sources s WHERE s.governing_realm_id=$1 AND s.source_id=t.source_id AND s.claim_request_token=t.claim_request_token)",
    ),
    (
        "mls_claim_entry_finalities",
        "EXISTS(SELECT 1 FROM keypackage_claim_sources s WHERE s.governing_realm_id=$1 AND s.source_id=t.source_id AND s.claim_request_token=t.claim_request_token)",
    ),
    ("realm_claim_issuer_histories", "t.realm_id=$1"),
    ("mls_approval_shortfalls", "t.realm_id=$1"),
    ("mls_admission_clocks", "t.realm_id=$1"),
    ("mls_consumed_proposal_provenance", REALM_MLS_SCOPE),
    ("mls_roster_add_claims", REALM_MLS_SCOPE),
    ("mls_welcome_provenance", REALM_MLS_SCOPE),
    ("mls_removed_leaf_origins", REALM_MLS_SCOPE),
    ("mls_leaf_replacements", REALM_MLS_SCOPE),
    ("mls_membership_departures", REALM_MLS_SCOPE),
    ("mls_endpoint_current_bindings", REALM_MLS_SCOPE),
    ("mls_join_winning_grants", "t.realm_id=$1"),
    ("mls_join_activations", "t.realm_id=$1"),
    (
        "mls_welcome_deliveries",
        "t.delivery_json#>>'{recipient_actor_id,realm_actor_id,realm_id}'=$1",
    ),
    (
        "sync_cursor_handles",
        "t.target#>>'{endpoint,0,realm_actor_id,realm_id}'=$1",
    ),
    (
        "device_message_ack_tokens",
        "t.recipient_device_authorization#>>'{actor_id,realm_actor_id,realm_id}'=$1",
    ),
];

fn original_event_column(table: &str) -> Option<&'static str> {
    match table {
        "stream_commits" | "content_originals" => Some("event_pk"),
        "mls_welcome_deliveries" => Some("commit_event_pk"),
        "applet_managed_creation_service_sources" => Some("provision_event_pk"),
        "idempotency_keys" => Some("source_event_pk"),
        _ => None,
    }
}

fn invalid(detail: impl std::fmt::Display) -> PersistenceError {
    PersistenceError::SchemaViolation(format!("Realm management archive: {detail}"))
}
#[derive(QueryableByName)]
struct JsonRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}
#[derive(QueryableByName)]
struct AuthorityRow {
    #[diesel(sql_type = BigInt)]
    generation: i64,
}
#[derive(QueryableByName)]
struct Pk {
    #[diesel(sql_type = BigInt)]
    pk: i64,
}
#[derive(QueryableByName)]
struct Columns {
    #[diesel(sql_type = Text)]
    columns: String,
    #[diesel(sql_type = Jsonb)]
    names: Value,
    #[diesel(sql_type = Jsonb)]
    json_columns: Value,
}
#[derive(QueryableByName)]
struct RealmRow {
    #[diesel(sql_type = Text)]
    realm_id: String,
}

/// Maintenance takes the same writer cut as admission and handoff. The
/// returned allowlist must constrain the subsequent mutation, so a newly
/// appearing candidate cannot be changed without its Realm lock.
pub(crate) async fn mutable_realms(
    conn: &mut AsyncPgConnection,
    realms: &[String],
) -> PersistenceResult<Vec<String>> {
    let rows=sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=ANY($1) ORDER BY realm_id FOR UPDATE")
        .bind::<Array<Text>,_>(realms).get_results::<RealmRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut result = Vec::new();
    for row in rows {
        let realm = RealmId::new(row.realm_id.clone()).map_err(invalid)?;
        if !is_frozen(conn, &realm).await? {
            result.push(row.realm_id);
        }
    }
    Ok(result)
}

/// Call while holding the Realm authority row, before changing private state.
pub(crate) async fn require_unfrozen(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<()> {
    if is_frozen(conn, realm).await? {
        return Err(PersistenceError::Conflict(
            "temporarily_unavailable: Realm governance is frozen for private handoff".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn is_frozen(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<bool> {
    let row = sql_query("SELECT to_jsonb(EXISTS(SELECT 1 FROM realm_authorities a JOIN stream_commits c ON c.realm_id=a.realm_id AND c.governance_generation=a.generation JOIN canonical_events e ON e.pk=c.event_pk WHERE a.realm_id=$1 AND e.kind='ak.realm.governance_station.change')) AS value")
        .bind::<Text,_>(realm.as_str()).get_result::<JsonRow>(conn).await.map_err(PersistenceError::database)?;
    Ok(row.value != json!(false))
}

async fn frozen_cut(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<(u64, Hash)> {
    let authority =
        sql_query("SELECT generation FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
            .bind::<Text, _>(realm.as_str())
            .get_result::<AuthorityRow>(&mut *conn)
            .await
            .optional()
            .map_err(PersistenceError::database)?
            .ok_or_else(|| invalid("the governing authority has not been imported"))?;
    crate::pcr_private_authority::require_transferable(conn, realm).await?;
    let row = sql_query("SELECT c.commit_json AS value FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm' ORDER BY c.stream_position DESC LIMIT 1")
        .bind::<Text, _>(realm.as_str()).get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let commit: arkret_wire::StreamCommit = serde_json::from_value(row.value).map_err(invalid)?;
    let change = sql_query("SELECT envelope AS value FROM canonical_events WHERE envelope->>'event_id'=$1 AND kind='ak.realm.governance_station.change' AND state='committed'")
        .bind::<Text, _>(commit.event_ref.as_str()).get_result::<JsonRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    let generation = u64::try_from(authority.generation).map_err(invalid)?;
    if change.is_none() || commit.governance_generation != generation {
        return Err(invalid(
            "export requires the actual outgoing terminal change",
        ));
    }
    let rows = sql_query("SELECT DISTINCT ON (stream_key) jsonb_build_object('stream_ref',stream_ref,'stream_position',stream_position,'commit_id',commit_id) AS value FROM stream_commits WHERE realm_id=$1 ORDER BY stream_key,stream_position DESC")
        .bind::<Text, _>(realm.as_str()).get_results::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    let mut heads = rows
        .into_iter()
        .map(|row| {
            serde_json::from_value::<arkret_wire::CommitStreamHead>(row.value).map_err(invalid)
        })
        .collect::<PersistenceResult<Vec<_>>>()?;
    heads.sort_by(|a, b| a.stream_ref.cmp(&b.stream_ref));
    Ok((
        generation,
        Hash::new(arkret_canonical::canonical_sha256(&heads).map_err(invalid)?).map_err(invalid)?,
    ))
}

// Receipts bind the private request by digest. Select by the issued actors too,
// so a missing request or issuer history cannot hide the claim from validation.
const ARCHIVE_CLAIMS: &str = "
    SELECT jsonb_build_object(
        'source_id', c.source_id, 'claim_request_token', c.claim_request_token,
        'has_request', s.governing_realm_id=$1 AND h.realm_id=$1
            AND s.request_body#>>'{target_actor_id,realm_actor_id,realm_id}'=$1
            AND s.request_digest=c.request_digest
            AND issued.body#>>'{claim_receipt,request_digest}'=c.request_digest
    ) AS value
    FROM peer_keypackage_claims c
    LEFT JOIN keypackage_claim_sources s USING (source_id,claim_request_token)
    LEFT JOIN realm_claim_issuer_histories h USING (source_id,claim_request_token)
    CROSS JOIN LATERAL (SELECT COALESCE(c.outcome,h.closed_claim_outcome)) issued(body)
    WHERE issued.body IS NOT NULL AND (
        s.governing_realm_id=$1 OR h.realm_id=$1 OR EXISTS (
            SELECT 1 FROM jsonb_array_elements(issued.body->'claims') entry
            WHERE entry#>>'{actor_id,realm_actor_id,realm_id}'=$1
        )
    )";

#[cfg(test)]
#[tokio::test]
async fn archive_checks_digest_only_claims_even_without_originals() {
    let database = crate::test_database::TestDatabase::lease().await;
    let mut conn = pg_conn(&database.pool()).await.unwrap();
    let fixture = r#"WITH batch(body) AS (
        VALUES ('{"claim_receipt":{"request_digest":"d"},
                  "claims":[{"actor_id":{"realm_actor_id":{"realm_id":"r"}}}]}'::jsonb)
    ), peer_keypackage_claims(source_id,claim_request_token,request_digest,outcome) AS (
        SELECT 'station',token,'d',CASE WHEN token!='closed' THEN body END FROM batch,
            (VALUES ('active'),('closed'),('missing'),('mismatch')) tokens(token)
    ), keypackage_claim_sources(source_id,claim_request_token,request_digest,governing_realm_id,request_body) AS (
        SELECT 'station',token,CASE WHEN token='mismatch' THEN 'other' ELSE 'd' END,'r',
            '{"target_actor_id":{"realm_actor_id":{"realm_id":"r"}}}'::jsonb
        FROM (VALUES ('active'),('closed'),('mismatch')) tokens(token)
    ), realm_claim_issuer_histories(source_id,claim_request_token,realm_id,closed_claim_outcome) AS (
        SELECT 'station',token,'r',CASE WHEN token='closed' THEN body END FROM batch,
            (VALUES ('active'),('closed'),('mismatch')) tokens(token)
    ) "#;
    let query = format!("{fixture}{ARCHIVE_CLAIMS} ORDER BY c.claim_request_token");
    let rows = sql_query(&query)
        .bind::<Text, _>("r")
        .get_results::<JsonRow>(&mut conn)
        .await
        .unwrap();
    let checks: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row.value["claim_request_token"].as_str().unwrap(),
                row.value["has_request"] == json!(true),
            )
        })
        .collect();
    assert_eq!(
        checks,
        [
            ("active", true),
            ("closed", true),
            ("mismatch", false),
            ("missing", false)
        ]
    );
    assert!(
        sql_query(query)
            .bind::<Text, _>("other")
            .get_results::<JsonRow>(&mut conn)
            .await
            .unwrap()
            .is_empty()
    );
}

async fn state(conn: &mut AsyncPgConnection, realm: &RealmId) -> PersistenceResult<Value> {
    sql_query("SET LOCAL TIME ZONE 'UTC'")
        .execute(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;

    crate::policy_current_states::require_management_governance_cut(conn, realm).await?;
    crate::realm_claim_source::validate_archive(conn, realm).await?;
    crate::mls_keypackage_consume::validate_archive(conn, realm).await?;
    validate_blob_uploads(conn, realm).await?;
    let claims = sql_query(ARCHIVE_CLAIMS)
        .bind::<Text, _>(realm.as_str())
        .get_results::<JsonRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
    for claim in claims {
        if claim.value["has_request"] != json!(true)
            || crate::realm_claim_history::read(
                conn,
                claim.value["source_id"]
                    .as_str()
                    .ok_or_else(|| invalid("claim source missing"))?,
                claim.value["claim_request_token"]
                    .as_str()
                    .ok_or_else(|| invalid("claim id missing"))?,
            )
            .await?
            .is_none()
        {
            return Err(invalid(
                "claim original request or issuing history is absent",
            ));
        }
    }
    let mut tables = serde_json::Map::new();
    for (table, predicate) in TABLES {
        let columns = column_inventory(conn, table).await?;
        let nulls = columns
            .json_columns
            .as_array()
            .ok_or_else(|| invalid("invalid JSON columns"))?
            .iter()
            .map(|name| {
                let name = name.as_str().expect("database column name");
                format!("CASE WHEN t.\"{name}\" IS NULL THEN '{name}'::text END")
            })
            .collect::<Vec<_>>()
            .join(",");
        let source = if *table == "realm_account_device_evidence" {
            "(SELECT a.commit_id,e.evidence_ref,e.authorization_commit_id,e.evidence_json FROM account_device_committed_evidence a JOIN account_device_signer_evidence e ON e.evidence_ref=a.evidence_ref UNION SELECT commit_id,evidence_ref,authorization_commit_id,evidence_json FROM realm_account_device_evidence)"
        } else {
            table
        };
        let rows = sql_query(format!(
            "SELECT to_jsonb(t) || jsonb_build_object('__sql_nulls',array_remove(ARRAY[{nulls}]::text[],NULL)) AS value FROM {source} t WHERE {predicate}"
        ))
        .bind::<Text, _>(realm.as_str())
        .get_results::<JsonRow>(&mut *conn)
        .await
        .map_err(PersistenceError::database)?;
        let mut normalized = Vec::with_capacity(rows.len());
        for row in rows {
            let mut value = row.value;
            if *table == "agent_action_request_terminals" {
                crate::agent_confirmation_admission::validate_archived_decision(realm, &value)?;
            }
            if *table == "key_backups" {
                // These SQL generated projections are recomputed from the
                // complete original payload on import, never portable inputs.
                let object = value
                    .as_object_mut()
                    .ok_or_else(|| invalid("invalid backup row"))?;
                for column in [
                    "backup_kind",
                    "metadata",
                    "series_actor_id",
                    "series_id",
                    "series_sequence",
                ] {
                    object.remove(column);
                }
            }
            if *table == "idempotency_keys" {
                validate_mls_retry_source(conn, realm, &value).await?;
            }
            if *table == "canonical_events" {
                let object = value
                    .as_object_mut()
                    .ok_or_else(|| invalid("invalid Event row"))?;
                object.remove("pk");
                // The local surrogate is recovered from the already installed
                // canonical Realm. It is not part of the portable identity.
                object.remove("realm_pk");
            }
            if let Some(field) = original_event_column(table) {
                let pk = value[field]
                    .as_i64()
                    .ok_or_else(|| invalid("private Commit lacks its original Event"))?;
                let event = sql_query("SELECT envelope AS value FROM canonical_events WHERE pk=$1")
                    .bind::<BigInt, _>(pk)
                    .get_result::<JsonRow>(&mut *conn)
                    .await
                    .map_err(PersistenceError::database)?;
                value[field] = event.value["event_id"].clone();
            }
            normalized.push((
                arkret_canonical::canonical_json_bytes(&value).map_err(invalid)?,
                value,
            ));
        }
        if *table == "realm_account_device_evidence" {
            let mut commits = std::collections::BTreeSet::new();
            if normalized
                .iter()
                .any(|(_, v)| !commits.insert(v["commit_id"].as_str()))
            {
                return Err(invalid(
                    "conflicting local and imported Account Device originals",
                ));
            }
        }
        normalized.sort_by(|a, b| a.0.cmp(&b.0));
        tables.insert(
            (*table).into(),
            Value::Array(normalized.into_iter().map(|(_, value)| value).collect()),
        );
    }
    recipient_pages::validate(realm, &tables)?;
    let owner_transfer_acceptances = owner_transfer::export(conn, realm).await?;
    let mut archive = json!({"format":"realm-management-postgres-v1","realm_id":realm,
        "tables":tables,"owner_transfer_acceptances":owner_transfer_acceptances});
    let cleanup = recovery_scope::export(conn, realm).await?;
    if !cleanup.is_empty() {
        archive["recovery_scope_cleanup"] = Value::Array(cleanup);
    }
    Ok(archive)
}

/// Handoff preserves historical upload authority, even after that Device expires
/// or is revoked. Validate the original authorization, not today's Device current.
async fn validate_blob_uploads(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
) -> PersistenceResult<()> {
    use arkret_wire::{ActorId, CommittedEventFullView, CommittedEventRef, ScopeRef};
    #[derive(QueryableByName)]
    struct UploadRow {
        #[diesel(sql_type = Jsonb)]
        value: Value,
        #[diesel(sql_type = diesel::sql_types::Timestamptz)]
        accepted_at: arkret_canonical::Timestamp,
    }
    let rows = sql_query("SELECT u.accepted_at, jsonb_build_object('binding',to_jsonb(u),'blob',to_jsonb(b),'event',e.envelope,'commit',c.commit_json) AS value FROM realm_actor_blob_uploads u LEFT JOIN blobs b ON b.id=u.blob_ref LEFT JOIN stream_commits c ON c.commit_id=u.authorization_ref->>'commit_id' LEFT JOIN canonical_events e ON e.pk=c.event_pk AND e.state='committed' WHERE u.effective_scope->>'realm_id'=$1")
        .bind::<Text,_>(realm.as_str()).get_results::<UploadRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in rows {
        let binding = &row.value["binding"];
        let scope: ScopeRef =
            serde_json::from_value(binding["effective_scope"].clone()).map_err(invalid)?;
        let actor: ActorId =
            serde_json::from_value(binding["actor_id"].clone()).map_err(invalid)?;
        let reference: CommittedEventRef =
            serde_json::from_value(binding["authorization_ref"].clone()).map_err(invalid)?;
        let accepted_at = row.accepted_at;
        let original = CommittedEventFullView {
            event: serde_json::from_value(row.value["event"].clone()).map_err(invalid)?,
            commit: serde_json::from_value(row.value["commit"].clone()).map_err(invalid)?,
        };
        original.validate_shape().map_err(invalid)?;
        arkret_models_applet::validate_realm_actor_current_writer(
            &arkret_wire::CurrentSelector::RealmActorState {
                actor_id: actor.clone(),
            },
            &original.event,
        )
        .map_err(invalid)?;
        let keys = original
            .event
            .payload
            .get("active_endpoint_keys")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("endpoint roster is absent"))?;
        let actual = CommittedEventRef {
            event_id: original.event.event_id.clone(),
            commit_id: original.commit.commit_id.clone(),
            stream_ref: original.commit.stream_ref.clone(),
            stream_position: original.commit.stream_position,
        };
        if actor
            .as_realm_actor_id()
            .is_none_or(|id| &id.realm_id != realm)
            || scope
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                != realm
            || !matches!(scope, ScopeRef::Realm { .. })
            || actual != reference
            || !keys
                .iter()
                .any(|key| key["device_id"] == binding["device_id"])
            || accepted_at < original.commit.committed_at
            || row.value["blob"]["realm_id"] != json!(realm)
            || row.value["blob"]["uploaded_by"] != json!(actor.to_string())
        {
            return Err(invalid(
                "Blob upload binding differs from its historical authority",
            ));
        }
    }
    let missing = sql_query("SELECT to_jsonb(b.uploaded_by) AS value FROM blobs b LEFT JOIN realm_actor_blob_uploads u ON u.blob_ref=b.id WHERE b.realm_id=$1 AND u.blob_ref IS NULL")
        .bind::<Text,_>(realm.as_str()).get_results::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?;
    for row in missing {
        if row.value.as_str().is_some_and(|raw| {
            serde_json::from_str::<ActorId>(raw)
                .is_ok_and(|actor| actor.as_realm_actor_id().is_some())
        }) {
            return Err(invalid("native Blob has no immutable upload binding"));
        }
    }
    Ok(())
}

// Source/result validation is shared by export and import. A linked row must
// describe its actual terminal Event, never a response-body ownership guess.
async fn validate_mls_retry_source(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    row: &Value,
) -> PersistenceResult<()> {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody;
    use arkret_wire::{AuthorityCommitStatus, AuthoritySubmitResponseBody, Event, EventKind};
    let pk = row["source_event_pk"]
        .as_i64()
        .ok_or_else(|| invalid("MLS retry lacks its actual source Event"))?;
    let source = sql_query("SELECT jsonb_build_object('event',e.envelope,'state',e.state,'reason',e.rejection_reason,'commit',(SELECT c.commit_json FROM stream_commits c WHERE c.event_pk=e.pk)) AS value FROM canonical_events e WHERE e.pk=$1 AND e.realm_id=$2 AND e.kind='ak.mls.commit'")
        .bind::<BigInt,_>(pk).bind::<Text,_>(realm.as_str())
        .get_result::<JsonRow>(&mut *conn).await.map_err(PersistenceError::database)?.value;
    let event: Event = serde_json::from_value(source["event"].clone()).map_err(invalid)?;
    event.validate_for_submit_structural().map_err(invalid)?;
    let actor: arkret_wire::ActorId =
        serde_json::from_value(row["authenticated_actor"].clone()).map_err(invalid)?;
    let _: arkret_wire::UuidV7 =
        serde_json::from_value(row["idempotency_key"].clone()).map_err(invalid)?;
    if event.kind != EventKind::MlsCommit
        || &event
            .require_realm_id()
            .map_err(coland_storage::PersistenceError::wire_validation)?
            != realm
        || &actor != event.actual_signer()
        || row["actor_key"] != json!(actor.canonical_key().map_err(invalid)?)
        || row["operation"] != json!(arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1)
        || row["response_status"] != json!(200)
        || !row["request_hash"].as_str().is_some_and(|value| {
            value.starts_with("sha256:") && Hash::new(value.to_owned()).is_ok()
        })
    {
        return Err(invalid("MLS retry namespace or source binding is invalid"));
    }
    let response: SelfAuthoritySubmitResponseBody =
        serde_json::from_value(row["response_body"].clone()).map_err(invalid)?;
    match response {
        SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        }) if source["state"] == json!("committed")
            && source["commit"] == serde_json::to_value(&commit).map_err(invalid)?
            && commit.event_ref == event.event_id
            && *commit
                .require_realm_id()
                .map_err(coland_storage::PersistenceError::wire_validation)?
                == *realm => {}
        SelfAuthoritySubmitResponseBody::Ordinary(AuthoritySubmitResponseBody::Rejected {
            status: arkret_wire::AuthorityRejectionStatus::Rejected,
            reason_code,
        }) if source["state"] == json!("rejected")
            && source["commit"].is_null()
            && source["reason"] == json!(reason_code) => {}
        _ => {
            return Err(invalid(
                "MLS retry outcome differs from its actual terminal source",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn verify_import(
    conn: &mut AsyncPgConnection,
    manifest: &PrivateHandoffManifest,
) -> PersistenceResult<()> {
    manifest.validate().map_err(invalid)?;
    let (generation, heads) = frozen_cut(conn, &manifest.realm_id).await?;
    if generation != manifest.governance_generation || heads != manifest.final_stream_heads_digest {
        return Err(invalid(
            "manifest differs from the actual imported frozen cut",
        ));
    }
    let actual = state(conn, &manifest.realm_id).await?;
    if arkret_canonical::canonical_sha256(&actual).map_err(invalid)?
        != manifest.state_digest.as_str()
    {
        return Err(invalid(
            "actual durable private state differs from the frozen export",
        ));
    }
    Ok(())
}

impl PgAuthorityCommitStore {
    /// Closed, empty private inventory for exercising transfer admission gates.
    #[cfg(feature = "test-support")]
    pub fn empty_management_archive_for_test(realm: &RealmId) -> Vec<u8> {
        let tables = TABLES
            .iter()
            .map(|(table, _)| ((*table).to_owned(), json!([])))
            .collect::<serde_json::Map<String, Value>>();
        arkret_canonical::canonical_json_bytes(&json!({
            "format":"realm-management-postgres-v1","realm_id":realm,"tables":tables,
            "owner_transfer_acceptances":[]
        }))
        .unwrap()
    }

    /// Only an authenticated operational migration may carry these bytes.
    /// No Applet private key or ordinary Account private state is exported.
    pub async fn export_management_private_state(
        &self,
        realm: &RealmId,
    ) -> PersistenceResult<(PrivateHandoffManifest, Vec<u8>)> {
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            let (generation, heads) = frozen_cut(conn, realm).await?;
            let bytes = arkret_canonical::canonical_json_bytes(&state(conn, realm).await?)
                .map_err(invalid)?;
            let manifest = PrivateHandoffManifest {
                realm_id: realm.clone(),
                governance_generation: generation,
                final_stream_heads_digest: heads,
                nonce: arkret_canonical::base64url_encode(rand::random::<[u8; 32]>()),
                state_digest: Hash::new(arkret_canonical::sha256_digest(&bytes))
                    .map_err(invalid)?,
            };
            manifest.validate().map_err(invalid)?;
            Ok((manifest, bytes))
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }

    /// Insert the closed private inventory without overwriting any conflicting
    /// row. Re-export comparison is inside the same transaction as all inserts.
    pub async fn import_management_private_state(
        &self,
        manifest: &PrivateHandoffManifest,
        bytes: &[u8],
    ) -> PersistenceResult<()> {
        manifest.validate().map_err(invalid)?;
        let archive: Value = serde_json::from_slice(bytes).map_err(invalid)?;
        if arkret_canonical::canonical_json_bytes(&archive).map_err(invalid)? != bytes
            || arkret_canonical::sha256_digest(bytes) != manifest.state_digest.as_str()
            || archive["format"] != "realm-management-postgres-v1"
            || archive["realm_id"] != json!(manifest.realm_id)
            || archive.as_object().is_none_or(|object| {
                object.len() != 4 + usize::from(object.contains_key("recovery_scope_cleanup"))
            })
        {
            return Err(invalid(
                "archive identity, canonical bytes or digest mismatch",
            ));
        }
        let tables = archive["tables"]
            .as_object()
            .ok_or_else(|| invalid("missing private inventory"))?;
        if tables.len() != TABLES.len()
            || TABLES.iter().any(|(table, _)| !tables.contains_key(*table))
        {
            return Err(invalid("unknown or missing private domain"));
        }
        recipient_pages::validate(&manifest.realm_id, tables)?;
        let mut conn = pg_conn(&self.pool).await?;
        conn.transaction::<_, PgTransactionError, _>(async |conn| {
            sql_query("SELECT generation FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
                .bind::<Text, _>(manifest.realm_id.as_str()).get_result::<AuthorityRow>(&mut *conn).await?;
            crate::pcr_private_authority::require_transferable(conn, &manifest.realm_id).await?;
            let realm_pk=sql_query("SELECT pk FROM canonical_realms WHERE wire_id=$1")
                .bind::<Text,_>(manifest.realm_id.as_str()).get_result::<Pk>(&mut *conn).await?.pk;
            for (table,_) in TABLES {
                let columns=column_inventory(conn,table).await?;
                for source in tables[*table].as_array().ok_or_else(|| invalid("private domain is not rows"))? {
                    let mut row=source.clone();
                    if *table=="canonical_events" { row["realm_pk"]=json!(realm_pk); }
                    if let Some(field) = original_event_column(table) {
                        let id=row[field].as_str().ok_or_else(|| invalid("private Commit Event identity missing"))?;
                        let pk=sql_query("SELECT pk FROM canonical_events WHERE envelope->>'event_id'=$1 AND realm_id=$2")
                            .bind::<Text,_>(id).bind::<Text,_>(manifest.realm_id.as_str()).get_result::<Pk>(&mut *conn).await?.pk;
                        row[field]=json!(pk);
                    }
                    if *table=="idempotency_keys" {
                        validate_mls_retry_source(conn, &manifest.realm_id, &row).await?;
                        // A hosting mirror is not the authoritative source row. Only
                        // the exact same complete result may acquire its imported source.
                        sql_query("DELETE FROM idempotency_keys WHERE source_event_pk IS NULL AND actor_key=$1 AND authenticated_actor=$2 AND operation=$3 AND idempotency_key=$4 AND request_hash=$5 AND response_status=$6 AND response_body=$7")
                            .bind::<Text,_>(row["actor_key"].as_str().ok_or_else(|| invalid("MLS retry actor key missing"))?)
                            .bind::<Jsonb,_>(&row["authenticated_actor"])
                            .bind::<Text,_>(row["operation"].as_str().ok_or_else(|| invalid("MLS retry operation missing"))?)
                            .bind::<Text,_>(row["idempotency_key"].as_str().ok_or_else(|| invalid("MLS retry key missing"))?)
                            .bind::<Text,_>(row["request_hash"].as_str().ok_or_else(|| invalid("MLS retry hash missing"))?)
                            .bind::<diesel::sql_types::Integer,_>(200_i32)
                            .bind::<Jsonb,_>(&row["response_body"]).execute(&mut *conn).await?;
                    }
                    let sql_nulls=row.as_object_mut().ok_or_else(|| invalid("private row is not an object"))?
                        .remove("__sql_nulls").ok_or_else(|| invalid("missing SQL null inventory"))?;
                    let null_names=sql_nulls.as_array().ok_or_else(|| invalid("invalid SQL null inventory"))?;
                    let json_names=columns.json_columns.as_array().ok_or_else(|| invalid("invalid JSON column inventory"))?;
                    if null_names.iter().any(|name|!json_names.contains(name)) {
                        return Err(invalid("SQL null inventory names an unknown column").into());
                    }
                    let object=row.as_object().ok_or_else(|| invalid("private row is not an object"))?;
                    let names=columns.names.as_array().ok_or_else(|| invalid("column inventory unavailable"))?;
                    if object.len()!=names.len() || names.iter().any(|name|name.as_str().is_none_or(|name|!object.contains_key(name))) {
                        return Err(invalid("unknown or missing private row column").into());
                    }
                    let projection=names.iter().map(|name| {
                        let key=name.as_str().expect("database column name");
                        if json_names.contains(name) {
                            if null_names.contains(name) { format!("NULL::jsonb AS \"{key}\"") }
                            else { format!("$1->'{key}' AS \"{key}\"") }
                        } else {format!("r.\"{key}\"")}
                    }).collect::<Vec<_>>().join(",");
                    let insert_columns=&columns.columns;
                    let query=format!("INSERT INTO {table} ({insert_columns}) SELECT {projection} FROM jsonb_populate_record(NULL::{table},$1) r ON CONFLICT DO NOTHING");
                    sql_query(query).bind::<Jsonb,_>(&row).execute(&mut *conn).await?;
                }
            }
            owner_transfer::import(conn, &manifest.realm_id, &archive["owner_transfer_acceptances"]).await?;
            if let Some(cleanup) = archive.get("recovery_scope_cleanup") {
                recovery_scope::import(conn, &manifest.realm_id, cleanup).await?;
            }
            verify_import(conn,manifest).await?;
            Ok(())
        }).await.map_err(PgTransactionError::into_persistence)
    }
}

async fn column_inventory(conn: &mut AsyncPgConnection, table: &str) -> PersistenceResult<Columns> {
    sql_query("SELECT string_agg(quote_ident(attname),',' ORDER BY attnum) AS columns,jsonb_agg(attname ORDER BY attnum) AS names,COALESCE(jsonb_agg(attname ORDER BY attnum) FILTER (WHERE atttypid='jsonb'::regtype),'[]'::jsonb) AS json_columns FROM pg_attribute WHERE attrelid=to_regclass($1) AND attnum>0 AND NOT attisdropped AND attidentity='' AND attgenerated=''")
        .bind::<Text,_>(format!("public.{table}")).get_result::<Columns>(conn).await.map_err(PersistenceError::database)
}
