use super::{
    AsyncConnection, BigInt, Binary, Integer, Jsonb, Nullable, OptionalExtension, PersistenceError,
    PersistenceResult, PgPool, PgTransactionError, QueryableByName, RunQueryDsl,
    ServiceIdentitySuccessor, Text, Timestamptz, Value, WebvhDocumentRecord, WebvhLogCommitOutcome,
    WebvhLogRecord, WebvhStore, async_trait, pg_conn, sql_query, webvh_freshness_on_put,
};

fn extract_witness_bytes(method_evidence: &Value) -> PersistenceResult<Option<Vec<u8>>> {
    let candidate = method_evidence
        .get("witness_records")
        .or_else(|| method_evidence.get("did_witness_json"))
        .and_then(Value::as_array)
        .filter(|records| !records.is_empty());
    candidate
        .map(serde_json::to_vec)
        .transpose()
        .map_err(PersistenceError::database)
}

#[derive(QueryableByName)]
struct WitnessBytesRow {
    #[diesel(sql_type = Nullable<Binary>)]
    witness_bytes: Option<Vec<u8>>,
}
pub struct PgWebvhStore {
    pub pool: PgPool,
}

#[derive(QueryableByName)]
struct WebvhDocumentRow {
    #[diesel(sql_type = Text)]
    did: String,
    #[diesel(sql_type = Jsonb)]
    did_document: Value,
    #[diesel(sql_type = Nullable<Text>)]
    key_log_head: Option<String>,
    #[diesel(sql_type = BigInt)]
    sequence: i64,
    #[diesel(sql_type = Jsonb)]
    method_evidence: Value,
    #[diesel(sql_type = Timestamptz)]
    fetched_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    expires_at: arkret_canonical::Timestamp,
    #[diesel(sql_type = Timestamptz)]
    updated_at: arkret_canonical::Timestamp,
}
impl From<WebvhDocumentRow> for WebvhDocumentRecord {
    fn from(row: WebvhDocumentRow) -> Self {
        Self {
            did: row.did,
            did_document: row.did_document,
            key_log_head: row.key_log_head,
            sequence: row.sequence.max(0) as u64,
            method_evidence: row.method_evidence,
            fetched_at: row.fetched_at,
            expires_at: row.expires_at,
            updated_at: row.updated_at,
        }
    }
}
#[derive(QueryableByName)]
struct WebvhLogRow {
    #[diesel(sql_type = Text)]
    event_digest: String,
    #[diesel(sql_type = Text)]
    did: String,
    #[diesel(sql_type = BigInt)]
    sequence: i64,
    #[diesel(sql_type = Jsonb)]
    operation: Value,
    #[diesel(sql_type = Timestamptz)]
    created_at: arkret_canonical::Timestamp,
}
#[derive(QueryableByName)]
struct ServiceIdentityJsonRow {
    #[diesel(sql_type = Jsonb)]
    identity: Value,
}
#[derive(QueryableByName)]
struct WebvhCommitLockRow {
    #[diesel(sql_type = Integer)]
    ok: i32,
}
impl From<WebvhLogRow> for WebvhLogRecord {
    fn from(row: WebvhLogRow) -> Self {
        Self {
            event_digest: row.event_digest,
            did: row.did,
            sequence: row.sequence.max(0) as u64,
            operation: row.operation,
            created_at: row.created_at,
        }
    }
}
#[async_trait]
impl WebvhStore for PgWebvhStore {
    async fn hosted_registration(
        &self,
        did: &str,
    ) -> PersistenceResult<
        Option<(
            arkret_models_identity::PrincipalRegistrationAnchor,
            arkret_canonical::Timestamp,
        )>,
    > {
        #[derive(QueryableByName)]
        struct Original {
            #[diesel(sql_type = Jsonb)]
            registration_anchor: Value,
            #[diesel(sql_type = Timestamptz)]
            created_at: arkret_canonical::Timestamp,
        }
        let mut conn = crate::pg_db(&self.pool);
        sql_query("SELECT registration_anchor,created_at FROM webvh_log_events WHERE did=$1 AND sequence=1 AND registration_anchor IS NOT NULL")
            .bind::<Text,_>(did).get_result::<Original>(&mut conn).await.optional()
            .map_err(PersistenceError::database)?.map(|row| Ok((serde_json::from_value(row.registration_anchor).map_err(PersistenceError::database)?,row.created_at))).transpose()
    }

    async fn get_witness_bytes(&self, did: &str) -> PersistenceResult<Option<Vec<u8>>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT witness_bytes FROM webvh_documents \
             WHERE id = $1 OR (id LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' AND split_part(id, ':', 3) = split_part($1, ':', 3)) \
             ORDER BY sequence DESC LIMIT 1",
        )
        .bind::<Text, _>(did)
        .get_result::<WitnessBytesRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.and_then(|row| row.witness_bytes))
        .map_err(PersistenceError::database)
    }

    async fn get_document(&self, did: &str) -> PersistenceResult<Option<WebvhDocumentRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "WITH head AS ( \
                SELECT operation #>> '{state,id}' AS did, sequence, id AS event_digest, operation->'state' AS state FROM webvh_log_events \
                WHERE did LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' \
                  AND split_part(did, ':', 3) = split_part($1, ':', 3) \
                  AND EXISTS (SELECT 1 FROM webvh_log_events alias \
                              WHERE alias.operation #>> '{state,id}' = $1) \
                ORDER BY sequence DESC LIMIT 1 \
             ) SELECT id AS did, did_document, key_log_head, sequence, method_evidence, \
             fetched_at, expires_at, updated_at \
             FROM webvh_documents WHERE id = COALESCE((SELECT did FROM head), $1) \
               AND (NOT EXISTS (SELECT 1 FROM head) OR \
                    (sequence = (SELECT sequence FROM head) AND key_log_head = (SELECT event_digest FROM head) \
                     AND did_document = (SELECT state FROM head)))",
        )
        .bind::<Text, _>(did)
        .get_result::<WebvhDocumentRow>(&mut conn)
        .await
        .optional()
        .map(|row| row.map(WebvhDocumentRecord::from))
        .map_err(PersistenceError::database)
    }

    async fn get_embedded_webvh_document_by_local_id(
        &self,
        local_id: &str,
        expected_log_url: &str,
    ) -> PersistenceResult<Option<WebvhDocumentRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        #[derive(QueryableByName)]
        struct Candidate {
            #[diesel(sql_type=Text)]
            did: String,
        }
        let expected = url::Url::parse(expected_log_url).map_err(PersistenceError::database)?;
        // Only subjects of retained native entries establish hosting aliases.
        // Neither a resolution-cache row nor alsoKnownAs grants a hosting URL.
        // Load only identifiers until the unique hosted identity is established.
        let station = expected.path() == "/.well-known/did.jsonl";
        let personal = expected.path() == format!("/u/{local_id}/did.jsonl");
        let query = if station {
            "SELECT DISTINCT operation #>> '{state,id}' AS did FROM webvh_log_events
             WHERE $1='service' AND split_part(did,':',3)=(SELECT split_part(identity#>>'{identity,did}',':',3) FROM service_identity WHERE id='self')"
        } else if personal {
            "SELECT did FROM webvh_log_events WHERE registration_anchor IS NOT NULL AND split_part(did,':',3)=$1"
        } else {
            "SELECT DISTINCT operation #>> '{state,id}' AS did FROM webvh_log_events WHERE right(operation #>> '{state,id}', char_length($1) + 7) = ':webvh:' || $1"
        };
        let candidates = sql_query(query)
            .bind::<Text, _>(local_id)
            .load::<Candidate>(&mut conn)
            .await
            .map_err(PersistenceError::database)?;
        let mut hosted = None;
        let mut hosted_core = None;
        for candidate in candidates {
            let matches = arkret_wire::Did::new(candidate.did.clone())
                .ok()
                .and_then(|did| arkret_identity::DidWebvhResolver::log_url(&did).ok())
                .and_then(|url| url::Url::parse(&url).ok())
                .is_some_and(|url| {
                    url == expected || ((personal || station) && url.origin() == expected.origin())
                });
            if matches {
                let did = arkret_wire::Did::new(&candidate.did)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                let core = arkret_wire::project_did_to_core_id(&did)
                    .map_err(|error| PersistenceError::SchemaViolation(error.to_string()))?;
                if hosted_core.as_ref().is_some_and(|prior| prior != &core) {
                    return Err(PersistenceError::Conflict(
                        "ambiguous local DID hosting".into(),
                    ));
                }
                hosted_core = Some(core);
                hosted = Some(candidate.did);
            }
        }
        let Some(hosted) = hosted else {
            return Ok(None);
        };
        drop(conn);
        self.get_document(&hosted).await
    }

    async fn put_document(&self, record: WebvhDocumentRecord) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        // Writes are ingestion: stamp freshness evidence with "now"
        // (`fetched_at = now`, `expires_at = now + high-risk baseline TTL`).
        let (fetched_at, expires_at) = webvh_freshness_on_put();
        let witness_bytes = extract_witness_bytes(&record.method_evidence)?;
        sql_query(
            "INSERT INTO webvh_documents \
             (id, did_document, key_log_head, sequence, method_evidence, \
              fetched_at, expires_at, updated_at, witness_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (id) DO UPDATE SET \
                did_document = EXCLUDED.did_document, \
                key_log_head = EXCLUDED.key_log_head, \
                sequence = EXCLUDED.sequence, \
                method_evidence = EXCLUDED.method_evidence, \
                fetched_at = EXCLUDED.fetched_at, \
                expires_at = EXCLUDED.expires_at, \
                updated_at = EXCLUDED.updated_at, \
                witness_bytes = EXCLUDED.witness_bytes",
        )
        .bind::<Text, _>(&record.did)
        .bind::<Jsonb, _>(&record.did_document)
        .bind::<Nullable<Text>, _>(&record.key_log_head)
        .bind::<BigInt, _>(record.sequence as i64)
        .bind::<Jsonb, _>(&record.method_evidence)
        .bind::<Timestamptz, _>(fetched_at)
        .bind::<Timestamptz, _>(expires_at)
        .bind::<Timestamptz, _>(record.updated_at)
        .bind::<Nullable<Binary>, _>(witness_bytes)
        .execute(&mut conn)
        .await
        .map(|_| ())
        .map_err(PersistenceError::database)
    }

    async fn append_log_event(&self, event: WebvhLogRecord) -> PersistenceResult<()> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "INSERT INTO webvh_log_events \
             (id, did, sequence, operation, created_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind::<Text, _>(&event.event_digest)
        .bind::<Text, _>(&event.did)
        .bind::<BigInt, _>(event.sequence as i64)
        .bind::<Jsonb, _>(&event.operation)
        .bind::<Timestamptz, _>(event.created_at)
        .execute(&mut conn)
        .await
        .map(|_| ())
        .map_err(PersistenceError::database)
    }

    async fn list_log_events(&self, did: &str) -> PersistenceResult<Vec<WebvhLogRecord>> {
        let mut conn = crate::pg_db(&self.pool);
        sql_query(
            "SELECT id AS event_digest, did, sequence, operation, created_at \
             FROM webvh_log_events WHERE (did = $1 OR (did LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' AND split_part(did, ':', 3) = split_part($1, ':', 3))) ORDER BY sequence ASC, id ASC",
        )
        .bind::<Text, _>(did)
        .load::<WebvhLogRow>(&mut conn)
        .await
        .map(|rows| rows.into_iter().map(WebvhLogRecord::from).collect())
        .map_err(PersistenceError::database)
    }

    async fn page_log_events(
        &self,
        did: &str,
        after: Option<(u64, &str)>,
        through: Option<u64>,
        limit: u16,
    ) -> PersistenceResult<(u64, Vec<WebvhLogRecord>)> {
        #[derive(QueryableByName)]
        struct PageEntry {
            #[diesel(embed)]
            event: WebvhLogRow,
            #[diesel(sql_type = BigInt)]
            through: i64,
        }
        let (after_sequence, after_id) = match after {
            Some((sequence, id)) => (
                i64::try_from(sequence).map_err(PersistenceError::database)?,
                id,
            ),
            None => (-1, ""),
        };
        let through = through
            .map(i64::try_from)
            .transpose()
            .map_err(PersistenceError::database)?;
        let mut conn = crate::pg_db(&self.pool);
        let rows = sql_query(
            "WITH history AS NOT MATERIALIZED (SELECT id, did, sequence, operation, created_at FROM webvh_log_events
              WHERE (did = $1 OR (did LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' AND split_part(did, ':', 3) = split_part($1, ':', 3)))),
              boundary AS (SELECT COALESCE($4, (SELECT MAX(sequence) FROM history)) AS through)
              SELECT id AS event_digest, did, sequence, operation, created_at, through FROM history CROSS JOIN boundary
              WHERE (sequence, id) > ($2, $3) AND sequence <= through ORDER BY sequence, id LIMIT $5",
        )
        .bind::<Text,_>(did).bind::<BigInt,_>(after_sequence).bind::<Text,_>(after_id)
        .bind::<Nullable<BigInt>,_>(through).bind::<BigInt,_>(i64::from(limit)).load::<PageEntry>(&mut conn)
        .await.map_err(PersistenceError::database)?;
        let through = rows.first().map(|row| row.through).or(through).unwrap_or(0);
        Ok((
            u64::try_from(through).map_err(PersistenceError::database)?,
            rows.into_iter().map(|row| row.event.into()).collect(),
        ))
    }

    async fn ingest_verified_history(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
    ) -> PersistenceResult<WebvhLogCommitOutcome> {
        self.ingest_complete_history(expected_current_head, document)
            .await
    }

    async fn commit_log_operation(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
        event: WebvhLogRecord,
        service_identity: Option<ServiceIdentitySuccessor>,
    ) -> PersistenceResult<WebvhLogCommitOutcome> {
        if document.did != event.did
            || document.sequence != event.sequence
            || document.key_log_head.as_deref() != Some(event.event_digest.as_str())
        {
            return Ok(WebvhLogCommitOutcome::Conflict);
        }
        let native_did = arkret_wire::Did::new(event.did.clone())
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        let core = arkret_wire::project_did_to_core_id(&native_did)
            .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
        if event.operation.pointer("/state/id").and_then(Value::as_str) != Some(event.did.as_str())
        {
            return Ok(WebvhLogCommitOutcome::Conflict);
        }
        let identity_values = if let Some(transition) = service_identity {
            if let Some(expected) = &transition.expected {
                expected
                    .validate()
                    .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
                if expected.identity.service_id != core
                    || expected_current_head.as_deref()
                        != Some(expected.identity.log_head_digest.as_str())
                {
                    return Ok(WebvhLogCommitOutcome::Conflict);
                }
            } else if event.sequence != 1 || expected_current_head.is_some() {
                return Ok(WebvhLogCommitOutcome::Conflict);
            }
            transition
                .next
                .validate()
                .map_err(|e| PersistenceError::SchemaViolation(e.to_string()))?;
            if transition.next.identity.did.as_str() != event.did
                || transition.next.identity.service_id != core
                || transition.next.identity.version_id
                    != event
                        .operation
                        .get("versionId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                || transition.next.identity.log_head_digest.as_str() != event.event_digest
                || serde_json::to_value(&transition.next.did_document)
                    .map_err(PersistenceError::database)?
                    != document.did_document
            {
                return Ok(WebvhLogCommitOutcome::Conflict);
            }
            Some((
                transition
                    .expected
                    .map(serde_json::to_value)
                    .transpose()
                    .map_err(PersistenceError::database)?,
                serde_json::to_value(&transition.next).map_err(PersistenceError::database)?,
            ))
        } else {
            None
        };
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<WebvhLogCommitOutcome, PgTransactionError, _>(async move |conn| {
                let lock = sql_query(
                    "SELECT 1 AS ok FROM (SELECT pg_advisory_xact_lock(hashtextextended($1, 0))) AS held",
                )
                .bind::<Text, _>(core.as_str())
                .get_result::<WebvhCommitLockRow>(&mut *conn)
                .await.map_err(PersistenceError::database)?;
                let _ = lock.ok;

                let current = sql_query(
                    "WITH head AS (SELECT operation #>> '{state,id}' AS did FROM webvh_log_events \
                     WHERE (did=$1 OR (did LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' AND split_part(did, ':', 3)=split_part($1, ':', 3))) ORDER BY sequence DESC LIMIT 1) \
                     SELECT id AS did, did_document, key_log_head, sequence, method_evidence, \
                     fetched_at, expires_at, updated_at \
                     FROM webvh_documents WHERE id=COALESCE((SELECT did FROM head),$1) FOR UPDATE",
                )
                .bind::<Text, _>(&event.did)
                .get_result::<WebvhDocumentRow>(&mut *conn)
                .await
                .optional().map_err(PersistenceError::database)?;
                let existing_events = sql_query(
                    "SELECT id AS event_digest, did, sequence, operation, created_at \
                     FROM webvh_log_events WHERE (did = $1 OR (did LIKE 'did:webvh:%' AND $1 LIKE 'did:webvh:%' AND split_part(did, ':', 3) = split_part($1, ':', 3))) ORDER BY sequence ASC, id ASC FOR UPDATE",
                )
                .bind::<Text, _>(&event.did)
                .load::<WebvhLogRow>(&mut *conn)
                .await.map_err(PersistenceError::database)?;
                let identity_current = if let Some((expected, next)) = &identity_values {
                    let row = sql_query("SELECT identity FROM service_identity WHERE id='self' FOR UPDATE")
                        .get_result::<ServiceIdentityJsonRow>(&mut *conn)
                        .await.optional().map_err(PersistenceError::database)?;
                    match row.map(|row| row.identity) {
                        None if expected.is_none() => Some(false),
                        Some(value) if expected.as_ref()==Some(&value) => Some(false),
                        Some(value) if value == *next => Some(true),
                        _ => return Ok(WebvhLogCommitOutcome::Conflict),
                    }
                } else { None };
                let version_id = event
                    .operation
                    .get("versionId")
                    .and_then(Value::as_str);
                if let Some(existing) = existing_events.iter().find(|existing| {
                    existing.sequence.max(0) as u64 == event.sequence
                        || version_id.is_some_and(|version_id| {
                            existing
                                .operation
                                .get("versionId")
                                .and_then(Value::as_str)
                                == Some(version_id)
                        })
                }) {
                    return Ok(if existing.event_digest == event.event_digest
                        && existing.operation == event.operation
                        && identity_current.is_none_or(|already_next| already_next)
                    {
                        WebvhLogCommitOutcome::Duplicate
                    } else {
                        WebvhLogCommitOutcome::Conflict
                    });
                }
                let Some(expected_seq) = current.as_ref().map_or(Some(1), |record| {
                    (record.sequence.max(0) as u64).checked_add(1)
                }) else {
                    return Ok(WebvhLogCommitOutcome::Conflict);
                };
                let stored_state_matches_log = match (current.as_ref(), existing_events.last()) {
                    (None, None) => true,
                    (Some(document), Some(head)) => {
                        document.sequence.max(0) as u64 == head.sequence.max(0) as u64
                            && document.key_log_head.as_deref()
                                == Some(head.event_digest.as_str())
                            && head.operation.get("state") == Some(&document.did_document)
                    }
                    _ => false,
                };
                if current.as_ref().is_some_and(|row|row.did!=event.did) {
                    let mut chain=existing_events.iter().map(|row|row.operation.clone()).collect::<Vec<_>>();chain.push(event.operation.clone());
                    if arkret_identity::verify_did_webvh_v1_chain(&native_did,&chain).is_err(){return Ok(WebvhLogCommitOutcome::Conflict);}
                }
                let current_head = current.and_then(|record| record.key_log_head);
                if !stored_state_matches_log
                    || current_head != expected_current_head
                    || event.sequence != expected_seq
                    || identity_current == Some(true)
                {
                    return Ok(WebvhLogCommitOutcome::Conflict);
                }

                let inserted = sql_query(
                    "INSERT INTO webvh_log_events \
                     (id, did, sequence, operation, created_at, registration_anchor) VALUES ($1, $2, $3, $4, $5, $6) \
                     ON CONFLICT (lower(split_part(did, ':', 4)), split_part(did, ':', 6)) WHERE registration_anchor IS NOT NULL DO NOTHING",
                )
                .bind::<Text, _>(&event.event_digest)
                .bind::<Text, _>(&event.did)
                .bind::<BigInt, _>(event.sequence as i64)
                .bind::<Jsonb, _>(&event.operation)
                .bind::<Timestamptz, _>(event.created_at)
                .bind::<Nullable<Jsonb>,_>(document.method_evidence.get("registration_anchor"))
                .execute(&mut *conn)
                .await.map_err(PersistenceError::database)?;
                if inserted == 0 { return Ok(WebvhLogCommitOutcome::Conflict); }
                let (fetched_at, expires_at) = webvh_freshness_on_put();
                let witness_bytes = extract_witness_bytes(&document.method_evidence)?;
                sql_query(
                    "INSERT INTO webvh_documents \
                     (id, did_document, key_log_head, sequence, method_evidence, \
                      fetched_at, expires_at, updated_at, witness_bytes) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                     ON CONFLICT (id) DO UPDATE SET \
                        did_document = EXCLUDED.did_document, \
                        key_log_head = EXCLUDED.key_log_head, \
                        sequence = EXCLUDED.sequence, \
                        method_evidence = EXCLUDED.method_evidence, \
                        fetched_at = EXCLUDED.fetched_at, \
                        expires_at = EXCLUDED.expires_at, \
                        updated_at = EXCLUDED.updated_at, \
                        witness_bytes = EXCLUDED.witness_bytes",
                )
                .bind::<Text, _>(&document.did)
                .bind::<Jsonb, _>(&document.did_document)
                .bind::<Nullable<Text>, _>(&document.key_log_head)
                .bind::<BigInt, _>(document.sequence as i64)
                .bind::<Jsonb, _>(&document.method_evidence)
                .bind::<Timestamptz, _>(fetched_at)
                .bind::<Timestamptz, _>(expires_at)
                .bind::<Timestamptz, _>(document.updated_at)
                .bind::<Nullable<Binary>, _>(witness_bytes)
                .execute(&mut *conn)
                .await.map_err(PersistenceError::database)?;
                if let Some((expected, next)) = identity_values {
                    let updated = if let Some(expected) = expected {sql_query("UPDATE service_identity SET identity=$2 WHERE id='self' AND identity=$1")
                        .bind::<Jsonb, _>(expected)
                        .bind::<Jsonb, _>(next)
                        .execute(&mut *conn).await.map_err(PersistenceError::database)?
                    } else {
                        sql_query("INSERT INTO service_identity(id, identity) VALUES ('self',$1) ON CONFLICT(id) DO NOTHING")
                            .bind::<Jsonb,_>(next).execute(&mut *conn).await.map_err(PersistenceError::database)?
                    };
                    if updated != 1 {
                        return Err(PersistenceError::Conflict("service identity CAS failed after WebVH successor".to_owned()).into());
                    }
                }
                Ok(WebvhLogCommitOutcome::Accepted)
        })
        .await
        .map_err(PgTransactionError::into_persistence)
    }
}

impl PgWebvhStore {
    async fn ingest_complete_history(
        &self,
        expected_current_head: Option<String>,
        document: WebvhDocumentRecord,
    ) -> PersistenceResult<WebvhLogCommitOutcome> {
        let invalid = |error: String| PersistenceError::SchemaViolation(error);
        let did = arkret_wire::Did::new(&document.did).map_err(|e| invalid(e.to_string()))?;
        let core = arkret_wire::project_did_to_core_id(&did).map_err(|e| invalid(e.to_string()))?;
        let evidence: arkret_models_identity::ResolutionMethodHistoryEvidence =
            serde_json::from_value(document.method_evidence.clone())
                .map_err(|e| invalid(e.to_string()))?;
        evidence
            .validate_shape()
            .map_err(|e| invalid(e.to_string()))?;
        let arkret_models_identity::ResolutionMethodHistoryEvidence::WebvhLog {
            log_entries,
            witness_records,
            ..
        } = evidence
        else {
            return Err(invalid(
                "native history ingestion requires WebVH log evidence".into(),
            ));
        };
        let normalized: arkret_identity::W3cDidDocument =
            serde_json::from_value(document.did_document.clone())
                .map_err(|e| invalid(e.to_string()))?;
        if normalized.id != did
            || log_entries.last().and_then(|entry| entry.get("state"))
                != Some(&document.did_document)
        {
            return Err(invalid(
                "native history does not terminate at the supplied document".into(),
            ));
        }
        // The SDK verifies the frozen originals and derives the boundary, document
        // digest, terminal approvals and digest of the exact sparse proof records.
        let rebuilt = arkret_identity::build_webvh_method_history_evidence(
            &normalized,
            log_entries,
            witness_records,
        )
        .map_err(|e| invalid(e.to_string()))?;
        if serde_json::to_value(&rebuilt).map_err(|e| invalid(e.to_string()))?
            != document.method_evidence
        {
            return Err(invalid(
                "native evidence receipt differs from verified history".into(),
            ));
        }
        let arkret_models_identity::ResolutionMethodHistoryEvidence::WebvhLog {
            log_entries,
            witness_records,
            ..
        } = rebuilt
        else {
            return Err(invalid("expected verified WebVH history".into()));
        };
        let witness_bytes_vec = (!witness_records.is_empty())
            .then(|| serde_json::to_vec(&witness_records))
            .transpose()
            .map_err(|e| invalid(e.to_string()))?;
        let mut events = Vec::with_capacity(log_entries.len());
        for (index, raw) in log_entries.into_iter().enumerate() {
            let entry: arkret_identity::DidWebvhLogEntry =
                serde_json::from_value(raw.clone()).map_err(|e| invalid(e.to_string()))?;
            events.push(WebvhLogRecord {
                event_digest: arkret_canonical::canonical_sha256(&raw)
                    .map_err(|e| invalid(e.to_string()))?,
                did: entry
                    .state
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| invalid("native entry omits its original DID".into()))?
                    .to_owned(),
                sequence: index as u64 + 1,
                operation: raw,
                created_at: entry.version_created_at,
            });
        }
        if events.is_empty()
            || document.sequence != events.len() as u64
            || document.key_log_head.as_deref() != events.last().map(|e| e.event_digest.as_str())
        {
            return Err(invalid(
                "native ingestion document differs from verified complete history".into(),
            ));
        }
        let mut conn = pg_conn(&self.pool)
            .await
            .map_err(PersistenceError::database)?;
        conn.transaction::<WebvhLogCommitOutcome, PgTransactionError, _>(async move |conn| {
            let lock = sql_query("SELECT 1 AS ok FROM (SELECT pg_advisory_xact_lock(hashtextextended($1, 0))) AS held")
                .bind::<Text,_>(core.as_str()).get_result::<WebvhCommitLockRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            let _ = lock.ok;
            let current = sql_query("WITH head AS (SELECT operation #>> '{state,id}' AS did FROM webvh_log_events WHERE (did=$1 OR (did LIKE 'did:webvh:%' AND split_part(did, ':', 3)=split_part($1, ':', 3))) ORDER BY sequence DESC LIMIT 1) SELECT id AS did,did_document,key_log_head,sequence,method_evidence,fetched_at,expires_at,updated_at FROM webvh_documents WHERE id=COALESCE((SELECT did FROM head),$1) FOR UPDATE")
                .bind::<Text,_>(&document.did).get_result::<WebvhDocumentRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
            if current.as_ref().and_then(|row|row.key_log_head.as_ref()) != expected_current_head.as_ref()
                || current.as_ref().is_some_and(|row| {
                    let prior = usize::try_from(row.sequence).ok().and_then(|sequence|sequence.checked_sub(1)).and_then(|index|events.get(index));
                    !prior.is_some_and(|prior|prior.event_digest.as_str()==row.key_log_head.as_deref().unwrap_or_default() && prior.operation.get("state")==Some(&row.did_document))
                }) {
                return Ok(WebvhLogCommitOutcome::Conflict);
            }
            let existing = sql_query("SELECT id AS event_digest,did,sequence,operation,created_at FROM webvh_log_events WHERE (did=$1 OR (did LIKE 'did:webvh:%' AND split_part(did, ':', 3)=split_part($1, ':', 3))) ORDER BY sequence ASC,id ASC FOR UPDATE")
                .bind::<Text,_>(&document.did).load::<WebvhLogRow>(&mut *conn).await.map_err(PersistenceError::database)?;
            if existing.len() > events.len() || existing.iter().zip(&events).any(|(old,new)|old.sequence != new.sequence as i64 || old.event_digest != new.event_digest || old.operation != new.operation) {
                return Ok(WebvhLogCommitOutcome::Conflict);
            }
            // Replaying the same pair cannot manufacture a new observation,
            // even when an envelope has been reissued around it.
            if existing.len() == events.len() && current.as_ref().is_some_and(|row| {
                row.sequence == document.sequence as i64
                    && row.key_log_head == document.key_log_head
                    && row.method_evidence.get("witness_records") == document.method_evidence.get("witness_records")
            }) {
                return Ok(WebvhLogCommitOutcome::Duplicate);
            }
            for event in events.iter().skip(existing.len()) {
                let count = sql_query("INSERT INTO webvh_log_events(id,did,sequence,operation,created_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO UPDATE SET id=EXCLUDED.id WHERE webvh_log_events.did=EXCLUDED.did AND webvh_log_events.sequence=EXCLUDED.sequence AND webvh_log_events.operation=EXCLUDED.operation")
                    .bind::<Text,_>(&event.event_digest).bind::<Text,_>(&event.did).bind::<BigInt,_>(event.sequence as i64).bind::<Jsonb,_>(&event.operation).bind::<Timestamptz,_>(event.created_at)
                    .execute(&mut *conn).await.map_err(PersistenceError::database)?;
                if count != 1 { return Err(PersistenceError::Conflict("native history ingestion collided with another original".into()).into()); }
            }
            let (fetched_at,expires_at) = webvh_freshness_on_put();
            sql_query("INSERT INTO webvh_documents(id,did_document,key_log_head,sequence,method_evidence,fetched_at,expires_at,updated_at,witness_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(id) DO UPDATE SET did_document=EXCLUDED.did_document,key_log_head=EXCLUDED.key_log_head,sequence=EXCLUDED.sequence,method_evidence=EXCLUDED.method_evidence,fetched_at=EXCLUDED.fetched_at,expires_at=EXCLUDED.expires_at,updated_at=EXCLUDED.updated_at,witness_bytes=EXCLUDED.witness_bytes")
                .bind::<Text,_>(&document.did).bind::<Jsonb,_>(&document.did_document).bind::<Nullable<Text>,_>(&document.key_log_head).bind::<BigInt,_>(document.sequence as i64).bind::<Jsonb,_>(&document.method_evidence).bind::<Timestamptz,_>(fetched_at).bind::<Timestamptz,_>(expires_at).bind::<Timestamptz,_>(fetched_at).bind::<Nullable<Binary>,_>(witness_bytes_vec)
                .execute(&mut *conn).await.map_err(PersistenceError::database)?;
            Ok(WebvhLogCommitOutcome::Accepted)
        }).await.map_err(PgTransactionError::into_persistence)
    }
}
