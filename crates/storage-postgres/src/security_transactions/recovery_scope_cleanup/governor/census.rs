//! Governor-local recovery pages. The caller holds the authority and group writer locks.
use arkret_models_crypto::{
    ContentRecoveryCensusCommitment as Commitment, ContentRecoveryScopeCleanupStaged,
    ContentScopeCleanupStagedState,
};
use arkret_models_kernel::content_history::ContentRecoveryScopeCleanupFinalize as Finalize;
use sha2::digest::common::hazmat::{SerializableState, SerializedState};
use sha2::{Digest, Sha256};

use super::*;

const CAPACITY: u64 = 64 * 1024 * 1024;
const REQUEST: usize = 8 * 1024 * 1024;

fn minimum(count: u64, width: u64) -> u64 {
    if count == 0 {
        2
    } else {
        count.saturating_mul(width + 1).saturating_add(1)
    }
}
fn invalid() -> PersistenceError {
    PersistenceError::Conflict("failed_precondition: census page order".into())
}
fn missing() -> PersistenceError {
    PersistenceError::Conflict("failed_precondition: census_page_missing".into())
}
fn duplicate() -> PersistenceError {
    PersistenceError::Conflict("duplicate_conflict: census commitment or page differs".into())
}
fn staged() -> Response {
    Response::Staged(ContentRecoveryScopeCleanupStaged {
        state: ContentScopeCleanupStagedState::Staged,
    })
}

#[derive(diesel::QueryableByName)]
struct Tail {
    #[diesel(sql_type=BigInt)]
    next_start_index: i64,
    #[diesel(sql_type=BigInt)]
    cumulative_jcs_bytes: i64,
    #[diesel(sql_type=Binary)]
    last_item_jcs_bytes: Vec<u8>,
    #[diesel(sql_type=Binary)]
    running_sha256_state: Vec<u8>,
    #[diesel(sql_type=Binary)]
    page_bytes: Vec<u8>,
}
async fn tail(
    conn: &mut AsyncPgConnection,
    key: &str,
    second: bool,
    start: Option<i64>,
) -> PersistenceResult<Option<Tail>> {
    sql_query("SELECT next_start_index,cumulative_jcs_bytes,last_item_jcs_bytes,running_sha256_state,page_bytes
 FROM recovery_census_pages WHERE intent_key=$1 AND superseded=$2 AND ($3::bigint IS NULL OR start_index=$3)
 ORDER BY start_index DESC LIMIT 1")
 .bind::<Text,_>(key).bind::<diesel::sql_types::Bool,_>(second).bind::<Nullable<BigInt>,_>(start)
 .get_result(conn).await.optional().map_err(PersistenceError::database)
}
async fn remove(conn: &mut AsyncPgConnection, key: &str) -> PersistenceResult<()> {
    sql_query("DELETE FROM recovery_census_leases WHERE intent_key=$1")
        .bind::<Text, _>(key)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(())
}
pub(super) async fn clear(conn: &mut AsyncPgConnection, s: &Source) -> PersistenceResult<()> {
    let id = s.attestation.intent_digest().map_err(unavailable)?;
    let removed = sql_query(
        "DELETE FROM recovery_census_leases WHERE intent_key=$1 RETURNING commitment AS payload",
    )
    .bind::<Text, _>(id.as_str())
    .get_result::<JsonPayloadRow>(conn)
    .await
    .optional()
    .map_err(PersistenceError::database)?;
    if removed.is_some_and(|r| r.payload != json!(s.attestation.census_commitment)) {
        return Err(duplicate());
    }
    Ok(())
}
async fn capacity_error(conn: &mut AsyncPgConnection, key: &str) -> PersistenceResult<Response> {
    remove(conn, key).await?;
    Err(PersistenceError::Conflict(
        "payload_too_large: census_staging_capacity_exceeded".into(),
    ))
}
fn encoded<T: serde::Serialize>(items: &[T]) -> PersistenceResult<Vec<Vec<u8>>> {
    items
        .iter()
        .map(|v| arkret_canonical::canonical_json_bytes(v).map_err(unavailable))
        .collect()
}
pub(super) async fn stage(
    conn: &mut AsyncPgConnection,
    req: &Request,
    caller: &DidCoreId,
    g: &Governor<'_>,
    scope: &str,
) -> PersistenceResult<Response> {
    let (intent, from, to, generation, c, second, start, items) = match req {
        Request::Predecessors(p) => (
            &p.intent,
            &p.source_service_id,
            &p.destination_service_id,
            p.governance_generation,
            &p.census_commitment,
            false,
            p.start_index,
            encoded(&p.items)?,
        ),
        Request::Superseded(p) => (
            &p.intent,
            &p.source_service_id,
            &p.destination_service_id,
            p.governance_generation,
            &p.census_commitment,
            true,
            p.start_index,
            encoded(&p.items)?,
        ),
        _ => return Err(invalid()),
    };
    if from != caller || to != g.service || generation != g.generation || items.is_empty() {
        return Err(invalid());
    }
    let generation = i64::try_from(generation).map_err(unavailable)?;
    let genesis = intent.inventory_entry.genesis_event_ref.as_str();
    let id = intent.intent_digest().map_err(unavailable)?;
    let key = id.as_str();
    let bytes = arkret_canonical::canonical_json_bytes(req).map_err(unavailable)?;
    let start = i64::try_from(start).map_err(unavailable)?;
    let accepted = accepted(conn, key).await?;
    if let Some((_, _, commitment)) = accepted {
        if c != &commitment {
            return Err(duplicate());
        }
        return Err(invalid());
    }
    sql_query("DELETE FROM recovery_census_leases WHERE scope_key=$1 AND genesis_id=$2 AND (lease_expires_at<=clock_timestamp() OR generation<>$3)")
 .bind::<Text,_>(scope).bind::<Text,_>(genesis).bind::<BigInt,_>(generation).execute(&mut *conn).await.map_err(PersistenceError::database)?;
    let lease=sql_query("SELECT jsonb_build_array(intent_key,commitment,ceil(extract(epoch FROM lease_expires_at-clock_timestamp()))) AS payload
 FROM recovery_census_leases WHERE scope_key=$1 AND genesis_id=$2 FOR UPDATE")
 .bind::<Text,_>(scope).bind::<Text,_>(genesis).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?;
    if let Some(r) = &lease
        && r.payload[0] == key
        && r.payload[1] != json!(c)
    {
        return Err(duplicate());
    }
    if minimum(c.predecessor_count, 55).saturating_add(minimum(c.superseded_count, 172)) > CAPACITY
    {
        return capacity_error(conn, key).await;
    }
    if let Some(old) = tail(conn, key, second, Some(start)).await? {
        return if old.page_bytes == bytes {
            Ok(staged())
        } else {
            Err(duplicate())
        };
    }
    let other = tail(conn, key, !second, None).await?;
    let prev = tail(conn, key, second, None).await?;
    if start != prev.as_ref().map_or(0, |p| p.next_start_index)
        || second && other.as_ref().map_or(0, |p| p.next_start_index as u64) != c.predecessor_count
        || !second && other.is_some()
    {
        return Err(invalid());
    }
    let mut hash = Sha256::new();
    let mut size = 2i64;
    if let Some(p) = prev {
        if p.last_item_jcs_bytes >= items[0] {
            return Err(invalid());
        }
        let last: Request = serde_json::from_slice(&p.page_bytes).map_err(unavailable)?;
        let count = match last {
            Request::Predecessors(p) => p.items.len(),
            Request::Superseded(p) => p.items.len(),
            _ => return Err(invalid()),
        };
        if count < 4096 && p.page_bytes.len() + 1 + items[0].len() <= REQUEST {
            return Err(invalid());
        }
        let state = SerializedState::<Sha256>::try_from(p.running_sha256_state.as_slice())
            .map_err(unavailable)?;
        hash = Sha256::deserialize(&state).map_err(unavailable)?;
        size = p.cumulative_jcs_bytes;
    } else {
        hash.update(b"[");
    }
    for (i, b) in items.iter().enumerate() {
        if i != 0 || start != 0 {
            hash.update(b",");
            size += 1;
        }
        hash.update(b);
        size += b.len() as i64;
    }
    if size + other.as_ref().map_or(2, |p| p.cumulative_jcs_bytes) > CAPACITY as i64 {
        return capacity_error(conn, key).await;
    }
    if let Some(r) = lease
        && r.payload[0] != key
    {
        return Err(PersistenceError::Conflict(format!(
            "rate_limited: census_retry_{}",
            r.payload[2].as_i64().unwrap_or(1).max(1)
        )));
    }
    let next = start + items.len() as i64;
    let (count, digest) = if second {
        (c.superseded_count, &c.superseded_digest)
    } else {
        (c.predecessor_count, &c.predecessor_digest)
    };
    if next as u64 == count {
        let sum = hash.clone().chain_update(b"]").finalize();
        if format!(
            "sha256:{}",
            sum.iter().map(|v| format!("{v:02x}")).collect::<String>()
        ) != digest.as_str()
        {
            return Err(invalid());
        }
    }
    sql_query("INSERT INTO recovery_census_leases VALUES($1,$2,$3,$4,$5,clock_timestamp()+interval '900 seconds')
 ON CONFLICT(intent_key) DO UPDATE SET lease_expires_at=EXCLUDED.lease_expires_at")
 .bind::<Text,_>(key).bind::<Text,_>(scope).bind::<Text,_>(genesis).bind::<BigInt,_>(generation).bind::<Jsonb,_>(json!(c))
 .execute(&mut *conn).await.map_err(PersistenceError::database)?;
    sql_query("INSERT INTO recovery_census_pages VALUES($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind::<Text, _>(key)
        .bind::<diesel::sql_types::Bool, _>(second)
        .bind::<BigInt, _>(start)
        .bind::<BigInt, _>(next)
        .bind::<BigInt, _>(size)
        .bind::<Binary, _>(&items[items.len() - 1])
        .bind::<Binary, _>(hash.serialize().to_vec())
        .bind::<Binary, _>(bytes)
        .execute(conn)
        .await
        .map_err(PersistenceError::database)?;
    Ok(staged())
}
type Frozen = (
    Vec<EventId>,
    Vec<arkret_models_crypto::ContentSupersededEndpoint>,
    Commitment,
);
async fn accepted(conn: &mut AsyncPgConnection, key: &str) -> PersistenceResult<Option<Frozen>> {
    let row=sql_query("SELECT jsonb_build_array(i.predecessor_authorization_event_refs,i.superseded_endpoints,
 (convert_from(c.source_bytes,'UTF8')::jsonb)->'attestation'->'census_commitment') AS payload
 FROM content_recovery_cleanup_intents i LEFT JOIN content_recovery_scope_obligations o ON o.intent_id=i.id
 LEFT JOIN content_recovery_cleanup_challenges c ON c.intent_id=i.id AND c.challenge_base64url=o.first_challenge
 WHERE i.custodian='governor' AND i.request_digest=$1")
 .bind::<Text,_>(key).get_result::<JsonPayloadRow>(conn).await.optional().map_err(PersistenceError::database)?;
    row.map(|r| serde_json::from_value(r.payload).map_err(unavailable))
        .transpose()
}
pub(super) async fn assemble(
    conn: &mut AsyncPgConnection,
    s: &Finalize,
    generation: u64,
) -> PersistenceResult<Source> {
    let id = s.attestation.intent_digest().map_err(unavailable)?;
    let key = id.as_str();
    let c = &s.attestation.census_commitment;
    let mut full = Source {
        attestation: s.attestation.clone(),
        origin_resolution: s.origin_resolution.clone(),
        predecessor_authorization_event_refs: Vec::new(),
        superseded_endpoints: Vec::new(),
    };
    if let Some((refs, endpoints, commitment)) = accepted(conn, key).await? {
        if c != &commitment {
            return Err(duplicate());
        }
        full.predecessor_authorization_event_refs = refs;
        full.superseded_endpoints = endpoints;
    } else {
        let row=sql_query("SELECT commitment AS payload FROM recovery_census_leases WHERE intent_key=$1 AND generation=$2 AND lease_expires_at>clock_timestamp() FOR UPDATE")
 .bind::<Text,_>(key).bind::<BigInt,_>(i64::try_from(generation).map_err(unavailable)?).get_result::<JsonPayloadRow>(&mut *conn).await.optional().map_err(PersistenceError::database)?.ok_or_else(missing)?;
        if row.payload != json!(c) {
            return Err(duplicate());
        }
        for (second, count) in [(false, c.predecessor_count), (true, c.superseded_count)] {
            let mut start = 0;
            while start < count as i64 {
                let page = tail(conn, key, second, Some(start))
                    .await?
                    .ok_or_else(missing)?;
                match serde_json::from_slice(&page.page_bytes).map_err(unavailable)? {
                    Request::Predecessors(p) if !second => {
                        full.predecessor_authorization_event_refs.extend(p.items)
                    }
                    Request::Superseded(p) if second => full.superseded_endpoints.extend(p.items),
                    _ => return Err(invalid()),
                }
                start = page.next_start_index;
            }
        }
    }
    full.validate().map_err(unavailable)?;
    Ok(full)
}

#[test]
fn capacity_counts_array_delimiters_once() {
    assert_eq!(minimum(0, 55), 2);
    assert_eq!(minimum(50_000, 172), 8_650_001);
    assert!(minimum(u64::MAX, 172) > CAPACITY);
}
