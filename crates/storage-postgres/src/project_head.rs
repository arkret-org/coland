//! A remote head is a short-lived upper bound, never an installed cut.
use std::sync::LazyLock;

use arkret_models_kernel::authority_commit::{ProjectHead, ProjectHeadFreshness};
use arkret_wire::{ActorId, DidCoreId, RealmId, StreamRef};
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz, Uuid};

use super::{
    AsyncPgConnection, OptionalExtension, PersistenceError, PersistenceResult, RunQueryDsl,
    sql_query,
};

static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);

/// The lease belongs to one uninterrupted clock basis. A rollback invalidates
/// every previously observed item, even after wall time catches up again.
pub(crate) fn clock_basis() -> uuid::Uuid {
    use std::sync::Mutex;
    use std::time::SystemTime;
    static BASIS: LazyLock<Mutex<(SystemTime, uuid::Uuid)>> =
        LazyLock::new(|| Mutex::new((SystemTime::now(), uuid::Uuid::now_v7())));
    let mut basis = BASIS.lock().unwrap_or_else(|error| error.into_inner());
    let now = SystemTime::now();
    if now < basis.0 {
        basis.1 = uuid::Uuid::now_v7();
    }
    basis.0 = now;
    basis.1
}

pub(crate) fn ticks() -> i64 {
    i64::try_from(START.elapsed().as_millis()).unwrap_or(i64::MAX)
}

pub(crate) async fn destination(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    actor: &ActorId,
) -> PersistenceResult<Option<DidCoreId>> {
    use arkret_models_kernel::events_payloads::realm::RealmPurpose;
    if crate::account_stream_scan::realm_purpose(conn, realm).await?
        != Some(RealmPurpose::Collaboration)
        || !crate::authority_commit::accepted_current_member_joined_in_connection(
            conn, realm, actor,
        )
        .await?
        || crate::realm_management_archive::is_frozen(conn, realm).await?
    {
        return Ok(None);
    }
    #[derive(diesel::QueryableByName)]
    struct Governor {
        #[diesel(sql_type=Text)]
        service_id: String,
    }
    let row = sql_query("SELECT service_id FROM realm_authorities WHERE realm_id=$1")
        .bind::<Text, _>(realm.as_str())
        .get_result::<Governor>(conn)
        .await
        .optional()
        .map_err(PersistenceError::database)?;
    row.map(|row| DidCoreId::new(row.service_id).map_err(PersistenceError::database))
        .transpose()
}

/// The caller verified the complete response and consumed the request nonce.
/// A stale or conflicting item invalidates only its own lease. Keep its high
/// water mark to preclude resuming from a lower position on the next tick.
pub(crate) async fn observe(
    conn: &mut AsyncPgConnection,
    governor: &DidCoreId,
    response: &ProjectHeadFreshness,
    deadline: std::time::Instant,
) -> PersistenceResult<()> {
    let basis = clock_basis();
    let deadline_ms = i64::try_from(deadline.saturating_duration_since(*START).as_millis())
        .map_err(PersistenceError::database)?;
    for head in &response.heads {
        let realm = head.realm_id();
        let Some(authority) = crate::authority_commit::locked_authority(conn, realm)
            .await
            .map_err(crate::PgTransactionError::into_persistence)?
        else {
            continue;
        };
        if &authority.service_id != governor {
            continue;
        }
        if let ProjectHead::Visible {
            governance_generation,
            stream_position,
            commit_id,
            ..
        } = head
            && *governance_generation == authority.generation
            && deadline_ms > ticks()
            && basis == clock_basis()
            && arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness.accepts_window(
                response.evaluated_at,
                response.expires_at,
                arkret_canonical::Timestamp::now(),
            )
            && !crate::realm_management_archive::is_frozen(conn, realm).await?
        {
            let result=sql_query("INSERT INTO project_head_observations AS p
                (realm_id,generation,stream_position,commit_id,evaluated_at,expires_at,process_id,deadline_ms)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
                ON CONFLICT(realm_id) DO UPDATE SET generation=EXCLUDED.generation,
                  stream_position=EXCLUDED.stream_position,commit_id=EXCLUDED.commit_id,
                  evaluated_at=EXCLUDED.evaluated_at,expires_at=EXCLUDED.expires_at,
                  process_id=EXCLUDED.process_id,deadline_ms=EXCLUDED.deadline_ms
                WHERE p.generation<=EXCLUDED.generation AND p.evaluated_at<=EXCLUDED.evaluated_at
                  AND (p.stream_position<EXCLUDED.stream_position OR
                     (p.stream_position=EXCLUDED.stream_position AND p.commit_id=EXCLUDED.commit_id))")
                .bind::<Text,_>(realm.as_str()).bind::<BigInt,_>(i64::try_from(*governance_generation).map_err(PersistenceError::database)?)
                .bind::<BigInt,_>(i64::try_from(*stream_position).map_err(PersistenceError::database)?)
                .bind::<Text,_>(commit_id.as_str()).bind::<Timestamptz,_>(response.evaluated_at)
                .bind::<Timestamptz,_>(response.expires_at).bind::<Uuid,_>(basis)
                .bind::<BigInt,_>(deadline_ms).execute(conn).await.map_err(PersistenceError::database)?;
            if result == 1 {
                continue;
            }
        }
        sql_query("UPDATE project_head_observations SET expires_at=NULL WHERE realm_id=$1")
            .bind::<Text, _>(realm.as_str())
            .execute(conn)
            .await
            .map_err(PersistenceError::database)?;
    }
    Ok(())
}

pub(crate) async fn require_current(
    conn: &mut AsyncPgConnection,
    realm: &RealmId,
    home: &DidCoreId,
) -> PersistenceResult<()> {
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let now = arkret_canonical::Timestamp::now();
    let skew = arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness
        .rule()
        .tolerance_ms();
    let current=sql_query("SELECT EXISTS(SELECT 1 FROM realm_authorities a
         WHERE a.realm_id=$1 AND (a.service_id=$2 OR EXISTS(
           SELECT 1 FROM project_head_observations h
           JOIN replica_authorization_cuts r ON r.realm_id=h.realm_id AND r.source_stream_ref=$3
              AND r.head_commit_id=h.commit_id AND r.head_stream_position=h.stream_position
           JOIN replica_stream_anchors p ON p.realm_id=r.realm_id AND p.stream_key=$4 AND p.anchor_commit_id IS NOT NULL
           JOIN stream_commits c ON c.realm_id=r.realm_id AND c.commit_id=h.commit_id AND c.stream_ref=$3
              AND c.stream_position=h.stream_position
           WHERE h.realm_id=a.realm_id AND h.generation=a.generation AND h.process_id=$5 AND h.deadline_ms>$6
             AND h.evaluated_at<=$7 AND h.expires_at>$8
             AND NOT EXISTS(SELECT 1 FROM stream_commits n WHERE n.stream_key=$4 AND n.stream_position>h.stream_position)))) AS present")
       .bind::<Text,_>(realm.as_str()).bind::<Text,_>(home.as_str()).bind::<Jsonb,_>(serde_json::json!(stream))
       .bind::<Text,_>(crate::authority_commit::stream_key(&stream)?).bind::<Uuid,_>(clock_basis())
       .bind::<BigInt,_>(ticks()).bind::<Timestamptz,_>(now + jiff::SignedDuration::from_millis(skew)).bind::<Timestamptz,_>(now).get_result::<crate::query_rows::ExistsRow>(conn).await.map_err(PersistenceError::database)?.present;
    if !current
        || crate::realm_management_archive::is_frozen(conn, realm).await?
        || !crate::realm_authorization_cut::project_collaboration_open(conn, realm).await?
    {
        return Err(PersistenceError::Conflict(
            "temporarily_unavailable: project head is not fresh and continuously installed".into(),
        ));
    }
    Ok(())
}
