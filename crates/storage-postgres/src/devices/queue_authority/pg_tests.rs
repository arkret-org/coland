//! PostgreSQL regressions for the persistence boundary. Synthetic rows avoid
//! relying on crypto/session fixtures to exercise ACK and transition races.
use diesel_async::SimpleAsyncConnection;

use super::*;

const AGENT: &str = "ak:did_core:key:queue1156";
fn endpoint() -> RecipientQueueSelector {
    RecipientQueueSelector::AgentRuntime {
        agent_id: AGENT.into(),
        verification_method: "method".into(),
        authorization_event_ref: "auth".into(),
    }
}
async fn seed(pool: &PgPool) {
    let mut conn = pg_conn(pool).await.unwrap();
    conn.batch_execute(r#"
 INSERT INTO agent_principals(id,controller_principal_id,principal_control_realm_id,authorized_event_ref,authorized_verification_method,authorized_key_event,created_at,updated_at)
 VALUES('ak:did_core:key:queue1156','owner','ak:realm:'||repeat('A',44),'auth','method','{}',now(),now());
 WITH producer AS (
 INSERT INTO canonical_events(id,digest_suite,digest,actor_id,realm_id,scope_ref,kind,canonical_bytes,envelope,state,committed_at)
 VALUES('\x01'::bytea||sha256('queue'::bytea),1,sha256('queue'::bytea),'actor','A','{}','ak.mls.commit','\x00','{}','committed',now()) RETURNING pk)
 INSERT INTO mls_welcome_deliveries(welcome_id,realm_id,commit_event_pk,recipient,recipient_endpoint_kind,recipient_verification_method,recipient_authorization_event_ref,keypackage_claim_ref,position,delivery_json)
 SELECT 'w'||i,CASE WHEN i<3 THEN 'A' ELSE 'B' END,pk,'ak:did_core:key:queue1156','agent_runtime','method','auth','claim'||i,i,
 '{"recipient_actor_id":{"account_id":{"principal_id":"ak:did_core:key:queue1156","station_id":"H"}}}'::jsonb FROM producer,generate_series(1,6) i;
 "#).await.unwrap();
}

async fn states(pool: &PgPool) -> Value {
    let mut conn = pg_conn(pool).await.unwrap();
    sql_query("SELECT jsonb_agg(state ORDER BY position) AS payload FROM mls_welcome_deliveries")
        .get_result::<JsonPayloadRow>(&mut conn)
        .await
        .unwrap()
        .payload
}

#[tokio::test]
async fn exact_pages_do_not_merge_lost_responses_and_parallel_ack_is_idempotent() {
    let db = crate::test_database::TestDatabase::lease().await;
    let pool = db.pool();
    seed(&pool).await;
    let selector = endpoint();
    let first = issue_recipient_ack_token(&pool, &selector, &[1, 3])
        .await
        .unwrap()
        .unwrap();
    let lost = issue_recipient_ack_token(&pool, &selector, &[2])
        .await
        .unwrap()
        .unwrap();
    let mut conn = pg_conn(&pool).await.unwrap();
    conn.batch_execute(
        "UPDATE mls_welcome_deliveries SET state='deferred' WHERE position IN (1,2);
 UPDATE mls_welcome_deliveries SET state='invalidated' WHERE position=3;
 UPDATE mls_welcome_deliveries SET visible_position=10 WHERE position=4",
    )
    .await
    .unwrap();
    assert!(
        issue_recipient_ack_token(&pool, &selector, &[4])
            .await
            .unwrap()
            .is_none()
    );
    let next = issue_recipient_ack_token(&pool, &selector, &[5, 10])
        .await
        .unwrap()
        .unwrap();
    conn.batch_execute("UPDATE mls_welcome_deliveries SET visible_position=12 WHERE position=4")
        .await
        .unwrap();
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &next, &[0, 2])
            .await
            .unwrap(),
        None
    );
    // Fail the terminal update. The whole
    // ACK, including delivered_at, must roll back before the same token retries.
    conn.batch_execute("ALTER TABLE mls_welcome_deliveries ADD CONSTRAINT test_fail_ack CHECK(state <> 'delivered')").await.unwrap();
    let failed = ack_recipient_with_token(&pool, &selector, &next, &[0]).await;
    conn.batch_execute("ALTER TABLE mls_welcome_deliveries DROP CONSTRAINT test_fail_ack")
        .await
        .unwrap();
    drop(conn);
    assert!(failed.is_err());
    assert_eq!(
        states(&pool).await,
        serde_json::json!([
            "deferred",
            "deferred",
            "invalidated",
            "queued",
            "queued",
            "queued"
        ])
    );
    let (a, b) = tokio::join!(
        ack_recipient_with_token(&pool, &selector, &next, &[0]),
        ack_recipient_with_token(&pool, &selector, &next, &[0])
    );
    let mut counts = [a.unwrap().unwrap(), b.unwrap().unwrap()];
    counts.sort();
    assert_eq!(counts, [0, 1]);
    assert_eq!(
        states(&pool).await,
        serde_json::json!([
            "deferred",
            "deferred",
            "invalidated",
            "queued",
            "delivered",
            "queued"
        ])
    );
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &next, &[1])
            .await
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &next, &[0, 1])
            .await
            .unwrap(),
        Some(0)
    );
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &first, &[0])
            .await
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &first, &[0, 1])
            .await
            .unwrap(),
        Some(0)
    );
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &lost, &[0])
            .await
            .unwrap(),
        Some(1)
    );
}

#[tokio::test]
async fn controller_departure_and_agent_rotation_are_atomic_pause_is_reversible() {
    let db = crate::test_database::TestDatabase::lease().await;
    let pool = db.pool();
    seed(&pool).await;
    let selector = endpoint();
    let token = issue_recipient_ack_token(&pool, &selector, &[1, 3])
        .await
        .unwrap()
        .unwrap();
    let mut conn = pg_conn(&pool).await.unwrap();
    conn.batch_execute(
        "UPDATE mls_welcome_deliveries SET state='deferred' WHERE position IN(1,4);
 UPDATE agent_principals SET state='paused';",
    )
    .await
    .unwrap();
    conn.batch_execute(
        "BEGIN; UPDATE agent_principals SET authorized_event_ref='other'; ROLLBACK;",
    )
    .await
    .unwrap();
    assert!(
        ack_recipient_with_token(&pool, &selector, &token, &[0, 1])
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        states(&pool).await,
        serde_json::json!([
            "deferred", "queued", "queued", "deferred", "queued", "queued"
        ])
    );
    conn.batch_execute(r#"UPDATE agent_principals SET state='active';
 INSERT INTO member_state_current_states(realm_id,member_id,membership,current_commit_id,current_stream_position,value,updated_at)
 VALUES('A','{"account_id":{"principal_id":"owner","station_id":"H"}}','leave','left',2,'{"membership":"leave"}',now());"#).await.unwrap();
    assert_eq!(
        ack_recipient_with_token(&pool, &selector, &token, &[0, 1])
            .await
            .unwrap(),
        Some(1)
    );
    conn.batch_execute("UPDATE agent_principals SET authorized_event_ref='next'")
        .await
        .unwrap();
    assert!(
        ack_recipient_with_token(&pool, &selector, &token, &[0, 1])
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        states(&pool).await,
        serde_json::json!([
            "invalidated",
            "invalidated",
            "delivered",
            "invalidated",
            "invalidated",
            "invalidated"
        ])
    );
}

#[tokio::test]
async fn call_terminal_releases_only_its_own_unacknowledged_welcomes() {
    use arkret_wire::{CallId, EventId, RealmId, ScopeRef};

    use crate::mls_group_current_states::call::invalidate_ended_welcomes;
    let db = crate::test_database::TestDatabase::lease().await;
    let pool = db.pool();
    seed(&pool).await;
    let mut conn = pg_conn(&pool).await.unwrap();
    let event = |tag| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [tag; 32]);
    let parent = ScopeRef::Realm {
        realm_id: RealmId::from_event_id(&event(1)),
    };
    let id = CallId::from_event_id(&event(2));
    let call = ScopeRef::call(parent.clone(), id.clone()).unwrap();
    let sibling = ScopeRef::call(parent.clone(), CallId::from_event_id(&event(3))).unwrap();
    let realm = parent.require_realm_id().unwrap().as_str();
    sql_query("INSERT INTO stream_commits(commit_id,realm_id,stream_key,stream_ref,stream_position,event_pk,governance_generation,commit_json,committed_at)
               SELECT 'add',$1,'parent',$2,0,commit_event_pk,0,'{}',now() FROM mls_welcome_deliveries WHERE position=1")
        .bind::<Text,_>(realm).bind::<Jsonb,_>(serde_json::json!(parent)).execute(&mut *conn).await.unwrap();
    sql_query("UPDATE mls_welcome_deliveries SET realm_id=$1,
               delivery_json=delivery_json || jsonb_build_object('effective_scope', CASE position WHEN 3 THEN $2 WHEN 4 THEN $3 ELSE $4 END),
               state=CASE position WHEN 1 THEN 'deferred' WHEN 5 THEN 'delivered' ELSE 'queued' END,
               delivered_at=CASE WHEN position=5 THEN now() END")
        .bind::<Text,_>(realm).bind::<Jsonb,_>(serde_json::json!(parent))
        .bind::<Jsonb,_>(serde_json::json!(sibling)).bind::<Jsonb,_>(serde_json::json!(call))
        .execute(&mut *conn).await.unwrap();
    assert_eq!(
        invalidate_ended_welcomes(&mut conn, &call, None)
            .await
            .unwrap(),
        0
    );
    sql_query("INSERT INTO call_state_current_states VALUES($1,$2,'create',$3,'end',1,'{\"to\":\"ended\"}',now())")
        .bind::<Text,_>(realm).bind::<Text,_>(id.as_str()).bind::<Jsonb,_>(serde_json::json!(parent))
        .execute(&mut *conn).await.unwrap();
    assert_eq!(
        invalidate_ended_welcomes(&mut conn, &call, Some("w1"))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        invalidate_ended_welcomes(&mut conn, &call, None)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        invalidate_ended_welcomes(&mut conn, &call, None)
            .await
            .unwrap(),
        0
    );
    drop(conn);
    assert_eq!(
        states(&pool).await,
        serde_json::json!([
            "invalidated",
            "invalidated",
            "queued",
            "queued",
            "delivered",
            "invalidated"
        ])
    );
}
