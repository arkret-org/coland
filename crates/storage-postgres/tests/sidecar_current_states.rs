//! Native Sidecar genesis current is accepted with its StreamCommit, under
//! the same private singleton reservation at the owner Station.

use std::future::Future;
use std::pin::Pin;

use coland_storage::ConflictCode;
use coland_storage::authority_ports::*;
use coland_storage_postgres::PgAuthorityCommitStore;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::RunQueryDsl;

// Keep large shared fixture futures out of their caller's poll frame.
#[inline(never)]
fn heap_future<'a, T: 'a, F: Future<Output = T> + 'a>(
    make: impl FnOnce() -> F,
) -> Pin<Box<dyn Future<Output = T> + 'a>> {
    Box::pin(make())
}

#[derive(diesel::QueryableByName)]
struct SidecarRow {
    #[diesel(sql_type = Text)]
    sidecar_id: String,
    #[diesel(sql_type = Jsonb)]
    controller_account_id: serde_json::Value,
    #[diesel(sql_type = Text)]
    create_event_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

async fn rows(pool: &coland_storage_postgres::PgPool) -> Vec<SidecarRow> {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT sidecar_id,controller_account_id,create_event_id,current_commit_id,current_stream_position,value \
         FROM sidecar_current_states ORDER BY sidecar_id",
    )
    .load::<SidecarRow>(&mut *conn)
    .await
    .unwrap()
}

#[derive(diesel::QueryableByName)]
struct ContextRow {
    #[diesel(sql_type = Text)]
    sidecar_id: String,
    #[diesel(sql_type = Jsonb)]
    context_ref: serde_json::Value,
    #[diesel(sql_type = BigInt)]
    version: i64,
    #[diesel(sql_type = Text)]
    attach_event_id: String,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

#[derive(diesel::QueryableByName)]
struct DiscussionRow {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    present: bool,
}

async fn contexts(pool: &coland_storage_postgres::PgPool) -> Vec<ContextRow> {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT sidecar_id,context_ref,version,attach_event_id,current_commit_id,value \
         FROM sidecar_context_current_states ORDER BY sidecar_id,context_ref_digest",
    )
    .load::<ContextRow>(&mut *conn)
    .await
    .unwrap()
}

use ordinary_realm::{attach_request, private_create};

#[tokio::test]
async fn sidecar_genesis_reserves_exact_controller_and_current_in_one_commit() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let controller = ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "sidecar-current-controller",
    )
    .await;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        "sidecar-current",
        &controller,
        &ordinary_realm::human_profile::station_did(&ordinary_realm::station()),
    );
    let unit = ordinary_realm::source_bootstrap(&pool, unit).await;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let last = unit.transactions.last().unwrap();
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool,
        last,
        &controller,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);

    let create = private_create(&pool, &project_strand.authority_commit, &controller).await;
    let create = ordinary_realm::source_pcr_request(&pool, create).await;
    let unit = Box::pin(ordinary_realm::ensure_private_unit(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let main = unit.main;
    assert_eq!(unit.genesis.authority_commit.commit.stream_position, 2);
    let stored = rows(&pool).await;
    assert_eq!(stored.len(), 1);
    let row = &stored[0];
    assert_eq!(
        row.sidecar_id,
        arkret_wire::RealmId::from_event_id(&create.authority_commit.event.event_id).as_str()
    );
    assert_eq!(
        row.controller_account_id,
        serde_json::json!(
            create
                .authority_commit
                .event
                .actor_id
                .as_account_id()
                .unwrap()
        )
    );
    assert_eq!(
        row.create_event_id,
        create.authority_commit.event.event_id.as_str()
    );
    assert_eq!(
        row.current_commit_id,
        create.authority_commit.commit.commit_id.as_str()
    );
    assert_eq!(
        row.current_stream_position,
        create.authority_commit.commit.stream_position as i64
    );
    assert_eq!(row.value["id"], row.sidecar_id);
    assert_eq!(row.value["schema"], "ak.schema.sidecar.v1");
    assert_eq!(
        row.value["controller_account_id"],
        row.controller_account_id
    );
    assert_eq!(
        row.value["source_realm_id"],
        last.event
            .require_realm_id()
            .expect("Realm fixture")
            .as_str()
    );
    assert_eq!(row.value["state"], "active");
    assert_eq!(row.value["created_at"], row.value["updated_at"]);

    assert!(contexts(&pool).await.is_empty());
    assert_eq!(
        main.authority_commit.event.kind,
        arkret_wire::EventKind::StrandCreate
    );
    assert_eq!(main.authority_commit.commit.stream_position, 1);
    assert_eq!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&main.authority_commit.event.event_id)
            .await
            .unwrap()
            .unwrap()
            .event,
        main.authority_commit.event
    );
    let main_id = arkret_wire::StrandId::from_event_id(&main.authority_commit.event.event_id);
    let discussion = diesel::sql_query(
        r#"SELECT EXISTS(SELECT 1 FROM strand_current_states
          WHERE realm_id=$1 AND strand_id=$2 AND current_commit_id=$3
          AND current_stream_position=1 AND value->>'state'='active'
          AND value->'tracks'='{"discussion":{"primary":true}}'::jsonb
          AND NOT (value ? 'metadata')) AS present"#,
    )
    .bind::<Text, _>(&row.sidecar_id)
    .bind::<Text, _>(main_id.as_str())
    .bind::<Text, _>(main.authority_commit.commit.commit_id.as_str())
    .get_result::<DiscussionRow>(&mut *pool.get().await.unwrap())
    .await
    .unwrap();
    assert!(discussion.present);
    let existing = heap_future(|| ordinary_realm::submit_ensure(&pool, &create, &main))
        .await
        .unwrap();
    assert!(existing.0.is_none());
    assert_eq!(rows(&pool).await.len(), 1);
    assert!(contexts(&pool).await.is_empty());
}

#[tokio::test]
async fn sidecar_founding_unit_precedes_independent_context_attachment() {
    heap_future(sidecar_create_and_context_attach_case).await;
}

async fn sidecar_create_and_context_attach_case() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion =
        heap_future(|| ordinary_realm::open_human_discussion(&pool, "sidecar-attach-cut")).await;
    let previous = &discussion.head.authority_commit;
    let create = private_create(
        &pool,
        previous,
        previous.event.actor_id.as_account_id().unwrap(),
    )
    .await;
    let create = heap_future(|| ordinary_realm::source_pcr_request(&pool, create)).await;
    let sidecar_id = arkret_wire::RealmId::from_event_id(&create.authority_commit.event.event_id);
    let source = serde_json::json!({"kind":"strand","strand_id":discussion.strand_id});
    let main =
        heap_future(|| ordinary_realm::ensure_private(&pool, &create, &discussion.strand_id)).await;
    assert_eq!(rows(&pool).await.len(), 1);
    assert!(contexts(&pool).await.is_empty());
    let attach = attach_request(
        &main,
        &sidecar_id,
        source.clone(),
        1,
        None,
        &create.authority_commit.event.event_id,
    );
    let attach = heap_future(|| ordinary_realm::source_pcr_request(&pool, attach)).await;
    heap_future(|| ordinary_realm::submit_private(&pool, &attach))
        .await
        .unwrap();
    let current = contexts(&pool).await;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].sidecar_id, sidecar_id.as_str());
    assert_eq!(current[0].context_ref, source);
    assert_eq!(current[0].version, 1);
    assert_eq!(
        current[0].attach_event_id,
        attach.authority_commit.event.event_id.as_str()
    );
    assert_eq!(
        current[0].current_commit_id,
        attach.authority_commit.commit.commit_id.as_str()
    );
    assert_eq!(current[0].value["source_context_ref"], source);
    assert_eq!(current[0].value["revision"], 1);

    let successor = attach_request(
        &attach,
        &sidecar_id,
        source.clone(),
        2,
        Some(&attach.authority_commit.event.event_id),
        &create.authority_commit.event.event_id,
    );
    let successor = heap_future(|| ordinary_realm::source_pcr_request(&pool, successor)).await;
    heap_future(|| ordinary_realm::submit_private(&pool, &successor))
        .await
        .unwrap();
    let current = contexts(&pool).await;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].version, 2);
    assert_eq!(
        current[0].attach_event_id,
        successor.authority_commit.event.event_id.as_str()
    );

    let stale = attach_request(
        &successor,
        &sidecar_id,
        serde_json::json!({"kind":"strand","strand_id":discussion.strand_id}),
        4,
        Some(&successor.authority_commit.event.event_id),
        &create.authority_commit.event.event_id,
    );
    let stale = heap_future(|| ordinary_realm::source_pcr_request(&pool, stale)).await;
    let error = heap_future(|| ordinary_realm::submit_private(&pool, &stale))
        .await
        .unwrap_err();
    assert_eq!(error.conflict_code(), Some(ConflictCode::CasConflict));
    assert_eq!(contexts(&pool).await[0].version, 2);
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&stale.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );

    let another = TestDatabase::lease().await;
    let other_pool = another.pool();
    let other_discussion = heap_future(|| {
        ordinary_realm::open_human_discussion(&other_pool, "sidecar-attach-rollback")
    })
    .await;
    let previous = &other_discussion.head.authority_commit;
    let other_create = private_create(
        &other_pool,
        previous,
        previous.event.actor_id.as_account_id().unwrap(),
    )
    .await;
    let other_create =
        heap_future(|| ordinary_realm::source_pcr_request(&other_pool, other_create)).await;
    let other_id =
        arkret_wire::RealmId::from_event_id(&other_create.authority_commit.event.event_id);
    let absent_strand =
        arkret_wire::StrandId::from_event_id(&other_create.authority_commit.event.event_id);
    let invalid_attach = attach_request(
        &other_create,
        &other_id,
        serde_json::json!({"kind":"strand","strand_id":absent_strand}),
        1,
        None,
        &other_create.authority_commit.event.event_id,
    );

    let invalid_attach =
        heap_future(|| ordinary_realm::source_pcr_request(&other_pool, invalid_attach)).await;
    let rejected = arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
        idempotency_key: arkret_wire::IdempotencyKey::new(uuid::Uuid::now_v7().to_string())
            .unwrap(),
        body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
            create_event: Some(other_create.authority_commit.event.clone()),
            main_strand_event: Some(invalid_attach.authority_commit.event.clone()),
            ..Default::default()
        },
    };
    assert!(rejected.validate_shape().is_err());
    let store = PgAuthorityCommitStore {
        pool: other_pool.clone(),
    };
    let positions = [
        ordinary_realm::private_position(&other_create),
        ordinary_realm::private_position(&invalid_attach),
    ];
    assert!(
        store
            .commit_sidecar_ensure(&rejected, &positions)
            .await
            .is_err()
    );
    assert!(rows(&other_pool).await.is_empty());
    assert!(contexts(&other_pool).await.is_empty());
    for event_id in [
        &other_create.authority_commit.event.event_id,
        &invalid_attach.authority_commit.event.event_id,
    ] {
        assert!(store.committed_event(event_id).await.unwrap().is_none());
    }
    let other_main = heap_future(|| {
        ordinary_realm::ensure_private(&other_pool, &other_create, &other_discussion.strand_id)
    })
    .await;
    let absent = attach_request(
        &other_main,
        &other_id,
        serde_json::json!({"kind":"strand","strand_id":absent_strand}),
        1,
        None,
        &other_create.authority_commit.event.event_id,
    );
    let absent = heap_future(|| ordinary_realm::source_pcr_request(&other_pool, absent)).await;
    let error = heap_future(|| ordinary_realm::submit_private(&other_pool, &absent))
        .await
        .unwrap_err();
    assert_eq!(error.conflict_code(), Some(ConflictCode::CapabilityDenied));
    assert!(
        store
            .committed_event(&absent.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(rows(&other_pool).await.len(), 1);
    assert!(contexts(&other_pool).await.is_empty());
}
