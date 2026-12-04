//! Capability Grant constraints at the accepting transaction on real
//! PostgreSQL (`authz/constraint-schema.md` §8.1, §15.4, §16;
//! `authz/capabilities.md` §3.2; `models/realm-and-space.md` §2.6.0).
//!
//! * A hard rate quota a grant carries is reserved with the Event it admits: the Event over the
//!   quota is refused with zero writes, and an exact retry of an admitted Event counts once.
//! * A `deny` constraint of any effective grant refuses the Event even when another grant alone
//!   would allow it.
//! * A temporal recurrence outside its window leaves the grant unsatisfied.
//! * An archived Realm admits only its exemption set.
//! * The Realm authority row lock is the cut's dependency lock: a revocation committed while an
//!   admission waits for that lock is observed by it.

#[path = "support/ordinary_realm.rs"]
#[allow(dead_code)]
mod ordinary_realm;

use coland_storage::{
    AuthorityCommitStore, AuthorityCommitTransaction, ConflictCode, EventCommitRequest,
    EventCommitUnitOfWork,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use diesel::sql_types::{BigInt, Text};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use ordinary_realm::message_payload;

fn local<'a>(
    pool: &'a PgPool,
    label: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = arkret_wire::ActorId> + Send + 'a>> {
    Box::pin(async move {
        arkret_wire::ActorId::account(
            ordinary_realm::human_profile::admit(pool, &ordinary_realm::station(), label).await,
        )
    })
}

fn founder_actor() -> arkret_wire::ActorId {
    arkret_wire::ActorId::account(ordinary_realm::human_profile::account(
        &ordinary_realm::station(),
        "ordinary-founder",
    ))
}

fn by<'a>(
    pool: &'a PgPool,
    previous: &'a AuthorityCommitTransaction,
    kind: arkret_wire::EventKind,
    actor: &'a arkret_wire::ActorId,
    payload: serde_json::Value,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = EventCommitRequest> + Send + 'a>> {
    Box::pin(async move {
        ordinary_realm::source_request(
            pool,
            ordinary_realm::next_request_for_actor(
                previous,
                kind,
                actor.clone(),
                payload,
                previous.commit.committed_at,
            ),
        )
        .await
    })
}

/// An open Realm with an active default discussion Strand and a joined
/// `member`.
struct Discussion {
    realm_id: arkret_wire::RealmId,
    strand_id: arkret_wire::StrandId,
    root_event_ref: String,
    head: EventCommitRequest,
}

fn discussion<'a>(
    pool: &'a PgPool,
    seed: &'a str,
    member: &'a arkret_wire::ActorId,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Discussion> + Send + 'a>> {
    Box::pin(async move {
        let opened = ordinary_realm::open_human_discussion(pool, seed).await;
        let uow = PgEventCommitUnitOfWork::new(pool.clone());
        let realm_id = opened.realm_id().clone();
        let strand_id = opened.strand_id.clone();
        let default = opened.head;
        let join = by(
            pool,
            &default.authority_commit,
            arkret_wire::EventKind::MemberState,
            member,
            serde_json::json!({
                "realm_id": realm_id,
                "member_id": member,
                "membership": "join",
                "reason": "fixture join",
            }),
        )
        .await;
        uow.commit_event(join.clone()).await.unwrap();
        let root_event_ref = root_event_ref(pool, &realm_id).await;
        Discussion {
            realm_id,
            strand_id,
            root_event_ref,
            head: join,
        }
    })
}

async fn root_event_ref(pool: &PgPool, realm_id: &arkret_wire::RealmId) -> String {
    #[derive(diesel::QueryableByName)]
    struct RootRow {
        #[diesel(sql_type = Text)]
        authority_event_ref: String,
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<RootRow>(&mut *conn)
    .await
    .unwrap()
    .authority_event_ref
}

/// The root controller's grant of `actions` over the whole Realm to
/// `subject` with `constraints`.
fn grant<'a>(
    pool: &'a PgPool,
    discussion: &'a Discussion,
    previous: &'a AuthorityCommitTransaction,
    subject: &'a arkret_wire::ActorId,
    actions: &'a [&'a str],
    constraints: serde_json::Value,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = EventCommitRequest> + Send + 'a>> {
    Box::pin(async move {
        let realm_id = &discussion.realm_id;
        let mut payload = serde_json::json!({
                "grant": {
                    "schema": "ak.schema.capability.v1",
                    "realm_id": realm_id,
                    "issuer_id": founder_actor(),
                    "subject": subject,
                    "actions": actions,
                    "resources": [{"kind": "realm", "realm_id": realm_id}],
                    "constraints": constraints,
                    "issuer_authority_refs": [{
                        "kind": "realm_root",
                        "realm_id": realm_id,
                        "authority_event_ref": discussion.root_event_ref,
                        "authority_generation": "0"
                    }],
                    "issued_at": arkret_canonical::format_timestamp_canonical(
                        previous.commit.committed_at
                    ),
                }
        });
        if constraints.as_array().is_some_and(Vec::is_empty) {
            payload["grant"]
                .as_object_mut()
                .unwrap()
                .remove("constraints");
        }
        by(
            pool,
            previous,
            arkret_wire::EventKind::CapabilityGrant,
            &founder_actor(),
            payload,
        )
        .await
    })
}

fn message<'a>(
    pool: &'a PgPool,
    discussion: &'a Discussion,
    previous: &'a AuthorityCommitTransaction,
    author: &'a arkret_wire::ActorId,
    body: &'a str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = EventCommitRequest> + Send + 'a>> {
    Box::pin(async move {
        by(
            pool,
            previous,
            arkret_wire::EventKind::MessageCreate,
            author,
            message_payload(&discussion.strand_id, body),
        )
        .await
    })
}

async fn assert_refused(
    pool: &PgPool,
    uow: &PgEventCommitUnitOfWork,
    request: EventCommitRequest,
    code: ConflictCode,
) {
    let error = uow.commit_event(request.clone()).await.unwrap_err();
    assert_eq!(error.conflict_code(), Some(code), "{error}");
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&request.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none(),
        "a refused Event is not committed"
    );
}

async fn quota_consumed(pool: &PgPool) -> i64 {
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = BigInt)]
        consumed: i64,
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT COALESCE(SUM(consumed),0)::bigint AS consumed FROM capability_quota_counters",
    )
    .get_result::<Row>(&mut *conn)
    .await
    .unwrap()
    .consumed
}

async fn durable_rows(pool: &PgPool) -> Vec<(String, i64, String)> {
    #[derive(diesel::QueryableByName)]
    struct Table {
        #[diesel(sql_type = Text)]
        tablename: String,
    }
    #[derive(diesel::QueryableByName)]
    struct Contents {
        #[diesel(sql_type = BigInt)]
        rows: i64,
        #[diesel(sql_type = Text)]
        digest: String,
    }
    let mut conn = pool.get().await.unwrap();
    let tables = diesel::sql_query(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .load::<Table>(&mut conn)
    .await
    .unwrap();
    let mut snapshot = Vec::new();
    for table in tables {
        let quoted = table.tablename.replace('"', "\"\"");
        let query = format!(
            "SELECT COUNT(*) AS rows, \
             md5(COALESCE(string_agg(row_to_json(t)::text, '' ORDER BY row_to_json(t)::text), '')) AS digest \
             FROM public.\"{quoted}\" t"
        );
        let contents = diesel::sql_query(query)
            .get_result::<Contents>(&mut conn)
            .await
            .unwrap();
        snapshot.push((table.tablename, contents.rows, contents.digest));
    }
    snapshot
}

#[tokio::test]
async fn unknown_temporal_refusals_cannot_be_bleached_and_write_nothing() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    for (name, recurrence) in [
        (
            "timezone",
            serde_json::json!({"frequency":"daily", "timezone":"Missing/Zone"}),
        ),
        (
            "frequency",
            serde_json::json!({"frequency":"monthly", "timezone":"UTC"}),
        ),
    ] {
        for effect in ["deny", "quarantine", "require_review"] {
            let label = format!("unknown-{name}-{effect}").replace('_', "-");
            let member = local(&pool, &label).await;
            let discussion = discussion(&pool, &label, &member).await;
            let open = grant(
                &pool,
                &discussion,
                &discussion.head.authority_commit,
                &member,
                &["ak.message.create"],
                serde_json::json!([]),
            )
            .await;
            uow.commit_event(open.clone()).await.unwrap();
            let control = message(
                &pool,
                &discussion,
                &open.authority_commit,
                &member,
                "allowed",
            )
            .await;
            uow.commit_event(control.clone()).await.unwrap();
            let refusing = grant(
                &pool,
                &discussion,
                &control.authority_commit,
                &member,
                &["ak.message.create"],
                serde_json::json!([{
                    "constraint_kind":"temporal", "constraint_subkind":"window",
                    "effect":effect, "recurrence":recurrence,
                }]),
            )
            .await;
            uow.commit_event(refusing.clone()).await.unwrap();
            let request = message(
                &pool,
                &discussion,
                &refusing.authority_commit,
                &member,
                "refused",
            )
            .await;
            let before = durable_rows(&pool).await;
            let quota_before = quota_consumed(&pool).await;
            assert_refused(
                &pool,
                &uow,
                request,
                if effect == "deny" {
                    ConflictCode::CapabilityDenied
                } else {
                    ConflictCode::FailedPrecondition
                },
            )
            .await;
            assert_eq!(durable_rows(&pool).await, before, "{name}: {effect}");
            assert_eq!(quota_consumed(&pool).await, quota_before);
        }
    }
}

#[tokio::test]
async fn a_rate_quota_is_reserved_with_the_event_it_admits() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let alice = local(&pool, "quota-alice").await;
    let discussion = discussion(&pool, "quota-realm", &alice).await;
    let quota = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([{
            "constraint_kind": "quota",
            "constraint_subkind": "rate",
            "effect": "allow",
            "max_operation_count": 1,
            "period": "P1D",
            "constraint_scope": "per_realm"
        }]),
    )
    .await;
    uow.commit_event(quota.clone()).await.unwrap();
    let first = message(&pool, &discussion, &quota.authority_commit, &alice, "first").await;
    uow.commit_event(first.clone()).await.unwrap();
    assert_eq!(quota_consumed(&pool).await, 1);
    // An exact retry of the admitted Event does not count again.
    uow.commit_event(first.clone()).await.unwrap();
    assert_eq!(quota_consumed(&pool).await, 1);
    assert_refused(
        &pool,
        &uow,
        message(
            &pool,
            &discussion,
            &first.authority_commit,
            &alice,
            "second",
        )
        .await,
        ConflictCode::RateLimited,
    )
    .await;
    assert_eq!(quota_consumed(&pool).await, 1);
    // The root controller's owner aggregate owes no quota.
    uow.commit_event(
        message(
            &pool,
            &discussion,
            &first.authority_commit,
            &founder_actor(),
            "owner",
        )
        .await,
    )
    .await
    .unwrap();
    assert_eq!(quota_consumed(&pool).await, 1);
}

#[tokio::test]
async fn a_deny_constraint_of_any_grant_refuses_and_recurrence_bounds_a_grant() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let alice = local(&pool, "deny-alice").await;
    let discussion = discussion(&pool, "deny-realm", &alice).await;
    let open = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([]),
    )
    .await;
    uow.commit_event(open.clone()).await.unwrap();
    let hello = message(&pool, &discussion, &open.authority_commit, &alice, "hello").await;
    uow.commit_event(hello.clone()).await.unwrap();
    let denying = grant(
        &pool,
        &discussion,
        &hello.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([{
            "constraint_kind": "scope_limitation",
            "effect": "deny",
            "denied_strand_ids": [discussion.strand_id]
        }]),
    )
    .await;
    uow.commit_event(denying.clone()).await.unwrap();
    assert_refused(
        &pool,
        &uow,
        message(
            &pool,
            &discussion,
            &denying.authority_commit,
            &alice,
            "denied",
        )
        .await,
        ConflictCode::CapabilityDenied,
    )
    .await;

    // Bob's only grant is valid on a weekday hour the accepting commit is
    // not in: its window is never satisfied.
    let bob = local(&pool, "deny-bob").await;
    let bob_join = by(
        &pool,
        &denying.authority_commit,
        arkret_wire::EventKind::MemberState,
        &bob,
        serde_json::json!({
            "realm_id": discussion.realm_id,
            "member_id": bob,
            "membership": "join",
            "reason": "fixture join",
        }),
    )
    .await;
    uow.commit_event(bob_join.clone()).await.unwrap();
    let committed_at = bob_join.authority_commit.commit.committed_at;
    let closed_hour = (committed_at + chrono::TimeDelta::hours(12))
        .format("%H:00")
        .to_string();
    let closed_end = (committed_at + chrono::TimeDelta::hours(13))
        .format("%H:00")
        .to_string();
    let windowed = grant(
        &pool,
        &discussion,
        &bob_join.authority_commit,
        &bob,
        &["ak.message.create"],
        serde_json::json!([{
            "constraint_kind": "temporal",
            "constraint_subkind": "window",
            "effect": "allow",
            "recurrence": {
                "frequency": "daily",
                "window_start": closed_hour,
                "window_end": closed_end,
                "timezone": "UTC"
            }
        }]),
    )
    .await;
    uow.commit_event(windowed.clone()).await.unwrap();
    assert_refused(
        &pool,
        &uow,
        message(
            &pool,
            &discussion,
            &windowed.authority_commit,
            &bob,
            "off hours",
        )
        .await,
        ConflictCode::CapabilityDenied,
    )
    .await;
}

#[tokio::test]
async fn an_archived_realm_admits_only_its_exemption_set() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let alice = local(&pool, "archive-alice").await;
    let discussion = discussion(&pool, "archive-realm", &alice).await;
    let admin = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([]),
    )
    .await;
    uow.commit_event(admin.clone()).await.unwrap();
    let archive = by(
        &pool,
        &admin.authority_commit,
        arkret_wire::EventKind::RealmArchive,
        &founder_actor(),
        serde_json::json!({"reason": "fixture archive"}),
    )
    .await;
    uow.commit_event(archive.clone()).await.unwrap();
    assert_refused(
        &pool,
        &uow,
        message(
            &pool,
            &discussion,
            &archive.authority_commit,
            &alice,
            "archived",
        )
        .await,
        ConflictCode::RealmFrozen,
    )
    .await;
    assert_refused(
        &pool,
        &uow,
        grant(
            &pool,
            &discussion,
            &archive.authority_commit,
            &alice,
            &["ak.realm.admin"],
            serde_json::json!([]),
        )
        .await,
        ConflictCode::RealmFrozen,
    )
    .await;
    // Revocation is in the exemption set.
    let revoke = by(
        &pool,
        &archive.authority_commit,
        arkret_wire::EventKind::CapabilityRevoke,
        &founder_actor(),
        serde_json::json!({
            "grant_id": arkret_wire::GrantId::from_event_id(&admin.authority_commit.event.event_id),
            "expected_commit_id": admin.authority_commit.commit.commit_id,
        }),
    )
    .await;
    uow.commit_event(revoke.clone()).await.unwrap();
    let restore = by(
        &pool,
        &revoke.authority_commit,
        arkret_wire::EventKind::RealmRestore,
        &founder_actor(),
        serde_json::json!({"reason": "fixture restore"}),
    )
    .await;
    uow.commit_event(restore.clone()).await.unwrap();
    uow.commit_event(
        message(
            &pool,
            &discussion,
            &restore.authority_commit,
            &founder_actor(),
            "restored",
        )
        .await,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn an_admission_waiting_on_the_realm_lock_observes_a_concurrent_revocation() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let alice = local(&pool, "lock-alice").await;
    let discussion = discussion(&pool, "lock-realm", &alice).await;
    let writer = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([]),
    )
    .await;
    uow.commit_event(writer.clone()).await.unwrap();
    let grant_id = arkret_wire::GrantId::from_event_id(&writer.authority_commit.event.event_id);

    // A concurrent Realm-stream writer holds the authority row lock and
    // closes the grant inside its still-open transaction.
    let mut holder = pool.get().await.unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<Text, _>(discussion.realm_id.as_str())
        .execute(&mut *holder)
        .await
        .unwrap();
    diesel::sql_query(
        "UPDATE capability_grant_current_states \
         SET status='revoked',value=jsonb_set(value,'{status}','\"revoked\"') \
         WHERE realm_id=$1 AND grant_id=$2",
    )
    .bind::<Text, _>(discussion.realm_id.as_str())
    .bind::<Text, _>(grant_id.as_str())
    .execute(&mut *holder)
    .await
    .unwrap();

    let waiting = message(
        &pool,
        &discussion,
        &writer.authority_commit,
        &alice,
        "racing",
    )
    .await;
    let event_id = waiting.authority_commit.event.event_id.clone();
    let task_pool = pool.clone();
    let admission = tokio::spawn(async move {
        PgEventCommitUnitOfWork::new(task_pool)
            .commit_event(waiting)
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !admission.is_finished(),
        "the admission waits for the Realm authority lock"
    );
    holder.batch_execute("COMMIT").await.unwrap();
    let error = admission.await.unwrap().unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(ConflictCode::CapabilityDenied),
        "{error}"
    );
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&event_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn authority_lock_unavailable_has_no_commit_and_retries_the_exact_original() {
    let database = TestDatabase::lease().await;
    let pool = coland_storage_postgres::Db::connect(
        Some(database.url()),
        coland_storage_postgres::PoolTuning {
            max_size: Some(4),
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .pool
    .unwrap();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let alice = local(&pool, "busy-authority-alice").await;
    let discussion = discussion(&pool, "busy-authority-realm", &alice).await;
    let writer = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &alice,
        &["ak.message.create"],
        serde_json::json!([]),
    )
    .await;
    uow.commit_event(writer.clone()).await.unwrap();
    let original = message(
        &pool,
        &discussion,
        &writer.authority_commit,
        &alice,
        "retained original",
    )
    .await;
    let event_id = original.authority_commit.event.event_id.clone();
    let mut holder = pool.get().await.unwrap();
    #[derive(diesel::QueryableByName)]
    struct Settings {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        bounded: bool,
    }
    let settings: Settings = diesel::sql_query(
        "SELECT current_setting('lock_timeout')::interval = interval '5 seconds' AS bounded",
    )
    .get_result(&mut *holder)
    .await
    .unwrap();
    assert!(
        settings.bounded,
        "the production pool supplies the lock budget"
    );
    holder.batch_execute("BEGIN").await.unwrap();
    diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<Text, _>(discussion.realm_id.as_str())
        .execute(&mut *holder)
        .await
        .unwrap();
    // Use the production pool's bounded lock wait, with no synthetic outcome.
    let failure = uow.commit_event(original.clone()).await.unwrap_err();
    holder.batch_execute("ROLLBACK").await.unwrap();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    assert!(store.committed_event(&event_id).await.unwrap().is_none());
    assert_eq!(
        failure.conflict_code(),
        Some(ConflictCode::TemporarilyUnavailable),
        "{failure}"
    );
    uow.commit_event(original.clone()).await.unwrap();
    assert!(store.committed_event(&event_id).await.unwrap().is_some());
    // An accepted exact retry is idempotent as well.
    uow.commit_event(original).await.unwrap();
    assert!(store.committed_event(&event_id).await.unwrap().is_some());
}

#[tokio::test]
async fn grant_admission_requires_the_registered_strand_field_allowance_without_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "required-field-grantee").await;
    let discussion = discussion(&pool, "required-field-admission", &member).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());

    for constraints in [
        serde_json::json!([]),
        serde_json::json!([{
            "constraint_kind":"field_access", "effect":"allow",
            "allowed_write_fields":[]
        }]),
        serde_json::json!([{
            "constraint_kind":"field_access", "effect":"allow",
            "applies_to_actions":["ak.space.update"],
            "allowed_write_fields":["content", "encrypted_content"]
        }]),
    ] {
        let candidate = grant(
            &pool,
            &discussion,
            &discussion.head.authority_commit,
            &member,
            &["ak.strand.update", "ak.space.update"],
            constraints,
        )
        .await;
        let before = durable_rows(&pool).await;
        assert_refused(&pool, &uow, candidate, ConflictCode::FailedPrecondition).await;
        assert_eq!(durable_rows(&pool).await, before);
    }

    let permission = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &member,
        &["ak.strand.update"],
        serde_json::json!([{
            "constraint_kind":"field_access", "effect":"allow",
            "allowed_write_fields":["content", "encrypted_content"]
        }]),
    )
    .await;
    uow.commit_event(permission).await.unwrap();
}

#[tokio::test]
async fn strand_patch_exact_resource_and_field_grant_are_decided_at_the_pg_cut() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "strand-field-editor").await;
    let discussion = discussion(&pool, "strand-field-grant-cut", &member).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let mut permission = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &member,
        &["ak.strand.update"],
        serde_json::json!([{
            "constraint_kind":"field_access",
            "effect":"allow",
            "allowed_write_fields":["metadata.title"]
        }]),
    )
    .await;
    permission
        .authority_commit
        .event
        .payload
        .get_mut("grant")
        .unwrap()["resources"] = serde_json::json!([arkret_wire::WireResourceSelector::strand(
        discussion.realm_id.clone(),
        discussion.strand_id.clone()
    )]);
    ordinary_realm::reseal(&mut permission.authority_commit.event);
    permission = ordinary_realm::request_for_event(
        &discussion.head.authority_commit,
        permission.authority_commit.event,
        discussion.head.authority_commit.commit.committed_at,
    );
    permission = ordinary_realm::source_request(&pool, permission).await;
    uow.commit_event(permission.clone()).await.unwrap();
    let allowed = by(
        &pool,
        &permission.authority_commit,
        arkret_wire::EventKind::StrandUpdate,
        &member,
        serde_json::json!({
            "strand_id": discussion.strand_id,
            "patch":{"metadata.title":{"$op":"set","value":"Authorized title"}}
        }),
    )
    .await;
    uow.commit_event(allowed.clone()).await.unwrap();
    let before = PgAuthorityCommitStore { pool: pool.clone() }
        .realm_state_snapshot_material(&discussion.realm_id)
        .await
        .unwrap()
        .unwrap();
    for payload in [
        serde_json::json!({
            "strand_id":discussion.strand_id,
            "patch":{"metadata.summary":{"$op":"set","value":"Unpermitted field"}}
        }),
        serde_json::json!({
            "strand_id":arkret_wire::StrandId::from_event_id(&permission.authority_commit.event.event_id),
            "patch":{"metadata.title":{"$op":"set","value":"Unpermitted target"}}
        }),
    ] {
        let refused = by(
            &pool,
            &allowed.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &member,
            payload,
        )
        .await;
        #[derive(diesel::QueryableByName, Debug, PartialEq)]
        struct Counts {
            #[diesel(sql_type = BigInt)]
            events: i64,
            #[diesel(sql_type = BigInt)]
            commits: i64,
        }
        let mut conn = pool.get().await.unwrap();
        let query = "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                     (SELECT COUNT(*) FROM realm_commits WHERE realm_id=$1) AS commits";
        let counts: Counts = diesel::sql_query(query)
            .bind::<Text, _>(discussion.realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_refused(&pool, &uow, refused, ConflictCode::CapabilityDenied).await;
        let after_counts: Counts = diesel::sql_query(query)
            .bind::<Text, _>(discussion.realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
        assert_eq!(counts, after_counts);
        assert_eq!(
            PgAuthorityCommitStore { pool: pool.clone() }
                .realm_state_snapshot_material(&discussion.realm_id)
                .await
                .unwrap()
                .unwrap(),
            before,
        );
    }
}

#[tokio::test]
async fn grant_budget_uses_original_acceptance_across_reopened_store_and_exact_deadline() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let actor = local(&pool, "budget-holder").await;
    let discussion = discussion(&pool, "budget-realm", &actor).await;
    let grant = grant(&pool, &discussion, &discussion.head.authority_commit, &actor, &["ak.message.create"],
        serde_json::json!([{"constraint_kind":"temporal","effect":"allow","evaluation_class":"realm_state","max_duration":"PT1H"}])).await;
    // Accept the signed grant half an hour after its authored timestamp.
    let grant = ordinary_realm::source_request(
        &pool,
        ordinary_realm::request_for_event(
            &discussion.head.authority_commit,
            grant.authority_commit.event,
            discussion.head.authority_commit.commit.committed_at + chrono::TimeDelta::minutes(30),
        ),
    )
    .await;
    uow.commit_event(grant.clone()).await.unwrap();
    let start = grant.authority_commit.commit.committed_at;
    let first = ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &grant.authority_commit,
            arkret_wire::EventKind::MessageCreate,
            actor.clone(),
            message_payload(&discussion.strand_id, "budgeted"),
            start + chrono::TimeDelta::minutes(45),
        ),
    )
    .await;
    uow.commit_event(first.clone()).await.unwrap();
    let reopened = coland_storage_postgres::Db::connect(Some(database.url()), Default::default())
        .await
        .unwrap()
        .pool
        .unwrap();
    let later = ordinary_realm::source_request(
        &reopened,
        ordinary_realm::next_request_for_actor(
            &first.authority_commit,
            arkret_wire::EventKind::MessageCreate,
            actor,
            message_payload(&discussion.strand_id, "expired"),
            start + chrono::TimeDelta::hours(1),
        ),
    )
    .await;
    assert_refused(
        &reopened,
        &PgEventCommitUnitOfWork::new(reopened.clone()),
        later,
        ConflictCode::CapabilityDenied,
    )
    .await;
}

#[tokio::test]
async fn unproved_parent_session_budget_cannot_authorize_an_unbounded_child() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let actor = local(&pool, "delegated-member").await;
    let discussion = discussion(&pool, "delegated-budget", &actor).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let limit = serde_json::json!({"constraint_kind":"temporal","effect":"allow",
        "evaluation_class":"external","max_session_duration":"PT2H"});
    let founder = founder_actor();
    let parent = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &founder,
        &["ak.message.create"],
        serde_json::json!([limit, {"constraint_kind":"authority_control",
            "effect":"allow","max_authority_depth":1}]),
    )
    .await;
    uow.commit_event(parent.clone()).await.unwrap();
    let event = &parent.authority_commit.event;
    let mut body = event.payload.get("grant").unwrap().clone();
    body["issuer_authority_refs"] = serde_json::json!([{"kind":"grant",
            "grant_id":arkret_wire::GrantId::from_event_id(&event.event_id)}]);
    body["subject"] = serde_json::json!(actor);
    // The child declares no issuer session limit and supplies no evidence for the parent.
    body["constraints"] = serde_json::json!([{"constraint_kind":"authority_control",
            "effect":"allow","max_authority_depth":0}]);
    let child = by(
        &pool,
        &parent.authority_commit,
        arkret_wire::EventKind::CapabilityGrant,
        &founder,
        serde_json::json!({"grant":body}),
    )
    .await;
    assert_refused(
        &pool,
        &uow,
        child.clone(),
        ConflictCode::TemporarilyUnavailable,
    )
    .await;
    use arkret_models_collaboration::session_grants::{SessionBudgetCheck, SessionBudgetOperation};
    use coland_storage::session_budget::SessionBudgetAdmission;
    let account = founder.as_account_id().unwrap();
    let start = child.authority_commit.commit.committed_at;
    let source = |request: &EventCommitRequest| {
        let operation = SessionBudgetOperation {
            grant: arkret_wire::SessionGrantRef::new(
                account.station_id.clone(),
                "ak:session_grant:01900000-0000-7000-8000-000000000001"
                    .parse()
                    .unwrap(),
            ),
            account_id: request
                .authority_commit
                .event
                .actor_id
                .as_account_id()
                .unwrap()
                .clone(),
            audience_id: account.station_id.clone(),
            event_id: request.authority_commit.event.event_id.clone(),
            event_kind: request.authority_commit.event.kind.clone(),
        };
        SessionBudgetAdmission {
            operation: operation.clone(),
            observation: Some(std::sync::Arc::new(SessionBudgetCheck::Current {
                operation,
                started_at: start,
                checked_at: request.authority_commit.commit.committed_at,
                expires_at: start + chrono::TimeDelta::hours(3),
            })),
        }
    };
    let mut bounded = child.authority_commit.event.payload["grant"].clone();
    bounded["constraints"].as_array_mut().unwrap().push(serde_json::json!({
        "constraint_kind":"temporal","effect":"allow","expires_at":arkret_canonical::format_timestamp_canonical(start+chrono::TimeDelta::minutes(30))
    }));
    let child = by(
        &pool,
        &parent.authority_commit,
        arkret_wire::EventKind::CapabilityGrant,
        &founder,
        serde_json::json!({"grant":bounded}),
    )
    .await;
    source(&child)
        .scope(uow.commit_event(child.clone()))
        .await
        .unwrap();
    let first = message(
        &pool,
        &discussion,
        &child.authority_commit,
        &actor,
        "bounded delegated grant",
    )
    .await;
    source(&first).scope(uow.commit_event(first)).await.unwrap();
}

#[tokio::test]
async fn issuer_session_budget_is_bound_to_one_message_and_its_durable_outcome() {
    use arkret_models_collaboration::session_grants::{SessionBudgetCheck, SessionBudgetOperation};
    use coland_storage::session_budget::SessionBudgetAdmission;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let actor = local(&pool, "timed-member").await;
    let discussion = discussion(&pool, "timed-realm", &actor).await;
    let limit = serde_json::json!({"constraint_kind":"temporal","effect":"allow",
        "evaluation_class":"external","max_session_duration":"PT2H"});
    let grant = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &actor,
        &["ak.message.create"],
        serde_json::json!([limit]),
    )
    .await;
    uow.commit_event(grant.clone()).await.unwrap();
    let start = grant.authority_commit.commit.committed_at;
    let candidate = |previous: &coland_storage::AuthorityCommitTransaction, minutes, text| {
        ordinary_realm::next_request_for_actor(
            previous,
            arkret_wire::EventKind::MessageCreate,
            actor.clone(),
            message_payload(&discussion.strand_id, text),
            start + chrono::TimeDelta::minutes(minutes),
        )
    };
    let mut first =
        ordinary_realm::source_request(&pool, candidate(&grant.authority_commit, 40, "inside"))
            .await;
    let account = actor.as_account_id().unwrap();
    let fact = first
        .authority_commit
        .producer_signer_fact
        .as_ref()
        .unwrap()
        .as_account_device()
        .unwrap();
    first.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
        coland_storage::DeviceRevocationGateSelector {
            principal_id: account.principal_id.clone(),
            station_id: account.station_id.clone(),
            device_id: fact.device_id.to_string(),
            authorization_ref: fact.key.authorization_ref.clone(),
        },
    ));
    let session = arkret_wire::SessionGrantRef::new(
        account.station_id.clone(),
        arkret_wire::SessionGrantId::new(format!("ak:session_grant:{}", uuid::Uuid::now_v7()))
            .unwrap(),
    );
    let source = |request: &EventCommitRequest| {
        let operation = SessionBudgetOperation {
            grant: session.clone(),
            account_id: account.clone(),
            audience_id: account.station_id.clone(),
            event_id: request.authority_commit.event.event_id.clone(),
            event_kind: arkret_wire::EventKind::MessageCreate,
        };
        let observation = Some(std::sync::Arc::new(SessionBudgetCheck::Current {
            operation: operation.clone(),
            started_at: start,
            checked_at: request.authority_commit.commit.committed_at,
            expires_at: start + chrono::TimeDelta::hours(3),
        }));
        SessionBudgetAdmission {
            operation,
            observation,
        }
    };
    assert_refused(&pool, &uow, first.clone(), ConflictCode::CapabilityDenied).await;
    let binding = source(&first);
    binding
        .clone()
        .scope(uow.commit_event(first.clone()))
        .await
        .unwrap();
    binding
        .clone()
        .scope(uow.commit_event(first.clone()))
        .await
        .unwrap();
    let mut late = ordinary_realm::source_request(
        &pool,
        candidate(&first.authority_commit, 120, "at deadline"),
    )
    .await;
    late.self_producer_guard = first.self_producer_guard.clone();
    source(&late)
        .scope(assert_refused(
            &pool,
            &uow,
            late,
            ConflictCode::CapabilityDenied,
        ))
        .await;
}

#[tokio::test]
async fn issuer_did_path_qualifies_only_the_original_delegation_route() {
    use arkret_wire::EventKind;
    use serde_json::json;
    for shape in [
        "complete",
        "reversed",
        "missing_hop",
        "joint_complete",
        "joint_mismatch",
        "unavailable_parent",
        "split_actions",
    ] {
        let database = TestDatabase::lease().await;
        let pool = database.pool();
        let issuer = local(&pool, "delegate").await;
        let recipient = local(&pool, "reader").await;
        let founder = founder_actor();
        let a = &founder.as_account_id().unwrap().principal_id;
        let b = &issuer.as_account_id().unwrap().principal_id;
        let path = match shape {
            "complete" | "joint_complete" | "joint_mismatch" | "unavailable_parent"
            | "split_actions" => json!([a, b]),
            "reversed" => json!([b, a]),
            _ => json!([b]),
        };
        let discussion = discussion(&pool, shape, &issuer).await;
        let uow = PgEventCommitUnitOfWork::new(pool.clone());
        let join = by(&pool,&discussion.head.authority_commit,EventKind::MemberState,&recipient,
            json!({"realm_id":discussion.realm_id,"member_id":recipient,"membership":"join","reason":"recipient"})).await;
        uow.commit_event(join.clone()).await.unwrap();
        let permission = grant(
            &pool,
            &discussion,
            &join.authority_commit,
            &issuer,
            &["ak.capability.grant"],
            json!([]),
        )
        .await;
        uow.commit_event(permission.clone()).await.unwrap();
        let parent = grant(&pool,&discussion,&permission.authority_commit,&issuer,&["ak.message.create"],
            json!([{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":1,"authority_path_ids":path}])).await;
        uow.commit_event(parent.clone()).await.unwrap();
        let event = &parent.authority_commit.event;
        let mut body = event.payload["grant"].clone();
        body["issuer_id"] = json!(issuer);
        body["subject"] = json!(recipient);
        body["constraints"] = json!([{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0}]);
        body["issuer_authority_refs"] = json!([{"kind":"grant","grant_id":arkret_wire::GrantId::from_event_id(&event.event_id)}]);
        let mut previous = parent.authority_commit.clone();
        if shape.starts_with("joint_") || shape == "split_actions" {
            let second_path = if shape != "joint_mismatch" {
                json!([a, b])
            } else {
                json!([b, a])
            };
            let second_action = if shape == "split_actions" {
                body["actions"] = json!(["ak.event.read", "ak.message.create"]);
                "ak.event.read"
            } else {
                "ak.message.create"
            };
            let second = grant(&pool, &discussion, &previous, &issuer, &[second_action],
                json!([{"constraint_kind":"authority_control", "effect":"allow",
                    "authority_regrant_allowed":true, "max_authority_depth":2, "authority_path_ids":second_path}])).await;
            uow.commit_event(second.clone()).await.unwrap();
            previous = second.authority_commit;
            let references = body["issuer_authority_refs"].as_array_mut().unwrap();
            references.push(json!({
                "kind":"grant", "grant_id":arkret_wire::GrantId::from_event_id(&previous.event.event_id)
            }));
            references.sort_by_key(|reference| {
                arkret_canonical::canonical_json_bytes(reference).unwrap()
            });
        }
        let child = by(
            &pool,
            &previous,
            EventKind::CapabilityGrant,
            &issuer,
            json!({"grant":body}),
        )
        .await;
        if matches!(
            shape,
            "complete" | "joint_complete" | "unavailable_parent" | "split_actions"
        ) {
            uow.commit_event(child.clone()).await.unwrap();
            let event = message(
                &pool,
                &discussion,
                &child.authority_commit,
                &recipient,
                "via delegated source",
            )
            .await;
            uow.commit_event(event.clone()).await.unwrap();
            if shape == "split_actions" {
                let revoke = by(
                    &pool,
                    &event.authority_commit,
                    EventKind::CapabilityRevoke,
                    &founder,
                    json!({"grant_id":arkret_wire::GrantId::from_event_id(&previous.event.event_id),
                        "expected_commit_id":previous.commit.commit_id}),
                )
                .await;
                uow.commit_event(revoke.clone()).await.unwrap();
                let still_allowed = message(
                    &pool,
                    &discussion,
                    &revoke.authority_commit,
                    &recipient,
                    "only read source revoked",
                )
                .await;
                uow.commit_event(still_allowed).await.unwrap();
                continue;
            }
            if shape == "unavailable_parent" {
                // Simulate a retained signed child whose source projection is missing after
                // restore.
                let mut conn = pool.get().await.unwrap();
                let id =
                    arkret_wire::GrantId::from_event_id(&parent.authority_commit.event.event_id);
                assert_eq!(
                    diesel::sql_query(
                        "DELETE FROM capability_grant_current_states WHERE grant_id=$1"
                    )
                    .bind::<Text, _>(id.as_str())
                    .execute(&mut conn)
                    .await
                    .unwrap(),
                    1
                );
                drop(conn);
                let head = &event.authority_commit;
                let before = durable_rows(&pool).await;
                let mut another_child = child.authority_commit.event.payload["grant"].clone();
                another_child["subject"] = json!(issuer);
                for attempted in [
                    by(
                        &pool,
                        head,
                        EventKind::CapabilityGrant,
                        &issuer,
                        json!({"grant":another_child}),
                    )
                    .await,
                    message(&pool, &discussion, head, &recipient, "missing parent").await,
                ] {
                    let error = uow.commit_event(attempted).await.unwrap_err();
                    assert!(
                        error.to_string().contains("revision_unavailable"),
                        "{error}"
                    );
                    assert_eq!(before, durable_rows(&pool).await);
                }
                let independent = grant(
                    &pool,
                    &discussion,
                    head,
                    &recipient,
                    &["ak.message.create"],
                    json!([]),
                )
                .await;
                uow.commit_event(independent.clone()).await.unwrap();
                let allowed = message(
                    &pool,
                    &discussion,
                    &independent.authority_commit,
                    &recipient,
                    "independent source",
                )
                .await;
                uow.commit_event(allowed).await.unwrap();
                continue;
            }
            if shape == "joint_complete" {
                #[derive(diesel::QueryableByName)]
                struct RootRow {
                    #[diesel(sql_type=diesel::sql_types::Jsonb)]
                    value: serde_json::Value,
                }
                let mut conn = pool.get().await.unwrap();
                let row = diesel::sql_query("SELECT jsonb_build_object('controller_actor_id',controller_actor_id,'controller_epoch',controller_epoch,'authority_generation',authority_generation::text,'authority_event_ref',authority_event_ref) AS value FROM realm_authority_root_current_states WHERE realm_id=$1")
                    .bind::<Text,_>(discussion.realm_id.as_str()).get_result::<RootRow>(&mut conn).await.unwrap();
                drop(conn);
                let root: arkret_wire::RealmAuthorityRootValue =
                    serde_json::from_value(row.value).unwrap();
                let reset = by(&pool, &event.authority_commit, EventKind::RealmAuthorityReset, &founder,
                    json!({"realm_id":discussion.realm_id, "expected_state_digest":arkret_canonical::canonical_sha256(&root).unwrap()})).await;
                uow.commit_event(reset.clone()).await.unwrap();
                let blocked = message(
                    &pool,
                    &discussion,
                    &reset.authority_commit,
                    &recipient,
                    "old root generation",
                )
                .await;
                assert_refused(&pool, &uow, blocked, ConflictCode::CapabilityDenied).await;
                continue;
            }
            let revoke = by(&pool, &event.authority_commit, EventKind::CapabilityRevoke, &founder,
                json!({"grant_id":arkret_wire::GrantId::from_event_id(&parent.authority_commit.event.event_id),
                       "expected_commit_id":parent.authority_commit.commit.commit_id})).await;
            uow.commit_event(revoke.clone()).await.unwrap();
            let blocked = message(
                &pool,
                &discussion,
                &revoke.authority_commit,
                &recipient,
                "parent revoked",
            )
            .await;
            assert_refused(&pool, &uow, blocked, ConflictCode::CapabilityDenied).await;
        } else {
            let before = durable_rows(&pool).await;
            let error = uow.commit_event(child).await.unwrap_err();
            assert!(
                error.to_string().contains("grant_exceeds_issuer_authority"),
                "{error}"
            );
            assert_eq!(before, durable_rows(&pool).await);
            let event = message(
                &pool,
                &discussion,
                &previous,
                &recipient,
                "no delegated source",
            )
            .await;
            assert_refused(&pool, &uow, event, ConflictCode::CapabilityDenied).await;
        }
    }
}

#[tokio::test]
async fn retired_idle_grant_is_rejected_without_disabling_an_independent_grant() {
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "legacy-member").await;
    let room = discussion(&pool, "retired-idle", &member).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let legacy = json!({"constraint_kind":"temporal","effect":"allow","inactivity_timeout":"PT1H"});
    let original = grant(
        &pool,
        &room,
        &room.head.authority_commit,
        &member,
        &["ak.message.create"],
        json!([]),
    )
    .await;
    let mut invalid = original.authority_commit.event.payload["grant"].clone();
    invalid["constraints"] = json!([legacy]);
    let invalid = by(
        &pool,
        &room.head.authority_commit,
        arkret_wire::EventKind::CapabilityGrant,
        &founder_actor(),
        json!({"grant":invalid}),
    )
    .await;
    let before = durable_rows(&pool).await;
    assert!(uow.commit_event(invalid).await.is_err());
    assert_eq!(before, durable_rows(&pool).await);
    uow.commit_event(original.clone()).await.unwrap();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE capability_grant_current_states SET value=jsonb_set(value,'{constraints}',$2) WHERE grant_id=$1")
        .bind::<Text,_>(arkret_wire::GrantId::from_event_id(&original.authority_commit.event.event_id).as_str())
        .bind::<diesel::sql_types::Jsonb,_>(json!([legacy])).execute(&mut conn).await.unwrap();
    drop(conn);
    let denied = message(
        &pool,
        &room,
        &original.authority_commit,
        &member,
        "legacy alone",
    )
    .await;
    assert_refused(&pool, &uow, denied, ConflictCode::CapabilityDenied).await;
    let other = grant(
        &pool,
        &room,
        &original.authority_commit,
        &member,
        &["ak.message.create"],
        json!([{"constraint_kind":"temporal","effect":"allow","max_duration":"PT1H"}]),
    )
    .await;
    uow.commit_event(other.clone()).await.unwrap();
    let allowed = message(
        &pool,
        &room,
        &other.authority_commit,
        &member,
        "independent authority",
    )
    .await;
    uow.commit_event(allowed).await.unwrap();
}

#[tokio::test]
async fn object_roles_and_container_without_target_evidence_cannot_authorize_a_write() {
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let member = local(&pool, "unproved-object-role").await;
    for kind in [
        "actor_is_responsible",
        "actor_is_guardian",
        "object_in_actor_container",
    ] {
        let room = discussion(&pool, kind, &member).await;
        let permission = grant(
            &pool,
            &room,
            &room.head.authority_commit,
            &member,
            &["ak.strand.update"],
            json!([{"constraint_kind":"field_access","effect":"allow",
                "condition":{"kind":kind},"allowed_write_fields":["metadata.title"]}]),
        )
        .await;
        uow.commit_event(permission.clone()).await.unwrap();
        let attempted = by(&pool, &permission.authority_commit, arkret_wire::EventKind::StrandUpdate,
            &member, json!({"strand_id":room.strand_id,"patch":{"metadata.title":{"$op":"set","value":"unproved"}}})).await;
        let before = durable_rows(&pool).await;
        assert_refused(&pool, &uow, attempted, ConflictCode::CapabilityDenied).await;
        assert_eq!(before, durable_rows(&pool).await, "{kind}");
    }
}

#[tokio::test]
async fn assigned_strand_field_rule_tracks_committed_relations() {
    use arkret_wire::EventKind;
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "assigned-editor").await;
    let discussion = discussion(&pool, "conditional-assignment", &member).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let permission = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &member,
        &["ak.strand.update"],
        json!([{
            "constraint_kind":"field_access","effect":"allow","allowed_write_fields":["metadata.title"]
        }, {
            "constraint_kind":"field_access","effect":"deny",
            "condition":{"kind":"actor_is_assignee"},"denied_write_fields":["metadata.title"]
        }]),
    )
    .await;
    uow.commit_event(permission.clone()).await.unwrap();
    let patch = |title: &str| {
        json!({"strand_id":discussion.strand_id,
        "patch":{"metadata.title":{"$op":"set","value":title}}})
    };
    let before = by(
        &pool,
        &permission.authority_commit,
        EventKind::StrandUpdate,
        &member,
        patch("before assignment"),
    )
    .await;
    uow.commit_event(before.clone()).await.unwrap();
    let tuple =
        json!({"relation_kind":"assigned_to","from_ref":discussion.strand_id,"to_ref":member});
    let mut domain = tuple.clone();
    domain["domain_kind"] = json!("tuple");
    let assignment = by(
        &pool,
        &before.authority_commit,
        EventKind::RelationCreate,
        &founder_actor(),
        json!({"primary_conflict_domain":domain,"expected_commit_id":null,"relation":tuple}),
    )
    .await;
    uow.commit_event(assignment.clone()).await.unwrap();
    let refused = by(
        &pool,
        &assignment.authority_commit,
        EventKind::StrandUpdate,
        &member,
        patch("after assignment"),
    )
    .await;
    assert_refused(&pool, &uow, refused, ConflictCode::CapabilityDenied).await;
}

#[tokio::test]
async fn same_scope_child_preserves_parent_selector_at_admission() {
    use arkret_wire::{EventKind, GrantId, WireResourceSelector};
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "standby").await;
    let discussion = discussion(&pool, "same-scope", &member).await;
    let founder = founder_actor();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let parent = grant(
        &pool,
        &discussion,
        &discussion.head.authority_commit,
        &founder,
        &["ak.message.create"],
        json!([{
            "constraint_kind":"authority_control", "effect":"allow", "authority_scope":"same_scope",
            "max_authority_depth":1
        }]),
    )
    .await;
    uow.commit_event(parent.clone()).await.unwrap();
    let event = &parent.authority_commit.event;
    let mut body = event.payload.get("grant").unwrap().clone();
    body["issuer_authority_refs"] =
        json!([{"kind":"grant", "grant_id":GrantId::from_event_id(&event.event_id)}]);
    body["subject"] = json!(member);
    body["constraints"][0]["max_authority_depth"] = json!(0);
    let mut narrowed = body.clone();
    narrowed["resources"] = json!([WireResourceSelector::strand(
        discussion.realm_id.clone(),
        discussion.strand_id.clone()
    )]);
    let refused = by(
        &pool,
        &parent.authority_commit,
        EventKind::CapabilityGrant,
        &founder,
        json!({"grant":narrowed}),
    )
    .await;
    let error = uow.commit_event(refused.clone()).await.unwrap_err();
    assert!(
        error.to_string().contains("authority_scope_mismatch"),
        "{error}"
    );
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    assert!(
        store
            .committed_event(&refused.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let child = by(
        &pool,
        &parent.authority_commit,
        EventKind::CapabilityGrant,
        &founder,
        json!({"grant":body}),
    )
    .await;
    uow.commit_event(child.clone()).await.unwrap();
    assert!(
        store
            .committed_event(&child.authority_commit.event.event_id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn space_list_projects_its_own_title_before_delivery() {
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let reader = local(&pool, "space-title-reader").await;
    let room = discussion(&pool, "space-title-disclosure", &reader).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let head = &room.head.authority_commit;
    let created = by(
        &pool,
        head,
        arkret_wire::EventKind::SpaceCreate,
        &founder_actor(),
        json!({"object":{"schema":"ak.schema.space.v1","realm_id":room.realm_id,"kind":"board",
            "title":"private board","created_by":founder_actor(),
            "created_at":arkret_canonical::format_timestamp_canonical(head.commit.committed_at)}}),
    )
    .await;
    uow.commit_event(created.clone()).await.unwrap();
    let id = arkret_wire::SpaceId::from_event_id(&created.authority_commit.event.event_id);
    let title = || async {
        let (page, ..) = store
            .object_projection_delivery_for_actor(&room.realm_id, &reader, false)
            .await
            .unwrap()
            .unwrap();
        page.spaces
            .into_iter()
            .find(|s| s.space_id == id)
            .unwrap()
            .title
    };
    assert_eq!(title().await.as_deref(), Some("private board"));
    let mut head = created.authority_commit;
    for (handling, expected) in [
        ("redact", Some("[redacted]")),
        ("hash", None),
        ("omit", None),
    ] {
        let rule = grant(
            &pool,
            &room,
            &head,
            &reader,
            &["ak.object.read_metadata"],
            json!([{"constraint_kind":"field_access","effect":"allow","sensitive_fields":["title"],
                "sensitive_handling":handling}]),
        )
        .await;
        uow.commit_event(rule.clone()).await.unwrap();
        head = rule.authority_commit;
        assert_eq!(title().await.as_deref(), expected);
    }
}

#[tokio::test]
async fn strand_projection_masks_signed_source_fields_at_the_read_cut() {
    use arkret_wire::EventKind;
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let member = local(&pool, "projection-reader").await;
    let discussion = discussion(&pool, "sensitive-display", &member).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let edit = by(
        &pool,
        &discussion.head.authority_commit,
        EventKind::StrandUpdate,
        &founder_actor(),
        json!({"strand_id": discussion.strand_id, "patch":{
            "metadata.title":{"$op":"set","value":"confidential title"},
            "metadata.summary":{"$op":"set","value":"private summary"}
        }}),
    )
    .await;
    uow.commit_event(edit.clone()).await.unwrap();
    let visible = || async {
        let (_, page, _) = store
            .object_projection_delivery_for_actor(&discussion.realm_id, &member, false)
            .await
            .unwrap()
            .unwrap();
        serde_json::to_value(
            page.strands
                .into_iter()
                .find(|row| row.strand_id == discussion.strand_id)
                .unwrap(),
        )
        .unwrap()
    };
    let initial = visible().await;
    assert_eq!(initial["title"], "confidential title");
    assert_eq!(initial["summary"], "private summary");
    let redaction = grant(&pool, &discussion, &edit.authority_commit, &member,
        &["ak.object.read_metadata"], json!([{
            "constraint_kind":"field_access","effect":"allow","sensitive_fields":["metadata.title"],"sensitive_handling":"redact"
        },{
            "constraint_kind":"field_access","effect":"allow","sensitive_fields":["metadata.summary"],"sensitive_handling":"omit"
        }])).await;
    uow.commit_event(redaction.clone()).await.unwrap();
    let masked = visible().await;
    assert_eq!(masked["title"], "[redacted]");
    assert!(masked.get("summary").is_none());
    assert_eq!(masked["strand_id"], initial["strand_id"]);
    let fallback = grant(&pool, &discussion, &redaction.authority_commit, &member,
        &["ak.object.read_metadata"], json!([{
            "constraint_kind":"field_access","effect":"allow","sensitive_fields":["metadata.title"],"sensitive_handling":"hash"
        }])).await;
    uow.commit_event(fallback).await.unwrap();
    let reduced = visible().await;
    assert!(reduced.get("title").is_none() && reduced.get("summary").is_none());
}

#[tokio::test]
async fn realm_projection_resolves_the_actual_controller_from_the_accepted_root() {
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let reader = local(&pool, "realm-condition-reader").await;
    let realm = discussion(&pool, "realm-controller-read", &reader).await;
    let controller = founder_actor();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let rule = json!([{"constraint_kind":"field_access","effect":"deny",
        "condition":{"kind":"actor_is_controller"},"denied_read_fields":["archived"]}]);
    assert!(
        store
            .realm_lifecycle_for_actor(&realm.realm_id, &controller)
            .await
            .unwrap()
            .is_some()
    );
    let ordinary = grant(
        &pool,
        &realm,
        &realm.head.authority_commit,
        &reader,
        &["ak.event.read"],
        rule.clone(),
    )
    .await;
    uow.commit_event(ordinary.clone()).await.unwrap();
    assert!(
        store
            .realm_lifecycle_for_actor(&realm.realm_id, &reader)
            .await
            .unwrap()
            .is_some()
    );
    let root = grant(
        &pool,
        &realm,
        &ordinary.authority_commit,
        &controller,
        &["ak.event.read"],
        rule,
    )
    .await;
    uow.commit_event(root).await.unwrap();
    let error = store
        .realm_lifecycle_for_actor(&realm.realm_id, &controller)
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("refuses Realm projection disclosure"),
        "{error}"
    );
}

#[tokio::test]
async fn committed_plain_message_proves_the_encryption_condition_on_its_own_selector() {
    use arkret_wire::{CommittedEventView, MessageId};
    use coland_storage::MemberCommittedEventRead;
    use serde_json::json;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let reader = local(&pool, "message-condition-reader").await;
    let realm = discussion(&pool, "message-encryption-read", &reader).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let post = message(
        &pool,
        &realm,
        &realm.head.authority_commit,
        &founder_actor(),
        "original visible body",
    )
    .await;
    uow.commit_event(post.clone()).await.unwrap();
    let event_id = &post.authority_commit.event.event_id;
    let message_id = MessageId::from_event_id(event_id);
    let read = || async {
        let MemberCommittedEventRead::Read(view) = store
            .committed_event_for_member(event_id, &reader, &ordinary_realm::station())
            .await
            .unwrap()
        else {
            panic!("a readable Commit must survive withholding")
        };
        assert_eq!(view.commit().event_ref, *event_id);
        matches!(*view, CommittedEventView::Full(_))
    };
    assert!(read().await);
    let mut previous = post.authority_commit.clone();
    for (kind, visible) in [
        ("object_is_encrypted", true),
        ("object_is_unencrypted", false),
    ] {
        let mut rule = grant(&pool,&realm,&previous,&reader,&["ak.event.read"],json!([{
            "constraint_kind":"field_access","effect":"deny","condition":{"kind":kind},"denied_read_fields":["content.body"]
        }])).await.authority_commit.event;
        rule.payload.get_mut("grant").unwrap()["resources"] = json!([{
            "kind":"message","realm_id":realm.realm_id,"message_id":message_id
        }]);
        ordinary_realm::reseal(&mut rule);
        let request = ordinary_realm::source_request(
            &pool,
            ordinary_realm::request_for_event(&previous, rule, previous.commit.committed_at),
        )
        .await;
        uow.commit_event(request.clone()).await.unwrap();
        previous = request.authority_commit;
        assert_eq!(read().await, visible, "{kind}");
    }
}
