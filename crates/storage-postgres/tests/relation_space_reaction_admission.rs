//! Same-cut admission of `ak.relation.create`, `ak.space.archive` /
//! `ak.space.restore` and `ak.reaction.add` / `ak.reaction.remove` through the
//! Event unit of work: the capability verdict, the typed current writer and
//! every refusal's zero-write guarantee.

use coland_storage::EventCommitUnitOfWork;
use coland_storage::authority_ports::*;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::RunQueryDsl;
use ordinary_realm::{next_request, open_discussion};
use serde_json::{Value, json};

#[path = "relation_space_reaction_admission/reaction_scale.rs"]
mod reaction_scale;

#[path = "relation_space_reaction_admission/reaction_capacity.rs"]
mod reaction_capacity;
#[path = "relation_space_reaction_admission/reaction_moderation.rs"]
mod reaction_moderation;

#[tokio::test]
async fn pin_grants_are_explicit_and_accepted_order_drives_the_current_roster_with_atomic_cas() {
    let cases = ordinary_realm::case_future(
        coland_storage_postgres::pin_conformance::run_pin_admission_fixture,
    )
    .await;
    assert_eq!(cases.len(), 6);
    assert!(cases.iter().all(|(_, assertions)| *assertions > 0));
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(diesel::QueryableByName)]
struct ValueRow {
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

async fn count(pool: &PgPool, table: &str, realm_id: &arkret_wire::RealmId) -> i64 {
    let mut conn = pool.get().await.unwrap();
    let row: Count = diesel::sql_query(format!(
        "SELECT COUNT(*) AS count FROM {table} WHERE realm_id=$1"
    ))
    .bind::<Text, _>(realm_id.as_str())
    .get_result(&mut conn)
    .await
    .unwrap();
    row.count
}

async fn value(pool: &PgPool, query: &str, key: &str) -> Value {
    let mut conn = pool.get().await.unwrap();
    let row: ValueRow = diesel::sql_query(query)
        .bind::<Text, _>(key)
        .get_result(&mut conn)
        .await
        .unwrap();
    row.value
}

async fn realm_write_footprint(pool: &PgPool, realm: &arkret_wire::RealmId) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT jsonb_build_object(
            'schemas', (SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY schema), '[]')
                        FROM schema_definition_current_states s WHERE realm_id=$1),
            'events', (SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text), '[]')
                       FROM canonical_events e WHERE realm_id=$1),
            'commits', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text), '[]')
                        FROM stream_commits c WHERE realm_id=$1),
            'space', (SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY space_id), '[]')
                      FROM space_current_states s WHERE realm_id=$1),
            'parent', (SELECT coalesce(jsonb_agg(to_jsonb(p) ORDER BY space_id), '[]')
                       FROM space_parent_current_states p WHERE realm_id=$1),
            'outbox', (SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text), '[]')
                       FROM federation_outbox o),
            'event_outbox', (SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text), '[]')
                             FROM event_federation_outbox o)
        ) AS value",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<ValueRow>(&mut conn)
    .await
    .unwrap()
    .value
}

async fn reaction_write_footprint(pool: &PgPool, realm: &arkret_wire::RealmId) -> Value {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('events',(SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]') FROM canonical_events e WHERE realm_id=$1),'commits',(SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text),'[]') FROM stream_commits c WHERE realm_id=$1),'reactions',(SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY target_ref),'[]') FROM message_reactions_current_states r WHERE realm_id=$1),'outbox',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text),'[]') FROM federation_outbox o),'event_outbox',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text),'[]') FROM event_federation_outbox o)) AS value")
        .bind::<Text,_>(realm.as_str()).get_result::<ValueRow>(&mut conn).await.unwrap().value
}

fn founder_actor() -> arkret_wire::ActorId {
    arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        founder(),
        ordinary_realm::station(),
    ))
}

fn founder() -> arkret_wire::DidCoreId {
    ordinary_realm::human_profile::account(&ordinary_realm::station(), "ordinary-founder")
        .principal_id
}
fn intruder() -> arkret_wire::DidCoreId {
    ordinary_realm::human_profile::account(&ordinary_realm::station(), "admission-intruder")
        .principal_id
}
async fn bootstrap_unit(
    pool: &PgPool,
    seed: &str,
) -> coland_storage::OrdinaryRealmBootstrapCommitUnit {
    let account = Box::pin(ordinary_realm::human_profile::admit(
        pool,
        &ordinary_realm::station(),
        "ordinary-founder",
    ))
    .await;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        seed,
        &account,
        &ordinary_realm::human_profile::station_did(&ordinary_realm::station()),
    );
    Box::pin(ordinary_realm::source_bootstrap(pool, unit)).await
}

fn relation_create(relation_kind: &str, domain_kind: &str, from: Value, to: Value) -> Value {
    let mut domain = json!({
        "domain_kind": domain_kind,
        "relation_kind": relation_kind,
        "from_ref": from,
    });
    if domain_kind == "tuple" {
        domain["to_ref"] = to.clone();
    }
    json!({
        "primary_conflict_domain": domain,
        "expected_commit_id": null,
        "relation": {"relation_kind": relation_kind, "from_ref": from, "to_ref": to},
    })
}

#[tokio::test]
async fn relation_create_is_authorized_cas_guarded_and_rejects_cross_realm_structure() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "admission-intruder",
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "relation-admission-a")).await;
    let other = Box::pin(open_discussion(&pool, "relation-admission-b")).await;
    let realm_id = discussion.realm_id();
    let at = discussion.committed_at();
    let head = &discussion.head.authority_commit;

    let assign = relation_create(
        "assigned_to",
        "tuple",
        json!(discussion.strand_id),
        json!(founder_actor()),
    );
    let denied = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            head,
            arkret_wire::EventKind::RelationCreate,
            &intruder(),
            assign.clone(),
            at,
        ),
    ))
    .await;
    let before = count(&pool, "stream_commits", &realm_id).await;
    let error = uow.commit_event(denied).await.unwrap_err().to_string();
    assert!(error.contains("capability_denied"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);
    assert_eq!(count(&pool, "relation_current_states", &realm_id).await, 0);

    let accepted = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            head,
            arkret_wire::EventKind::RelationCreate,
            &founder(),
            assign.clone(),
            at,
        ),
    ))
    .await;
    assert!(
        uow.commit_event(accepted.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let relation_id =
        arkret_wire::RelationId::from_event_id(&accepted.authority_commit.event.event_id);
    let stored = value(
        &pool,
        "SELECT value FROM relation_current_states WHERE relation_id=$1",
        relation_id.as_str(),
    )
    .await;
    assert_eq!(stored["state"], "active");
    assert_eq!(stored["to_ref"], json!(founder_actor()));
    assert_eq!(stored["created_by"], json!(founder_actor()));
    // An exact replay returns the original Commit without a second write.
    assert!(
        !uow.commit_event(accepted.clone())
            .await
            .unwrap()
            .event_inserted
    );

    // relation.md section 6.2: create on an active domain is refused even
    // by a different Event, with zero writes.
    let mut second_payload = assign.clone();
    second_payload["relation"]["fields"] = json!({"role": "second"});
    let second = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &accepted.authority_commit,
            arkret_wire::EventKind::RelationCreate,
            &founder(),
            second_payload,
            at,
        ),
    ))
    .await;
    let before = count(&pool, "stream_commits", &realm_id).await;
    let error = uow.commit_event(second).await.unwrap_err().to_string();
    assert!(error.contains("failed_precondition"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);

    // relation.md section 4.4: a structural edge to another Realm's object.
    let cross = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &accepted.authority_commit,
            arkret_wire::EventKind::RelationCreate,
            &founder(),
            relation_create(
                "belongs_to",
                "from",
                json!(discussion.strand_id),
                json!(other.strand_id),
            ),
            at,
        ),
    ))
    .await;
    let error = uow.commit_event(cross).await.unwrap_err().to_string();
    assert!(error.contains("cross_realm_structural_relation"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);
    assert_eq!(count(&pool, "relation_current_states", &realm_id).await, 1);
}

#[tokio::test]
async fn replacement_updates_tuple_and_from_domains_once_at_the_covering_commit() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(open_discussion(&pool, "relation-reassignment")).await;
    let realm = discussion.realm_id();
    let at = discussion.committed_at();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let mut head = discussion.head;
    let mut boards = Vec::new();
    for title in ["First board", "Second board"] {
        let mut object = board(&realm, at, "board", None);
        object["object"]["title"] = json!(title);
        let request = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &head.authority_commit,
                arkret_wire::EventKind::SpaceCreate,
                &founder(),
                object,
                at,
            ),
        ))
        .await;
        uow.commit_event(request.clone()).await.unwrap();
        boards.push(arkret_wire::SpaceId::from_event_id(
            &request.authority_commit.event.event_id,
        ));
        head = request;
    }
    let recipient = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        intruder(),
        ordinary_realm::station(),
    ));
    for (kind, domain, before, after) in [
        (
            "assigned_to",
            "tuple",
            json!(recipient),
            json!(founder_actor()),
        ),
        ("belongs_to", "from", json!(boards[0]), json!(boards[1])),
    ] {
        let old = relation_create(kind, domain, json!(discussion.strand_id), before.clone());
        let new = relation_create(kind, domain, json!(discussion.strand_id), after.clone());
        let accepted = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &head.authority_commit,
                arkret_wire::EventKind::RelationCreate,
                &founder(),
                old.clone(),
                at,
            ),
        ))
        .await;
        uow.commit_event(accepted.clone()).await.unwrap();
        let old_id =
            arkret_wire::RelationId::from_event_id(&accepted.authority_commit.event.event_id);
        let previous = &accepted.authority_commit.commit.commit_id;
        let payload = json!({
            "old_primary_conflict_domain":old["primary_conflict_domain"],
            "old_relation_id":old_id,
            "old_expected_commit_id":previous,
            "new_primary_conflict_domain":new["primary_conflict_domain"],
            "new_expected_commit_id":(domain=="from").then_some(previous),
            "relation":new["relation"]
        });
        let replacement = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &accepted.authority_commit,
                arkret_wire::EventKind::RelationReplace,
                &founder(),
                payload,
                at,
            ),
        ))
        .await;
        let count_before = count(&pool, "stream_commits", &realm).await;
        assert!(
            uow.commit_event(replacement.clone())
                .await
                .unwrap()
                .event_inserted
        );
        assert!(
            !uow.commit_event(replacement.clone())
                .await
                .unwrap()
                .event_inserted
        );
        assert_eq!(
            count(&pool, "stream_commits", &realm).await,
            count_before + 1
        );
        let old_query = if domain == "from" {
            "SELECT value || jsonb_build_object('commit_id',replacement_commit_id) AS value FROM relation_replacement_history WHERE relation_id=$1"
        } else {
            "SELECT value || jsonb_build_object('commit_id',current_commit_id) AS value FROM relation_current_states WHERE relation_id=$1"
        };
        let old_value = value(&pool, old_query, old_id.as_str()).await;
        assert_eq!(old_value["state"], "tombstoned");
        assert_eq!(old_value["to_ref"], before);
        assert_eq!(
            old_value["commit_id"],
            json!(replacement.authority_commit.commit.commit_id)
        );
        let new_id =
            arkret_wire::RelationId::from_event_id(&replacement.authority_commit.event.event_id);
        let new_value = value(&pool,"SELECT value || jsonb_build_object('commit_id',current_commit_id) AS value FROM relation_current_states WHERE relation_id=$1",new_id.as_str()).await;
        assert_eq!(new_value["state"], "active");
        assert_eq!(new_value["to_ref"], after);
        assert_eq!(new_value["commit_id"], old_value["commit_id"]);
        head = replacement;
    }
    assert_eq!(count(&pool, "relation_current_states", &realm).await, 3);
    assert_eq!(
        count(&pool, "relation_replacement_history", &realm).await,
        1
    );
}

fn board(
    realm_id: &arkret_wire::RealmId,
    at: arkret_canonical::Timestamp,
    kind: &str,
    parent: Option<&arkret_wire::SpaceId>,
) -> Value {
    let mut object = json!({
        "schema": "ak.schema.space.v1",
        "realm_id": realm_id,
        "kind": kind,
        "title": kind,
        "created_by": founder_actor(),
        "created_at": arkret_canonical::format_timestamp_canonical(at),
    });
    if let Some(parent) = parent {
        object["parent_space_id"] = json!(parent);
    }
    json!({"object": object})
}

#[tokio::test]
async fn space_archive_and_restore_move_only_the_lifecycle_members() {
    let database = TestDatabase::lease().await;
    let basis = Box::pin(space_lifecycle_basis(database.pool())).await;
    let child = Box::pin(space_restore_cases(&basis)).await;
    Box::pin(space_terminal_cases(&basis, child)).await;
}

struct SpaceLifecycleBasis {
    pool: PgPool,
    realm_id: arkret_wire::RealmId,
    at: arkret_canonical::Timestamp,
    root: coland_storage::EventCommitRequest,
    root_id: arkret_wire::SpaceId,
    created: Value,
}

async fn space_lifecycle_basis(pool: PgPool) -> SpaceLifecycleBasis {
    Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "admission-intruder",
    ))
    .await;
    let unit = Box::pin(bootstrap_unit(&pool, "space-lifecycle-admission")).await;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let last = unit.transactions.last().unwrap();
    let realm_id = last.event.require_realm_id().expect("Realm fixture");
    let at = last.commit.committed_at;
    let space_query = "SELECT value FROM space_current_states WHERE space_id=$1";

    let root = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            last,
            arkret_wire::EventKind::SpaceCreate,
            &founder(),
            board(&realm_id, at, "board", None),
            at,
        ),
    ))
    .await;
    uow.commit_event(root.clone()).await.unwrap();
    let root_id = arkret_wire::SpaceId::from_event_id(&root.authority_commit.event.event_id);
    let created = value(&pool, space_query, root_id.as_str()).await;

    SpaceLifecycleBasis {
        pool,
        realm_id,
        at,
        root,
        root_id,
        created,
    }
}

async fn space_restore_cases(basis: &SpaceLifecycleBasis) -> coland_storage::EventCommitRequest {
    let pool = basis.pool.clone();
    let realm_id = basis.realm_id.clone();
    let at = basis.at;
    let root_id = basis.root_id.clone();
    let space_query = "SELECT value FROM space_current_states WHERE space_id=$1";
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let root = basis.root.clone();
    let created = &basis.created;
    let transition = |previous: &coland_storage::AuthorityCommitTransaction,
                      kind: arkret_wire::EventKind,
                      expected_commit_id: &arkret_wire::StreamCommitId,
                      actor: &arkret_wire::DidCoreId| {
        next_request(
            previous,
            kind,
            actor,
            json!({"space_id": root_id, "expected_commit_id": expected_commit_id}),
            at,
        )
    };
    let denied = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &root.authority_commit,
            arkret_wire::EventKind::SpaceArchive,
            &root.authority_commit.commit.commit_id,
            &intruder(),
        ),
    ))
    .await;
    let error = uow.commit_event(denied).await.unwrap_err().to_string();
    assert!(error.contains("capability_denied"), "{error}");

    let restore_active = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &root.authority_commit,
            arkret_wire::EventKind::SpaceRestore,
            &root.authority_commit.commit.commit_id,
            &founder(),
        ),
    ))
    .await;
    let error = uow
        .commit_event(restore_active)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("space_not_archived"), "{error}");

    let stale_archive = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &root.authority_commit,
            arkret_wire::EventKind::SpaceArchive,
            &arkret_wire::StreamCommitId::from_digest([99; 32]),
            &founder(),
        ),
    ))
    .await;
    let error = uow
        .commit_event(stale_archive)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("commit_revision_mismatch"), "{error}");

    let archive = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &root.authority_commit,
            arkret_wire::EventKind::SpaceArchive,
            &root.authority_commit.commit.commit_id,
            &founder(),
        ),
    ))
    .await;
    uow.commit_event(archive.clone()).await.unwrap();
    let archived = value(&pool, space_query, root_id.as_str()).await;
    assert_eq!(archived["state"], "archived");
    assert_eq!(archived["updated_by"], json!(founder_actor()));
    assert!(archived.get("state_changed_at").is_some());
    for retained in [
        "id",
        "schema",
        "realm_id",
        "kind",
        "title",
        "created_by",
        "created_at",
    ] {
        assert_eq!(archived[retained], created[retained], "{retained}");
    }

    // A distinct Event: the same bytes would be the exact replay instead.
    let again = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &archive.authority_commit,
            arkret_wire::EventKind::SpaceArchive,
            &founder(),
            json!({
                "space_id": root_id,
                "expected_commit_id": archive.authority_commit.commit.commit_id,
                "reason": "second archive"
            }),
            at,
        ),
    ))
    .await;
    let before = count(&pool, "stream_commits", &realm_id).await;
    let error = uow.commit_event(again).await.unwrap_err().to_string();
    assert!(error.contains("space_not_active"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);
    // An archived parent admits no new child.
    let child_of_archived = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &archive.authority_commit,
            arkret_wire::EventKind::SpaceCreate,
            &founder(),
            board(&realm_id, at, "list", Some(&root_id)),
            at,
        ),
    ))
    .await;
    assert!(uow.commit_event(child_of_archived).await.is_err());

    let stale_restore = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &archive.authority_commit,
            arkret_wire::EventKind::SpaceRestore,
            &root.authority_commit.commit.commit_id,
            &founder(),
        ),
    ))
    .await;
    let error = uow
        .commit_event(stale_restore)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("commit_revision_mismatch"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);

    let restore = Box::pin(ordinary_realm::source_request(
        &pool,
        transition(
            &archive.authority_commit,
            arkret_wire::EventKind::SpaceRestore,
            &archive.authority_commit.commit.commit_id,
            &founder(),
        ),
    ))
    .await;
    uow.commit_event(restore.clone()).await.unwrap();
    assert_eq!(
        value(&pool, space_query, root_id.as_str()).await["state"],
        "active"
    );
    // A restored parent is again a readable parent basis for a new child.
    let child = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &restore.authority_commit,
            arkret_wire::EventKind::SpaceCreate,
            &founder(),
            board(&realm_id, at, "list", Some(&root_id)),
            at,
        ),
    ))
    .await;
    uow.commit_event(child.clone()).await.unwrap();
    assert_eq!(count(&pool, "space_current_states", &realm_id).await, 2);

    child
}

async fn space_terminal_cases(
    basis: &SpaceLifecycleBasis,
    child: coland_storage::EventCommitRequest,
) {
    let pool = basis.pool.clone();
    let realm_id = basis.realm_id.clone();
    let at = basis.at;
    let root_id = basis.root_id.clone();
    let space_query = "SELECT value FROM space_current_states WHERE space_id=$1";
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let space_revision = |space: &arkret_wire::SpaceId| {
        let pool = pool.clone();
        let space = space.clone();
        async move {
            #[derive(diesel::QueryableByName)]
            struct Row {
                #[diesel(sql_type = Text)]
                current_commit_id: String,
            }
            let mut conn = pool.get().await.unwrap();
            diesel::sql_query(
                "SELECT current_commit_id FROM space_current_states WHERE space_id=$1",
            )
            .bind::<Text, _>(space.as_str())
            .get_result::<Row>(&mut conn)
            .await
            .unwrap()
            .current_commit_id
        }
    };
    let terminal = |previous: &coland_storage::AuthorityCommitTransaction,
                    space: &arkret_wire::SpaceId,
                    expected_commit_id: &str| {
        next_request(
            previous,
            arkret_wire::EventKind::SpaceTombstone,
            &founder(),
            json!({"space_id":space,"expected_commit_id":expected_commit_id}),
            at,
        )
    };
    let root_commit_id = space_revision(&root_id).await;
    let blocked = Box::pin(ordinary_realm::source_request(
        &pool,
        terminal(&child.authority_commit, &root_id, &root_commit_id),
    ))
    .await;
    let baseline = count(&pool, "stream_commits", &realm_id).await;
    let retained = value(&pool, space_query, root_id.as_str()).await;
    let error = uow.commit_event(blocked).await.unwrap_err().to_string();
    assert!(error.contains("space_has_live_dependents"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, baseline);
    assert_eq!(value(&pool, space_query, root_id.as_str()).await, retained);
    let child_id = arkret_wire::SpaceId::from_event_id(&child.authority_commit.event.event_id);
    let child_commit_id = space_revision(&child_id).await;
    let child_terminal = Box::pin(ordinary_realm::source_request(
        &pool,
        terminal(&child.authority_commit, &child_id, &child_commit_id),
    ))
    .await;
    uow.commit_event(child_terminal.clone()).await.unwrap();
    let root_terminal = Box::pin(ordinary_realm::source_request(
        &pool,
        terminal(&child_terminal.authority_commit, &root_id, &root_commit_id),
    ))
    .await;
    assert!(
        uow.commit_event(root_terminal.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(
        value(&pool, space_query, root_id.as_str()).await["state"],
        "tombstoned"
    );
    let baseline = count(&pool, "stream_commits", &realm_id).await;
    assert!(
        !uow.commit_event(root_terminal.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, baseline);
    let restore_terminal = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &root_terminal.authority_commit,
            arkret_wire::EventKind::SpaceRestore,
            &founder(),
            json!({
                "space_id": root_id,
                "expected_commit_id": root_terminal.authority_commit.commit.commit_id
            }),
            at + jiff::SignedDuration::from_secs(1),
        ),
    ))
    .await;
    let error = uow
        .commit_event(restore_terminal)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("space_already_terminal"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, baseline);
    assert_eq!(
        value(&pool, space_query, root_id.as_str()).await["state"],
        "tombstoned"
    );
}

#[tokio::test]
async fn reactions_keep_only_active_sources_and_empty_rows_at_the_accepting_revision() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "admission-intruder",
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "reaction-admission")).await;
    let realm_id = discussion.realm_id();
    let at = discussion.committed_at();
    let message = Box::pin(ordinary_realm::source_request(
        &pool,
        discussion.message_after(&discussion.head.authority_commit, "react to me", at),
    ))
    .await;
    uow.commit_event(message.clone()).await.unwrap();
    let message_id =
        arkret_wire::MessageId::from_event_id(&message.authority_commit.event.event_id);
    let set_query = "SELECT value FROM message_reactions_current_states WHERE target_ref=$1";

    let missing =
        arkret_wire::MessageId::from_event_id(&discussion.head.authority_commit.event.event_id);
    let dangling = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &message.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            &founder(),
            json!({"target_ref": missing, "key": "+1"}),
            at,
        ),
    ))
    .await;
    let before = count(&pool, "stream_commits", &realm_id).await;
    let error = uow.commit_event(dangling).await.unwrap_err().to_string();
    assert!(error.contains("dependency_missing"), "{error}");
    assert_eq!(count(&pool, "stream_commits", &realm_id).await, before);

    let denied = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &message.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            &intruder(),
            json!({"target_ref": message_id, "key": "+1"}),
            at,
        ),
    ))
    .await;
    let error = uow.commit_event(denied).await.unwrap_err().to_string();
    assert!(error.contains("capability_denied"), "{error}");
    assert_eq!(
        count(&pool, "message_reactions_current_states", &realm_id).await,
        0
    );

    let add = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &message.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            &founder(),
            json!({"target_ref": message_id, "key": "+1"}),
            at,
        ),
    ))
    .await;
    uow.commit_event(add.clone()).await.unwrap();
    let set = value(&pool, set_query, message_id.as_str()).await;
    assert_eq!(
        set,
        json!({"entries": [{
            "actor_id": founder_actor(), "key": "+1", "source": {
                "event_id": add.authority_commit.event.event_id,
                "commit_id": add.authority_commit.commit.commit_id,
                "stream_ref": add.authority_commit.commit.stream_ref,
                "stream_position": add.authority_commit.commit.stream_position
            }
        }]})
    );
    let replacement = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &add.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            &founder(),
            json!({"target_ref": message_id, "key": "+1", "annotation":"new source"}),
            at,
        ),
    ))
    .await;
    uow.commit_event(replacement.clone()).await.unwrap();
    let replaced = value(&pool, set_query, message_id.as_str()).await;
    assert_eq!(replaced["entries"].as_array().unwrap().len(), 1);
    assert_eq!(
        replaced["entries"][0]["source"]["event_id"],
        json!(replacement.authority_commit.event.event_id)
    );
    assert!(replaced["entries"][0].get("annotation").is_none());
    assert!(
        !uow.commit_event(replacement.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(value(&pool, set_query, message_id.as_str()).await, replaced);
    let remove = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &replacement.authority_commit,
            arkret_wire::EventKind::ReactionRemove,
            &founder(),
            json!({"target_ref": message_id, "key": "+1"}),
            at,
        ),
    ))
    .await;
    uow.commit_event(remove.clone()).await.unwrap();
    let set = value(&pool, set_query, message_id.as_str()).await;
    assert_eq!(set, json!({"entries":[]}));
    let revision_query = "SELECT jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position,'source_stream_ref',source_stream_ref) AS value FROM message_reactions_current_states WHERE target_ref=$1";
    let removed_revision = value(&pool, revision_query, message_id.as_str()).await;
    assert_eq!(
        removed_revision["commit_id"],
        json!(remove.authority_commit.commit.commit_id)
    );
    assert_eq!(
        removed_revision["stream_position"],
        json!(remove.authority_commit.commit.stream_position)
    );
    let absent_remove = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &remove.authority_commit,
            arkret_wire::EventKind::ReactionRemove,
            &founder(),
            json!({"target_ref": message_id, "key": "+1"}),
            at + jiff::SignedDuration::from_millis(1),
        ),
    ))
    .await;
    assert!(
        uow.commit_event(absent_remove.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(value(&pool, set_query, message_id.as_str()).await, set);
    assert_eq!(
        value(&pool, revision_query, message_id.as_str()).await["commit_id"],
        json!(absent_remove.authority_commit.commit.commit_id)
    );

    // The reaction set is a state family: the founder's signed snapshot
    // carries the empty value and its real accepting revision verbatim.
    let founder_account = arkret_wire::AccountId::new(founder(), ordinary_realm::station());
    let material =
        coland_storage_postgres::account_snapshot_material(&pool, &realm_id, &founder_account)
            .await
            .unwrap()
            .expect("the founder's snapshot is disclosable");
    let disclosed = material
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MessageReactions { target_ref },
                value,
                ..
            } if target_ref == message_id.as_str() => Some(((), value)),
            _ => None,
        })
        .expect("the snapshot carries the reaction set");
    let _ = &realm_id;
    assert_eq!(disclosed.1, &set);
    let typed: arkret_models_collaboration::events_payloads::reaction::MessageReactionsCurrentValue =
        serde_json::from_value(disclosed.1.clone()).unwrap();
    typed.validate_for_target(message_id.as_str()).unwrap();

    let redaction = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &absent_remove.authority_commit,
            arkret_wire::EventKind::MessageRedact,
            &founder(),
            json!({"message_id": message_id}),
            at + jiff::SignedDuration::from_millis(2),
        ),
    ))
    .await;
    uow.commit_event(redaction.clone()).await.unwrap();
    let after_redaction =
        coland_storage_postgres::account_snapshot_material(&pool, &realm_id, &founder_account)
            .await
            .unwrap()
            .unwrap();
    assert!(
        !after_redaction
            .current_state_entries
            .iter()
            .any(|entry| matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::MessageReactions { .. },
                    ..
                }
            ))
    );
    let refused = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &redaction.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            &founder(),
            json!({"target_ref": message_id, "key":"hidden"}),
            at + jiff::SignedDuration::from_millis(3),
        ),
    ))
    .await;
    let before_refusal = reaction_write_footprint(&pool, &realm_id).await;
    let error = uow.commit_event(refused).await.unwrap_err();
    assert!(
        matches!(error, coland_storage::PersistenceError::NotFound(_)),
        "{error}"
    );
    assert_eq!(
        reaction_write_footprint(&pool, &realm_id).await,
        before_refusal
    );
}

#[tokio::test]
async fn space_update_preserves_scope_and_leaves_the_accepted_cut_intact_on_rejection() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "admission-intruder",
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let unit = Box::pin(bootstrap_unit(&pool, "space-update-current")).await;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let boot = unit.transactions.last().unwrap();
    let realm = boot.event.require_realm_id().expect("Realm fixture");
    let at = boot.commit.committed_at;
    let create = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            boot,
            arkret_wire::EventKind::SpaceCreate,
            &founder(),
            board(&realm, at, "board", None),
            at,
        ),
    ))
    .await;
    uow.commit_event(create.clone()).await.unwrap();
    let id = arkret_wire::SpaceId::from_event_id(&create.authority_commit.event.event_id);
    let query = "SELECT value FROM space_current_states WHERE space_id=$1";
    let before = value(&pool, query, id.as_str()).await;
    let update = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &create.authority_commit,
            arkret_wire::EventKind::SpaceUpdate,
            &founder(),
            json!({"space_id":id,"expected_commit_id":create.authority_commit.commit.commit_id,"patch":{
                "title":{"$op":"set","value":"Updated board"},
                "rank":{"$op":"set","value":"b"}
            }}),
            at,
        ),
    ))
    .await;
    uow.commit_event(update.clone()).await.unwrap();
    let replay_basis = realm_write_footprint(&pool, &realm).await;
    assert!(
        !uow.commit_event(update.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(realm_write_footprint(&pool, &realm).await, replay_basis);
    let after = value(&pool, query, id.as_str()).await;
    assert_eq!(after["title"], "Updated board");
    assert_eq!(after["rank"], "b");
    for retained in [
        "id",
        "realm_id",
        "schema",
        "state",
        "created_by",
        "created_at",
    ] {
        assert_eq!(after[retained], before[retained]);
    }
    let count_before = count(&pool, "stream_commits", &realm).await;
    let footprint_before = realm_write_footprint(&pool, &realm).await;
    for (actor, payload, reason) in [
        (
            intruder(),
            json!({"space_id":id,"expected_commit_id":update.authority_commit.commit.commit_id,"patch":{"title":{"$op":"set","value":"Unauthorized"}}}),
            "capability_denied",
        ),
        (
            founder(),
            json!({"space_id":id,"expected_commit_id":create.authority_commit.commit.commit_id,"patch":{"title":{"$op":"set","value":"Stale"}}}),
            "commit_revision_mismatch",
        ),
        (
            founder(),
            json!({"space_id":id,"patch":{"realm_id":{"$op":"set","value":realm}}}),
            "schema violation",
        ),
    ] {
        let request = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &update.authority_commit,
                arkret_wire::EventKind::SpaceUpdate,
                &actor,
                payload,
                at,
            ),
        ))
        .await;
        let error = uow.commit_event(request).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert_eq!(value(&pool, query, id.as_str()).await, after);
        assert_eq!(count(&pool, "stream_commits", &realm).await, count_before);
        assert_eq!(realm_write_footprint(&pool, &realm).await, footprint_before);
    }
}

#[tokio::test]
async fn schema_subjects_are_immutable_and_policy_revisions_are_contiguous() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "admission-intruder",
    ))
    .await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let unit = Box::pin(bootstrap_unit(&pool, "schema-and-policy-current")).await;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let boot = unit.transactions.last().unwrap();
    let realm = boot.event.require_realm_id().expect("Realm fixture");
    let at = boot.commit.committed_at;
    let document = json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"ak.schema.local_test.v1","type":"object"});
    let define = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            boot,
            arkret_wire::EventKind::SchemaDefine,
            &founder(),
            json!({"value":document}),
            at,
        ),
    ))
    .await;
    assert!(
        uow.commit_event(define.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let before = realm_write_footprint(&pool, &realm).await;
    assert!(
        !uow.commit_event(define.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(realm_write_footprint(&pool, &realm).await, before);

    let invalid = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &define.authority_commit,
            arkret_wire::EventKind::SchemaDefine,
            &founder(),
            json!({"value":{
                "$schema":"https://json-schema.org/draft/2020-12/schema",
                "$id":"ak.schema.other.v1",
                "properties":{"item":{"required":["duplicate","duplicate"]}}
            }}),
            at,
        ),
    ))
    .await;
    assert!(matches!(
        uow.commit_event(invalid).await.unwrap_err(),
        coland_storage::PersistenceError::SchemaViolation(_)
    ));
    assert_eq!(realm_write_footprint(&pool, &realm).await, before);
    let query = "SELECT value FROM schema_definition_current_states WHERE schema=$1";
    assert_eq!(
        value(&pool, query, "ak.schema.local_test.v1").await,
        document
    );
    let changed = Box::pin(ordinary_realm::source_request(&pool, next_request(
        &define.authority_commit,
        arkret_wire::EventKind::SchemaDefine,
        &founder(),
        json!({"value":{
            "$schema":"https://json-schema.org/draft/2020-12/schema","$id":"ak.schema.local_test.v1","type":"string"
        }}),
        at,
    ))).await;
    assert!(matches!(
        uow.commit_event(changed).await.unwrap_err(),
        coland_storage::PersistenceError::SchemaViolation(message)
            if message.contains("already occupied")
    ));
    assert_eq!(realm_write_footprint(&pool, &realm).await, before);
    let snapshot = PgAuthorityCommitStore { pool: pool.clone() }
        .realm_state_snapshot_material(&realm)
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.current_state_entries.iter().any(|entry| matches!(entry,
        arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::SchemaDefinition { schema },value,.. }
            if schema=="ak.schema.local_test.v1" && value==&document)));
    let policy = Box::pin(ordinary_realm::source_request(&pool, next_request(
        &define.authority_commit,
        arkret_wire::EventKind::RealmSettingsUpdate,
        &founder(),
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&define.authority_commit,"policy_components",json!({"policy_revision":2,"media_service_decryption_allowed":false,"federation_policy":"closed"})).await,
        at,
    ))).await;
    uow.commit_event(policy.clone()).await.unwrap();
    let next = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &policy.authority_commit,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &founder(),
coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(&pool,&policy.authority_commit,"policy_components",json!({"policy_revision":3,"media_service_decryption_allowed":false,"federation_policy":"closed"})).await,
            at,
        ),
    ))
    .await;
    uow.commit_event(next.clone()).await.unwrap();
    let baseline = count(&pool, "stream_commits", &realm).await;
    for (actor, payload, reason) in [
        (
            founder(),
            json!({"policy_revision":1,"media_service_decryption_allowed":false,"federation_policy":"closed"}),
            "policy_revision_rollback",
        ),
        (
            founder(),
            json!({"policy_revision":5,"media_service_decryption_allowed":false,"federation_policy":"closed"}),
            "policy_revision_gap",
        ),
        (
            intruder(),
            json!({"policy_revision":4,"media_service_decryption_allowed":false,"federation_policy":"closed"}),
            "capability_denied",
        ),
    ] {
        let request = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &next.authority_commit,
                arkret_wire::EventKind::RealmSettingsUpdate,
                &actor,
                coland_storage_postgres::test_fixtures::ordinary_realm::current_settings_update(
                    &pool,
                    &next.authority_commit,
                    "policy_components",
                    payload,
                )
                .await,
                at,
            ),
        ))
        .await;
        let error = uow.commit_event(request).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert_eq!(count(&pool, "stream_commits", &realm).await, baseline);
    }
}

#[tokio::test]
async fn relation_exact_current_proves_first_assignment_and_preserves_station_identity() {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentState, ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
    };
    use coland_storage::SelfExactCurrentRead;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let discussion = Box::pin(open_discussion(&pool, "relation-exact-first-assignment")).await;
    let other = Box::pin(open_discussion(&pool, "relation-exact-foreign-endpoint")).await;
    let realm = discussion.realm_id();
    let caller = founder_actor().as_account_id().unwrap().clone();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let payload = relation_create(
        "assigned_to",
        "tuple",
        json!(discussion.strand_id),
        json!(founder_actor()),
    );
    let request: ExactCurrentStateReadRequestBody = serde_json::from_value(json!({
        "stream_ref":{"kind":"realm","realm_id":realm},
        "selector": {"kind":"relation", "primary_conflict_domain":payload["primary_conflict_domain"]},
    })).unwrap();
    let before = count(&pool, "stream_commits", &realm).await;
    let SelfExactCurrentRead::Answer(
        absent @ ExactCurrentStateReadResponseBody::NeverWritten { .. },
    ) = store
        .exact_current_state_for_account(&request, &caller, &ordinary_realm::station())
        .await
        .unwrap()
    else {
        panic!("known admitted Strand and exact joined Account prove first assignment absence");
    };
    absent.validate_for_request(&request, 0).unwrap();
    assert_eq!(count(&pool, "stream_commits", &realm).await, before);
    for target in [
        json!(arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            caller.principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap()
        ))),
        json!(arkret_wire::ActorId::account(
            ordinary_realm::human_profile::account(&ordinary_realm::station(), "unknown-assignee")
        )),
    ] {
        let mut hidden = serde_json::to_value(&request).unwrap();
        hidden["selector"]["primary_conflict_domain"]["to_ref"] = target;
        let hidden = serde_json::from_value(hidden).unwrap();
        assert!(matches!(
            store
                .exact_current_state_for_account(&hidden, &caller, &ordinary_realm::station())
                .await
                .unwrap(),
            SelfExactCurrentRead::NotFound
        ));
    }
    let mut cross = serde_json::to_value(&request).unwrap();
    cross["selector"]["primary_conflict_domain"]["from_ref"] = json!(other.strand_id);
    let cross = serde_json::from_value(cross).unwrap();
    assert!(
        matches!(
            store
                .exact_current_state_for_account(&cross, &caller, &ordinary_realm::station())
                .await
                .unwrap(),
            SelfExactCurrentRead::Answer(ExactCurrentStateReadResponseBody::NeverWritten { .. })
        ),
        "assigned_to is weak semantic and both endpoints are disclosed here"
    );
    let cross: ExactCurrentStateReadRequestBody = serde_json::from_value(json!({
        "stream_ref":{"kind":"realm","realm_id":realm}, "selector":{"kind":"relation", "primary_conflict_domain":{
            "domain_kind":"from", "relation_kind":"belongs_to", "from_ref":other.strand_id,
        }},
    }))
    .unwrap();
    assert!(matches!(
        store
            .exact_current_state_for_account(&cross, &caller, &ordinary_realm::station())
            .await
            .unwrap(),
        SelfExactCurrentRead::NotFound
    ));
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let accepted = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::RelationCreate,
            &founder(),
            payload,
            discussion.committed_at(),
        ),
    ))
    .await;
    uow.commit_event(accepted.clone()).await.unwrap();
    let SelfExactCurrentRead::Answer(present @ ExactCurrentStateReadResponseBody::Present { .. }) =
        store
            .exact_current_state_for_account(&request, &caller, &ordinary_realm::station())
            .await
            .unwrap()
    else {
        panic!("accepted assignment is present rather than never_written");
    };
    present.validate_for_request(&request, 0).unwrap();
    let ExactCurrentStateReadResponseBody::Present {
        current_state: ExactCurrentState::Relation(row),
        ..
    } = present
    else {
        unreachable!()
    };
    assert_eq!(
        row.value.to_ref,
        arkret_wire::relation::RelationEndpoint::Actor(founder_actor())
    );
    assert_eq!(
        row.revision.commit_id,
        accepted.authority_commit.commit.commit_id
    );
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("UPDATE relation_current_states SET current_stream_position=current_stream_position+1 WHERE realm_id=$1")
        .bind::<Text, _>(realm.as_str()).execute(&mut conn).await.unwrap();
    assert!(
        matches!(
            store
                .exact_current_state_for_account(&request, &caller, &ordinary_realm::station())
                .await
                .unwrap(),
            SelfExactCurrentRead::Unresolved(_)
        ),
        "a current row with a missing covering Commit cannot become absence"
    );
}
