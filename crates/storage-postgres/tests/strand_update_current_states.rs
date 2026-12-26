//! `ak.strand.update` advances its target value at the accepted StreamCommit cut.
//! Every rejected update leaves the Event, Commit and current value untouched.

use coland_storage::EventCommitUnitOfWork;
use coland_storage::authority_ports::*;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgEventCommitUnitOfWork, PgPool};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::RunQueryDsl;
use ordinary_realm::{next_request, open_discussion};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName, Debug, PartialEq)]
struct Current {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

async fn current(
    pool: &coland_storage_postgres::PgPool,
    strand_id: &arkret_wire::StrandId,
) -> Current {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT current_commit_id,current_stream_position,value \
         FROM strand_current_states WHERE strand_id=$1",
    )
    .bind::<Text, _>(strand_id.as_str())
    .get_result(&mut conn)
    .await
    .unwrap()
}

async fn realm_counts(
    pool: &coland_storage_postgres::PgPool,
    realm_id: &arkret_wire::RealmId,
) -> (i64, i64) {
    let mut conn = pool.get().await.unwrap();
    let events: Count =
        diesel::sql_query("SELECT COUNT(*) AS count FROM canonical_events WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
    let commits: Count =
        diesel::sql_query("SELECT COUNT(*) AS count FROM stream_commits WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
    (events.count, commits.count)
}

#[tokio::test]
async fn disabled_discussion_refuses_message_without_a_commit() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "disabled-discussion-refusal")).await;
    let realm = discussion.realm_id();
    let author = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap();
    let at = discussion.committed_at();
    let first = Box::pin(ordinary_realm::source_request(
        &pool,
        discussion.message_after(
            &discussion.head.authority_commit,
            "Accepted before discussion closes",
            at,
        ),
    ))
    .await;
    Box::pin(uow.commit_event(first.clone())).await.unwrap();
    let message_id = arkret_wire::MessageId::from_event_id(&first.authority_commit.event.event_id);
    let add = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &first.authority_commit,
            arkret_wire::EventKind::ReactionAdd,
            author,
            json!({"target_ref":message_id,"key":"+1"}),
            at,
        ),
    ))
    .await;
    Box::pin(uow.commit_event(add.clone())).await.unwrap();
    let strand_commit = current(&pool, &discussion.strand_id)
        .await
        .current_commit_id;
    let disable = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &add.authority_commit,
            arkret_wire::EventKind::StrandTracksUpdate,
            author,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": strand_commit,
                "patch": {
                    "tracks.discussion.enabled":{"$op":"set","value":false},
                    "tracks.discussion.primary":{"$op":"set","value":false},
                    "tracks.synthesis.enabled":{"$op":"set","value":true},
                    "tracks.synthesis.primary":{"$op":"set","value":true}
                }
            }),
            at,
        ),
    ))
    .await;
    Box::pin(uow.commit_event(disable.clone())).await.unwrap();
    let baseline = current(&pool, &discussion.strand_id).await;
    let counts = realm_counts(&pool, &realm).await;
    let attempt = Box::pin(ordinary_realm::source_request(
        &pool,
        discussion.message_after(
            &disable.authority_commit,
            "Refused while discussion is disabled",
            at,
        ),
    ))
    .await;
    let error = Box::pin(uow.commit_event(attempt)).await.unwrap_err();
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(detail)
            if detail.split_once(": ").map(|(code, _)| code)
                == Some(arkret_wire::ReasonCode::DISCUSSION_TRACK_DISABLED)),
        "{error}"
    );
    for (kind, payload) in [
        (
            arkret_wire::EventKind::MessageRevise,
            json!({
                "creation_context":{"created_by":first.authority_commit.event.actor_id,"created_at":arkret_canonical::format_timestamp_canonical(first.authority_commit.event.created_at),"strand_id":first.authority_commit.event.payload["strand_id"]},
                "message_id":message_id,
                "expected_commit_id":first.authority_commit.commit.commit_id,
                "content":{"kind":"ak.content.text","body":"edit","format":"plain"}
            }),
        ),
        (
            arkret_wire::EventKind::MessageRedact,
            json!({"message_id":message_id}),
        ),
        (
            arkret_wire::EventKind::ReactionAdd,
            json!({"target_ref":message_id,"key":"another"}),
        ),
        (
            arkret_wire::EventKind::ReactionRemove,
            json!({"target_ref":message_id,"key":"+1"}),
        ),
    ] {
        let request = Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(&disable.authority_commit, kind, author, payload, at),
        ))
        .await;
        let error = Box::pin(uow.commit_event(request)).await.unwrap_err();
        assert!(
            matches!(&error, coland_storage::PersistenceError::Conflict(detail)
                if detail.split_once(": ").map(|(code, _)| code)
                    == Some(arkret_wire::ReasonCode::DISCUSSION_TRACK_DISABLED)),
            "{error}"
        );
    }
    let mut conn = pool.get().await.unwrap();
    let stored: Current = diesel::sql_query(
        "SELECT current_commit_id,current_stream_position,value FROM message_reactions_current_states WHERE target_ref=$1",
    )
    .bind::<Text, _>(message_id.as_str())
    .get_result(&mut conn)
    .await
    .unwrap();
    drop(conn);
    assert_eq!(
        stored.current_commit_id,
        add.authority_commit.commit.commit_id.as_str()
    );
    assert_eq!(
        stored.value["entries"][0]["source"]["event_id"],
        json!(add.authority_commit.event.event_id)
    );
    assert_eq!(current(&pool, &discussion.strand_id).await, baseline);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
}

#[tokio::test]
async fn synthesis_content_update_preserves_track_controls_and_refuses_inactive_tracks_atomically()
{
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "synthesis-content-current")).await;
    let realm = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let at = discussion.head.authority_commit.commit.committed_at;
    let update = |head: &coland_storage::AuthorityCommitTransaction,
                  body: &str,
                  basis: Option<arkret_wire::StreamCommitId>| {
        next_request(
            head,
            arkret_wire::EventKind::StrandUpdate,
            &discussion
                .head
                .authority_commit
                .event
                .actor_id
                .signing_principal_id()
                .unwrap()
                .clone(),
            json!({"strand_id": discussion.strand_id, "expected_synthesis_commit_id": basis, "patch": {
                "tracks.synthesis.content": {"$op":"set", "value": {
                    "kind":"ak.content.text", "body":body
                }}
            }}),
            at,
        )
    };
    let before = current(&pool, &discussion.strand_id).await;
    let counts = realm_counts(&pool, &realm).await;
    assert!(
        uow.commit_event(
            Box::pin(ordinary_realm::source_request(
                &pool,
                update(&discussion.head.authority_commit, "Absent track", None)
            ))
            .await
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("track_disabled")
    );
    assert_eq!(current(&pool, &discussion.strand_id).await, before);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
    let enable = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::StrandTracksUpdate,
            &discussion
                .head
                .authority_commit
                .event
                .actor_id
                .signing_principal_id()
                .unwrap()
                .clone(),
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": before.current_commit_id,
                "patch": {
                    "tracks.synthesis.enabled": {"$op":"set", "value":true},
                    "tracks.synthesis.primary": {"$op":"set", "value":false}
                }
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(enable.clone()).await.unwrap();
    let write = Box::pin(ordinary_realm::source_request(
        &pool,
        update(&enable.authority_commit, "Accepted synthesis", None),
    ))
    .await;
    uow.commit_event(write.clone()).await.unwrap();
    let accepted = current(&pool, &discussion.strand_id).await;
    assert_eq!(
        accepted.value["tracks"]["synthesis"]["content"]["body"],
        "Accepted synthesis"
    );
    assert_eq!(accepted.value["tracks"]["synthesis"]["primary"], false);
    let disable = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &write.authority_commit,
            arkret_wire::EventKind::StrandTracksUpdate,
            &discussion
                .head
                .authority_commit
                .event
                .actor_id
                .signing_principal_id()
                .unwrap()
                .clone(),
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": accepted.current_commit_id,
                "patch": {
                    "tracks.synthesis.enabled": {"$op":"set", "value":false}
                }
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(disable.clone()).await.unwrap();
    let before = current(&pool, &discussion.strand_id).await;
    let counts = realm_counts(&pool, &realm).await;
    assert!(
        uow.commit_event(
            Box::pin(ordinary_realm::source_request(
                &pool,
                update(
                    &disable.authority_commit,
                    "Disabled track",
                    Some(write.authority_commit.commit.commit_id.clone())
                )
            ))
            .await
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("track_disabled")
    );
    assert_eq!(current(&pool, &discussion.strand_id).await, before);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
}

#[tokio::test]
async fn synthesis_slot_cas_survives_metadata_writes_and_clearing_without_aba() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "synthesis-independent-slot")).await;
    let realm = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let actor = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap()
        .clone();
    let at = discussion.head.authority_commit.commit.committed_at;
    let initial_strand_commit = current(&pool, &discussion.strand_id)
        .await
        .current_commit_id;
    let enable = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::StrandTracksUpdate,
            &actor,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": initial_strand_commit,
                "patch": {
                    "tracks.synthesis.enabled":true,"tracks.synthesis.primary":false
                }
            }),
            at + jiff::SignedDuration::from_secs(1),
        ),
    ))
    .await;
    uow.commit_event(enable.clone()).await.unwrap();
    assert!(
        current(&pool, &discussion.strand_id)
            .await
            .value
            .get("synthesis_revision")
            .is_none()
    );
    let make = |head: &coland_storage::AuthorityCommitTransaction,
                patch: Value,
                basis: Option<Value>,
                offset: i64| {
        let mut payload = json!({"strand_id":discussion.strand_id,"patch":patch});
        if let Some(basis) = basis {
            payload["expected_synthesis_commit_id"] = basis;
        }
        next_request(
            head,
            arkret_wire::EventKind::StrandUpdate,
            &actor,
            payload,
            at + jiff::SignedDuration::from_secs(offset),
        )
    };
    let body = json!({"tracks.synthesis.content":{"$op":"set","value":{"kind":"ak.content.text","body":"same body"}}});
    let first = Box::pin(ordinary_realm::source_request(
        &pool,
        make(&enable.authority_commit, body.clone(), Some(Value::Null), 2),
    ))
    .await;
    uow.commit_event(first.clone()).await.unwrap();
    let first_slot =
        current(&pool, &discussion.strand_id).await.value["synthesis_revision"].clone();
    assert_eq!(
        first_slot["commit_id"],
        json!(first.authority_commit.commit.commit_id)
    );
    let metadata = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &first.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &actor,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": first.authority_commit.commit.commit_id,
                "patch": {"metadata.title":"metadata only"},
            }),
            at + jiff::SignedDuration::from_secs(3),
        ),
    ))
    .await;
    uow.commit_event(metadata.clone()).await.unwrap();
    let after_metadata = current(&pool, &discussion.strand_id).await;
    assert_eq!(
        after_metadata.current_commit_id,
        metadata.authority_commit.commit.commit_id.as_str()
    );
    assert_eq!(after_metadata.value["synthesis_revision"], first_slot);
    // The captured body slot remains usable after a different whole-card head.
    let same = Box::pin(ordinary_realm::source_request(
        &pool,
        make(
            &metadata.authority_commit,
            body.clone(),
            Some(json!(first.authority_commit.commit.commit_id)),
            4,
        ),
    ))
    .await;
    uow.commit_event(same.clone()).await.unwrap();
    let before = current(&pool, &discussion.strand_id).await;
    assert_eq!(
        before.value["synthesis_revision"]["commit_id"],
        json!(same.authority_commit.commit.commit_id)
    );
    assert_ne!(
        before.value["synthesis_revision"], first_slot,
        "same-value body writes advance the slot"
    );
    let counts = realm_counts(&pool, &realm).await;
    let stale = Box::pin(ordinary_realm::source_request(
        &pool,
        make(
            &same.authority_commit,
            body.clone(),
            Some(json!(first.authority_commit.commit.commit_id)),
            5,
        ),
    ))
    .await;
    assert!(uow.commit_event(stale).await.is_err());
    assert_eq!(current(&pool, &discussion.strand_id).await, before);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
    let unset = Box::pin(ordinary_realm::source_request(
        &pool,
        make(
            &same.authority_commit,
            json!({"tracks.synthesis.content":{"$op":"unset"}}),
            Some(json!(same.authority_commit.commit.commit_id)),
            6,
        ),
    ))
    .await;
    let error = uow.commit_event(unset).await.unwrap_err();
    assert!(
        error.to_string().contains("patch_unset_redactable_field"),
        "{error}"
    );
    assert_eq!(current(&pool, &discussion.strand_id).await, before);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
    let clear = Box::pin(ordinary_realm::source_request(
        &pool,
        make(&same.authority_commit,
            json!({"tracks.synthesis.content":{"$op":"set","value":{"kind":"ak.content.text","body":""}}}),
            Some(json!(same.authority_commit.commit.commit_id)), 6),
    )).await;
    uow.commit_event(clear.clone()).await.unwrap();
    let cleared = current(&pool, &discussion.strand_id).await;
    assert_eq!(cleared.value["tracks"]["synthesis"]["content"]["body"], "");
    assert_eq!(
        cleared.value["synthesis_revision"]["commit_id"],
        json!(clear.authority_commit.commit.commit_id)
    );
    let counts = realm_counts(&pool, &realm).await;
    let never_written = Box::pin(ordinary_realm::source_request(
        &pool,
        make(&clear.authority_commit, body, Some(Value::Null), 7),
    ))
    .await;
    assert!(uow.commit_event(never_written).await.is_err());
    assert_eq!(current(&pool, &discussion.strand_id).await, cleared);
    assert_eq!(realm_counts(&pool, &realm).await, counts);
}

#[tokio::test]
async fn strand_update_current_cas_and_rejection_are_one_pg_cut() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::new(Box::pin(open_discussion(&pool, "strand-update-current-cas")).await);
    let realm_id = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let at = discussion.head.authority_commit.commit.committed_at;
    let before = current(&pool, &discussion.strand_id).await;
    let baseline = realm_counts(&pool, &realm_id).await;

    let accepted = Box::new(
        Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                &discussion.head.authority_commit,
                arkret_wire::EventKind::StrandUpdate,
                &discussion
                    .head
                    .authority_commit
                    .event
                    .actor_id
                    .signing_principal_id()
                    .unwrap()
                    .clone(),
                json!({
                    "strand_id": discussion.strand_id,
                    "expected_commit_id": before.current_commit_id,
                    "patch": {"metadata.title": {"$op":"set", "value":"Accepted title"}},
                }),
                at,
            ),
        ))
        .await,
    );
    let outcome = uow.commit_event((*accepted).clone()).await.unwrap();
    assert!(outcome.event_inserted);
    let after = current(&pool, &discussion.strand_id).await;
    assert_eq!(after.value["metadata"]["title"], "Accepted title");
    let store = coland_storage_postgres::PgAuthorityCommitStore { pool: pool.clone() };
    let actor = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        discussion
            .head
            .authority_commit
            .event
            .actor_id
            .signing_principal_id()
            .unwrap()
            .clone(),
        ordinary_realm::station(),
    ));
    let (_, list) = store
        .object_projection_lists_for_actor(&realm_id, &actor, false)
        .await
        .unwrap()
        .unwrap();
    let listed = list
        .strands
        .iter()
        .find(|row| row.strand_id == discussion.strand_id)
        .unwrap();
    assert_eq!(listed.title.as_deref(), Some("Accepted title"));
    assert_eq!(listed.strand_id, discussion.strand_id);
    let outsider = arkret_wire::ActorId::account(arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:read-outsider.example").unwrap(),
        ordinary_realm::station(),
    ));
    assert!(
        store
            .object_projection_lists_for_actor(&realm_id, &outsider, false)
            .await
            .unwrap()
            .is_none()
    );
    // Message target visibility and the Realm lifecycle roster read the same
    // accepted joined cut as the lists.
    assert_eq!(
        store
            .visible_strand_scope_for_actor(&realm_id, &discussion.strand_id, &actor)
            .await
            .unwrap(),
        Some(arkret_wire::ScopeRef::Realm {
            realm_id: realm_id.clone()
        })
    );
    assert_eq!(
        store
            .visible_strand_scope_for_actor(&realm_id, &discussion.strand_id, &outsider)
            .await
            .unwrap(),
        None
    );
    let roster = store
        .accepted_realm_roster(&realm_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(roster.controller_actor_id, actor);
    assert!(roster.joined_members.contains(&actor));
    assert!(!roster.joined_members.contains(&outsider));
    assert_eq!(
        after.current_commit_id,
        accepted.authority_commit.commit.commit_id.as_str()
    );
    assert_eq!(
        after.current_stream_position,
        accepted.authority_commit.commit.stream_position as i64
    );
    assert_eq!(
        realm_counts(&pool, &realm_id).await,
        (baseline.0 + 1, baseline.1 + 1)
    );

    // Updating the already disclosed Strand family must keep member bootstrap
    // available, with the accepted value and its exact current revision.
    let account = arkret_wire::AccountId::new(
        discussion
            .head
            .authority_commit
            .event
            .actor_id
            .signing_principal_id()
            .unwrap()
            .clone(),
        ordinary_realm::station(),
    );
    let snapshot = coland_storage_postgres::account_snapshot_material(&pool, &realm_id, &account)
        .await
        .unwrap()
        .unwrap();
    assert!(snapshot.current_state_entries.iter().any(|entry| matches!(
        entry,
        arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::Strand { strand_id }, revision, value, .. }
            if strand_id == &discussion.strand_id
                && revision.commit_id.as_str() == after.current_commit_id
                && revision.stream_position == after.current_stream_position as u64
                && value == &after.value
    )));

    let duplicate = uow.commit_event((*accepted).clone()).await.unwrap();
    assert!(!duplicate.event_inserted);
    assert_eq!(current(&pool, &discussion.strand_id).await, after);
    assert_eq!(
        realm_counts(&pool, &realm_id).await,
        (baseline.0 + 1, baseline.1 + 1)
    );

    let head = &accepted.authority_commit;
    let stale = Box::new(
        Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                head,
                arkret_wire::EventKind::StrandUpdate,
                &discussion
                    .head
                    .authority_commit
                    .event
                    .actor_id
                    .signing_principal_id()
                    .unwrap()
                    .clone(),
                json!({
                    "strand_id": discussion.strand_id,
                    "expected_commit_id": before.current_commit_id,
                    "patch": {"metadata.title": {"$op":"set", "value":"Stale title"}},
                }),
                at,
            ),
        ))
        .await,
    );
    let unknown = Box::new(Box::pin(ordinary_realm::source_request(&pool, next_request(
        head,
        arkret_wire::EventKind::StrandUpdate,
        &discussion
            .head
            .authority_commit
            .event
            .actor_id
            .signing_principal_id().unwrap()
            .clone(),
        json!({
            "strand_id": arkret_wire::StrandId::from_event_id(&accepted.authority_commit.event.event_id),
            "expected_commit_id": after.current_commit_id,
            "patch": {"metadata.title": {"$op":"set", "value":"Unknown title"}},
        }),
        at,
    ))).await);
    let forbidden = Box::new(
        Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                head,
                arkret_wire::EventKind::StrandUpdate,
                &discussion
                    .head
                    .authority_commit
                    .event
                    .actor_id
                    .signing_principal_id()
                    .unwrap()
                    .clone(),
                json!({
                    "strand_id": discussion.strand_id,
                    "expected_commit_id": after.current_commit_id,
                    "patch": {"stage": {"$op":"set", "value":"done"}},
                }),
                at,
            ),
        ))
        .await,
    );
    let outsider = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "strand-update-outsider",
    ))
    .await;
    let not_joined = Box::new(
        Box::pin(ordinary_realm::source_request(
            &pool,
            next_request(
                head,
                arkret_wire::EventKind::StrandUpdate,
                &outsider.principal_id,
                json!({
                    "strand_id": discussion.strand_id,
                    "expected_commit_id": after.current_commit_id,
                    "patch": {"metadata.title": {"$op":"set", "value":"Unauthorized title"}},
                }),
                at,
            ),
        ))
        .await,
    );
    for kind in [
        arkret_wire::EventKind::StrandUpdate,
        arkret_wire::EventKind::StrandTracksUpdate,
    ] {
        let patch = if kind == arkret_wire::EventKind::StrandUpdate {
            json!({"metadata.title": {"$op":"set", "value":"Legacy target"}})
        } else {
            json!({"tracks.discussion.enabled": {"$op":"set", "value":true}})
        };
        for payload in [
            json!({"target_ref": discussion.strand_id, "patch": patch}),
            json!({"strand_id": discussion.strand_id, "target_ref": discussion.strand_id, "patch": patch}),
        ] {
            let request = Box::pin(ordinary_realm::source_request(
                &pool,
                next_request(
                    head,
                    kind.clone(),
                    head.event.actor_id.signing_principal_id().unwrap(),
                    payload,
                    at,
                ),
            ))
            .await;
            let invalid_id = request.authority_commit.event.event_id.clone();
            let error = uow.commit_event(request).await.unwrap_err();
            assert!(
                matches!(error, coland_storage::PersistenceError::SchemaViolation(_)),
                "{error}"
            );
            assert_eq!(current(&pool, &discussion.strand_id).await, after);
            assert_eq!(
                realm_counts(&pool, &realm_id).await,
                (baseline.0 + 1, baseline.1 + 1)
            );
            assert!(
                coland_storage_postgres::PgAuthorityCommitStore { pool: pool.clone() }
                    .committed_event(&invalid_id)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    for (request, reason) in [
        (stale, "commit_revision_mismatch"),
        (unknown, "target is absent"),
        (forbidden, "forbidden"),
        (not_joined, "capability_denied"),
    ] {
        let error = uow.commit_event(*request).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert_eq!(current(&pool, &discussion.strand_id).await, after);
        assert_eq!(
            realm_counts(&pool, &realm_id).await,
            (baseline.0 + 1, baseline.1 + 1)
        );
    }
}

#[tokio::test]
async fn strand_update_calendar_profile_requires_ref_and_subtree_together() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "strand-update-calendar-pair")).await;
    let author = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .unwrap()
        .clone();
    let realm_id = discussion
        .head
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let at = discussion.head.authority_commit.commit.committed_at;
    let schedule = json!({
        "start": "2026-06-22",
        "end": "2026-06-23",
        "timezone": "UTC",
        "tzdb_version": "2025b",
        "all_day": true,
        "status": "confirmed"
    });
    let initial_strand_commit = current(&pool, &discussion.strand_id)
        .await
        .current_commit_id;
    let accepted = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &discussion.head.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &author,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": initial_strand_commit,
                "patch": {
                    "schema_refs": {"$op":"set", "value":["ak.schema.calendar_event.v1"]},
                    "metadata.fields.calendar": {"$op":"set", "value":schedule},
                },
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(accepted.clone()).await.unwrap();
    let confirmed = current(&pool, &discussion.strand_id).await;
    assert_eq!(
        confirmed.value["schema_refs"],
        json!(["ak.schema.calendar_event.v1"])
    );
    assert_eq!(confirmed.value["metadata"]["fields"]["calendar"], schedule);
    async fn source(
        pool: &PgPool,
        strand: &arkret_wire::StrandId,
    ) -> arkret_wire::CalendarScheduleSourceValue {
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type=Jsonb)]
            value: Value,
        }
        let mut conn = pool.get().await.unwrap();
        let row = diesel::sql_query("SELECT calendar_schedule_source_value AS value FROM strand_current_states WHERE strand_id=$1")
            .bind::<Text,_>(strand.as_str()).get_result::<Row>(&mut conn).await.unwrap();
        serde_json::from_value(row.value).unwrap()
    }
    let initial = source(&pool, &discussion.strand_id).await;
    assert_eq!(
        initial.source.as_ref().unwrap().event_id,
        accepted.authority_commit.event.event_id
    );
    assert_eq!(
        initial.strand_revision.commit_id,
        accepted.authority_commit.commit.commit_id
    );
    let title = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &accepted.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &author,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": accepted.authority_commit.commit.commit_id,
                "patch": {"metadata.title":{"$op":"set","value":"Renamed calendar"}}
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(title.clone()).await.unwrap();
    let renamed = source(&pool, &discussion.strand_id).await;
    assert_eq!(renamed.source, initial.source);
    assert_eq!(
        renamed.strand_revision.commit_id,
        title.authority_commit.commit.commit_id
    );
    let same_schedule = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &title.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &author,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": title.authority_commit.commit.commit_id,
                "patch": {"metadata.fields.calendar":{"$op":"set","value":schedule}}
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(same_schedule.clone()).await.unwrap();
    let repeated = source(&pool, &discussion.strand_id).await;
    assert_eq!(
        repeated.source.as_ref().unwrap().event_id,
        same_schedule.authority_commit.event.event_id
    );
    assert_ne!(repeated.source, initial.source);
    let accepted = same_schedule;
    let confirmed = current(&pool, &discussion.strand_id).await;
    let counts = realm_counts(&pool, &realm_id).await;

    let unpaired = Box::pin(ordinary_realm::source_request(
        &pool,
        next_request(
            &accepted.authority_commit,
            arkret_wire::EventKind::StrandUpdate,
            &author,
            json!({
                "strand_id": discussion.strand_id,
                "expected_commit_id": accepted.authority_commit.commit.commit_id,
                "patch": {"schema_refs": {"$op":"unset"}},
            }),
            at,
        ),
    ))
    .await;
    let error = uow.commit_event(unpaired).await.unwrap_err().to_string();
    assert!(error.contains("calendar_activation_mismatch"), "{error}");
    assert_eq!(current(&pool, &discussion.strand_id).await, confirmed);
    assert_eq!(realm_counts(&pool, &realm_id).await, counts);

    let redact = |preserve: Vec<&str>| {
        next_request(
            &accepted.authority_commit,
            arkret_wire::EventKind::Redaction,
            &author,
            json!({"target_ref":discussion.strand_id,"preserve":preserve}),
            at,
        )
    };
    let locked = Box::pin(ordinary_realm::source_request(
        &pool,
        redact(vec!["metadata.fields.calendar"]),
    ))
    .await;
    let error = uow.commit_event(locked).await.unwrap_err().to_string();
    assert!(error.contains("redaction_profile_path_locked"), "{error}");
    assert_eq!(current(&pool, &discussion.strand_id).await, confirmed);
    assert_eq!(realm_counts(&pool, &realm_id).await, counts);
    let erase = Box::pin(ordinary_realm::source_request(&pool, redact(vec![]))).await;
    uow.commit_event(erase.clone()).await.unwrap();
    let cropped = current(&pool, &discussion.strand_id).await;
    assert_eq!(cropped.value["schema_refs"], confirmed.value["schema_refs"]);
    assert!(cropped.value.pointer("/metadata/fields/calendar").is_none());
    assert!(cropped.value.get("encrypted_metadata").is_none());
    let cleared = source(&pool, &discussion.strand_id).await;
    assert!(cleared.source.is_none() && cleared.metadata_context.is_none());
    assert_eq!(
        cleared.strand_revision.commit_id,
        erase.authority_commit.commit.commit_id
    );
    assert_eq!(
        cleared.strand_revision.stream_position,
        erase.authority_commit.commit.stream_position
    );
}
