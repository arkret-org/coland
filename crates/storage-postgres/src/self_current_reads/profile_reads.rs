use arkret_models_applet::exact_current_state::{
    ActorProfileRealmOverrideSelector, ActorProfileRealmOverrideSelectorKind,
};
use coland_storage::{EventCommitUnitOfWork, InviteLocatorRecord, InviteLocatorStore};
use serde_json::json;

use super::*;
use crate::test_fixtures::{human_profile, ordinary_realm as fixtures};

#[tokio::test]
async fn accepted_override_preserves_cleared_revision_and_hides_outsiders() {
    let db = crate::test_database::TestDatabase::lease().await;
    let pool = db.pool();
    let discussion = Box::pin(fixtures::open_human_discussion(
        &pool,
        &uuid::Uuid::now_v7().to_string(),
    ))
    .await;
    let station = fixtures::station();
    let actor = discussion.head.authority_commit.event.actor_id.clone();
    let owner = actor.as_account_id().unwrap();
    let mut conn = pg_conn(&pool).await.unwrap();
    let profile=sql_query("SELECT to_jsonb(actor_profile_id) AS payload FROM actor_profile_current_states WHERE actor_id=$1")
        .bind::<Jsonb,_>(json!(actor)).get_result::<crate::JsonPayloadRow>(&mut *conn).await.unwrap().payload;
    drop(conn);
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: discussion.realm_id(),
        },
        selector: ExactCurrentStateSelector::ActorProfileRealmOverride(
            ActorProfileRealmOverrideSelector {
                kind: ActorProfileRealmOverrideSelectorKind::ActorProfileRealmOverride,
                actor_profile_id: serde_json::from_value(profile.clone()).unwrap(),
            },
        ),
    };
    let outsider = Box::pin(human_profile::admit(&pool, &station, "not-member")).await;
    assert!(matches!(
        Box::pin(exact_current_state_for_account(
            &pool, &request, &outsider, &station
        ))
        .await
        .unwrap(),
        SelfExactCurrentRead::NotFound
    ));
    let read = || {
        Box::pin(exact_current_state_for_account(
            &pool, &request, owner, &station,
        ))
    };
    assert!(matches!(
        read().await.unwrap(),
        SelfExactCurrentRead::Answer(ExactCurrentStateReadResponseBody::NeverWritten { .. })
    ));
    let uow = crate::PgEventCommitUnitOfWork::new(pool.clone());
    let at = discussion.committed_at();
    let mut head = discussion.head.authority_commit;
    let mut expected: Option<arkret_wire::StreamCommitId> = None;
    for patch in [
        json!({"display_name":"One"}),
        json!({"display_name":"Two"}),
        json!({"display_name":"Three"}),
        json!({"display_name":"Local"}),
        json!({"display_name":{"$op":"unset"}}),
        json!({"display_name":"After clear"}),
        json!({"display_name":{"$op":"unset"}}),
    ] {
        let event = fixtures::next_human_request_for_actor(
            &head,
            arkret_wire::EventKind::ActorProfileRealmOverride,
            actor.clone(),
            json!({"actor_profile_id":profile,"patch":patch,"expected_commit_id":expected}),
            at,
        );
        let event = Box::pin(fixtures::source_request(&pool, event)).await;
        head = event.authority_commit.clone();
        expected = Some(head.commit.commit_id.clone());
        Box::pin(uow.commit_event(event)).await.unwrap();
    }
    let SelfExactCurrentRead::Answer(ExactCurrentStateReadResponseBody::Present {
        current_state: ExactCurrentState::ActorProfileRealmOverride(row),
        ..
    }) = read().await.unwrap()
    else {
        panic!("clear lost its revision")
    };
    assert_eq!(row.revision.commit_id, head.commit.commit_id);
    assert_eq!(json!(row.value), json!({}));
    let mut conn = pg_conn(&pool).await.unwrap();
    sql_query("DELETE FROM actor_profile_realm_override_current_states WHERE actor_profile_id=$1")
        .bind::<Text, _>(profile.as_str().unwrap())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(matches!(
        read().await.unwrap(),
        SelfExactCurrentRead::Unresolved(_)
    ));
}

#[tokio::test]
async fn manageable_locator_live_boundary_survives_revocation() {
    let db = crate::test_database::TestDatabase::lease().await;
    let pool = db.pool();
    let owner = Box::pin(human_profile::admit(
        &pool,
        &fixtures::station(),
        "locator-owner",
    ))
    .await;
    let store = crate::invite_locators::PgInviteLocatorStore { pool: pool.clone() };
    let now = arkret_canonical::Timestamp::now();
    for i in 1..=3 {
        let record = InviteLocatorRecord {
            locator_id: format!("ak:invite_locator:01964137-0000-7000-8000-{i:012}"),
            token_digest: format!("sha256:{i:064}"),
            subject_id: owner.principal_id.to_string(),
            recipient_id: owner.station_id.to_string(),
            service_resolution: None,
            issued_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(600),
            one_time_use: true,
            display_hint: None,
            revoked_at: None,
            consumed_at: None,
        };
        store.insert(&record, 16, now).await.unwrap();
    }
    let first = store.manageable_page(&owner, None, 1).await.unwrap();
    assert_eq!(first.len(), 2);
    let boundary = &first[0];
    store
        .revoke(&owner, boundary.locator_id.as_str(), now)
        .await
        .unwrap()
        .unwrap();
    let after = store
        .manageable_page(
            &owner,
            Some((boundary.expires_at, boundary.locator_id.as_str())),
            2,
        )
        .await
        .unwrap();
    assert_eq!(after.len(), 2);
    assert_eq!(after[0], first[1]);
}
