//! Exact-source moderation uses its independent grant and atomic accepting cut.
use arkret_wire::{ActorId, EventKind};

use super::*;

#[tokio::test]
async fn moderated_reaction_requires_its_own_action_and_preserves_later_readds() {
    ordinary_realm::case_future(moderation_case).await;
}

async fn moderation_case() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = Box::pin(open_discussion(&pool, "exact-reaction-moderation")).await;
    let member = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "reaction-author",
    ))
    .await;
    let actor = ActorId::account(member.clone());
    let founder = founder_actor();
    let realm = discussion.realm_id();
    let at = discussion.committed_at();
    let root = &discussion.unit.transactions[0].event.event_id;
    let mut head = discussion.head.authority_commit.clone();
    let invite = Box::pin(ordinary_realm::source_request(&pool, ordinary_realm::next_request_for_actor(
        &head, EventKind::InviteCreate, founder.clone(), json!({"invitee_account_id":member,
            "introduction_evidence_digest":format!("sha256:{}","a".repeat(64)),
            "expires_at":arkret_canonical::format_timestamp_canonical(at+jiff::SignedDuration::from_hours((7) * 24))}), at,
    ))).await;
    uow.commit_event(invite.clone()).await.unwrap();
    let join = Box::pin(ordinary_realm::source_request(&pool, ordinary_realm::next_request_for_actor(
        &invite.authority_commit, EventKind::InviteAccept, actor.clone(), json!({
            "invite_id":arkret_wire::InviteId::from_event_id(&invite.authority_commit.event.event_id),
            "expected_state":"pending","invitee_account_id":member}), at,
    ))).await;
    uow.commit_event(join.clone()).await.unwrap();
    head = join.authority_commit;
    let grant = Box::pin(ordinary_realm::source_request(&pool, ordinary_realm::next_request_for_actor(
        &head, EventKind::CapabilityGrant, founder.clone(), json!({"grant":{
            "schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":founder,"subject":actor,
            "actions":["ak.reaction.add","ak.reaction.remove"],"resources":[{"kind":"realm","realm_id":realm}],
            "issuer_authority_refs":[{"kind":"realm_root","realm_id":realm,"authority_event_id":root,"authority_generation":"0"}],
            "issued_at":arkret_canonical::format_timestamp_canonical(at)}}), at,
    ))).await;
    uow.commit_event(grant.clone()).await.unwrap();
    let message = Box::pin(ordinary_realm::source_request(
        &pool,
        discussion.message_after(&grant.authority_commit, "moderation target", at),
    ))
    .await;
    uow.commit_event(message.clone()).await.unwrap();
    let target = arkret_wire::MessageId::from_event_id(&message.authority_commit.event.event_id);
    let add = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &message.authority_commit,
            EventKind::ReactionAdd,
            actor.clone(),
            json!({"target_ref":target,"key":"+1"}),
            at,
        ),
    ))
    .await;
    uow.commit_event(add.clone()).await.unwrap();
    let payload = json!({"target_ref":target,"key":"+1","reaction_actor_id":actor,
        "expected_reaction_event_id":add.authority_commit.event.event_id});
    let denied = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &add.authority_commit,
            EventKind::ReactionRemove,
            actor.clone(),
            payload.clone(),
            at,
        ),
    ))
    .await;
    let before = reaction_write_footprint(&pool, &realm).await;
    assert_eq!(
        uow.commit_event(denied).await.unwrap_err().conflict_code(),
        Some(coland_storage::ConflictCode::CapabilityDenied)
    );
    assert_eq!(reaction_write_footprint(&pool, &realm).await, before);
    let remove = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &add.authority_commit,
            EventKind::ReactionRemove,
            founder.clone(),
            payload.clone(),
            at,
        ),
    ))
    .await;
    uow.commit_event(remove.clone()).await.unwrap();
    assert_eq!(
        reaction_scale::current(&pool, &target).await["value"],
        json!({"entries":[]})
    );
    let readd = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &remove.authority_commit,
            EventKind::ReactionAdd,
            actor.clone(),
            json!({"target_ref":target,"key":"+1"}),
            at + jiff::SignedDuration::from_millis(1),
        ),
    ))
    .await;
    uow.commit_event(readd.clone()).await.unwrap();
    let current = reaction_scale::current(&pool, &target).await;
    assert_eq!(
        current["value"]["entries"][0]["source"]["event_id"],
        json!(readd.authority_commit.event.event_id)
    );
    assert!(
        !uow.commit_event(remove.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(reaction_scale::current(&pool, &target).await, current);
    let stale = Box::pin(ordinary_realm::source_request(
        &pool,
        ordinary_realm::next_request_for_actor(
            &readd.authority_commit,
            EventKind::ReactionRemove,
            founder.clone(),
            payload,
            at + jiff::SignedDuration::from_millis(2),
        ),
    ))
    .await;
    let before = reaction_write_footprint(&pool, &realm).await;
    assert_eq!(
        uow.commit_event(stale).await.unwrap_err().conflict_code(),
        Some(coland_storage::ConflictCode::RevisionStale)
    );
    assert_eq!(reaction_write_footprint(&pool, &realm).await, before);
    let original = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&remove.authority_commit.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event.actor_id, founder);
    assert_eq!(original.commit, remove.authority_commit.commit);
}
