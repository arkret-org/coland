use std::time::{Duration, Instant};

use arkret_canonical::Timestamp;
use coland_storage::session_budget::{IssuerClock, IssuerClockBounds, SessionBudgetAdmission};

use super::clock_support::{observe_wait, run_in_new_process};
use super::*;

const MEMBER: &str = "issuer-clock-member";

async fn next_message(
    pool: &PgPool,
    previous: &AuthorityCommitTransaction,
    strand: &arkret_wire::StrandId,
    actor: &arkret_wire::ActorId,
) -> EventCommitRequest {
    let mut request = ordinary_realm::source_request(
        pool,
        ordinary_realm::next_request_for_actor(
            previous,
            arkret_wire::EventKind::MessageCreate,
            actor.clone(),
            message_payload(strand, "issuer sample required"),
            previous.commit.committed_at + jiff::SignedDuration::from_mins(1),
        ),
    )
    .await;
    let account = actor.as_account_id().unwrap();
    let fact = request
        .authority_commit
        .producer_signer_fact
        .as_ref()
        .unwrap()
        .as_account_device()
        .unwrap();
    request.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
        coland_storage::DeviceRevocationGateSelector {
            principal_id: account.principal_id.clone(),
            station_id: account.station_id.clone(),
            device_id: fact.device_id.to_string(),
            authorization_ref: fact.key.authorization_ref.clone(),
        },
    ));
    request
}

fn observation(evaluated_at: Timestamp, started: Instant, ttl: Duration) -> IssuerClock {
    IssuerClock::observe(
        IssuerClockBounds {
            sample: Some((100, 2)),
            sync_error_ms: None,
        },
        evaluated_at,
        started,
        ttl,
        Timestamp::MAX,
    )
    .unwrap()
}

async fn after_restart() {
    let (url, grant_id, strand): (String, arkret_wire::EventId, arkret_wire::StrandId) =
        serde_json::from_reader(std::io::stdin()).unwrap();
    let pool = coland_storage_postgres::Db::for_existing_database(&url, Default::default())
        .unwrap()
        .pool;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let record = store.committed_event(&grant_id).await.unwrap().unwrap();
    let realm = record.event.require_realm_id().unwrap();
    let start = record.commit.committed_at;
    let grant = AuthorityCommitTransaction {
        expected_authority: store.current_authority(&realm).await.unwrap().unwrap(),
        event: record.event,
        commit: record.commit,
        producer_signer_fact: None,
        content_backup_source: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    };
    let actor = local(&pool, MEMBER).await;
    let request = Box::pin(next_message(&pool, &grant, &strand, &actor)).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let binding = SessionBudgetAdmission::bound(&request.authority_commit.event, Some(start));
    // The original session anchor and accepted grant survive, but neither
    // establishes the current issuer time in this process.
    binding
        .clone()
        .scope(Box::pin(assert_refused(
            &pool,
            &uow,
            request.clone(),
            ConflictCode::CapabilityDenied,
        )))
        .await;
    let fresh = observation(
        request.authority_commit.commit.committed_at,
        Instant::now(),
        Duration::from_secs(120),
    );
    binding
        .with_clock(Some(fresh))
        .scope(uow.commit_event(request))
        .await
        .unwrap();
}

#[tokio::test]
async fn waiting_for_realm_lock_retires_sample_and_restarted_replica_needs_a_new_one() {
    const NAME: &str =
        "issuer_clock::waiting_for_realm_lock_retires_sample_and_restarted_replica_needs_a_new_one";
    if std::env::var("COLAND_CLOCK_CHILD").as_deref() == Ok(NAME) {
        Box::pin(after_restart()).await;
        return;
    }
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let actor = local(&pool, MEMBER).await;
    let discussion = discussion(&pool, "issuer-clock-realm", &actor).await;
    let writer = grant(
        &pool, &discussion, &discussion.head.authority_commit, &actor, &["ak.message.create"],
        serde_json::json!([{"constraint_kind":"temporal","effect":"allow","max_session_duration_ms":7200000}]),
    ).await;
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    uow.commit_event(writer.clone()).await.unwrap();
    let grant = &writer.authority_commit;
    let request = Box::pin(next_message(&pool, grant, &discussion.strand_id, &actor)).await;
    let mut holder = pool.get().await.unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
        .bind::<Text, _>(discussion.realm_id.as_str())
        .execute(&mut *holder)
        .await
        .unwrap();
    let started = Instant::now();
    let ttl = Duration::from_millis(1500);
    let sample = observation(request.authority_commit.commit.committed_at, started, ttl);
    let binding = SessionBudgetAdmission::bound(
        &request.authority_commit.event,
        Some(grant.commit.committed_at),
    )
    .with_clock(Some(sample.clone()));
    tokio::join!(
        binding.scope(Box::pin(assert_refused(
            &pool,
            &uow,
            request,
            ConflictCode::CapabilityDenied
        ))),
        async {
            observe_wait(&pool, &mut holder).await;
            assert!(
                sample.valid(),
                "issuer evidence was still current at lock entry"
            );
            tokio::time::sleep_until((started + ttl).into()).await;
            holder.batch_execute("COMMIT").await.unwrap();
        }
    );
    assert!(!sample.valid());
    run_in_new_process(
        NAME,
        &(database.url(), &grant.event.event_id, &discussion.strand_id),
    );
}
