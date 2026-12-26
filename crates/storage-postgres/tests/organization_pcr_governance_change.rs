//! Real native Org creation precedes each finite change. This is a trusted
//! storage-port regression, not a peer authentication or native handoff claim.

use arkret_signatures::Ed25519DetachedJwsSigner;
use arkret_wire::*;
use coland_storage::authority_ports::*;
use coland_storage_postgres::PgAuthorityCommitStore;
use coland_storage_postgres::test_fixtures::sql_fault_matrix;
use coland_test_support::{organization_change, organization_origin};
use diesel_async::RunQueryDsl as _;
use jiff::SignedDuration;
use organization_change::{author_change, native_create, prepare, votes};
use organization_origin::OrganizationFixture;
use serde_json::json;

#[tokio::test]
async fn finite_service_change_uses_its_real_source_and_keeps_one_atomic_original_after_reopen() {
    let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = lease.pool();
    let mut fixture = OrganizationFixture::new(false, true);
    native_create(&pool, &fixture).await;
    let at = fixture.write.queued_at + SignedDuration::from_secs(5);
    let event = author_change(
        &fixture,
        fixture.write.transaction.event.event_id.clone(),
        fixture.write.transaction.commit.commit_id.clone(),
        &votes(&fixture, at),
        at,
    );
    let write = prepare(&pool, &fixture, event, at).await;
    assert_ne!(write.source_service_id, fixture.write.source_service_id);
    assert!(
        write
            .transaction
            .commit
            .producer_signer_fact_digest
            .is_none()
    );
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let result =
        sql_fault_matrix::exhaust_writes(&pool, "organization-finite-native-change", || {
            store.admit_organization_pcr_governance_change(&write)
        })
        .await;
    assert_eq!(
        result,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit: write.transaction.commit.clone()
        }
    );
    assert_eq!(
        store
            .current_authority(
                &write
                    .transaction
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
            .unwrap(),
        Some(fixture.write.transaction.expected_authority.clone())
    );
    let before = sql_fault_matrix::snapshot(&pool).await;
    assert_eq!(before["stream_commits"].as_array().unwrap().len(), 2);
    assert_eq!(
        before["organization_pcr_genesis_sources"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        before["producer_signer_keys"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let reopened = PgAuthorityCommitStore { pool: pool.clone() };
    assert_eq!(
        reopened
            .admit_organization_pcr_governance_change(&write)
            .await
            .unwrap(),
        result
    );
    assert_eq!(
        reopened
            .organization_pcr_governance_change_original(&write.request, &write.source_service_id)
            .await
            .unwrap(),
        Some(result.clone())
    );
    // Today's new native policy does not reauthorize or erase an accepted result.
    let mut state = fixture.organization_state();
    let replacement = state["arkret_governance"]["threshold"]["allowed_kids"][1].clone();
    state["arkret_governance"] =
        json!({"threshold":{"min_signature_count":1,"allowed_kids":[replacement]}});
    fixture.append_organization_state(state, at + SignedDuration::from_secs(1));
    fixture.retain_current_histories(&pool).await;
    let after_policy = sql_fault_matrix::snapshot(&pool).await;
    assert_eq!(
        reopened
            .organization_pcr_governance_change_original(&write.request, &write.source_service_id)
            .await
            .unwrap(),
        Some(result)
    );
    assert_eq!(sql_fault_matrix::snapshot(&pool).await, after_policy);
    let mut conn = pool.get().await.unwrap();
    // Corruption follows a real accepted unit and real consumed nonce; no
    // accepted Event/Commit is fabricated to manufacture coverage.
    diesel::sql_query("DELETE FROM event_approval_private_audit WHERE event_id=$1")
        .bind::<diesel::sql_types::Text, _>(write.transaction.event.event_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(
        reopened
            .organization_pcr_governance_change_original(&write.request, &write.source_service_id)
            .await
            .is_err()
    );
    assert!(
        reopened
            .export_pcr_private_state(write.transaction.event.actor_id.as_account_id().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn bootstrap_delegation_partial_votes_host_identity_wrong_root_and_bad_head_are_zero_write() {
    for case in [
        "bootstrap_only",
        "partial_quorum",
        "old_host_source",
        "wrong_service",
        "wrong_root",
        "stale_head",
        "nonce_reuse",
    ] {
        let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let pool = lease.pool();
        let fixture = OrganizationFixture::new(case == "bootstrap_only", case == "partial_quorum");
        native_create(&pool, &fixture).await;
        let at = fixture.write.queued_at + SignedDuration::from_secs(5);
        let mut methods = votes(&fixture, at);
        if case == "bootstrap_only" {
            methods.clear();
        }
        if case == "partial_quorum" {
            methods.pop();
        }
        let root = if case == "wrong_root" {
            EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [75; 32])
        } else {
            fixture.write.transaction.event.event_id.clone()
        };
        let head = if case == "stale_head" {
            StreamCommitId::from_digest([76; 32])
        } else {
            fixture.write.transaction.commit.commit_id.clone()
        };
        let mut submission = author_change(&fixture, root, head, &methods, at);
        if case == "nonce_reuse" {
            let old = &fixture
                .write
                .request
                .event_submission
                .approval_signatures
                .as_ref()
                .unwrap()[0];
            let vote = &mut submission.approval_signatures.as_mut().unwrap()[0];
            vote.input.nonce = old.input.nonce.clone();
            vote.proof.signature = Ed25519DetachedJwsSigner::from_seed(
                [33; 32],
                vote.proof.verification_method.as_str(),
            )
            .sign_raw_base64url(
                &arkret_signatures::approval_signature::approval_signature_signing_bytes(vote)
                    .unwrap(),
            );
        }
        let mut write = prepare(&pool, &fixture, submission, at).await;
        if case == "old_host_source" {
            write.source_service_id = fixture.write.source_service_id.clone();
        }
        if case == "wrong_service" {
            write.producer_service_resolution = None;
        }
        let before = sql_fault_matrix::snapshot(&pool).await;
        assert!(
            PgAuthorityCommitStore { pool: pool.clone() }
                .admit_organization_pcr_governance_change(&write)
                .await
                .is_err(),
            "{case}"
        );
        assert_eq!(sql_fault_matrix::snapshot(&pool).await, before, "{case}");
    }
}

#[tokio::test]
async fn change_votes_use_their_own_history_and_only_the_current_policy_selects_contributions() {
    for case in [
        "normal_rotation",
        "new_method_after_event",
        "current_policy_excludes_vote",
        "known_prefix_rollback",
    ] {
        let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let pool = lease.pool();
        let mut fixture = OrganizationFixture::new(false, false);
        native_create(&pool, &fixture).await;
        let at = fixture.write.queued_at + SignedDuration::from_secs(5);
        let old_entries = fixture.write.organization_log_entries.clone();
        let mut methods = votes(&fixture, at);
        let mut state = fixture.organization_state();
        if case == "normal_rotation" {
            for row in state["verificationMethod"].as_array_mut().unwrap() {
                if row["id"] == format!("{}#organization-control", fixture.organization_did) {
                    row["publicKeyMultibase"] =
                        json!(arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                            ed25519_dalek::SigningKey::from_bytes(&[38; 32])
                                .verifying_key()
                                .as_bytes()
                        ));
                }
            }
        } else {
            let method = fixture.add_governance_method(&mut state, 34);
            if case == "new_method_after_event" {
                methods = vec![(34, method.clone(), at - SignedDuration::from_millis(250))];
            } else {
                state["arkret_governance"] =
                    json!({"threshold":{"min_signature_count":1,"allowed_kids":[method]}});
            }
        }
        fixture.append_organization_state(state, at - SignedDuration::from_millis(500));
        fixture.retain_current_histories(&pool).await;
        let submission = author_change(
            &fixture,
            fixture.write.transaction.event.event_id.clone(),
            fixture.write.transaction.commit.commit_id.clone(),
            &methods,
            at,
        );
        let mut write = prepare(&pool, &fixture, submission, at).await;
        if case == "known_prefix_rollback" {
            write.organization_log_entries = old_entries.clone();
        }
        if case == "known_prefix_rollback" {
            let (origin, _) =
                arkret_identity::organization_pcr_genesis::verify_organization_pcr_genesis_source(
                    &fixture.write.request,
                    &fixture.write.source_service_id,
                    &old_entries,
                    &fixture.write.organization_witness_records,
                    fixture.write.producer_service_resolution.as_ref(),
                    fixture.write.queued_at,
                )
                .unwrap();
            arkret_identity::organization_pcr_genesis::verify_organization_pcr_governance_change_authority(
                &origin,&write.request.event_submission,&write.organization_log_entries,
                &write.organization_witness_records,at,
            ).unwrap();
        }
        let before = sql_fault_matrix::snapshot(&pool).await;
        let result = PgAuthorityCommitStore { pool: pool.clone() }
            .admit_organization_pcr_governance_change(&write)
            .await;
        if matches!(case, "normal_rotation" | "new_method_after_event") {
            assert!(result.is_ok(), "{case}: {result:?}");
        } else {
            assert!(result.is_err(), "{case}");
            assert_eq!(sql_fault_matrix::snapshot(&pool).await, before, "{case}");
        }
    }
}

#[tokio::test]
async fn private_preparation_preserves_the_exact_complete_change_source_and_refuses_missing_audit()
{
    let old_lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let old = old_lease.pool();
    let fixture = OrganizationFixture::new(false, true);
    native_create(&old, &fixture).await;
    let at = fixture.write.queued_at + SignedDuration::from_secs(5);
    let submission = author_change(
        &fixture,
        fixture.write.transaction.event.event_id.clone(),
        fixture.write.transaction.commit.commit_id.clone(),
        &votes(&fixture, at),
        at,
    );
    let write = prepare(&old, &fixture, submission, at).await;
    let store = PgAuthorityCommitStore { pool: old.clone() };
    let first = store
        .admit_organization_pcr_governance_change(&write)
        .await
        .unwrap();
    let holder = write.transaction.event.actor_id.as_account_id().unwrap();
    let (manifest, bytes) = store.export_pcr_private_state(holder).await.unwrap();
    let target_lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let target = target_lease.pool();
    let incoming = PgAuthorityCommitStore {
        pool: target.clone(),
    };
    // This explicitly exercises the trusted private-preparation port. It is
    // neither authenticated delivery nor the dual-signed activation endpoint.
    incoming
        .import_pcr_private_state(&manifest, &bytes)
        .await
        .unwrap();
    assert_eq!(
        incoming
            .organization_pcr_governance_change_original(&write.request, &write.source_service_id)
            .await
            .unwrap(),
        Some(first)
    );
    let (again, again_bytes) = incoming.export_pcr_private_state(holder).await.unwrap();
    assert_eq!(again.state_digest, manifest.state_digest);
    assert_eq!(again_bytes, bytes);
    let mut conn = target.get().await.unwrap();
    diesel::sql_query("DELETE FROM event_approval_private_audit WHERE event_id=$1")
        .bind::<diesel::sql_types::Text, _>(write.transaction.event.event_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert!(incoming.export_pcr_private_state(holder).await.is_err());
}

#[tokio::test]
async fn one_complete_change_source_owns_all_original_nonces_and_missing_any_vote_fails_closed() {
    for remove_owner in [true, false] {
        let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let pool = lease.pool();
        let fixture = OrganizationFixture::new(false, true);
        native_create(&pool, &fixture).await;
        let at = fixture.write.queued_at + SignedDuration::from_secs(5);
        let submission = author_change(
            &fixture,
            fixture.write.transaction.event.event_id.clone(),
            fixture.write.transaction.commit.commit_id.clone(),
            &votes(&fixture, at),
            at,
        );
        let write = prepare(&pool, &fixture, submission, at).await;
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        let accepted = store
            .admit_organization_pcr_governance_change(&write)
            .await
            .unwrap();
        let snapshot = sql_fault_matrix::snapshot(&pool).await;
        let rows = snapshot["event_approval_private_audit"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["event_id"] == write.transaction.event.event_id.as_str())
            .cloned()
            .collect::<Vec<_>>();
        let approvals = write
            .request
            .event_submission
            .approval_signatures
            .as_ref()
            .unwrap();
        assert_eq!(rows.len(), 2, "this is the actual two-vote native quorum");
        assert_eq!(rows.len(), approvals.len());
        let ordering = |row: &serde_json::Value| {
            (
                row["approval_context"].as_str().unwrap().to_owned(),
                row["approver_did"].as_str().unwrap().to_owned(),
                row["nonce"].as_str().unwrap().to_owned(),
            )
        };
        let minimum = rows.iter().map(ordering).min().unwrap();
        let owners = rows
            .iter()
            .filter(|row| {
                row.pointer("/accepted_basis/authority_cut/organization_pcr_change_source")
                    .is_some()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            owners.len(),
            1,
            "one existing nonce row owns the complete source"
        );
        assert_eq!(ordering(owners[0]), minimum);
        let expected_source = json!({
            "source_service_id":write.source_service_id,"peer_request":write.request,
            "organization_log_entries":write.organization_log_entries,
            "organization_witness_records":write.organization_witness_records,
            "producer_service_resolution":write.producer_service_resolution,
        });
        assert_eq!(
            owners[0]
                .pointer("/accepted_basis/authority_cut/organization_pcr_change_source")
                .unwrap(),
            &expected_source
        );
        assert_eq!(
            owners[0]
                .pointer("/accepted_basis/authority_cut/original_outcome")
                .unwrap(),
            &serde_json::to_value(&accepted).unwrap()
        );
        let mut full_source_slots = 0;
        for row in &rows {
            let original_vote = approvals
                .iter()
                .find(|approval| approval.input.nonce == row["nonce"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                row["evidence"],
                serde_json::to_value(original_vote).unwrap()
            );
            assert_eq!(
                row["event_digest"],
                arkret_canonical::canonical_sha256(&write.transaction.event).unwrap()
            );
            let basis = &row["accepted_basis"];
            full_source_slots += usize::from(
                basis["authority_cut"]
                    .get("organization_pcr_change_source")
                    .is_some(),
            );
            for qualification in basis["qualifications"].as_array().unwrap() {
                full_source_slots += usize::from(
                    qualification["consumer_authority_cut"]
                        .get("organization_pcr_change_source")
                        .is_some(),
                );
            }
            if ordering(row) != minimum {
                assert_eq!(basis["authority_cut"], json!({}));
                assert!(basis.pointer("/authority_cut/original_outcome").is_none());
            }
        }
        // The existing generic audit format retains two basis slots in its
        // one owner row. No generic API is changed to remove that small pair.
        assert_eq!(
            full_source_slots, 2,
            "two-vote source copies fall from four to two"
        );
        let reopened = PgAuthorityCommitStore { pool: pool.clone() };
        assert_eq!(
            reopened
                .organization_pcr_governance_change_original(
                    &write.request,
                    &write.source_service_id
                )
                .await
                .unwrap(),
            Some(accepted)
        );
        let victim = rows
            .iter()
            .find(|row| (ordering(row) == minimum) == remove_owner)
            .unwrap();
        // Corruption is injected only after a genuine accepted unit. Both
        // missing-owner and missing-other-vote must invalidate cold closure.
        let mut conn = pool.get().await.unwrap();
        let deleted = diesel::sql_query("DELETE FROM event_approval_private_audit WHERE event_id=$1 AND accepted_commit_id=$2 AND approval_context=$3 AND approver_did=$4 AND nonce=$5")
            .bind::<diesel::sql_types::Text,_>(write.transaction.event.event_id.as_str())
            .bind::<diesel::sql_types::Text,_>(write.transaction.commit.commit_id.as_str())
            .bind::<diesel::sql_types::Text,_>(victim["approval_context"].as_str().unwrap())
            .bind::<diesel::sql_types::Text,_>(victim["approver_did"].as_str().unwrap())
            .bind::<diesel::sql_types::Text,_>(victim["nonce"].as_str().unwrap())
            .execute(&mut *conn).await.unwrap();
        assert_eq!(deleted, 1);
        drop(conn);
        let corrupted = sql_fault_matrix::snapshot(&pool).await;
        assert!(
            reopened
                .organization_pcr_governance_change_original(
                    &write.request,
                    &write.source_service_id
                )
                .await
                .is_err()
        );
        assert!(
            reopened
                .export_pcr_private_state(write.transaction.event.actor_id.as_account_id().unwrap())
                .await
                .is_err()
        );
        assert_eq!(sql_fault_matrix::snapshot(&pool).await, corrupted);
    }
}

#[tokio::test]
async fn private_command_replay_revalidates_accepted_origin_and_approval_consumption() {
    use arkret_models_collaboration::consent_private::ConsentPrivateProxyRequestBody;
    use coland_storage::{AccountPk, AccountRecord, AccountStore, ConsentCurrentStore};
    use coland_storage_postgres::{PgAccountStore, PgConsentCurrentStore};
    let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = lease.pool();
    let fixture = OrganizationFixture::new(false, true);
    native_create(&pool, &fixture).await;
    let holder = fixture
        .write
        .transaction
        .event
        .actor_id
        .as_account_id()
        .unwrap();
    PgAccountStore { pool: pool.clone() }
        .put(&AccountRecord {
            pk: AccountPk(0),
            principal_id: holder.principal_id.clone(),
            station_id: holder.station_id.clone(),
            localpart: String::new(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let request:ConsentPrivateProxyRequestBody=serde_json::from_value(json!({"holder_account_id":holder,"realm_id":fixture.write.transaction.event.require_realm_id().expect("Realm fixture"),"governance_generation":"0","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","expires_at":arkret_canonical::format_timestamp_canonical(now+SignedDuration::from_secs(25)),"context":{"kind":"station","actor_id":ActorId::service(holder.station_id.clone())},"command":{"kind":"request","body":{"requester_actor_id":fixture.write.transaction.event.actor_id,"request":{"holder_account_id":holder,"consent_scope":"voice_call"}}}})).unwrap();
    let store = PgConsentCurrentStore { pool: pool.clone() };
    let quota = Default::default();
    let mut stale = request.clone();
    stale.governance_generation = 1;
    assert!(
        store
            .private_command(&stale, &holder.station_id, &holder.station_id, &quota)
            .await
            .unwrap_err()
            .to_string()
            .contains("obsolete authority cut")
    );
    let mut expired = request.clone();
    expired.expires_at = now;
    assert!(
        store
            .private_command(&expired, &holder.station_id, &holder.station_id, &quota)
            .await
            .is_err()
    );
    let first = store
        .private_command(&request, &holder.station_id, &holder.station_id, &quota)
        .await
        .unwrap();
    let reopened = coland_storage_postgres::Db::connect(lease.url(), Default::default())
        .await
        .unwrap()
        .pool;
    let second = PgConsentCurrentStore { pool: reopened }
        .private_command(&request, &holder.station_id, &holder.station_id, &quota)
        .await
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(first.governance_generation, 0);
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("DELETE FROM event_approval_private_audit WHERE event_id=$1")
        .bind::<diesel::sql_types::Text, _>(fixture.write.transaction.event.event_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    let before = sql_fault_matrix::snapshot(&pool).await;
    assert!(
        store
            .private_command(&request, &holder.station_id, &holder.station_id, &quota)
            .await
            .is_err()
    );
    assert_eq!(sql_fault_matrix::snapshot(&pool).await, before);
    let mut fresh = request.clone();
    fresh.nonce = arkret_canonical::base64url_encode([2; 32]);
    assert!(
        store
            .private_command(&fresh, &holder.station_id, &holder.station_id, &quota)
            .await
            .is_err()
    );
    assert_eq!(sql_fault_matrix::snapshot(&pool).await, before);
}

/// G's storage boundary receives the authenticated H tuple. Drop the first
/// response, reopen the database, then retry across both nonce scopes.
#[tokio::test]
async fn locator_governance_receipt_loss_does_not_repeat_private_acceptance() {
    Box::pin(locator_governance_receipt_loss()).await;
}

async fn locator_governance_receipt_loss() {
    use arkret_models_collaboration::consent_private::*;
    use arkret_models_kernel::governance::invite_addressing::{
        InviteAddress, InviteDeliveryEvidence, InviteDeliveryOutcomeStatus,
        InviteDeliveryRequestBody,
    };
    use arkret_models_kernel::governance::realm_join_intake::{
        AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
    };
    use coland_storage::{
        AccountPk, AccountRecord, AccountStore, ConsentCurrentStore, PreparedPrivateInviteDelivery,
    };
    use coland_storage_postgres::{PgAccountStore, PgConsentCurrentStore};
    use coland_test_support::governance_authority::{GovernanceChain, GovernanceSigner};
    let lease = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = lease.pool();
    let org = OrganizationFixture::new(false, true);
    native_create(&pool, &org).await;
    let holder = org
        .write
        .transaction
        .event
        .actor_id
        .as_account_id()
        .unwrap();
    let acceptor = &org.write.transaction.expected_authority.service_id;
    PgAccountStore { pool: pool.clone() }
        .put(&AccountRecord {
            pk: AccountPk(0),
            principal_id: holder.principal_id.clone(),
            station_id: holder.station_id.clone(),
            localpart: String::new(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .unwrap();

    // A real admitted controller Device signs an Invite and the independent
    // Realm governor seals the immutable signer fact in the original Commit.
    let sender = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let human = Box::pin(coland_test_support::historical_human::HumanFixture::new(
        &sender.pool(),
        Did::new("did:web:invite-source.example").unwrap(),
    ))
    .await;
    let history = &human.pcr.history;
    let source = &history.account.station_id;
    let chain = GovernanceChain::new();
    let evidence = InviteDeliveryEvidence::LocatorRef {
        principal_locator_digest: arkret_wire::Hash::new(arkret_canonical::sha256_digest(
            b"issued locator held by H",
        ))
        .unwrap(),
    };
    let event=coland_test_support::device_authorization_history::sign_event(
        arkret_wire::test_support::raw_event_at(EventKind::InviteCreate.as_str(),
           ScopeRef::Realm{realm_id:chain.realm_id.clone()},history.account.principal_id.clone(),source.clone(),
           json!({"invitee_account_id":holder,"introduction_evidence_digest":arkret_canonical::canonical_sha256(&evidence).unwrap(),
             "expires_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now()+SignedDuration::from_mins(10))}),
           chain.head.committed_at).unwrap(),
        history.device_verification_method.clone(),history.founding_device_signing_seed);
    let mut commit = chain.commit_next(&event, GovernanceSigner::CurrentStation);
    let fact = PgAuthorityCommitStore {
        pool: sender.pool(),
    }
    .prepare_account_device_signer_fact(&event, commit.committed_at)
    .await
    .unwrap()
    .unwrap();
    commit.producer_signer_fact_digest = Some(fact.digest().unwrap());
    let commit = chain.seal(commit, GovernanceSigner::CurrentStation);
    let entry = coland_storage::EndpointAuthorityStore::endpoint_auth_bundle_by_id(
        &coland_storage_postgres::PgPersistenceStore::new(sender.pool()),
        &fact.endpoint_bundle_ref,
    )
    .await
    .unwrap();
    let verified=arkret_identity::account_device_signer_evidence::verify_historical_account_device_committed_event_with_user_chain(
        &CommittedEventFullView{event:event.clone(),commit:commit.clone()},&fact,&entry,&chain.authority,&chain.keys,chain.realm_id.digest_suite_code().digest_suite()).unwrap();
    let delivery = InviteDeliveryRequestBody::new(
        event,
        commit,
        fact,
        vec![RealmJoinCandidate {
            service_kind: RealmJoinCandidateServiceKind::Station,
            service_id: DidCoreId::new("ak:did_core:web:governance-b.example").unwrap(),
            endpoint_url: None,
            source: AuthorityLocatorSource::Invite,
        }],
        InviteAddress::station(holder.principal_id.clone(), holder.station_id.clone()),
        evidence,
        vec![entry],
    )
    .unwrap();
    let intent = coland_storage::invite_delivery_intent(source, &delivery).unwrap();
    let command = ConsentPrivateCommand::InviteDelivery(ConsentPrivateInviteDeliveryCommand {
        kind: ConsentPrivateInviteDeliveryCommandKind::InviteDelivery,
        body: ConsentPrivateInviteDeliveryBody {
            notification_source_service_id: source.clone(),
            delivery,
        },
    });
    let prepared = PreparedPrivateInviteDelivery::from_verified_native_receipt(
        intent.as_str(),
        holder,
        &command,
        &verified,
        true,
        None,
    )
    .unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let original = ConsentPrivateProxyRequestBody {
        holder_account_id: holder.clone(),
        realm_id: org.write.transaction.event.require_realm_id().unwrap(),
        governance_generation: 0,
        nonce: arkret_canonical::base64url_encode([1; 32]),
        expires_at: now + SignedDuration::from_secs(25),
        context: ConsentPrivateContext::Station(ConsentPrivateStationContext {
            kind: ConsentPrivateStationContextKind::Station,
            actor_id: ActorId::service(holder.station_id.clone()),
        }),
        command,
    };
    let quota = Default::default();
    let execute = async |store: &PgConsentCurrentStore,
                         request: &ConsentPrivateProxyRequestBody| {
        let bound = prepared.clone().bind_proxy(request).unwrap();
        store
            .private_command_prepared(request, &holder.station_id, acceptor, &quota, Some(&bound))
            .await
    };
    let store = PgConsentCurrentStore { pool: pool.clone() };
    let mut stale = original.clone();
    stale.governance_generation = 1;
    assert!(execute(&store, &stale).await.is_err());
    drop(execute(&store, &original).await.unwrap());
    drop(store);
    let reopened = coland_storage_postgres::Db::connect(lease.url(), Default::default())
        .await
        .unwrap()
        .pool;
    let store = PgConsentCurrentStore {
        pool: reopened.clone(),
    };
    assert!(
        store
            .private_command_prepared(&original, &holder.station_id, acceptor, &quota, None)
            .await
            .is_err()
    );
    let first = execute(&store, &original).await.unwrap();
    let ConsentPrivateCommandResponseBody::InviteDelivery(held) = first.response_body else {
        panic!("wrong outcome")
    };
    assert_eq!(held.body.status, InviteDeliveryOutcomeStatus::Accepted);
    let mut retry = original.clone();
    retry.nonce = arkret_canonical::base64url_encode([2; 32]);
    let resumed = execute(&store, &retry).await.unwrap();
    let ConsentPrivateCommandResponseBody::InviteDelivery(result) = resumed.response_body else {
        panic!("wrong resumed outcome")
    };
    assert_eq!(result.body.status, InviteDeliveryOutcomeStatus::Duplicate);
    retry.expires_at = now;
    assert!(execute(&store, &retry).await.is_err());
    #[derive(diesel::QueryableByName)]
    struct Observed {
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        writes: i64,
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        decisions: i64,
        #[diesel(sql_type=diesel::sql_types::BigInt)]
        fences: i64,
    }
    let mut conn = reopened.get().await.unwrap();
    let rows=diesel::sql_query("SELECT (SELECT revision FROM account_datas WHERE account_data_key='ak.account.invite_delivery') AS writes,
        (SELECT count(*) FROM invite_delivery_decisions WHERE notified) AS decisions,
        (SELECT count(*) FROM consent_private_proxy_fences) AS fences")
        .get_result::<Observed>(&mut *conn).await.unwrap();
    assert_eq!((rows.writes, rows.decisions, rows.fences), (1, 1, 2));
}
