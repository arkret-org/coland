//! Native Sidecar cut preserves exact controller identity and parent authority.

use coland_storage_postgres::test_fixtures::device_authorization_history;
use coland_test_support::historical_control_source;
mod membership_provenance;
use coland_storage_postgres::test_fixtures::{ordinary_realm, pcr_genesis};
mod pending_sidecar_handshake;
mod project_resume;
mod scope_custody_receipt;
use coland_test_support::sidecar_agent;
mod sidecar_exchange_controls;
mod sidecar_readiness;

use std::future::Future;
use std::pin::Pin;

use agent_scope_custody::{
    DeliveryScopeVault, protect_owned_test_path, retain_delivery_scope,
    retain_delivery_scope_for_runtime,
};
use arkret_wire::{AccountId, EventKind, RealmId};
use coland_storage::EventCommitUnitOfWork;
use coland_storage::authority_ports::*;
use coland_storage_postgres::sidecar_authority_cut::read;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::{
    PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPersistenceStore,
};
use coland_test_support::agent_scope_custody;

// Construct boxed futures outside the caller's poll frame. Boxing an inline
// async block still reserves its construction temporary on that caller's stack.
#[inline(never)]
fn fixture_future<'a, T: 'a, F: Future<Output = T> + Send + 'a>(
    make: impl FnOnce() -> F,
) -> Pin<Box<dyn Future<Output = T> + Send + 'a>> {
    Box::pin(make())
}

fn fixture_step<T: Send + 'static>(
    future: impl Future<Output = T> + Send + 'static,
) -> Pin<Box<dyn Future<Output = T> + Send>> {
    struct CancelOnDrop(tokio::task::AbortHandle);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    // Allocate before entering another async state machine or spawning it.
    // Otherwise large caller futures are copied through nested poll frames.
    let future: Pin<Box<dyn Future<Output = T> + Send>> = Box::pin(future);
    fixture_future(|| async move {
        let task = tokio::spawn(future);
        // Cancelling a caller's timeout must also drop the original pending future.
        let _cancel = CancelOnDrop(task.abort_handle());
        task.await.expect("original fixture step task")
    })
}

// Run large production futures in independent ordinary tasks, preserving the
// original inputs, results, transaction guards and default runtime stack.
fn fixture_commit_step(
    pool: &coland_storage_postgres::PgPool,
    request: coland_storage::EventCommitRequest,
) -> Pin<
    Box<
        dyn Future<Output = coland_storage::PersistenceResult<coland_storage::EventCommitOutcome>>
            + Send,
    >,
> {
    let pool = pool.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgEventCommitUnitOfWork::new(pool)
                .commit_event(request)
                .await
        }))
        .await
    })
}

fn fixture_commit_batch_step(
    pool: &coland_storage_postgres::PgPool,
    request: coland_storage::EventBatchCommitRequest,
) -> Pin<
    Box<
        dyn Future<Output = coland_storage::PersistenceResult<coland_storage::EventCommitOutcome>>
            + Send,
    >,
> {
    let pool = pool.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgEventCommitUnitOfWork::new(pool)
                .commit_event_batch(request)
                .await
        }))
        .await
    })
}

fn fixture_bootstrap_step(
    pool: &coland_storage_postgres::PgPool,
    unit: &coland_storage::OrdinaryRealmBootstrapCommitUnit,
    queued_at: arkret_canonical::Timestamp,
) -> FixtureStoreFuture<coland_storage::OrdinaryRealmBootstrapCommitOutcome> {
    let pool = pool.clone();
    let unit = unit.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgAuthorityCommitStore { pool }
                .admit_ordinary_realm_bootstrap_unit(&unit, queued_at)
                .await
        }))
        .await
    })
}

type FixtureStoreFuture<T> =
    Pin<Box<dyn Future<Output = coland_storage::PersistenceResult<T>> + Send>>;

fn fixture_delivery_step(
    pool: &coland_storage_postgres::PgPool,
    account: &AccountId,
    station: &arkret_wire::DidCoreId,
    input: &coland_storage::AccountContentDeliveryInput,
) -> FixtureStoreFuture<Option<Box<dyn coland_storage::AccountContentDeliveryGuard>>> {
    let pool = pool.clone();
    let account = account.clone();
    let station = station.clone();
    let input = input.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgAuthorityCommitStore { pool }
                .acquire_committed_content_delivery(&account, &station, &input)
                .await
        }))
        .await
    })
}

// These exact current reads also poll the original native delivery authority
// chain. Use the same cancellation-safe ordinary-task boundary as delivery/UOW.
fn fixture_snapshot_step(
    pool: &coland_storage_postgres::PgPool,
    realm_id: &arkret_wire::RealmId,
    account: &AccountId,
    station: &arkret_wire::DidCoreId,
    method: arkret_wire::DidUrl,
) -> Pin<
    Box<
        dyn Future<
                Output = coland_storage::PersistenceResult<Option<arkret_wire::RealmStateSnapshot>>,
            > + Send,
    >,
> {
    let pool = pool.clone();
    let realm_id = realm_id.clone();
    let account = account.clone();
    let station = station.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
            let sign = |material: &coland_storage::RealmStateSnapshotMaterial| {
                coland_services::authority_commit::build_signed_realm_state_snapshot(
                    material,
                    method.clone(),
                    &key,
                    arkret_canonical::Timestamp::now(),
                )
                .map_err(|error| coland_storage::PersistenceError::Internal(error.to_string()))
            };
            PgAuthorityCommitStore { pool }
                .issue_realm_state_snapshot_for_account(&realm_id, &account, &station, &sign)
                .await
        }))
        .await
    })
}

fn fixture_strand_watch_current_step(
    pool: &coland_storage_postgres::PgPool,
    request: &coland_storage::WatchCellKey,
    account: &AccountId,
    issuer: &arkret_wire::DidCoreId,
) -> FixtureStoreFuture<coland_storage::SelfExactCurrentRead<coland_storage::WatchCellRead>> {
    let pool = pool.clone();
    let request = request.clone();
    let account = account.clone();
    let issuer = issuer.clone();
    fixture_future(|| async move {
        fixture_step(fixture_future(|| async move {
            PgAuthorityCommitStore { pool }
                .strand_watch_current_for_account(&request, &account, &issuer)
                .await
        }))
        .await
    })
}

/// Prepare the complete candidate from the accepted PCR, then bind its final
/// coordinates and source digest into the actual Station signature.
async fn source_candidate(
    pool: &coland_storage_postgres::PgPool,
    request: &mut coland_storage::EventCommitRequest,
) {
    let tx = &mut request.authority_commit;
    tx.producer_signer_fact = PgAuthorityCommitStore { pool: pool.clone() }
        .prepare_account_device_signer_fact(&tx.event, tx.commit.committed_at)
        .await
        .unwrap()
        .map(Into::into);
    assert!(tx.producer_signer_fact.is_some());
    tx.commit.producer_signer_fact_digest = tx
        .producer_signer_fact
        .as_ref()
        .map(|fact| fact.digest().unwrap());
    let identity =
        arkret_canonical::canonical::unsigned_value(&tx.commit, &["commit_id", "signature"])
            .unwrap();
    tx.commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    tx.commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(&tx.commit, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::StreamCommit,
        tx.commit.signature.verification_method.clone(),
        tx.commit.committed_at,
        &ed25519_dalek::SigningKey::from_bytes(
            &device_authorization_history::STATION_AUTHORITY_SEED,
        ),
    )
    .unwrap();
    tx.commit.validate_content_address().unwrap();
}

async fn accepted_controller(
    pool: &coland_storage_postgres::PgPool,
    station_did: arkret_wire::Did,
) -> pcr_genesis::PcrGenesisFixture {
    use coland_storage::IdentityStoreRegistry;
    use diesel_async::RunQueryDsl;
    let principal = pcr_genesis::PcrGenesisFixture::new(station_did);
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1) ON CONFLICT(singleton) DO NOTHING")
        .bind::<diesel::sql_types::Text, _>(principal.history.account.station_id.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    #[derive(diesel::QueryableByName)]
    struct FixtureStation {
        #[diesel(sql_type=diesel::sql_types::Text)]
        station_id: String,
    }
    let selected: FixtureStation =
        diesel::sql_query("SELECT station_id FROM device_inventory_station WHERE singleton=TRUE")
            .get_result(&mut conn)
            .await
            .unwrap();
    assert_eq!(
        selected.station_id,
        principal.history.account.station_id.as_str()
    );
    drop(conn);
    let persistence = PgPersistenceStore::new(pool.clone());
    persistence
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: principal.history.account.principal_id.clone(),
            station_id: principal.history.account.station_id.clone(),
            localpart: String::new(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .unwrap();
    principal.admit_founding_device(&persistence).await.unwrap();
    ordinary_realm::human_profile::register_fixture_signer(
        &principal.history.account,
        principal.history.device_verification_method.clone(),
        principal.history.founding_device_signing_seed,
    );
    historical_control_source::register_device(
        &principal.history.account,
        &principal.history.founding_device_id,
        &principal.history.events[1].event_id,
    );
    principal
}

/// Exercise the real PG read ports with an RFC public group and accepted
/// handshake Events before the desired Agent has any accepted Add lineage.
fn assert_no_general_pcr_snapshot(
    material: coland_storage::PersistenceResult<Option<coland_storage::RealmStateSnapshotMaterial>>,
) {
    assert!(
        matches!(material,
            Err(coland_storage::PersistenceError::SchemaViolation(ref reason))
                if reason == "snapshot disclosure is unproved: a current family outside the disclosure subset has a row"
        ),
        "{material:?}"
    );
}

async fn submit_sidecar_mls(
    pool: &coland_storage_postgres::PgPool,
    request: &coland_storage::EventCommitRequest,
) {
    Box::pin(try_submit_sidecar_mls(pool, request))
        .await
        .unwrap();
}

async fn try_submit_sidecar_mls(
    pool: &coland_storage_postgres::PgPool,
    request: &coland_storage::EventCommitRequest,
) -> coland_storage::PersistenceResult<()> {
    use arkret_models_kernel::authority_commit::{
        SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
    };
    let tx = &request.authority_commit;
    let blobs = &tx.mls_state.as_ref().unwrap().public_blobs;
    let key = uuid::Uuid::now_v7();
    let submission = arkret_wire::MlsCommitSubmission {
        mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
            &blobs[0].bytes,
            &blobs[1].bytes,
        )),
        commit_event: tx.event.clone(),
        welcomes: tx.welcomes.iter().map(|w| w.delivery.clone()).collect(),
        idempotency_key: arkret_wire::UuidV7::new(key).unwrap(),
        approval_signatures: None,
        recovery_source: None,
    };
    submission.validate().unwrap();
    let body = SelfAuthoritySubmitRequestBody::MlsCommit(submission);
    let outcome = arkret_wire::AuthoritySubmitResponseBody::Accepted {
        status: arkret_wire::AuthorityCommitStatus::Committed,
        commit: tx.commit.clone(),
    };
    let mut position = ordinary_realm::private_position(request);
    position.original = Some(coland_storage::IdempotencyRecord {
        authenticated_actor: tx.event.actual_signer().clone(),
        operation_id: arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1.into(),
        idempotency_key: key.to_string(),
        request_hash: arkret_canonical::sha256_digest(
            arkret_canonical::canonical_json_bytes(&body).unwrap(),
        ),
        response_status: 200,
        response_body: serde_json::to_value(SelfAuthoritySubmitResponseBody::Ordinary(
            outcome.clone(),
        ))
        .unwrap(),
        created_at: tx.commit.committed_at,
        expires_at: tx.commit.committed_at + jiff::SignedDuration::from_hours((30) * 24),
    });
    let accepted = PgAuthorityCommitStore { pool: pool.clone() }
        .commit_sidecar_control(&tx.event, &position)
        .await?;
    assert_eq!(
        serde_json::to_value(accepted).unwrap(),
        serde_json::to_value(outcome).unwrap()
    );
    Ok(())
}

async fn pending_agent_handshake_reads(
    pool: &coland_storage_postgres::PgPool,
    principal: &std::sync::Arc<pcr_genesis::PcrGenesisFixture>,
    head: &coland_storage::AuthorityCommitTransaction,
    project_parent: &coland_storage::AuthorityCommitTransaction,
    source_strand: &arkret_wire::StrandId,
    sidecar_genesis: &arkret_wire::EventId,
    agent: &AccountId,
    checks: PendingHandshakeChecks,
) -> (
    coland_storage::AuthorityCommitTransaction,
    arkret_mls::ArkretMlsGroup,
    arkret_mls::MlsPublicGroupTracker,
) {
    let pool = pool.clone();
    let principal = principal.clone();
    let head = head.clone();
    let project_parent = project_parent.clone();
    let source_strand = source_strand.clone();
    let sidecar = RealmId::from_event_id(sidecar_genesis);
    let sidecar_genesis = sidecar_genesis.clone();
    let agent = agent.clone();
    // Await the independent fixture task so its poll frame is not nested in its caller.
    tokio::spawn(async move {
        let pool = &pool;
        let principal = &*principal;
        let head = &head;
        let sidecar = &sidecar;
        let sidecar_genesis = &sidecar_genesis;
        let agent = &agent;
        use arkret_models_crypto::MlsGovernanceBindingPayload;
        use arkret_wire::{ActorId, StreamRef, CommittedEventView, ScopeRef};
        use coland_storage::{
            AccountStreamScan, MlsMemberGroupStateMaterialRead, MlsStateInstallation,
        };

        let controller = &principal.history.account;
        let realm = &project_parent.expected_authority.realm_id;
        let controller_pcr = &principal.unit.transactions[0].event.require_realm_id().unwrap();
        let at = head.commit.committed_at;
        let actor = ActorId::account(controller.clone());
        let scope = ScopeRef::Realm {
            realm_id: sidecar.clone(),
        };
        let stream = StreamRef::from_scope(&scope, None).unwrap();
        let (group, tracker, genesis, commit, context, info, tree) = fixture_future(|| async {
            let cut = read(pool, realm, sidecar, controller)
                .await
                .unwrap()
                .unwrap();
            let binding = |base, previous, next| {
                MlsGovernanceBindingPayload::sidecar(
                    sidecar.clone(),
                    base,
                    previous,
                    next,
                    0,
                    cut.participant_authority_digest.clone(),
                )
                .unwrap()
            };
            let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
                actor.clone(),
                principal.history.founding_device_id.clone(),
                arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(
                    ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed),
                ),
            )
            .unwrap().with_endpoint_auth_bundle(principal.history.founding_endpoint()).unwrap();
            let mut group = identity
                .create_group_with_governance_binding(&scope, &binding(None, 0, 0))
                .unwrap();
            let (info, tree) = group.public_group_state_bytes().unwrap();
            let mut tracker = arkret_mls::MlsPublicGroupTracker::from_external(
                &info,
                &tree,
                group.group_id().as_str(),
                0,
            )
            .unwrap();
            let blob = |bytes: &[u8]| {
                arkret_wire::BlobRef::new(format!(
                    "ak:blob:{}",
                    arkret_canonical::sha256_digest(bytes),
                ))
                .unwrap()
            };
            let authorization = principal
                .history
                .events
                .iter()
                .find(|event| event.kind == EventKind::DeviceAuthorize)
                .unwrap();
            let genesis_payload = serde_json::json!({
                "cipher_suite": "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
                "group_info_ref": blob(&info), "ratchet_tree_ref": blob(&tree),
                "creator_leaf_authority": {
                    "leaf_signature_key_base64url": arkret_canonical::base64url_encode(
                        ed25519_dalek::SigningKey::from_bytes(&principal.history.founding_device_signing_seed)
                            .verifying_key().as_bytes(),
                    ),
                    "endpoint": {"kind":"device", "device_id": principal.history.founding_device_id},
                    "authorization_event_id": authorization.event_id,
                },
                "governance_binding": binding(None, 0, 0),
            });
            let make_request = |kind, payload, previous: &coland_storage::AuthorityCommitTransaction| {
                let mut event =
                    ordinary_realm::event_for_actor(kind, scope.clone(), actor.clone(), payload, at);
                if event.kind == EventKind::SidecarContextAttach {
                    event.semantic_refs = vec![arkret_wire::SemanticRef::new(
                        sidecar_genesis.to_string(),
                        "after",
                    )];
                }
                let event = device_authorization_history::sign_event(
                    event,
                    principal.history.device_verification_method.clone(),
                    principal.history.founding_device_signing_seed,
                );
                let mut request = ordinary_realm::request_for_event(previous, event, at);
                request.authority_commit.commit.stream_ref = stream.clone();
                if previous.commit.stream_ref == stream {
                    request.authority_commit.commit.stream_position = previous.commit.stream_position + 1;
                    request.authority_commit.commit.previous_commit_ref =
                        Some(previous.commit.commit_id.clone());
                } else {
                    request.authority_commit.commit.stream_position = 0;
                    request.authority_commit.commit.previous_commit_ref = None;
                }
                request
            };
            let state = |base, epoch, public_state| MlsStateInstallation {
                recovery_source: None,
                effective_scope: scope.clone(),
                base,
                epoch,
                public_state,
                member_principals: [actor.clone()].into_iter().collect(),
                consumed_proposals: Vec::new(),
                public_blobs: Vec::new(),
            };
            let public_blob = |bytes: &[u8]| {
                coland_storage::MlsPublicBlob {
                blob_ref: blob(bytes),
                bytes: bytes.to_vec(),
                }
            };

            let mut genesis = make_request(EventKind::MlsGenesis, genesis_payload, head);
            genesis.authority_commit.mls_state = Some(state(None, 0, tracker.export_state().unwrap()));
            genesis
                .authority_commit
                .mls_state
                .as_mut()
                .unwrap()
                .public_blobs = vec![public_blob(&info), public_blob(&tree)];
            source_candidate(pool, &mut genesis).await;
            let genesis = ordinary_realm::source_pcr_request(pool, genesis).await;
            Box::pin(ordinary_realm::submit_private(pool,&genesis)).await.unwrap();
            let accepted_bindings = group.verified_leaf_bindings().unwrap();
            let update_binding = binding(Some(genesis.authority_commit.event.event_id.clone()), 0, 1);
            let envelope = group.self_update_commit_with_governance_binding(&update_binding).unwrap();
            let (commit_info, commit_tree) = group
                .pending_public_group_state_bytes(&envelope, &update_binding).unwrap();
            let wire = arkret_canonical::base64url_decode(&envelope.commit).unwrap();
            let arkret_mls::MlsPublicHandshakeTransition::Commit { consumed_proposals, .. } =
                tracker.process_public_handshake(&wire).unwrap()
            else { panic!("a real pending controller Update is required") };
            assert_eq!(tracker.ratchet_tree_bytes().unwrap(), commit_tree);
            let payload = coland_test_support::mls_content::commit_payload(&group,
                genesis.authority_commit.event.event_id.clone(),
                0,
                &envelope,
                update_binding,
            )
            .unwrap();
            let mut commit = make_request(
                EventKind::MlsCommit,
                serde_json::to_value(payload).unwrap(),
                &genesis.authority_commit,
            );
            commit.authority_commit.mls_state = Some(state(
                Some(coland_storage::MlsInstalledBase {
                    current_mls_commit_event_ref: genesis.authority_commit.event.event_id.clone(),
                    epoch: 0,
                }),
                1,
                tracker.export_state().unwrap(),
            ));
            let leaf = |leaf: arkret_mls::MlsPublicEndpointLeaf| coland_storage::MlsProposalLeafProvenance {
                leaf_index: leaf.leaf_index, actor_id: leaf.actor_id, signature_key: leaf.signature_key,
            };
            let installed = commit.authority_commit.mls_state.as_mut().unwrap();
            installed.public_blobs = vec![public_blob(&commit_info), public_blob(&commit_tree)];
            installed.consumed_proposals = consumed_proposals.into_iter().map(|proposal|
                coland_storage::MlsConsumedProposalInstallation {
                    ordinal: proposal.ordinal, proposal_ref: proposal.proposal_ref,
                    proposal_type: proposal.proposal_type, proposal_wire: proposal.proposal_wire,
                    sender_leaf: leaf(proposal.sender_leaf),
                    target_before: proposal.target_before.map(leaf),
                    target_after: proposal.target_after.map(leaf),
                }).collect();
            let groups = coland_storage_postgres::PgMlsGroupCurrentStore { pool: pool.clone() };
            let base = coland_storage::MlsGroupCurrentStore::current(&groups, &scope)
                .await
                .unwrap()
                .unwrap()
                .value;
            source_candidate(pool, &mut commit).await;
            let commit = ordinary_realm::source_pcr_request(pool, commit).await;
            Box::pin(submit_sidecar_mls(pool, &commit)).await;
            group
                .install_accepted_commit(
                    &arkret_wire::CommittedEventFullView {
                        event: commit.authority_commit.event.clone(),
                        commit: commit.authority_commit.commit.clone(),
                    },
                    &base,
                )
                .unwrap();
            group.install_verified_leaf_bindings(accepted_bindings).unwrap();
            let mut context = make_request(
                EventKind::SidecarContextAttach,
                serde_json::json!({
                    // Ensure installs the main Strand. This is the first context attachment.
                    "source_context_ref": {"kind":"strand", "strand_id":source_strand},
                    "revision":1,
                }),
                &commit.authority_commit,
            );
            source_candidate(pool, &mut context).await;
            let context = ordinary_realm::source_pcr_request(pool, context).await;
            Box::pin(ordinary_realm::submit_private(pool,&context)).await.unwrap();
            (group, tracker, genesis, commit, context, info, tree)
        })
        .await;
        fixture_future(|| async {
            let blob = |bytes: &[u8]| {
                arkret_wire::BlobRef::new(format!(
                    "ak:blob:{}", arkret_canonical::sha256_digest(bytes),
                )).unwrap()
            };
            let store = PgAuthorityCommitStore { pool: pool.clone() };
            let request = arkret_wire::StreamScanRequestBody {
                 stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::After(None), limit: 10,
            };
            // The owner's existing personal stream remains readable while
            // the independently desired Agent is still pending its first Add.
            assert!(matches!(
                store.scan_stream_for_account(&request, controller, &controller.station_id)
                    .await.unwrap(),
                AccountStreamScan::Page(page) if page.committed_events.len() == 5
                    && matches!(&page.committed_events[4], CommittedEventView::Full(row)
                        if row.event == context.authority_commit.event)
            ));
            if matches!(checks, PendingHandshakeChecks::OwnerHistory) {
                return;
            }
            // Desired alone does not authorize an endpoint which has no exact
            // accepted Add/Welcome/claim lineage in this singleton group.
            assert!(matches!(
                store.scan_stream_for_account(&request, agent, &controller.station_id)
                    .await.unwrap(),
                AccountStreamScan::NotAuthorized
            ));
            assert!(matches!(store.list_realm_streams_for_account(controller_pcr, agent, &controller.station_id)
                .await.unwrap(), coland_storage::AccountRealmStreamList::NotVisible));
            for original in [&genesis.authority_commit, &commit.authority_commit, &context.authority_commit] {
                assert!(matches!(
                    store.committed_event_for_member(
                        &original.event.event_id, &ActorId::account(agent.clone()), &controller.station_id,
                    ).await.unwrap(),
                    coland_storage::MemberCommittedEventRead::NotVisible
                ));
            }
            let material =
                arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialRequestBody {
                     effective_scope: scope,
                    epoch: 0,
                    group_state_event_id: genesis.authority_commit.event.event_id.clone(),
                    caller_actor_id: Some(ActorId::account(agent.clone())),
                    target_commit_event_ref: Some(commit.authority_commit.event.event_id.clone()),
                    target_epoch: Some(1), group_info_ref: blob(&info), ratchet_tree_ref: blob(&tree),
                    max_response_bytes: None,
                };
            assert!(matches!(
                store.mls_member_group_state_material_read(&material, &controller.station_id, None)
                    .await.unwrap(),
                MlsMemberGroupStateMaterialRead::NotFound
            ));
            let observed = read(pool, realm, sidecar, controller).await.unwrap().unwrap();
            assert!(observed.desired_agents.iter().any(|a|&a.agent_account_id == agent));
            assert_no_general_pcr_snapshot(store.realm_state_snapshot_material_for_account(controller_pcr, agent).await);
            let foreign = AccountId::new(agent.principal_id.clone(),
                arkret_wire::DidCoreId::new("ak:did_core:web:wrong-sidecar-station.example").unwrap());
            assert!(matches!(
                store.scan_stream_for_account(&request, &foreign, &controller.station_id)
                    .await.unwrap(), AccountStreamScan::NotAuthorized
            ));
            assert!(matches!(
                store.committed_event_for_member(&genesis.authority_commit.event.event_id,
                    &ActorId::account(foreign), &controller.station_id).await.unwrap(),
                coland_storage::MemberCommittedEventRead::NotVisible
            ));
        })
        .await;
        (context.authority_commit, group, tracker)
    })
    .await
    .expect("pending handshake fixture task")
}

#[tokio::test]
async fn sidecar_cut_requires_exact_controller_and_survives_source_project_leave() {
    fixture_step(fixture_future(
        case_sidecar_cut_requires_exact_controller_and_survives_source_project_leave,
    ))
    .await
}

#[tokio::test]
async fn sidecar_eligibility_tracks_project_membership_generation() {
    fixture_step(fixture_future(
        case_sidecar_eligibility_tracks_project_membership_generation,
    ))
    .await
}

#[tokio::test]
async fn pending_sidecar_handshake_reads_keep_content_private_and_reject_stale_authority() {
    fixture_step(fixture_future(
        case_pending_sidecar_handshake_reads_keep_content_private_and_reject_stale_authority,
    ))
    .await
}

#[derive(Clone, Copy)]
enum PendingHandshakeChecks {
    OwnerHistory,
    Full,
}

#[tokio::test]
async fn controller_reads_its_private_sidecar_handshake_history() {
    fixture_step(fixture_future(|| {
        pending_sidecar_handshake::run(PendingHandshakeChecks::OwnerHistory)
    }))
    .await;
}

/// Real accepted Sidecar Add, original Welcome and signed durable receipt.
/// The PG consume port takes serving-layer verified receipts as its input.
#[tokio::test]
async fn consumed_sidecar_agent_requires_exact_controller_owner_and_consume_digest() {
    fixture_step(boxed_consumed_sidecar_agent()).await;
}

#[tokio::test]
async fn personal_sidecar_history_requires_current_project_membership_and_endpoint_read_scope() {
    fixture_step(fixture_future(|| {
        consumed_sidecar_agent_scenario(None, AgentScenario::History)
    }))
    .await;
}

#[derive(Clone, Copy)]
enum OwnedWelcomeCase {
    CurrentCutAndBytes,
    HeldOwnerWithdrawal,
    AcceptedKeyRevoke,
    DeviceMessagesOwnerLeave,
    DeviceMessagesPolicyDeny,
    DeviceMessagesContinuationOwnerLeave,
    DeviceMessagesContinuationPolicyDeny,
}

struct HeldWelcomeDelivery<'a> {
    sidecar_head: &'a coland_storage::AuthorityCommitTransaction,
    mls_genesis: &'a arkret_wire::EventId,
    pool: &'a coland_storage_postgres::PgPool,
    principal: &'a pcr_genesis::PcrGenesisFixture,
    agent: &'a AccountId,
    genesis: &'a coland_storage::AuthorityCommitTransaction,
    key_event: &'a arkret_wire::Event,
    key_commit: &'a arkret_wire::StreamCommit,
    realm_parent: &'a coland_storage::AuthorityCommitTransaction,
    welcome: &'a arkret_wire::MlsWelcomeDelivery,
    endpoint: coland_storage::AgentEndpointGuard,
    evidence: coland_storage::VerifiedAgentScopeEvidence,
    scope: &'a arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
}

#[tokio::test]
async fn owned_agent_welcome_delivery_requires_current_cut_and_exact_queued_bytes() {
    fixture_step(boxed_owned_welcome(OwnedWelcomeCase::CurrentCutAndBytes)).await;
}

#[tokio::test]
async fn owned_agent_welcome_delivery_holds_owner_cut_until_physical_handoff() {
    fixture_step(boxed_owned_welcome(OwnedWelcomeCase::HeldOwnerWithdrawal)).await;
}

#[tokio::test]
async fn owned_agent_welcome_delivery_rejects_accepted_runtime_key_revocation() {
    fixture_step(boxed_owned_welcome(OwnedWelcomeCase::AcceptedKeyRevoke)).await;
}

#[derive(Clone, Copy)]
enum AgentScenario {
    Consume,
    History,
    Resume,
    Rejoin,
}

#[tokio::test]
async fn sidecar_audience_revision_tracks_native_edges_and_time() {
    use diesel_async::SimpleAsyncConnection;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    conn.batch_execute(include_str!("audience_revision.sql"))
        .await
        .unwrap();
}

#[tokio::test]
async fn sidecar_snapshot_lists_and_scans_keep_private_stream_coordinates() {
    fixture_step(fixture_future(
        case_sidecar_snapshot_lists_and_scans_keep_private_stream_coordinates,
    ))
    .await
}

fn owned_agent_birth_did() -> arkret_wire::Did {
    let key = ed25519_dalek::SigningKey::from_bytes(&[102; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes());
    arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap()
}

async fn provision_owned_agent(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
) -> (
    arkret_wire::AccountId,
    coland_storage::AuthorityCommitTransaction,
    arkret_wire::EventId,
) {
    let agent_did = owned_agent_birth_did();
    provision_owned_agent_with_did(pool, principal, agent_did).await
}

async fn provision_owned_agent_with_did(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent_did: arkret_wire::Did,
) -> (
    arkret_wire::AccountId,
    coland_storage::AuthorityCommitTransaction,
    arkret_wire::EventId,
) {
    provision_owned_agent_with_did_and_scope(pool, principal, agent_did, None).await
}

async fn provision_owned_agent_with_did_and_scope(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent_did: arkret_wire::Did,
    requested_scope: Option<&arkret_models_collaboration::events_payloads::agent::AgentKeyScope>,
) -> (
    arkret_wire::AccountId,
    coland_storage::AuthorityCommitTransaction,
    arkret_wire::EventId,
) {
    provision_owned_agent_binding_phase_at_head(
        pool,
        principal,
        agent_did,
        requested_scope,
        &[102; 32],
    )
    .await
}

async fn provision_owned_agent_binding_phase_at_head(
    pool: &coland_storage_postgres::PgPool,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent_did: arkret_wire::Did,
    requested_scope: Option<&arkret_models_collaboration::events_payloads::agent::AgentKeyScope>,
    current_root_seed: &[u8; 32],
) -> (
    arkret_wire::AccountId,
    coland_storage::AuthorityCommitTransaction,
    arkret_wire::EventId,
) {
    use arkret_wire::{ActorId, RealmId};
    use coland_storage::{
        ActorProfileStore, AgentPcrGenesisAdmissionWrite, AgentProvisionAdmissionWrite,
        AuthorityCommitTransaction, CurrentRealmAuthority,
    };
    // Owned Agents bind their immutable did:key at birth.
    let default_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope = serde_json::from_value(serde_json::json!({
        "actions":["ak.self.events.command.submit.v1","ak.self.committed_event.read.scan.v1","ak.self.committed_event.stream.subscribe.v1"],
        "resources":[
            {"kind":"operation","operation":"ak.self.events.command.submit.v1"},
            {"kind":"operation","operation":"ak.self.committed_event.read.scan.v1"},
            {"kind":"operation","operation":"ak.self.committed_event.stream.subscribe.v1"}
        ]
    })).unwrap();
    let requested_scope = Some(requested_scope.unwrap_or(&default_scope));
    let controller = principal.history.account.clone();
    let station = controller.station_id.clone();
    let station_did = principal.history.station_did.clone();
    let controller_realm = principal.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let controller_head = PgAuthorityCommitStore { pool: pool.clone() }
        .held_stream_head_commit(&arkret_wire::StreamRef::Realm {
            realm_id: controller_realm.clone(),
        })
        .await
        .unwrap()
        .unwrap();
    let controller_authority = principal.unit.transactions[1].expected_authority.clone();
    let controller_method = principal.history.device_verification_method.clone();
    let controller_seed = principal.history.founding_device_signing_seed;
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let agent = AccountId::new(agent_id.clone(), station.clone());
    let method_history_head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
    let initial_resolution = arkret_models_identity::ResolutionCommitment {
        did: agent_did.clone(),
        version_id: format!("synthetic-did-{method_history_head}"),
        method_history_head,
    };
    let input = arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
        agent_id: agent_id.clone(),
        governance_station_id: station.clone(),
        initial_resolution: initial_resolution.clone(),
        genesis_salt: arkret_wire::GenesisSalt::new(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        )
        .unwrap(),
        trust_domain: arkret_wire::TrustDomainId::new(
            "ak:trust_domain:pcr-contract.example".to_owned(),
        )
        .unwrap(),
        initial_join_rule: arkret_wire::JoinRule::Closed,
        initial_history_access: arkret_wire::HistoryAccess::SinceJoin,
        initial_discoverability: arkret_wire::Discoverability::Secret,
    };
    let raw = {
        let scope = arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &agent_id,
            &controller.principal_id,
            requested_scope.unwrap(),
        )
        .unwrap();
        let anchor = arkret_signatures::agent::sign_agent_birth_anchor(
            &ed25519_dalek::SigningKey::from_bytes(current_root_seed),
            &agent_id,
            &controller,
            &input.genesis_salt,
            &scope,
        )
        .unwrap();
        arkret_event_draft::bootstrap::build_owned_agent_genesis(
            arkret_event_draft::bootstrap::AgentPcrCreateEventInput {
                payload: input,
                executed_by: ActorId::account(controller.clone()),
                created_at: controller_head.committed_at,
            },
            anchor,
        )
        .unwrap()
        .into_event()
    };
    let genesis =
        device_authorization_history::sign_event(raw, controller_method.clone(), controller_seed);
    let agent_pcr = RealmId::from_event_id(&genesis.event_id);
    let provision = sidecar_agent::agent_provision_event(
        &controller,
        &controller_realm,
        &controller_method,
        controller_seed,
        &agent_id,
        &agent_pcr,
        controller_head.committed_at,
    );
    let provision = if let Some(scope) = requested_scope {
        let mut provision = provision;
        provision.payload.insert(
            "requested_scope_digest".into(),
            serde_json::json!(
                arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
                    &agent_id,
                    &controller.principal_id,
                    scope,
                )
                .unwrap()
            ),
        );
        device_authorization_history::sign_event(
            provision,
            controller_method.clone(),
            controller_seed,
        )
    } else {
        provision
    };
    let provision_commit =
        sidecar_agent::station_successor(&controller_head, &provision, &station_did, 1);
    let transaction =
        |authority: CurrentRealmAuthority,
         event: arkret_wire::Event,
         commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority,
            event,
            commit,
            producer_signer_fact: None,
            content_backup_source: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
    let provision_write = AgentProvisionAdmissionWrite {
        commit: transaction(
            controller_authority,
            provision.clone(),
            provision_commit.clone(),
        ),
        queued_at: provision_commit.committed_at,
    };
    let provision_pool = pool.clone();
    fixture_step(fixture_future(|| async move {
        coland_storage_postgres::PgActorProfileStore {
            pool: provision_pool,
        }
        .admit_agent_provision(provision_write)
        .await
    }))
    .await
    .unwrap();
    let genesis_commit = sidecar_agent::station_genesis_commit(
        &controller_head,
        &genesis,
        &station_did,
        provision_commit.committed_at + jiff::SignedDuration::from_secs(1),
    );
    let genesis_write = AgentPcrGenesisAdmissionWrite {
        commit: transaction(
            CurrentRealmAuthority {
                realm_id: agent_pcr.clone(),
                generation: 0,
                service_id: station.clone(),
                authority_ref: genesis_commit.authority_ref.clone(),
                last_handoff_ref: None,
            },
            genesis.clone(),
            genesis_commit.clone(),
        ),
        queued_at: genesis_commit.committed_at,
    };
    let genesis_pool = pool.clone();
    fixture_step(fixture_future(|| async move {
        Box::pin(historical_control_source::admit_genesis(
            &coland_storage_postgres::PgActorProfileStore {
                pool: genesis_pool.clone(),
            },
            &genesis_pool,
            genesis_write,
        ))
        .await
    }))
    .await
    .unwrap();

    if let Some(scope) = requested_scope {
        let mut record = coland_storage::AgentPrincipalRecord::new(
            agent_id.to_string(),
            controller.principal_id.to_string(),
            agent_pcr.to_string(),
            arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
            genesis_commit.committed_at,
        );
        record.requested_scope = Some(serde_json::to_value(scope).unwrap());
        record.provision_event_refs = Some(serde_json::json!({
            "provision_event_id": provision.event_id,
            "initial_resolution": initial_resolution,
        }));
        coland_storage::AgentStore::put(
            &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
            record,
        )
        .await
        .unwrap();
    }
    (
        agent,
        transaction(
            CurrentRealmAuthority {
                realm_id: agent_pcr,
                generation: 0,
                service_id: station,
                authority_ref: genesis_commit.authority_ref.clone(),
                last_handoff_ref: None,
            },
            genesis,
            genesis_commit,
        ),
        provision.event_id,
    )
}

/// Storage admission only: accepted controller/Agent units are real; RFC
/// verification and publication signatures are covered by HTTP/MLS suites.
#[tokio::test]
async fn ordinary_member_can_join_own_agent_without_permission_to_add_humans() {
    fixture_step(fixture_future(
        case_ordinary_member_can_join_own_agent_without_permission_to_add_humans,
    ))
    .await
}

/// Storage admission only: accepted controller/Agent units are real; RFC
/// verification and publication signatures are covered by HTTP/MLS suites.
#[tokio::test]
async fn administrator_can_remove_agent_without_controller_join_binding() {
    fixture_step(fixture_future(
        case_administrator_can_remove_agent_without_controller_join_binding,
    ))
    .await
}

#[tokio::test]
async fn encrypted_agent_join_rechecks_claimability_and_writes_nothing_on_refusal() {
    fixture_step(fixture_future(
        case_encrypted_agent_join_rechecks_claimability_and_writes_nothing_on_refusal,
    ))
    .await
}

type AgentModeScenario = (
    TestDatabase,
    pcr_genesis::PcrGenesisFixture,
    AccountId,
    coland_storage::AuthorityCommitTransaction,
    arkret_wire::CurrentRevision,
    coland_storage::DeviceRevocationGateSelector,
);

fn agent_mode_request(
    previous: &coland_storage::AuthorityCommitTransaction,
    mode: &str,
    expected: Option<arkret_wire::CurrentRevision>,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent: &AccountId,
    guard: &coland_storage::DeviceRevocationGateSelector,
) -> coland_storage::EventCommitRequest {
    agent_mode_request_at(
        previous,
        mode,
        expected,
        principal,
        agent,
        guard,
        previous.commit.committed_at + jiff::SignedDuration::from_millis(1),
    )
}

fn agent_mode_request_at(
    previous: &coland_storage::AuthorityCommitTransaction,
    mode: &str,
    expected: Option<arkret_wire::CurrentRevision>,
    principal: &pcr_genesis::PcrGenesisFixture,
    agent: &AccountId,
    guard: &coland_storage::DeviceRevocationGateSelector,
    at: arkret_canonical::Timestamp,
) -> coland_storage::EventCommitRequest {
    let controller = &principal.history.account;
    let payload = arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
        agent_account_id: agent.clone(),
        interaction_mode: if mode == "public" {
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public
        } else {
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Private
        },
        expected_commit_id: expected.map(|revision| revision.commit_id),
    };
    let mut request = ordinary_realm::next_request(
        previous,
        EventKind::AgentInteractionSet,
        &controller.principal_id,
        serde_json::to_value(payload).unwrap(),
        at,
    );
    request.authority_commit.event = device_authorization_history::sign_event(
        request.authority_commit.event,
        principal.history.device_verification_method.clone(),
        principal.history.founding_device_signing_seed,
    );
    request = ordinary_realm::request_for_event(previous, request.authority_commit.event, at);
    request.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::HumanDevice(
        guard.clone(),
    ));
    request
}

#[tokio::test]
async fn agent_mode_controller_cas_preserves_derived_sidecar_roster() {
    eprintln!("[2135-stage] scenario_start=1");
    let (database, principal, agent, initial, revision, guard) =
        fixture_step(boxed_agent_mode_controller_cas()).await;
    let pool = database.pool();
    fixture_step(fixture_future(|| async move {
        let make_mode = |previous: &coland_storage::AuthorityCommitTransaction,
                         mode: &str,
                         expected: Option<arkret_wire::CurrentRevision>| {
            agent_mode_request(previous, mode, expected, &principal, &agent, &guard)
        };
        Box::pin(agent_publish_policy_scenario(
            &pool,
            &principal.history.account,
            &agent,
            &initial,
            revision,
            &make_mode,
        ))
        .await;
    }))
    .await;
}

// Construct the large scenario outside the harness Future's poll frame.
fn boxed_agent_mode_controller_cas() -> Pin<Box<dyn Future<Output = AgentModeScenario> + Send>> {
    fixture_future(agent_mode_controller_cas_scenario)
}

async fn agent_mode_footprint(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
) -> serde_json::Value {
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT jsonb_build_object( \
         'events', (SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text),'[]'::jsonb) FROM canonical_events e WHERE realm_id=$1), \
         'commits', (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text),'[]'::jsonb) FROM stream_commits c WHERE realm_id=$1), \
         'facts', (SELECT COALESCE(jsonb_agg(to_jsonb(f) ORDER BY to_jsonb(f)::text),'[]'::jsonb) FROM producer_signer_keys f JOIN stream_commits c ON c.commit_id=f.commit_id WHERE c.realm_id=$1), \
         'outbox', (SELECT COALESCE(jsonb_agg(to_jsonb(o) ORDER BY to_jsonb(o)::text),'[]'::jsonb) FROM event_federation_outbox o JOIN canonical_events e ON e.pk=o.event_pk WHERE e.realm_id=$1), \
         'authority', (SELECT to_jsonb(a) FROM realm_authorities a WHERE realm_id=$1), \
         'membership', (SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text),'[]'::jsonb) FROM member_state_current_states m WHERE realm_id=$1), \
         'policy', (SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text),'[]'::jsonb) FROM policy_current_states p WHERE realm_id=$1), \
         'interaction', (SELECT COALESCE(jsonb_agg(to_jsonb(i) ORDER BY to_jsonb(i)::text),'[]'::jsonb) FROM agent_interaction_current_states i WHERE realm_id=$1), \
         'sidecar', (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY to_jsonb(s)::text),'[]'::jsonb) FROM sidecar_current_states s WHERE source_realm_id=$1), \
         'message_revision', (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb) FROM message_revision_current_states r WHERE realm_id=$1), \
         'mls', (SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text),'[]'::jsonb) FROM mls_group_current_states m WHERE realm_id=$1) \
         ) AS value",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<Row>(&mut *conn)
    .await
    .unwrap()
    .value
}

/// The lease covers real current dependencies until publication finishes.
/// This storage test does not substitute for HTTP service/key scope checks.
#[tokio::test]
async fn owned_agent_delivery_holds_current_cut_until_finish_and_cancel() {
    fixture_step(fixture_future(
        case_owned_agent_delivery_holds_current_cut_until_finish_and_cancel,
    ))
    .await
}

#[tokio::test]
async fn owned_agent_delivery_rechecks_key_expiry_after_waiting_for_producer_lock() {
    fixture_step(fixture_future(
        case_owned_agent_delivery_rechecks_key_expiry_after_waiting_for_producer_lock,
    ))
    .await
}

#[tokio::test]
async fn owned_agent_delivery_rechecks_key_expiry_at_physical_handoff() {
    fixture_step(fixture_future(
        case_owned_agent_delivery_rechecks_key_expiry_at_physical_handoff,
    ))
    .await
}

#[derive(Clone, Copy)]
enum DeliveryExpiryCase {
    NoExpiry,
    LockWait,
    HeldLease,
}

// Persist the policy and its signed producer source through the same transaction.
async fn commit_agent_management_policy(
    pool: &coland_storage_postgres::PgPool,
    previous: &coland_storage::AuthorityCommitTransaction,
    controller: &AccountId,
    expected: Option<arkret_wire::CurrentRevision>,
    effect: &str,
    operation: &str,
) -> coland_storage::AuthorityCommitTransaction {
    let mut payload: arkret_models_kernel::governance::operation_wire::PolicySetStatePayload =
        serde_json::from_value(serde_json::json!({
            "policy_id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
            "expected_commit_id":expected.as_ref().map(|value| &value.commit_id),
            "value":{
                "schema":"ak.schema.policy.v1",
                "id":"ak:policy:0198ff00-0000-7000-8000-000000000001",
                "realm_id":previous.event.require_realm_id().expect("Realm fixture"), "policy_kind":"agent",
                "rules":[{"rule_id":"publish", "kind":"agent", "effect":effect,
                    "agent_target":{"kind":"controller","controller_account_id":controller},
                    "agent_operations":[operation]}],
                "default_effect":"allow", "created_by":arkret_wire::ActorId::account(controller.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(previous.commit.committed_at)
            }
        })).unwrap();
    if effect == "require_review" {
        let arkret_models_kernel::governance::operation_wire::PolicySetValue::Governance(document) =
            &mut payload.value
        else {
            unreachable!()
        };
        document.rules[0].review_requirement = Some(
            arkret_models_kernel::governance::operation_wire::ManagementReviewRequirement {
                approver_actor_ids: vec![arkret_wire::ActorId::account(controller.clone())],
                min_approver_count: 1,
                max_age_ms: 60_000,
            },
        );
    }
    payload.validate().unwrap();
    let request = ordinary_realm::next_request(
        previous,
        EventKind::PolicySet,
        &controller.principal_id,
        serde_json::to_value(&payload).unwrap(),
        previous.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let request = ordinary_realm::source_request(pool, request).await;
    let transaction = request.authority_commit.clone();
    fixture_commit_step(pool, request).await.unwrap();
    transaction
}

#[tokio::test]
async fn owned_agent_join_requires_complete_binding_after_active_genesis() {
    fixture_step(fixture_future(
        case_owned_agent_join_requires_complete_binding_after_active_genesis,
    ))
    .await
}

// Supplementary current-consumer fixtures. These are native accepted-history
// imports, not normal Coauth issuance or HTTP pairing evidence. Every Agent
// retains its complete accepted PCR/DID binding, real runtime signature and
// encrypted verifier custody through the original production owners.
struct OwnedConsumerCandidate {
    account: AccountId,
    genesis: coland_storage::AuthorityCommitTransaction,
    endpoint: coland_storage::AgentEndpointGuard,
    join: coland_storage::AuthorityCommitTransaction,
    _vault: DeliveryScopeVault,
}

struct OwnedConsumerFixture {
    _database: TestDatabase,
    pool: coland_storage_postgres::PgPool,
    station: historical_control_source::HistoricalControlStation,
    controller: pcr_genesis::PcrGenesisFixture,
    founder: AccountId,
    root_event_ref: arkret_wire::EventId,
    controller_join: coland_storage::AuthorityCommitTransaction,
    head: coland_storage::AuthorityCommitTransaction,
    agents: Vec<OwnedConsumerCandidate>,
}

fn boxed_owned_consumer_fixture(
    count: usize,
) -> Pin<Box<dyn Future<Output = OwnedConsumerFixture> + Send>> {
    fixture_future(|| owned_consumer_fixture(count))
}

async fn owned_consumer_fixture(count: usize) -> OwnedConsumerFixture {
    owned_consumer_fixture_with_receipt_probe(count, false).await
}

async fn owned_consumer_fixture_with_receipt_probe(
    count: usize,
    receipt_probe: bool,
) -> OwnedConsumerFixture {
    Box::pin(owned_consumer_fixture_with_prepared_scope(
        count,
        receipt_probe,
        false,
        Default::default(),
    ))
    .await
    .0
}

async fn owned_consumer_fixture_with_prepared_scope(
    count: usize,
    receipt_probe: bool,
    prepare_only: bool,
    constraints: arkret_canonical::OptionalField<
        Vec<arkret_models_kernel::governance::grant_constraint::GrantConstraint>,
    >,
) -> (
    OwnedConsumerFixture,
    Option<
        Box<(
            DeliveryScopeVault,
            coland_storage::AgentPairingCommitIntent,
            coland_storage::AgentRuntimeActivation,
        )>,
    >,
) {
    use coland_storage::{AgentControlAdmissionWrite, AgentParticipationStore};
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let public = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        ed25519_dalek::SigningKey::from_bytes(&[83; 32])
            .verifying_key()
            .as_bytes(),
    );
    let station = historical_control_source::HistoricalControlStation::new_with_assertion_keys(
        "owned-consumer-supplement",
        [83; 32],
        &[("station-signing", &public)],
    );
    let controller = Box::pin(accepted_controller(&pool, station.did.clone())).await;
    let founder = Box::pin(ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        station.did.clone(),
        "owned-consumer-founder",
    ))
    .await;
    assert_ne!(controller.history.account, founder);
    let bootstrap = ordinary_realm::bootstrap_unit_with_history_for_account(
        &format!("owned-consumer-{}", uuid::Uuid::now_v7()),
        "public",
        "since_join",
        &founder,
        &station.did,
    );
    let bootstrap = Box::pin(ordinary_realm::source_bootstrap(&pool, bootstrap)).await;
    fixture_bootstrap_step(
        &pool,
        &bootstrap,
        bootstrap.transactions[0].commit.committed_at,
    )
    .await
    .unwrap();
    let root_event_ref = bootstrap.transactions[0].event.event_id.clone();
    let parent = bootstrap.transactions.last().unwrap();
    let controller_actor = arkret_wire::ActorId::account(controller.history.account.clone());
    let join = ordinary_realm::next_request_for_actor(
        parent,
        EventKind::MemberState,
        controller_actor.clone(),
        serde_json::json!({"realm_id": parent.event.require_realm_id().unwrap(), "member_actor_id":controller_actor,"membership":"join"}),
        parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
    );
    let join = Box::pin(ordinary_realm::source_request(&pool, join)).await;
    fixture_commit_step(&pool, join.clone()).await.unwrap();
    let mut head = join.authority_commit.clone();
    let realm = head.event.require_realm_id().expect("Realm fixture");
    let mut scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_value(serde_json::json!({
            "actions":[arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                arkret_wire::CapabilityActionId::MessageCreate,
                arkret_wire::CapabilityActionId::EventRead,
                "ak.self.committed_event.resource.get.v1",
                arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
                arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1,
                arkret_wire::CapabilityActionId::ObjectReadContent,
                arkret_wire::CapabilityActionId::ObjectReadMetadata],
            "resources":[{"kind":"operation","operation":arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1},
                {"kind":"realm","realm_id":realm}]
        }))
        .unwrap();
    scope.actions =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(&scope.actions).unwrap();
    scope.constraints = constraints;
    let device_guard =
        Box::pin(controller.admit_founding_device(&PgPersistenceStore::new(pool.clone())))
            .await
            .unwrap();
    let mut agents = Vec::new();
    for index in 0..count {
        // Each actual Provision advances the controller PCR. The next Agent
        // must extend that accepted head, not reuse the genesis entry1 cut.
        let controller_head = PgAuthorityCommitStore { pool: pool.clone() }
            .held_stream_head_commit(&controller.unit.transactions[1].commit.stream_ref)
            .await
            .unwrap()
            .unwrap();
        let root_seed = [u8::try_from(index).unwrap().checked_add(102).unwrap(); 32];
        let birth = ed25519_dalek::SigningKey::from_bytes(&root_seed);
        let id =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth.verifying_key().as_bytes());
        let did = arkret_wire::Did::new(format!("did:key:{id}")).unwrap();
        let (account, genesis, _) = Box::pin(provision_owned_agent_binding_phase_at_head(
            &pool,
            &controller,
            did.clone(),
            Some(&scope),
            &root_seed,
        ))
        .await;
        assert!(genesis.commit.committed_at >= controller_head.committed_at);
        let key_at = arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(2),
        )
        .max(genesis.commit.committed_at);
        let mut authorization = sidecar_agent::runtime_key_authorization(
            &did,
            &controller.history.account,
            &genesis.commit.commit_id,
            key_at,
        );
        authorization["agent_key_scope"] = serde_json::to_value(&scope).unwrap();
        authorization["audience"] = serde_json::json!([station.core]);
        let key = sidecar_agent::agent_control_event(
            &controller.history,
            &account,
            &genesis.event.require_realm_id().expect("Realm fixture"),
            genesis.event.event_id.as_str(),
            authorization,
            key_at,
        );
        let committed = sidecar_agent::station_successor(
            &genesis.commit,
            &key,
            &station.did,
            (key_at - genesis.commit.committed_at).as_secs() + 1,
        );
        let key_write = AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: genesis.expected_authority.clone(),
                event: key.clone(),
                commit: committed.clone(),
                producer_signer_fact: None,
                content_backup_source: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: committed.committed_at,
            agent_runtime_key_claim: Some(sidecar_agent::first_runtime_key_claim(
                &account,
                &controller.history.account,
                &genesis.event.require_realm_id().unwrap(),
                key_at,
            )),
        };
        fixture_agent_control_step(pool.clone(), key_write)
            .await
            .unwrap();
        let agent_join = ordinary_realm::next_request_for_actor(
            &head,
            EventKind::MemberState,
            arkret_wire::ActorId::account(controller.history.account.clone()),
            serde_json::json!({"realm_id":realm,"member_actor_id":arkret_wire::ActorId::account(account.clone()),"membership":"join",
                "agent_controller_binding":{"controller_account_id":controller.history.account,
                    "controller_membership_generation_event_id":join.authority_commit.event.event_id}}),
            head.commit.committed_at.max(committed.committed_at)
                + jiff::SignedDuration::from_millis(1),
        );
        let agent_join = Box::pin(ordinary_realm::source_request(&pool, agent_join)).await;
        fixture_commit_step(&pool, agent_join.clone())
            .await
            .unwrap();
        let endpoint = coland_storage::AgentEndpointGuard {
            pcr_realm_id: genesis.event.require_realm_id().expect("Realm fixture"),
            agent_id: account.principal_id.clone(),
            authorization_ref: arkret_wire::CommittedEventRef {
                event_id: key.event_id.clone(),
                commit_id: committed.commit_id.clone(),
                stream_ref: committed.stream_ref.clone(),
                stream_position: committed.stream_position,
            },
            verification_method: arkret_wire::DidUrl::new(
                key.payload["verification_method"].as_str().unwrap(),
            )
            .unwrap(),
        };
        let delivery_scope = agent_scope_custody::DeliveryScopeFixture {
            pool: &pool,
            station: &station,
            principal: &controller.history,
            agent: &account,
            key_event: &key,
            scope: &scope,
            endpoint: &endpoint,
        };
        if prepare_only {
            assert_eq!(count, 1);
            assert_eq!(index, 0);
            let prepared = Box::pin(agent_scope_custody::prepare_delivery_scope_for_disconnect(
                delivery_scope,
            ))
            .await;
            return (
                OwnedConsumerFixture {
                    _database: database,
                    pool,
                    station,
                    controller,
                    founder,
                    root_event_ref,
                    controller_join: join.authority_commit,
                    head,
                    agents,
                },
                Some(prepared),
            );
        }
        let (vault, _) = if receipt_probe {
            Box::pin(agent_scope_custody::retain_delivery_scope_for_receipt_probe(delivery_scope))
                .await
        } else {
            Box::pin(retain_delivery_scope_for_runtime(delivery_scope, true)).await
        };
        let public = agent_mode_request(
            &agent_join.authority_commit,
            "public",
            None,
            &controller,
            &account,
            &device_guard,
        );
        let public = Box::pin(ordinary_realm::source_request(&pool, public)).await;
        fixture_commit_step(&pool, public.clone()).await.unwrap();
        assert!(
            coland_storage_postgres::PgAgentParticipationStore { pool: pool.clone() }
                .compare_and_swap_selection(
                    serde_json::json!({"agent_id":account.principal_id,
                        "scope_kind":"realm","scope_key":format!("realm:{realm}"),
                        "realm_id":realm,"scope":{"kind":"realm","realm_id":realm},
                        "version":1,"message_creation_allowed":true,"reaction_addition_allowed":false,
                        "reaction_removal_allowed":false,"third_party_mention_delivery_allowed":false,
                        "acting_on_behalf_allowed":false}),
                    0,
                )
                .await
                .unwrap()
        );
        head = public.authority_commit;
        agents.push(OwnedConsumerCandidate {
            account,
            genesis,
            endpoint,
            join: agent_join.authority_commit,
            _vault: vault,
        });
    }
    (
        OwnedConsumerFixture {
            _database: database,
            pool,
            station,
            controller,
            founder,
            root_event_ref,
            controller_join: join.authority_commit,
            head,
            agents,
        },
        None,
    )
}

fn owned_consumer_signed_request(
    previous: &coland_storage::AuthorityCommitTransaction,
    agent: &OwnedConsumerCandidate,
    kind: EventKind,
    scope: arkret_wire::ScopeRef,
    payload: serde_json::Value,
    at: arkret_canonical::Timestamp,
) -> coland_storage::EventCommitRequest {
    let event = ordinary_realm::event_for_actor(
        kind,
        scope,
        arkret_wire::ActorId::account(agent.account.clone()),
        payload,
        at,
    );
    let event = device_authorization_history::sign_event(
        event,
        agent.endpoint.verification_method.clone(),
        [0x61; 32],
    );
    assert!(event.executed_by.is_none());
    assert!(event.account_device_producer().unwrap().is_none());
    // Real Agent proof verification, independently of the store's native
    // accepted-current recheck. No Human/Device fixture signer is substituted.
    let envelope = arkret_signatures::EventProofBuilder::new()
        .envelope_bytes(&event)
        .unwrap();
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event.producer_proof.as_ref().unwrap(),
        &envelope,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: ed25519_dalek::SigningKey::from_bytes(&[0x61; 32])
                .verifying_key()
                .as_bytes()
                .to_vec(),
        },
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let stream = event.stream_ref().unwrap();
    let mut request = ordinary_realm::request_for_event(previous, event, at);
    if previous.commit.stream_ref != stream {
        request.authority_commit.commit.stream_position = 0;
        request.authority_commit.commit.previous_commit_ref = None;
    }
    request.authority_commit.commit.stream_ref = stream;
    request.self_producer_guard = Some(coland_storage::SelfProducerCommitGuard::Agent {
        pcr_realm_id: agent.endpoint.pcr_realm_id.clone(),
        agent_id: agent.endpoint.agent_id.clone(),
        authorization_ref: agent.endpoint.authorization_ref.clone(),
        verification_method: agent.endpoint.verification_method.clone(),
    });
    request.realm_fanout_source = Some(arkret_wire::EventAdmissionSubmission::new(
        request.authority_commit.event.clone(),
    ));
    ordinary_realm::seal_final_commit(&mut request.authority_commit.commit);
    request
}

async fn owned_consumer_footprint(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
) -> serde_json::Value {
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Jsonb)]
        value: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let extra = diesel::sql_query(
        "SELECT jsonb_build_object( \
         'quota',(SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY to_jsonb(q)::text),'[]'::jsonb) FROM capability_quota_counters q), \
         'quota_consumptions',(SELECT COALESCE(jsonb_agg(to_jsonb(q) ORDER BY to_jsonb(q)::text),'[]'::jsonb) FROM capability_quota_consumptions q), \
         'projection_events',(SELECT COUNT(*) FROM projection_events WHERE realm_id=$1)) AS value",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<Row>(&mut *conn)
    .await
    .unwrap()
    .value;
    drop(conn);
    serde_json::json!({"current":agent_mode_footprint(pool, realm).await,"extra":extra,
        "delivery_digest":owned_welcome_footprint(pool, realm, realm).await})
}

fn owned_consumer_grant_scope_step(
    state: coland_http::state::AppState,
    endpoint: coland_storage::AgentEndpointGuard,
) -> Pin<Box<dyn Future<Output = coland_storage::VerifiedAgentScopeEvidence> + Send>> {
    fixture_step(fixture_future(|| async move {
        Box::pin(state.qualified_agent_scope_evidence(&endpoint))
            .await
            .unwrap()
    }))
}

async fn owned_consumer_root_grant(
    fixture: &OwnedConsumerFixture,
    previous: &coland_storage::AuthorityCommitTransaction,
    subject: &arkret_wire::ActorId,
    actions: &[&str],
    resources: serde_json::Value,
    constraints: Option<serde_json::Value>,
) -> coland_storage::EventCommitRequest {
    let mut grant = serde_json::json!({"schema":"ak.schema.capability.v1",
        "realm_id":previous.event.require_realm_id().expect("Realm fixture"),"issuer_actor_id":arkret_wire::ActorId::account(fixture.founder.clone()),
        "subject":subject,"actions":actions,"resources":resources,
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":previous.event.require_realm_id().expect("Realm fixture"),
            "authority_event_id":fixture.root_event_ref,"authority_generation":"0"}],
        "issued_at":arkret_canonical::format_timestamp_canonical(previous.commit.committed_at)});
    if let Some(constraints) = constraints {
        grant["constraints"] = constraints;
    }
    let request = ordinary_realm::next_request_for_actor(
        previous,
        EventKind::CapabilityGrant,
        arkret_wire::ActorId::account(fixture.founder.clone()),
        serde_json::json!({"grant":grant}),
        previous
            .commit
            .committed_at
            .max(arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ))
            + jiff::SignedDuration::from_millis(1),
    );
    let mut request = Box::pin(ordinary_realm::source_request(&fixture.pool, request)).await;
    if let Some(agent) = fixture
        .agents
        .iter()
        .find(|agent| subject.as_account_id() == Some(&agent.account))
    {
        request.agent_grant_scope_evidence = Some(
            owned_consumer_grant_scope_step(agent._vault.state.clone(), agent.endpoint.clone())
                .await,
        );
    }
    request
}

async fn owned_consumer_refused_without_effects(
    fixture: &OwnedConsumerFixture,
    request: coland_storage::EventCommitRequest,
    code: coland_storage::ConflictCode,
) {
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let before = owned_consumer_footprint(&fixture.pool, realm).await;
    let event_id = request.authority_commit.event.event_id.clone();
    let error = fixture_commit_step(&fixture.pool, request)
        .await
        .unwrap_err();
    assert_eq!(error.conflict_code(), Some(code));
    let store = PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    assert!(store.queued_event(&event_id).await.unwrap().is_none());
    assert!(store.committed_event(&event_id).await.unwrap().is_none());
    let after = owned_consumer_footprint(&fixture.pool, realm).await;
    assert!(
        before == after,
        "refused signed Event changed business footprint"
    );
}

#[tokio::test]
async fn owned_agent_signed_events_share_the_last_controller_quota_and_replay_once() {
    fixture_step(Box::pin(owned_consumer_quota_scenario())).await;
}

struct OwnedConsumerHttpFixture {
    state: coland_http::state::AppState,
    service: std::sync::Arc<salvo::Service>,
    base_url: String,
    token: String,
    key: ed25519_dalek::SigningKey,
    issuer_task: tokio::task::JoinHandle<()>,
    issuer_status: std::sync::Arc<std::sync::atomic::AtomicU16>,
    object_storage: Option<std::sync::Arc<dyn coland_services::delivery::ObjectStoragePort>>,
    grant_expires_at: arkret_canonical::Timestamp,
    delivery_session_scope: (Vec<String>, arkret_models_identity::SessionGrantScope),
    _receiver_directory: Option<OwnedCertificateDirectory>,
    // Keep the foreign Station's exclusive migrated database lease alive for
    // its AppState. DeviceInventory belongs to exactly one serving Station.
    _receiver_database: Option<TestDatabase>,
}
impl Drop for OwnedConsumerHttpFixture {
    fn drop(&mut self) {
        self.issuer_task.abort();
    }
}

// Exact-token issuer fixture over the real introspection transport. The
// resource-server route, DPoP verification and current delivery gates are
// production code; this is deliberately not normal Coauth OAuth evidence.
async fn owned_consumer_http_fixture(fixture: &OwnedConsumerFixture) -> OwnedConsumerHttpFixture {
    let agent = &fixture.agents[0];
    Box::pin(owned_consumer_http_for_endpoint(
        &fixture.pool,
        &fixture.station,
        &fixture.controller.history.account,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
        &agent.account,
        &agent.endpoint,
        &agent._vault,
    ))
    .await
}

async fn owned_consumer_http_for_endpoint(
    pool: &coland_storage_postgres::PgPool,
    station: &historical_control_source::HistoricalControlStation,
    controller: &AccountId,
    realm: &arkret_wire::RealmId,
    agent: &AccountId,
    endpoint: &coland_storage::AgentEndpointGuard,
    vault: &DeliveryScopeVault,
) -> OwnedConsumerHttpFixture {
    owned_consumer_http_for_endpoint_with_storage(
        ConsumerEndpointFixture {
            pool,
            station,
            controller,
            realm,
            agent,
            endpoint,
            vault,
        },
        None,
        jiff::SignedDuration::from_hours(1),
        None,
    )
    .await
}

struct ConsumerEndpointFixture<'a> {
    pool: &'a coland_storage_postgres::PgPool,
    station: &'a historical_control_source::HistoricalControlStation,
    controller: &'a AccountId,
    realm: &'a arkret_wire::RealmId,
    agent: &'a AccountId,
    endpoint: &'a coland_storage::AgentEndpointGuard,
    vault: &'a DeliveryScopeVault,
}

async fn owned_consumer_http_for_endpoint_with_storage(
    fixture: ConsumerEndpointFixture<'_>,
    object_storage: Option<std::sync::Arc<dyn coland_services::delivery::ObjectStoragePort>>,
    grant_lifetime: jiff::SignedDuration,
    receiving_station: Option<&historical_control_source::HistoricalControlStation>,
) -> OwnedConsumerHttpFixture {
    let ConsumerEndpointFixture {
        pool,
        station,
        controller,
        realm,
        agent,
        endpoint,
        vault,
    } = fixture;
    use arkret_models_identity::session_credential::*;
    use arkret_models_kernel::session_grants::*;
    use sha2::{Digest, Sha256};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let channel = uuid::Uuid::now_v7().to_string();
    let receiver_database = if receiving_station.is_some() {
        Some(TestDatabase::lease().await)
    } else {
        None
    };
    let receiver_pool = receiver_database
        .as_ref()
        .map(TestDatabase::pool)
        .unwrap_or_else(|| pool.clone());
    let persistence = std::sync::Arc::new(PgPersistenceStore::new(receiver_pool.clone()));
    let receiver = receiving_station.unwrap_or(station);
    let identity = receiver
        .install_runtime_identity(persistence.as_ref())
        .await;
    let mut config = coland_test_support::app_config();
    config.development_mode = true;
    // A foreign receiver has its own encrypted service vault. It neither
    // imports the owning Station's private custody nor asserts remote Agent
    // qualification. This request is rejected at the original Account binding.
    let receiver_directory = if receiving_station.is_some() {
        let directory = std::env::temp_dir().join(format!(
            "arkret-owned-receiver-vault-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&directory).unwrap();
        protect_owned_test_path(&directory, 0o700);
        let directory = OwnedCertificateDirectory(directory);
        let values = std::collections::BTreeMap::from([
            (
                "COLAND_KEYSTORE_BACKEND".to_owned(),
                "encrypted_file".to_owned(),
            ),
            (
                "COLAND_KEYSTORE_PATH".to_owned(),
                directory
                    .0
                    .join("receiver-private-vault.enc")
                    .to_str()
                    .unwrap()
                    .to_owned(),
            ),
            (
                "COLAND_KEYSTORE_MASTER_KEY".to_owned(),
                arkret_canonical::base64url_encode(rand::random::<[u8; 32]>()),
            ),
        ]);
        config.key_store = coland_http::config::KeyStoreConfig::from_values(&values).unwrap();
        Some(directory)
    } else {
        config.key_store = vault.config.clone();
        None
    };
    let receiver_key_store = config.key_store.clone();
    config.public_base_url = if receiving_station.is_some() {
        identity
            .identity()
            .unwrap()
            .registration_key
            .public_base_url()
            .as_str()
            .to_owned()
    } else {
        vault.state.config().public_base_url.clone()
    };
    config.trust_domain = vault.state.config().trust_domain.clone();
    config.session_grant_introspection_url = Some(format!(
        "{origin}/_coauth/internal/session-grants/introspect"
    ));
    config.account_authority_url = Some(origin.clone());
    coland_test_support::introspection::pin_issuer(&mut config);
    config.register_test_internal_authority_channel(channel.clone());
    let state =
        coland_test_support::app_state_with_identity(config, persistence, identity, [83; 32])
            .with_verifier_private_keystore(std::sync::Arc::from(
                receiver_key_store
                    .open(coland_http::config::SERVICE_IDENTITY_KEYSTORE_APP)
                    .unwrap()
                    .unwrap(),
            ));
    let state = if let Some(storage) = object_storage.as_ref() {
        let identity = state.service_identity_state();
        let serving = identity.identity().unwrap();
        coland_http::state::AppState::from_runtime(
            state.config().clone(),
            coland_http::state::AppStateRuntime {
                persistence: coland_services::persistence::PersistenceHandle::from_shared(
                    std::sync::Arc::new(PgPersistenceStore::new(receiver_pool.clone())),
                ),
                projections: coland_services::projection::ProjectionService::new(
                    &state.service_core_id(),
                    &[1; 32],
                )
                .unwrap(),
                realm_directory: coland_http::state::build_realm_directory(
                    state.config(),
                    &serving.did,
                    &serving.service_id,
                    [83; 32],
                ),
                object_storage: storage.clone(),
                settings_persistence: std::sync::Arc::new(OwnedConsumerFixtureSettings),
                runtime_health: std::sync::Arc::new(OwnedConsumerFixtureHealth {
                    pool: receiver_pool.clone(),
                }),
                event_broadcast: coland_http::state::EventBroadcast::new(1024),
                storage_mode: "postgres",
            },
            (*identity).clone(),
            (*state.service_resolution_commitment()).clone(),
            [83; 32],
        )
        .with_verifier_private_keystore(std::sync::Arc::from(
            receiver_key_store
                .open(coland_http::config::SERVICE_IDENTITY_KEYSTORE_APP)
                .unwrap()
                .unwrap(),
        ))
    } else {
        state
    };
    // Requested material stays bound to the original authenticated owning
    // Station; a receiver cannot reinterpret it as its own accepted custody.
    let evidence = vault
        .state
        .qualified_agent_scope_evidence(endpoint)
        .await
        .unwrap();
    let scope = &evidence
        .legacy()
        .expect("legacy custody fixture")
        .command
        .requested_scope_disclosure
        .requested_scope;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&key.verifying_key());
    let token = arkret_identifiers::SessionGrantSecret::from_bytes(
        Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
    )
    .into_string();
    // This fixture requests no external egress endpoint. Operation/action
    // permissions stay in the original scopes; they are not endpoint URLs.
    let details = serde_json::json!({"controller_principal_id":controller.principal_id,
        "agent_key_authorization_event_id":endpoint.authorization_ref.event_id,
        "realm_ids":[realm],"strand_ids":[],"resources":{"realm_ids":[realm],"strand_ids":[]},
        "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
        "capability_grant_ids":[],"policy_refs":[]});
    let grant_expires_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() + grant_lifetime,
    );
    let grant = SessionGrantValidationMetadata {
            metadata: arkret_models_identity::SessionGrantMetadata {
        id:arkret_identifiers::SessionGrantId::new(format!("ak:session_grant:{}",uuid::Uuid::now_v7())).unwrap(),
        issuer_id:state.service_core_id(), account_id:agent.clone(),device_id:None,
        audience_id:state.service_core_id(),scopes:{let mut actions=scope.actions.clone();actions.sort();actions.dedup();actions},
        session_anchor_at: arkret_canonical::Timestamp::now()-jiff::SignedDuration::from_secs(1),
        not_before: arkret_canonical::Timestamp::now()-jiff::SignedDuration::from_secs(1),
        expires_at:grant_expires_at,
        session_id:uuid::Uuid::now_v7().to_string(),proof_kind:None,
        session_public_key:CanonicalSessionPublicJwk::new(serde_json::to_string(&serde_json::json!({
            "crv":"Ed25519","kty":"OKP","x":arkret_canonical::base64url_encode(key.verifying_key().to_bytes())})).unwrap()).unwrap(),
        cnf_jkt:arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk).unwrap(),credential_class:SessionGrantCredentialClass::Standard,
        holder_binding:SessionGrantHolderBinding::AgentRuntime { agent_id:agent.principal_id.clone(),
            agent_key_authorization_ref:endpoint.authorization_ref.event_id.clone(),
            verification_method:endpoint.verification_method.clone() },device_binding:None,
        scope_details:Some(serde_json::from_value(details).unwrap()),
    },
            revoked_at:None, revocation_ref:format!("session-revocation-{}",uuid::Uuid::now_v7()),
        };
    grant.validate().unwrap();
    let delivery_session_scope = (grant.scopes.clone(), grant.scope_details.clone().unwrap());
    let outcome = SessionGrantValidationResponseBody {
        active: true,
        status: arkret_models_identity::admin_grant::SessionGrantAdminIntrospectionStatus::Active,
        proof_required: false,
        one_time_use_consumed: false,
        grant: Some(grant),
    };
    outcome.validate().unwrap();
    let expected_token = token.clone();
    let audience = state.service_core_id();
    let issuer_status = std::sync::Arc::new(std::sync::atomic::AtomicU16::new(200));
    let answer_status = issuer_status.clone();
    let issuer_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let (header_end, length) = loop {
                let mut chunk = [0u8; 2048];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() < 16384);
                if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..end]);
                    assert_eq!(
                        headers.lines().next(),
                        Some("POST /_coauth/internal/session-grants/introspect HTTP/1.1")
                    );
                    assert!(headers.lines().any(|line| {
                        line.eq_ignore_ascii_case(&format!("authorization: Bearer {channel}"))
                    }));
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap();
                    break (end + 4, length);
                }
            };
            while bytes.len() < header_end + length {
                let mut chunk = [0u8; 2048];
                let n = stream.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&chunk[..n]);
                assert!(bytes.len() < 16384);
            }
            let SessionGrantValidationInput::BySecret(input) =
                serde_json::from_slice::<SessionGrantValidationInput>(
                    &bytes[header_end..header_end + length],
                )
                .unwrap()
            else {
                panic!("exact-token introspection required")
            };
            assert!(input.session_grant.as_str() == expected_token);
            assert!(input.audience_id == audience);
            let status = answer_status.load(std::sync::atomic::Ordering::SeqCst);
            let answer = if status == 200 {
                arkret_canonical::canonical_json_bytes(&outcome).unwrap()
            } else {
                arkret_canonical::canonical_json_bytes(
                    &arkret_wire::Problem::from_code(
                        "temporarily_unavailable",
                        "authority unavailable",
                    )
                    .with_status(503),
                )
                .unwrap()
            };
            let headers = if status == 200 {
                coland_test_support::introspection::signed_response_headers(&bytes, &answer)
            } else {
                format!(
                    "HTTP/1.1 {status} Service Unavailable\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.len()
                )
            };
            stream.write_all(headers.as_bytes()).await.unwrap();
            stream.write_all(&answer).await.unwrap();
        }
    });
    OwnedConsumerHttpFixture {
        state: state.clone(),
        service: std::sync::Arc::new(coland_http::service(state.clone())),
        base_url: state
            .config()
            .public_base_url
            .trim_end_matches('/')
            .to_owned(),
        token,
        key,
        issuer_task,
        issuer_status,
        object_storage,
        grant_expires_at,
        delivery_session_scope,
        _receiver_directory: receiver_directory,
        _receiver_database: receiver_database,
    }
}

// Move the original physical response to one ordinary fixture task while it
// polls its original guarded body. Restore the same response afterwards; no
// frame is read ahead and cancellation drops that body through fixture_step.
async fn owned_consumer_take_response_bytes(
    response: &mut salvo::Response,
) -> salvo::Result<bytes::Bytes> {
    use salvo::test::ResponseExt;
    let mut original = std::mem::take(response);
    let (original, result) = fixture_step(fixture_future(|| async move {
        let result = original.take_bytes(None).await;
        (original, result)
    }))
    .await;
    *response = original;
    result
}

async fn owned_consumer_take_response_json<T>(response: &mut salvo::Response) -> salvo::Result<T>
where
    T: serde::de::DeserializeOwned + Send + 'static,
{
    use salvo::test::ResponseExt;
    let mut original = std::mem::take(response);
    let (original, result) = fixture_step(fixture_future(|| async move {
        let result = original.take_json::<T>().await;
        (original, result)
    }))
    .await;
    *response = original;
    result
}

fn owned_consumer_phase(phase: &'static str) {
    use std::io::Write;
    writeln!(std::io::stdout().lock(), "owned consumer phase={phase}").unwrap();
}

async fn owned_consumer_assert_http_status(
    response: &mut salvo::Response,
    expected: salvo::http::StatusCode,
    stage: &'static str,
) {
    if response.status_code != Some(expected) {
        let status = response.status_code.map(|status| status.as_u16());
        let bytes = owned_consumer_take_response_bytes(response).await.unwrap();
        let code = serde_json::from_slice::<arkret_wire::Problem>(&bytes)
            .ok()
            .and_then(|problem| problem.error_code());
        panic!("owned consumer stage={stage} status={status:?} registered_code={code:?}");
    }
}

async fn owned_consumer_http_get(
    http: &OwnedConsumerHttpFixture,
    path: &str,
    operation: &str,
) -> salvo::Response {
    Box::pin(owned_consumer_http_get_at_receiver(
        http, path, operation, false,
    ))
    .await
}

async fn owned_consumer_http_get_at_receiver(
    http: &OwnedConsumerHttpFixture,
    path: &str,
    operation: &str,
    canonical_receiver_url: bool,
) -> salvo::Response {
    use salvo::test::TestClient;
    let service = http.service.clone();
    let token = http.token.clone();
    let key = http.key.clone();
    let base_url = http.base_url.clone();
    let path = path.to_owned();
    assert!(
        arkret_wire::ServiceOperationId::from_wire(operation)
            .unwrap()
            .matches_http_request("GET", path.split_once('?').map_or(&path, |(path, _)| path))
    );
    // Keep the original production router and request, but poll its handler in
    // the same cancellation-safe ordinary task boundary as native fixture UOWs.
    // The large parent scenario frame must not stack beneath the HTTP poll.
    fixture_step(fixture_future(|| async move {
        let dpop = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("GET", format!("{base_url}{path}"))
                .access_token(token.clone()),
            &key,
        )
        .unwrap();
        let request_url = if canonical_receiver_url {
            format!("{base_url}{path}")
        } else {
            format!("http://server{path}")
        };
        TestClient::get(request_url)
            .add_header("Authorization", format!("DPoP {token}"), true)
            .add_header("DPoP", dpop.header_value, true)
            .send(service.as_ref())
            .await
    }))
    .await
}

// These setup assertions call the original held-cut consumer with the exact
// issuer scope. They localize a refusal without copying its qualification
// algorithm or replacing the subsequent authenticated HTTP assertion.
async fn owned_consumer_assert_delivery_setup(
    fixture: &OwnedConsumerFixture,
    http: &OwnedConsumerHttpFixture,
) {
    let agent = &fixture.agents[0];
    let record = coland_storage::AgentStore::get(
        &coland_storage_postgres::PgAgentStore {
            pool: fixture.pool.clone(),
        },
        agent.account.principal_id.as_str(),
    )
    .await
    .unwrap_or_else(|_| panic!("owned setup stage=current_runtime_record unavailable"))
    .unwrap_or_else(|| panic!("owned setup stage=current_runtime_record absent"));
    assert!(
        record.state == arkret_models_collaboration::agent_operations::AgentLifecycleState::Active
            && record.authorized_event_ref.as_deref()
                == Some(agent.endpoint.authorization_ref.event_id.as_str())
            && record.authorized_verification_method.as_deref()
                == Some(agent.endpoint.verification_method.as_str())
            && record.current_signer_evidence.is_some()
            && record.paired_request_digest.is_some(),
        "owned setup stage=current_runtime_record exact binding"
    );
    let receipt = coland_storage::AgentStore::pairing_receipt(
        &coland_storage_postgres::PgAgentStore {
            pool: fixture.pool.clone(),
        },
        agent.endpoint.authorization_ref.event_id.as_str(),
    )
    .await
    .unwrap_or_else(|_| panic!("owned setup stage=original_active_receipt unavailable"))
    .unwrap_or_else(|| panic!("owned setup stage=original_active_receipt absent"));
    assert!(
        receipt.request_digest == record.paired_request_digest.as_ref().unwrap().as_str()
            && receipt.scope_custody_ref.is_some()
            && serde_json::to_value(&receipt.outcome).unwrap()["activation_state"] == "active",
        "owned setup stage=original_active_receipt exact binding"
    );
    let evidence = Box::pin(http.state.qualified_agent_scope_evidence(&agent.endpoint))
        .await
        .unwrap_or_else(|_| panic!("owned setup stage=qualified_private_custody unavailable"));
    let mut input = coland_storage::AccountContentDeliveryInput {
        realms: vec![
            fixture
                .head
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .clone(),
        ],
        agent_endpoint: Some(agent.endpoint.clone()),
        qualified_agent_scope_evidence: Some(evidence),
        credential_expires_at: Some(http.grant_expires_at),
        agent_session_scope: Some(http.delivery_session_scope.clone()),
        ..Default::default()
    };
    let before = owned_consumer_footprint(
        &fixture.pool,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
    )
    .await;
    for stage in [
        "held_current_owner_pair_custody",
        "held_full_event_read_deliver_scope_lastguard",
    ] {
        if stage == "held_full_event_read_deliver_scope_lastguard" {
            input.committed_events = vec![arkret_wire::CommittedEventView::Full(
                arkret_wire::CommittedEventFullView {
                    event: fixture.head.event.clone(),
                    commit: fixture.head.commit.clone(),
                },
            )];
        }
        let guard =
            fixture_delivery_step(&fixture.pool, &agent.account, &fixture.station.core, &input)
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "owned setup stage={stage} registered_conflict={:?}",
                        error.conflict_code()
                    )
                })
                .unwrap_or_else(|| panic!("owned setup stage={stage} no current guard"));
        assert!(
            guard.permits_handoff(),
            "owned setup stage={stage} handoff refused"
        );
        guard.finish().await.unwrap_or_else(|error| {
            panic!(
                "owned setup stage={stage} finish registered_conflict={:?}",
                error.conflict_code()
            )
        });
        assert!(
            before
                == owned_consumer_footprint(
                    &fixture.pool,
                    &fixture
                        .head
                        .event
                        .require_realm_id()
                        .expect("Realm fixture")
                )
                .await,
            "owned setup stage={stage} read-only cut changed business effects"
        );
    }
}

async fn owned_consumer_http_read_scenario(policy_deny: bool) {
    use arkret_wire::ActorId;
    let fixture = boxed_owned_consumer_fixture(1).await;
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let agent = &fixture.agents[0];
    let parent = Box::pin(owned_consumer_root_grant(
        &fixture,
        &fixture.head,
        &ActorId::account(fixture.controller.history.account.clone()),
        &["ak.event.read"],
        serde_json::json!([{"kind":"realm","realm_id":realm}]),
        None,
    ))
    .await;
    fixture_commit_step(&fixture.pool, parent.clone())
        .await
        .unwrap();
    let permission = Box::pin(owned_consumer_root_grant(
        &fixture,
        &parent.authority_commit,
        &ActorId::account(agent.account.clone()),
        &["ak.event.read"],
        serde_json::json!([{"kind":"realm","realm_id":realm}]),
        None,
    ))
    .await;
    fixture_commit_step(&fixture.pool, permission.clone())
        .await
        .unwrap();
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    Box::pin(owned_consumer_assert_delivery_setup(&fixture, &http)).await;
    let genesis_path = format!("/_arkret/self/committed-events/{}", fixture.root_event_ref);
    let mut genesis_response = Box::pin(owned_consumer_http_get(
        &http,
        &genesis_path,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut genesis_response,
        salvo::http::StatusCode::OK,
        "member_authority_genesis",
    )
    .await;
    let genesis =
        owned_consumer_take_response_json::<arkret_wire::CommittedEventView>(&mut genesis_response)
            .await
            .unwrap();
    let arkret_wire::CommittedEventView::Full(genesis) = genesis else {
        panic!("current Agent and controller must receive the exact authority genesis")
    };
    assert_eq!(genesis.event.event_id, fixture.root_event_ref);
    assert_eq!(genesis.commit.stream_position, 0);
    assert!(fixture.controller_join.commit.stream_position > 1);
    // The exception names only the founding original, not older business rows.
    #[derive(diesel::QueryableByName)]
    struct PreJoinOriginal {
        #[diesel(sql_type = diesel::sql_types::Text)]
        id: String,
    }
    let old = {
        let mut connection = fixture.pool.get().await.unwrap();
        use diesel_async::RunQueryDsl;
        diesel::sql_query("SELECT commit_json->>'event_id' AS id FROM stream_commits WHERE realm_id=$1 AND stream_position=1")
            .bind::<diesel::sql_types::Text,_>(realm.as_str())
            .get_result::<PreJoinOriginal>(&mut *connection).await.unwrap()
    };
    let mut old_response = Box::pin(owned_consumer_http_get(
        &http,
        &format!("/_arkret/self/committed-events/{}", old.id),
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut old_response,
        salvo::http::StatusCode::NOT_FOUND,
        "pre_join_business_remains_hidden",
    )
    .await;
    // The original resource handler keeps typed selector rejection as 404.
    // A matching operation scope supplies no authority for malformed content.
    let malformed_before = owned_consumer_footprint(&fixture.pool, realm).await;
    let mut malformed = Box::pin(owned_consumer_http_get(
        &http,
        "/_arkret/self/committed-events/not-a-formal-selector",
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut malformed,
        salvo::http::StatusCode::NOT_FOUND,
        "original_handler_invalid_event_selector",
    )
    .await;
    assert!(
        malformed_before == owned_consumer_footprint(&fixture.pool, realm).await,
        "typed selector refusal has zero business effects"
    );
    // Read accepted public mode, not a private authorization or scope command.
    let path = format!(
        "/_arkret/self/committed-events/{}",
        fixture.head.event.event_id
    );
    let mut response = Box::pin(owned_consumer_http_get(
        &http,
        &path,
        "ak.self.committed_event.resource.get.v1",
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "owned_consumer_http_read_scenario",
    )
    .await;
    let read = owned_consumer_take_response_json::<arkret_wire::CommittedEventView>(&mut response)
        .await
        .unwrap();
    let arkret_wire::CommittedEventView::Full(full) = read else {
        panic!("exact authorized Event must be full")
    };
    assert!(full.event == fixture.head.event);
    assert!(full.commit == fixture.head.commit);
    // Removing an explicit EventRead grant does not remove the conventional
    // joined-member reading path. Keep that formal positive before applying
    // the actual current management or owner-membership refusal.
    let revoke=Box::pin(ordinary_realm::source_request(&fixture.pool,
        ordinary_realm::next_request_for_actor(&permission.authority_commit,EventKind::CapabilityRevoke,
            ActorId::account(fixture.founder.clone()),
            serde_json::json!({"grant_id":arkret_wire::GrantId::from_event_id(&parent.authority_commit.event.event_id),
                "expected_commit_id":parent.authority_commit.commit.commit_id}),
            permission.authority_commit.commit.committed_at+jiff::SignedDuration::from_millis(1)))).await;
    fixture_commit_step(&fixture.pool, revoke.clone())
        .await
        .unwrap();
    let mut baseline = Box::pin(owned_consumer_http_get(
        &http,
        &path,
        "ak.self.committed_event.resource.get.v1",
    ))
    .await;
    assert_eq!(baseline.status_code, Some(salvo::http::StatusCode::OK));
    let baseline =
        owned_consumer_take_response_json::<arkret_wire::CommittedEventView>(&mut baseline)
            .await
            .unwrap();
    assert!(
        matches!(baseline, arkret_wire::CommittedEventView::Full(_)),
        "conventional joined-member reading does not require explicit EventRead grant"
    );
    let at = revoke.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let removal = if policy_deny {
        let policy_id = format!("ak:policy:{}", uuid::Uuid::now_v7());
        ordinary_realm::next_request_for_actor(
            &revoke.authority_commit,
            EventKind::PolicySet,
            ActorId::account(fixture.founder.clone()),
            serde_json::json!({"policy_id":policy_id,"expected_commit_id":null,
                "value":{"schema":"ak.schema.policy.v1","id":policy_id,"realm_id":realm,
                    "policy_kind":"agent","default_effect":"allow",
                    "created_by":ActorId::account(fixture.founder.clone()),
                    "created_at":arkret_canonical::format_timestamp_canonical(at),
                    "rules":[{"rule_id":"current_read_delivery_deny","kind":"agent","effect":"deny",
                        "agent_target":{"kind":"controller","controller_account_id":fixture.controller.history.account},
                        "agent_operations":["read","deliver"]}]}}),
            at,
        )
    } else {
        ordinary_realm::next_request_for_actor(
            &revoke.authority_commit,
            EventKind::MemberState,
            ActorId::account(fixture.controller.history.account.clone()),
            serde_json::json!({"member_actor_id":ActorId::account(fixture.controller.history.account.clone()),
                "membership":"leave"}),
            at,
        )
    };
    let removal = Box::pin(ordinary_realm::source_request(&fixture.pool, removal)).await;
    fixture_commit_step(&fixture.pool, removal).await.unwrap();
    let before = owned_consumer_footprint(&fixture.pool, realm).await;
    // Prove the original disclosure reader's registered refusal before the
    // public route maps it. Keep the large reader future on the existing
    // cancellation-safe fixture task boundary, not beneath this scenario.
    let store = PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    let issuer = http.state.service_core_id();
    let event_id = fixture.head.event.event_id.clone();
    let caller = ActorId::account(agent.account.clone());
    let refused_read = fixture_step(fixture_future(|| async move {
        store
            .committed_event_for_member(&event_id, &caller, &issuer)
            .await
    }))
    .await;
    let Err(error) = refused_read else {
        panic!("owned consumer stage=current_read_refusal unexpected successful lookup");
    };
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::CapabilityDenied),
        "owned consumer stage=current_read_refusal registered code"
    );
    assert!(
        before == owned_consumer_footprint(&fixture.pool, realm).await,
        "registered current read refusal has zero business effects"
    );
    let mut refused = Box::pin(owned_consumer_http_get(
        &http,
        &path,
        "ak.self.committed_event.resource.get.v1",
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut refused,
        salvo::http::StatusCode::FORBIDDEN,
        "owned_consumer_current_read_refusal",
    )
    .await;
    let problem = owned_consumer_take_response_json::<arkret_wire::Problem>(&mut refused)
        .await
        .unwrap();
    assert_eq!(
        problem.error_code(),
        Some(arkret_wire::error_codes::ErrorCode::CapabilityDenied)
    );
    assert!(
        before == owned_consumer_footprint(&fixture.pool, realm).await,
        "post-withdrawal HTTP read cannot write business effects"
    );
    let mut refused_genesis = Box::pin(owned_consumer_http_get(
        &http,
        &genesis_path,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut refused_genesis,
        salvo::http::StatusCode::FORBIDDEN,
        "genesis_requires_current_owner_membership_and_management_policy",
    )
    .await;
}

#[tokio::test]
async fn owned_agent_committed_event_http_read_rechecks_owner_leave_before_bytes() {
    fixture_step(Box::pin(owned_consumer_http_read_scenario(false))).await;
}

#[tokio::test]
async fn owned_agent_committed_event_http_read_rechecks_policy_deny_before_bytes() {
    fixture_step(Box::pin(owned_consumer_http_read_scenario(true))).await;
}

// Original physical subscription route continuation.
// This invokes the original public NDJSON subscription route and physically
// polls its response body. A 30-second production wait is retained unchanged.
async fn owned_consumer_next_body_frame(body: &mut salvo::http::ResBody) -> Option<Vec<u8>> {
    let frame = tokio::time::timeout(
        std::time::Duration::from_secs(35),
        owned_consumer_poll_body_frame(body),
    )
    .await
    .expect("original bounded route produced a physical frame");
    frame.map(|frame| {
        frame
            .expect("physical response body")
            .into_data()
            .expect("data frame")
            .to_vec()
    })
}

async fn owned_consumer_poll_body_frame(
    body: &mut salvo::http::ResBody,
) -> Option<Result<salvo::http::body::Frame<bytes::Bytes>, std::io::Error>> {
    use salvo::http::body::Body;
    let mut original = std::mem::take(body);
    let (original, frame) = fixture_step(fixture_future(|| async move {
        owned_consumer_phase("physical_body_poll");
        let frame = std::future::poll_fn(|cx| Pin::new(&mut original).poll_frame(cx)).await;
        (original, frame)
    }))
    .await;
    *body = original;
    frame
}

async fn owned_consumer_policy_event(
    fixture: &OwnedConsumerFixture,
    head: &coland_storage::AuthorityCommitTransaction,
    effect: &str,
    previous: Option<&coland_storage::AuthorityCommitTransaction>,
) -> coland_storage::EventCommitRequest {
    let at = head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let policy_id = previous
        .map(|row| row.event.payload["policy_id"].as_str().unwrap().to_owned())
        .unwrap_or_else(|| format!("ak:policy:{}", uuid::Uuid::now_v7()));
    let expected = previous.map(|row| &row.commit.commit_id);
    let request = ordinary_realm::next_request_for_actor(
        head,
        EventKind::PolicySet,
        arkret_wire::ActorId::account(fixture.founder.clone()),
        serde_json::json!({"policy_id":policy_id,"expected_commit_id":expected,
            "value":{"schema":"ak.schema.policy.v1","id":policy_id,"realm_id":head.event.require_realm_id().expect("Realm fixture"),
                "policy_kind":"agent","default_effect":"allow",
                "created_by":arkret_wire::ActorId::account(fixture.founder.clone()),
                "created_at":previous.map(|p|p.event.payload["value"]["created_at"].clone())
                    .unwrap_or_else(||serde_json::json!(arkret_canonical::format_timestamp_canonical(at))),
                "rules":[{"rule_id":"actual_delivery_current","kind":"agent","effect":effect,
                    "agent_target":{"kind":"controller","controller_account_id":fixture.controller.history.account},
                    "agent_operations":["read","deliver"]}]}}),
        at,
    );
    Box::pin(ordinary_realm::source_request(&fixture.pool, request)).await
}

#[tokio::test]
async fn owned_agent_committed_subscription_rechecks_owner_leave_before_next_frame() {
    fixture_step(Box::pin(owned_consumer_subscription_scenario(false))).await;
}

#[tokio::test]
async fn owned_agent_committed_subscription_rechecks_policy_deny_before_next_frame() {
    fixture_step(Box::pin(owned_consumer_subscription_scenario(true))).await;
}

// The original HTTP fixture retains its actual AppState,
// and the accepted provision/key/session scope to include original Blob
// GET/HEAD and ObjectReadContent/ObjectReadMetadata operations.
async fn owned_consumer_blob_source(
    fixture: &OwnedConsumerFixture,
    http: &OwnedConsumerHttpFixture,
    bytes: &[u8],
) -> (
    arkret_wire::BlobRef,
    coland_storage::AuthorityCommitTransaction,
) {
    use arkret_wire::ActorId;
    let realm = &fixture
        .head
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let at = fixture.head.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let strand = Box::pin(ordinary_realm::source_request(
        &fixture.pool,
        ordinary_realm::next_request_for_actor(
            &fixture.head,
            EventKind::StrandCreate,
            ActorId::account(fixture.founder.clone()),
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
                "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Real accepted attachment source"},"state":"active",
                "created_by":ActorId::account(fixture.founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(at)}}),
            at,
        ),
    ))
    .await;
    fixture_commit_step(&fixture.pool, strand.clone())
        .await
        .unwrap();
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let reference = arkret_wire::BlobRef::from_bytes(bytes);
    let sha256 = reference
        .as_str()
        .strip_prefix("ak:blob:sha256:")
        .unwrap()
        .to_owned();
    let (storage_key, storage_backend) = if let Some(storage) = http.object_storage.as_ref() {
        let key = storage.object_key_for_sha256(&sha256);
        storage.put(&key, bytes.to_vec().into()).await.unwrap();
        (key, storage.backend_name())
    } else {
        let key = http.state.test_object_key_for_sha256(&sha256);
        http.state
            .test_put_object(&key, bytes.to_vec())
            .await
            .unwrap();
        (key, "memory".to_owned())
    };
    coland_storage::BlobStore::put(
        &coland_storage_postgres::PgBlobStore {
            pool: fixture.pool.clone(),
        },
        reference.as_str(),
        &coland_storage::BlobRecord {
            sha256,
            size_bytes: bytes.len() as i64,
            storage_backend,
            storage_key,
            media_type: "application/octet-stream".into(),
            filename: Some("accepted-fixture.bin".into()),
            scope_ref: Some(arkret_wire::ScopeRef::realm(realm.clone())),
            encryption: None,
            legal_hold: false,
            redacted: false,
            visibility: arkret_models_collaboration::objects::blob::BlobVisibility::RealmBound,
            uploaded_by: ActorId::account(fixture.founder.clone()).to_string(),
            created_at: arkret_canonical::normalize_timestamp_canonical(at),
        },
    )
    .await
    .unwrap();
    let mut payload = ordinary_realm::message_payload(&strand_id, "Accepted attachment source");
    payload["blob_refs"] = serde_json::json!([reference]);
    let message_at = at + jiff::SignedDuration::from_millis(1);
    // Signed refs do not bypass the original MessageCreate send cut. This
    // current joined controller has read grants, but no MessageCreate grant.
    let denied = Box::pin(ordinary_realm::source_request(
        &fixture.pool,
        ordinary_realm::next_request_for_actor(
            &strand.authority_commit,
            EventKind::MessageCreate,
            ActorId::account(fixture.controller.history.account.clone()),
            payload.clone(),
            message_at,
        ),
    ))
    .await;
    let before = owned_consumer_footprint(&fixture.pool, realm).await;
    let refused = fixture_commit_step(&fixture.pool, denied)
        .await
        .unwrap_err();
    assert_eq!(
        refused.conflict_code(),
        Some(coland_storage::ConflictCode::CapabilityDenied)
    );
    assert!(before == owned_consumer_footprint(&fixture.pool, realm).await);
    let message = Box::pin(ordinary_realm::source_request(
        &fixture.pool,
        ordinary_realm::next_request_for_actor(
            &strand.authority_commit,
            EventKind::MessageCreate,
            ActorId::account(fixture.founder.clone()),
            payload,
            message_at,
        ),
    ))
    .await;
    fixture_commit_step(&fixture.pool, message.clone())
        .await
        .unwrap();
    // The real transaction accepted this exact producer-signed metadata and
    // atomically wrote its canonical source, Commit, and typed current carrier.
    {
        use diesel::sql_types::{Jsonb, Text};
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct AcceptedAttachment {
            #[diesel(sql_type = Jsonb)]
            event: serde_json::Value,
            #[diesel(sql_type = Jsonb)]
            commit: serde_json::Value,
            #[diesel(sql_type = Jsonb)]
            value: serde_json::Value,
        }
        let mut conn = fixture.pool.get().await.unwrap();
        let accepted = diesel::sql_query(
            "SELECT e.envelope AS event,c.commit_json AS commit,m.value FROM message_revision_current_states m \
             JOIN stream_commits c ON c.commit_id=m.current_commit_id \
             JOIN canonical_events e ON e.pk=c.event_pk \
             WHERE m.realm_id=$1 AND m.message_id=$2 AND e.state='committed' \
               AND c.realm_id=m.realm_id AND c.stream_position=m.current_stream_position",
        )
        .bind::<Text, _>(realm.as_str())
        .bind::<Text, _>(
            arkret_wire::MessageId::from_event_id(&message.authority_commit.event.event_id).as_str(),
        )
        .get_result::<AcceptedAttachment>(&mut *conn)
        .await
        .unwrap();
        assert!(accepted.event == serde_json::to_value(&message.authority_commit.event).unwrap());
        assert!(accepted.commit == serde_json::to_value(&message.authority_commit.commit).unwrap());
        assert!(
            accepted.value
                == serde_json::to_value(&message.authority_commit.event.payload).unwrap()
        );
        let typed: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
            serde_json::from_value(accepted.value).unwrap();
        assert!(typed.blob_refs.as_slice() == [reference.to_string()]);
    }
    (reference, message.authority_commit)
}

async fn owned_consumer_http_blob_request(
    http: &OwnedConsumerHttpFixture,
    path: &str,
    head: bool,
    range: Option<&str>,
) -> salvo::Response {
    use salvo::test::TestClient;
    let service = http.service.clone();
    let token = http.token.clone();
    let key = http.key.clone();
    let base_url = http.base_url.clone();
    let path = path.to_owned();
    let range = range.map(str::to_owned);
    fixture_step(fixture_future(|| async move {
        let (method, operation) = if head {
            (
                "HEAD",
                arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_HEAD_V1,
            )
        } else {
            (
                "GET",
                arkret_wire::ServiceOperationId::SELF_BLOB_RESOURCE_GET_V1,
            )
        };
        assert!(
            arkret_wire::ServiceOperationId::from_wire(operation)
                .unwrap()
                .matches_http_request(method, path.split_once('?').map_or(&path, |(path, _)| path))
        );
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new(method, format!("{base_url}{path}"))
                .access_token(token.clone()),
            &key,
        )
        .unwrap();
        let mut request = if head {
            TestClient::head(format!("http://server{path}"))
        } else {
            TestClient::get(format!("http://server{path}"))
        };
        request = request
            .add_header("Authorization", format!("DPoP {token}"), true)
            .add_header("DPoP", proof.header_value, true);
        if let Some(range) = range {
            request = request.add_header("Range", range, true);
        }
        request.send(service.as_ref()).await
    }))
    .await
}

#[tokio::test]
async fn owned_agent_blob_get_head_range_rechecks_owner_leave_before_physical_bytes() {
    fixture_step(Box::pin(owned_consumer_blob_scenario(false))).await;
}

#[tokio::test]
async fn owned_agent_blob_get_head_range_rechecks_policy_deny_before_physical_bytes() {
    fixture_step(Box::pin(owned_consumer_blob_scenario(true))).await;
}

#[tokio::test]
async fn owned_agent_blob_physical_body_holds_current_cut_until_handoff_finishes() {
    fixture_step(Box::pin(owned_consumer_blob_held_writer_scenario())).await;
}

// The same accepted inputs and private custody move into one cancellation-safe
// task. No identity, signature, accepted row or recipient cursor is rebuilt.
struct OwnedConsumerDeviceFlow {
    pool: coland_storage_postgres::PgPool,
    station: historical_control_source::HistoricalControlStation,
    principal: std::sync::Arc<pcr_genesis::PcrGenesisFixture>,
    agent: AccountId,
    endpoint: coland_storage::AgentEndpointGuard,
    vault: DeliveryScopeVault,
    delivery: arkret_wire::MlsWelcomeDelivery,
    realm: arkret_wire::RealmId,
    realm_template: coland_storage::AuthorityCommitTransaction,
    key_event: arkret_wire::Event,
    key_commit: arkret_wire::StreamCommit,
    controller_group: arkret_mls::ArkretMlsGroup,
    public_tracker: arkret_mls::MlsPublicGroupTracker,
    continuation: bool,
    policy_deny: bool,
}

#[tokio::test]
async fn owned_agent_device_messages_rechecks_owner_leave_before_signed_welcome_bytes() {
    fixture_step(fixture_future(
        case_owned_agent_device_messages_rechecks_owner_leave_before_signed_welcome_bytes,
    ))
    .await
}

#[tokio::test]
async fn owned_agent_device_messages_rechecks_policy_deny_before_signed_welcome_bytes() {
    fixture_step(fixture_future(
        case_owned_agent_device_messages_rechecks_policy_deny_before_signed_welcome_bytes,
    ))
    .await
}

// Actual TLS upgrade with an explicitly trusted temporary certificate and
// exact hostname validation. Async I/O remains cancellable at the scenario cut.
type OwnedTlsWebSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct OwnedCertificateDirectory(std::path::PathBuf);
impl Drop for OwnedCertificateDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct OwnedTlsServer {
    task: tokio::task::JoinHandle<()>,
    handle: salvo::server::ServerHandle,
}
impl Drop for OwnedTlsServer {
    fn drop(&mut self) {
        self.handle.stop_forceful();
        self.task.abort();
    }
}
struct OwnedWebSocketFixture {
    socket: Option<OwnedTlsWebSocket>,
    server: OwnedTlsServer,
    _directory: OwnedCertificateDirectory,
    deadline: tokio::time::Instant,
    // A shared control shape is decoded only through this actual Open/Opened
    // channel binding, never through serde's untagged variant order.
    channels: std::collections::BTreeMap<String, (arkret_wire::WebSocketOperationId, bool)>,
}
impl Drop for OwnedWebSocketFixture {
    fn drop(&mut self) {
        self.socket.take();
        self.server.handle.stop_forceful();
        self.server.task.abort();
    }
}

#[tokio::test]
async fn owned_agent_websocket_rechecks_owner_leave_before_physical_data() {
    fixture_step(Box::pin(owned_consumer_websocket_scenario(false))).await;
}
#[tokio::test]
async fn owned_agent_websocket_rechecks_policy_deny_before_physical_data() {
    fixture_step(Box::pin(owned_consumer_websocket_scenario(true))).await;
}

#[tokio::test]
async fn owned_agent_remote_receiver_without_current_governing_barrier_yields_no_guard() {
    fixture_step(Box::pin(owned_consumer_remote_barrier_scenario())).await;
}

#[tokio::test]
async fn owned_agent_device_messages_continuation_owner_leave_allocates_no_new_cut() {
    fixture_step(fixture_future(
        case_owned_agent_device_messages_continuation_owner_leave_allocates_no_new_cut,
    ))
    .await
}

#[tokio::test]
async fn owned_agent_device_messages_continuation_policy_deny_allocates_no_new_cut() {
    fixture_step(fixture_future(
        case_owned_agent_device_messages_continuation_policy_deny_allocates_no_new_cut,
    ))
    .await
}

// Test-only adapter: the original object port supplies two actual byte chunks.
// Releasing its second chunk changes no authority clock, queue or current row.
struct OwnedConsumerTwoChunkStorage {
    objects: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    release_second: std::sync::Arc<tokio::sync::Semaphore>,
    second_read: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
impl OwnedConsumerTwoChunkStorage {
    fn new() -> Self {
        Self {
            objects: Default::default(),
            release_second: std::sync::Arc::new(tokio::sync::Semaphore::new(0)),
            second_read: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}
#[async_trait::async_trait]
impl coland_services::delivery::ObjectStoragePort for OwnedConsumerTwoChunkStorage {
    fn backend_name(&self) -> String {
        "held-two-chunk-fixture".to_owned()
    }
    fn object_key_for_sha256(&self, sha256: &str) -> String {
        format!("sha256/{sha256}")
    }
    async fn put(
        &self,
        key: &str,
        bytes: bytes::Bytes,
    ) -> Result<(), coland_services::delivery::ObjectAccessError> {
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }
    async fn put_file(
        &self,
        key: &str,
        path: &std::path::Path,
    ) -> Result<(), coland_services::delivery::ObjectAccessError> {
        self.put(
            key,
            std::fs::read(path)
                .map_err(|_| coland_services::delivery::ObjectAccessError::Unavailable)?
                .into(),
        )
        .await
    }
    async fn read_bounded(
        &self,
        key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, coland_services::delivery::ObjectAccessError> {
        use coland_services::delivery::ObjectAccessError;
        let objects = self.objects.lock().unwrap();
        let bytes = objects.get(key).ok_or(ObjectAccessError::NotFound)?;
        if bytes.len() > max_bytes {
            return Err(ObjectAccessError::LimitExceeded);
        }
        Ok(bytes.clone())
    }

    async fn get_range_stream(
        &self,
        key: &str,
        range: std::ops::Range<u64>,
    ) -> Result<
        futures_util::stream::BoxStream<
            'static,
            Result<bytes::Bytes, coland_services::delivery::ObjectAccessError>,
        >,
        coland_services::delivery::ObjectAccessError,
    > {
        use futures_util::StreamExt;
        let bytes = self.read_bounded(key, usize::MAX).await?;
        let start = usize::try_from(range.start)
            .map_err(|_| coland_services::delivery::ObjectAccessError::InvalidRange)?;
        let end = usize::try_from(range.end)
            .map_err(|_| coland_services::delivery::ObjectAccessError::InvalidRange)?;
        let bytes = bytes
            .get(start..end)
            .ok_or(coland_services::delivery::ObjectAccessError::InvalidRange)?;
        if bytes.len() < 2 {
            return Err(coland_services::delivery::ObjectAccessError::Unavailable);
        }
        let split = bytes.len() / 2;
        let first = bytes::Bytes::copy_from_slice(&bytes[..split]);
        let second = bytes::Bytes::copy_from_slice(&bytes[split..]);
        let release = self.release_second.clone();
        let read = self.second_read.clone();
        Ok(futures_util::stream::once(async move { Ok(first) })
            .chain(futures_util::stream::once(async move {
                release
                    .acquire()
                    .await
                    .map_err(|_| coland_services::delivery::ObjectAccessError::Unavailable)?
                    .forget();
                read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(second)
            }))
            .boxed())
    }
    async fn delete(&self, key: &str) -> Result<(), coland_services::delivery::ObjectAccessError> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }
}
struct OwnedConsumerFixtureSettings;
#[async_trait::async_trait]
impl coland_services::governance::RuntimeSettingsPort for OwnedConsumerFixtureSettings {
    async fn load_overrides(
        &self,
    ) -> coland_services::ServiceResult<Vec<(String, serde_json::Value)>> {
        Ok(Vec::new())
    }
    async fn store_override(
        &self,
        _: &str,
        _: &serde_json::Value,
        _: &str,
    ) -> coland_services::ServiceResult<()> {
        Ok(())
    }
}
struct OwnedConsumerFixtureHealth {
    pool: coland_storage_postgres::PgPool,
}
#[async_trait::async_trait]
impl coland_services::jobs::RuntimeHealthPort for OwnedConsumerFixtureHealth {
    async fn database_ready(&self) -> bool {
        self.pool.get().await.is_ok()
    }
    fn storage_mode(&self) -> &'static str {
        "postgres"
    }
    fn migrations_applied(&self) -> bool {
        true
    }
    fn database_configured(&self) -> bool {
        true
    }
    fn database_pool_in_use(&self) -> u32 {
        0
    }
}

#[tokio::test]
async fn owned_agent_blob_second_physical_chunk_is_withheld_after_real_session_expiry() {
    fixture_step(Box::pin(owned_consumer_blob_two_chunk_expiry_scenario())).await;
}

#[tokio::test]
async fn owned_agent_blob_authority_dependency_failure_preserves_503_and_yields_no_bytes() {
    fixture_step(Box::pin(owned_consumer_blob_issuer_unavailable_scenario())).await;
}

// These supplementary native tests reuse real accepted control/content history
// and the original exact-token issuer fixture. The AA helper explicitly imports
// signed native fixture records; it is not normal Coauth issuance evidence.
// No provider runs here. Main's physical provider/journal boundary has its own
// acceptance obligations, independent of these PostgreSQL preparation tests.
struct NativeReplyPreparationFixture {
    original: OwnedConsumerFixture,
    _http: OwnedConsumerHttpFixture,
    head: coland_storage::AuthorityCommitTransaction,
    strand: arkret_wire::StrandId,
    source: arkret_wire::CommittedEventFullView,
    input: coland_storage::AccountContentDeliveryInput,
}

#[tokio::test]
async fn native_public_reply_unreserved_guard_uses_exact_accepted_source() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    fixture_step(fixture_future(|| async {
        let fixture = Box::pin(native_reply_preparation_fixture(
            None,
            true,
            jiff::SignedDuration::from_hours(1),
        ))
        .await;
        let before =
            owned_consumer_footprint(&fixture.original.pool, &fixture.source.event.require_realm_id().expect("Realm fixture")).await;
        let guard = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL)
            .await
            .unwrap();
        assert!(guard.permits_handoff());
        guard.finish().await.unwrap();
        assert!(
            before
                == owned_consumer_footprint(&fixture.original.pool, &fixture.source.event.require_realm_id().expect("Realm fixture"))
                    .await
        );
        let mut substituted = fixture.input.clone();
        substituted.committed_events.clear();
        native_reply_refused_unchanged(&fixture, &substituted, ParticipationBits::ALL).await;
        let accepted = PgAuthorityCommitStore {
            pool: fixture.original.pool.clone(),
        }
        .committed_event(&fixture.source.event.event_id)
        .await
        .unwrap()
        .unwrap();
        let accepted = arkret_wire::CommittedEventFullView {
            event: accepted.event,
            commit: accepted.commit,
        };
        accepted.validate_shape().unwrap();
        assert!(
            accepted == fixture.source,
            "the source remains the original complete accepted Event/Commit"
        );
        let revised = Box::pin(native_reply_human_scoped_request(
            &fixture.original.pool, &fixture.head, Some(&fixture.head),
            EventKind::MessageRevise, fixture.source.event.scope_ref.clone(),
            arkret_wire::ActorId::account(fixture.original.founder.clone()),
            serde_json::json!({"message_id":arkret_wire::MessageId::from_event_id(&fixture.source.event.event_id),
                "creation_context":{"created_by":fixture.source.event.actor_id,"created_at":arkret_canonical::format_timestamp_canonical(fixture.source.event.created_at),"strand_id":fixture.source.event.payload["strand_id"]},"content":{"kind":"ak.content.text","body":"Current accepted replacement","format":"plain"}}),
        )).await;
        fixture_commit_step(&fixture.original.pool, revised).await.unwrap();
        // The original accepted Create and issuer material are unchanged;
        // the authoritative Message current now covers a different revision.
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
    }))
    .await;
}

#[tokio::test]
async fn native_public_reply_quota_or_unknown_future_fields_never_consume() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    fixture_step(fixture_future(|| async {
        for constraints in [
            serde_json::json!([{"constraint_kind":"quota","constraint_subkind":"rate","effect":"allow",
                "max_operation_count":1,"period":"P1D","constraint_scope":"per_realm"}]),
            serde_json::json!([{"constraint_kind":"field_access","effect":"allow","allowed_write_fields":["metadata.title"]}]),
        ] {
            let fixture = Box::pin(native_reply_preparation_fixture(Some(constraints), true, jiff::SignedDuration::from_hours(1))).await;
            let footprint = owned_consumer_footprint(&fixture.original.pool, &fixture.source.event.require_realm_id().expect("Realm fixture")).await;
            assert_eq!(footprint["extra"]["quota"], serde_json::json!([]));
            assert_eq!(footprint["extra"]["quota_consumptions"], serde_json::json!([]));
            native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
        }
        let fixture=Box::pin(native_reply_preparation_fixture(None,true,jiff::SignedDuration::from_hours(1))).await;
        let guard=native_reply_preparation_step(&fixture,&fixture.input,ParticipationBits::ALL).await.unwrap();
        assert!(guard.permits_handoff());guard.finish().await.unwrap();
        let denying=Box::pin(owned_consumer_root_grant(&fixture.original,&fixture.head,
            &arkret_wire::ActorId::account(fixture.original.controller.history.account.clone()),
            &["ak.message.create"],serde_json::json!([{"kind":"realm","realm_id":fixture.source.event.require_realm_id().expect("Realm fixture")}]),
            Some(serde_json::json!([{"constraint_kind":"scope_limitation","effect":"deny",
                "denied_strand_ids":[fixture.strand]}])))).await;
        fixture_commit_step(&fixture.original.pool,denying).await.unwrap();
        native_reply_refused_unchanged(&fixture,&fixture.input,ParticipationBits::ALL).await;
    })).await;
}

#[tokio::test]
async fn native_public_reply_execute_serve_and_public_participation_are_independent() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    use coland_storage::AgentParticipationStore;
    fixture_step(fixture_future(|| async {
        for operation in ["execute", "serve"] {
            let fixture = Box::pin(native_reply_preparation_fixture(None, true, jiff::SignedDuration::from_hours(1))).await;
            let guard = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL).await.unwrap();
            assert!(guard.permits_handoff()); guard.finish().await.unwrap();
            native_reply_policy_deny(&fixture, operation).await;
            native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
        }
        let fixture = Box::pin(native_reply_preparation_fixture(None, true, jiff::SignedDuration::from_hours(1))).await;
        let mut deployment = ParticipationBits::ALL;
        deployment.third_party_mention_delivery_allowed = false;
        native_reply_refused_unchanged(&fixture, &fixture.input, deployment).await;
        let realm = &fixture.source.event.require_realm_id().expect("Realm fixture");
        assert!(coland_storage_postgres::PgAgentParticipationStore { pool: fixture.original.pool.clone() }
            .compare_and_swap_selection(serde_json::json!({"agent_id":fixture.original.agents[0].account.principal_id,
                "scope_kind":"realm","scope_key":format!("realm:{realm}"),"realm_id":realm,
                "scope":{"kind":"realm","realm_id":realm},"version":3,"message_creation_allowed":false,
                "reaction_addition_allowed":false,"reaction_removal_allowed":false,"third_party_mention_delivery_allowed":true,"acting_on_behalf_allowed":false}),2)
            .await.unwrap());
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
        assert!(coland_storage_postgres::PgAgentParticipationStore {pool:fixture.original.pool.clone()}
            .compare_and_swap_selection(serde_json::json!({"agent_id":fixture.original.agents[0].account.principal_id,
                "scope_kind":"realm","scope_key":format!("realm:{realm}"),"realm_id":realm,
                "scope":{"kind":"realm","realm_id":realm},"version":4,"message_creation_allowed":true,
                "reaction_addition_allowed":false,"reaction_removal_allowed":false,"third_party_mention_delivery_allowed":true,"acting_on_behalf_allowed":false}),3)
            .await.unwrap());
        let restored=native_reply_preparation_step(&fixture,&fixture.input,ParticipationBits::ALL).await.unwrap();
        assert!(restored.permits_handoff());restored.finish().await.unwrap();
        let guard = Box::pin(fixture.original.controller.admit_founding_device(
            &PgPersistenceStore::new(fixture.original.pool.clone()))).await.unwrap();
        let request = Box::pin(ordinary_realm::source_request(&fixture.original.pool,
            agent_mode_request(&fixture.head, "private", Some(arkret_wire::CurrentRevision {
                commit_id:fixture.original.head.commit.commit_id.clone(),
                stream_position:fixture.original.head.commit.stream_position,
            }), &fixture.original.controller, &fixture.original.agents[0].account, &guard))).await;
        fixture_commit_step(&fixture.original.pool, request).await.unwrap();
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
    })).await;
}

#[tokio::test]
async fn native_public_reply_caller_membership_and_controller_upper_bound_are_required() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    fixture_step(fixture_future(|| async {
        let no_body = Box::pin(native_reply_preparation_fixture_with_body(
            None, true, jiff::SignedDuration::from_hours(1), false,
        )).await;
        // The exact original Event GET already succeeded in setup and the
        // MessageCreate grant exists. Neither substitutes for body permission.
        native_reply_refused_unchanged(&no_body, &no_body.input, ParticipationBits::ALL).await;
        let denied = Box::pin(native_reply_preparation_fixture(None, false, jiff::SignedDuration::from_hours(1))).await;
        native_reply_refused_unchanged(&denied, &denied.input, ParticipationBits::ALL).await;
        let fixture = Box::pin(native_reply_preparation_fixture(None, true, jiff::SignedDuration::from_hours(1))).await;
        let guard = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL).await.unwrap();
        assert!(guard.permits_handoff()); guard.finish().await.unwrap();
        let leave = Box::pin(ordinary_realm::source_request(&fixture.original.pool,
            ordinary_realm::next_request_for_actor(&fixture.head, EventKind::MemberState,
                arkret_wire::ActorId::account(fixture.original.founder.clone()),
                serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.original.founder.clone()),"membership":"leave"}),
                fixture.head.commit.committed_at+jiff::SignedDuration::from_millis(1)))).await;
        fixture_commit_step(&fixture.original.pool, leave).await.unwrap();
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
    })).await;
}

#[tokio::test]
async fn native_public_reply_real_session_expiry_and_accepted_key_revoke_close_handoff() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    fixture_step(fixture_future(|| async {
        let fixture = Box::pin(native_reply_preparation_fixture(
            None,
            true,
            jiff::SignedDuration::from_secs(10),
        ))
        .await;
        let guard = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL)
            .await
            .unwrap();
        assert!(guard.permits_handoff());
        let duration = std::time::Duration::try_from(
            fixture._http.grant_expires_at - arkret_canonical::Timestamp::now(),
        )
        .unwrap_or_default();
        tokio::time::sleep(duration + std::time::Duration::from_millis(1)).await;
        assert!(
            !guard.permits_handoff(),
            "the original issuer grant really expired while the cut was held"
        );
        guard.finish().await.unwrap();
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
        let fixture = Box::pin(native_reply_preparation_fixture(
            None,
            true,
            jiff::SignedDuration::from_hours(1),
        ))
        .await;
        let live = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL)
            .await
            .unwrap();
        assert!(live.permits_handoff());
        live.finish().await.unwrap();
        let request = native_reply_key_revoke_request(&fixture).await;
        fixture_agent_control_step(fixture.original.pool.clone(), request)
            .await
            .unwrap();
        native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
    }))
    .await;
}

#[tokio::test]
async fn native_public_reply_guard_holds_actual_writer_until_finish_or_cancel() {
    use arkret_models_kernel::governance::agent_participation::ParticipationBits;
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Pid {
        #[diesel(sql_type=BigInt)]
        number: i64,
    }
    fixture_step(fixture_future(|| async {
        // Original PCR lock contention must refuse without waiting while
        // the business cut is held. No caller/owner PCR proof is skipped.
        let contended = Box::pin(native_reply_preparation_fixture(None,true,jiff::SignedDuration::from_hours(1))).await;
        let mut blocker = contended.original.pool.get().await.unwrap();
        diesel::sql_query("BEGIN").execute(&mut *blocker).await.unwrap();
        diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE")
            .bind::<diesel::sql_types::Text,_>(contended.original.controller.unit.transactions[0].event.require_realm_id().expect("Realm fixture").as_str())
            .execute(&mut *blocker).await.unwrap();
        let error = match native_reply_preparation_step(&contended,&contended.input,ParticipationBits::ALL).await {
            Err(error) => error,
            Ok(guard) => {drop(guard);panic!("PCR contention cannot return an unheld authority guard");}
        };
        assert!(matches!(error,coland_storage::PersistenceError::Conflict(ref code)
            if code.starts_with("revision_unavailable:")));
        let mut probe = contended.original.pool.get().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5),async {
            loop {
                diesel::sql_query("BEGIN").execute(&mut *probe).await.unwrap();
                let released = diesel::sql_query("SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE NOWAIT")
                    .bind::<diesel::sql_types::Text,_>(contended.source.event.require_realm_id().expect("Realm fixture").as_str())
                    .execute(&mut *probe).await.is_ok();
                diesel::sql_query("ROLLBACK").execute(&mut *probe).await.unwrap();
                if released {break;}
                tokio::task::yield_now().await;
            }
        }).await.expect("refused acquire releases the complete business cut");
        diesel::sql_query("ROLLBACK").execute(&mut *blocker).await.unwrap();
        drop(probe);drop(blocker);
        let guard = native_reply_preparation_step(&contended,&contended.input,ParticipationBits::ALL).await.unwrap();
        assert!(guard.permits_handoff());guard.finish().await.unwrap();
        for (cancel,pcr_writer) in [(false,false),(true,false),(false,true),(true,true)] {

            let fixture = Box::pin(native_reply_preparation_fixture(None, true, jiff::SignedDuration::from_hours(1))).await;
            let leave = Box::pin(ordinary_realm::source_request(&fixture.original.pool,
                ordinary_realm::next_request_for_actor(&fixture.head,EventKind::MemberState,
                    arkret_wire::ActorId::account(fixture.original.controller.history.account.clone()),
                    serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.original.controller.history.account.clone()),"membership":"leave"}),
                    fixture.head.commit.committed_at+jiff::SignedDuration::from_millis(1)))).await;
            let revoke = native_reply_key_revoke_request(&fixture).await;
            let guard = native_reply_preparation_step(&fixture, &fixture.input, ParticipationBits::ALL).await.unwrap();
            assert!(guard.permits_handoff());
            let mut conn = fixture.original.pool.get().await.unwrap();
            let holders = diesel::sql_query("SELECT DISTINCT pid::bigint AS number FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
                .load::<Pid>(&mut *conn).await.unwrap();
            assert!(!holders.is_empty());
            let pool = fixture.original.pool.clone();
            let writer = tokio::spawn(async move {
                if pcr_writer {fixture_agent_control_step(pool,revoke).await.unwrap();}
                else {fixture_commit_step(&pool,leave).await.unwrap();}
            });
            struct Cancel(tokio::task::AbortHandle);
            impl Drop for Cancel {fn drop(&mut self) {self.0.abort();}}
            let _cancel = Cancel(writer.abort_handle());
            tokio::time::timeout(std::time::Duration::from_secs(5),async {
                loop {
                    let mut blocked = false;
                    for holder in &holders {
                        let waiting = diesel::sql_query("SELECT COUNT(*)::bigint AS number FROM pg_stat_activity s WHERE $1::bigint::integer=ANY(pg_blocking_pids(s.pid)) AND s.wait_event_type='Lock' AND s.query LIKE '%FROM realm_authorities WHERE realm_id=$1 FOR UPDATE%' AND EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=s.pid AND l.locktype IN ('tuple','transactionid') AND NOT l.granted)")
                            .bind::<BigInt,_>(holder.number).get_result::<Pid>(&mut *conn).await.unwrap();
                        blocked |= waiting.number>0;
                    }
                    if blocked {break;}
                    assert!(!writer.is_finished()); tokio::task::yield_now().await;
                }
            }).await.expect("actual current writer waits for the original native preparation holder");
            assert!(!writer.is_finished()); assert!(guard.permits_handoff()); drop(conn);
            if cancel {drop(guard);} else {guard.finish().await.unwrap();}
            tokio::time::timeout(std::time::Duration::from_secs(5),writer).await.unwrap().unwrap();
            native_reply_refused_unchanged(&fixture, &fixture.input, ParticipationBits::ALL).await;
        }
    })).await;
}

#[tokio::test]
async fn agent_content_session_preserves_explicit_empty_key_constraints() {
    fixture_step(fixture_future(|| async {
        let (fixture, _) = fixture_future(|| {
            owned_consumer_fixture_with_prepared_scope(1, false, false, Vec::new().into())
        })
        .await;
        let request = content_session_request(&fixture, None);
        let store = coland_storage_postgres::PgAgentStore {
            pool: fixture.pool.clone(),
        };
        let provision =
            coland_storage::AgentStore::get(&store, request.agent_account_id.principal_id.as_str())
                .await
                .unwrap()
                .unwrap()
                .requested_scope
                .unwrap();
        assert_eq!(provision["constraints"], serde_json::json!([]));
        let source = content_session_source(&fixture.pool, &request)
            .await
            .unwrap();
        assert_eq!(source.granted_scope, request.requested_scope);
        assert!(source.matches_request(&request));
    }))
    .await;
}

#[tokio::test]
async fn agent_content_session_membership_needs_no_literal_grant_and_rechecks_withdrawal() {
    fixture_step(fixture_future(|| async {
        let fixture = boxed_owned_consumer_fixture(1).await;
        let pool = &fixture.pool;
        let mut request = content_session_request(&fixture, None);
        let first = content_session_source(pool, &request).await.unwrap();
        assert_eq!(first.granted_scope, request.requested_scope);
        assert!(first.capability_grant_refs.is_empty());
        assert!(first.policy_refs.is_empty());
        assert!(first.matches_request(&request));

        {
            use diesel::sql_types::{Jsonb, Text};
            use diesel_async::RunQueryDsl;
            let agent_store = coland_storage_postgres::PgAgentStore { pool: pool.clone() };
            let original = coland_storage::AgentStore::get(&agent_store, request.agent_account_id.principal_id.as_str()).await.unwrap().unwrap().requested_scope.unwrap();
            assert!(original.get("constraints").is_none());
            let mut changed = original.clone();
            changed["actions"].as_array_mut().unwrap().push(serde_json::json!("ak.object.read_history"));
            let mut conn = pool.get().await.unwrap();
            diesel::sql_query("UPDATE agent_principals SET requested_scope=$2 WHERE id=$1")
                .bind::<Text,_>(request.agent_account_id.principal_id.as_str()).bind::<Jsonb,_>(&changed).execute(&mut *conn).await.unwrap();
            drop(conn);
            assert!(content_session_source(pool, &request).await.is_err(), "private scope bytes must match the signed immutable provision digest");
            let mut conn = pool.get().await.unwrap();
            diesel::sql_query("UPDATE agent_principals SET requested_scope=$2 WHERE id=$1")
                .bind::<Text,_>(request.agent_account_id.principal_id.as_str()).bind::<Jsonb,_>(&original).execute(&mut *conn).await.unwrap();
        }
        let at = fixture.head.commit.committed_at + jiff::SignedDuration::from_millis(1);
        let create = ordinary_realm::next_request_for_actor(
            &fixture.head, EventKind::StrandCreate,
            arkret_wire::ActorId::account(fixture.founder.clone()),
            serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":fixture.head.event.require_realm_id().expect("Realm fixture"),
                "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Content source"},"state":"active",
                "created_by":arkret_wire::ActorId::account(fixture.founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(at)}}), at);
        let create = Box::pin(ordinary_realm::source_request(pool, create)).await;
        fixture_commit_step(pool, create.clone()).await.unwrap();
        let strand = arkret_wire::StrandId::from_event_id(&create.authority_commit.event.event_id);
        request = content_session_request(&fixture, Some(strand));
        let scoped = content_session_source(pool, &request).await.unwrap();
        assert_eq!(scoped.granted_scope, request.requested_scope);
        assert!(scoped.capability_grant_refs.is_empty());
        request.requested_scope = vec![arkret_wire::CapabilityActionId::MESSAGE_CREATE.to_owned()];
        assert!(content_session_source(pool, &request).await.unwrap().granted_scope.is_empty(),
            "a read source must not become a write grant");
        request.requested_scope = first.granted_scope;
        let mut wrong = request.clone();
        wrong.controller_account_id = fixture.founder.clone();
        assert!(content_session_source(pool, &wrong).await.is_err());
        wrong = request.clone();
        wrong.resource_scope.realm_ids = vec![fixture.head.event.require_realm_id().expect("Realm fixture").clone()];
        // A known but unrepresentable selector is a bound empty ceiling,
        // not an unavailable dependency and never unrestricted content access.
        expect_content_session_current_denial(pool, &wrong).await;
        wrong.resource_scope.realm_ids.clear();
        wrong.resource_scope.strand_ids.clear();
        expect_content_session_current_denial(pool, &wrong).await;
        let leave = ordinary_realm::next_request_for_actor(
            &create.authority_commit, EventKind::MemberState,
            arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
            serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),"membership":"leave"}),
            at + jiff::SignedDuration::from_millis(1));
        let leave = Box::pin(ordinary_realm::source_request(pool, leave)).await;
        fixture_commit_step(pool, leave).await.unwrap();
        expect_content_session_current_denial(pool, &request).await;
    })).await;
}

#[tokio::test]
async fn agent_content_session_current_management_deny_blocks_membership_source() {
    fixture_step(fixture_future(|| async {
        let fixture = boxed_owned_consumer_fixture(1).await;
        let request = content_session_request(&fixture, None);
        assert_eq!(
            content_session_source(&fixture.pool, &request)
                .await
                .unwrap()
                .granted_scope,
            request.requested_scope
        );
        let policy = Box::pin(owned_consumer_policy_event(
            &fixture,
            &fixture.head,
            "deny",
            None,
        ))
        .await;
        fixture_commit_step(&fixture.pool, policy).await.unwrap();
        let refused = content_session_source(&fixture.pool, &request).await;
        assert!(refused.is_err() || refused.unwrap().granted_scope.is_empty());
    }))
    .await;
}

#[tokio::test]
async fn agent_content_session_sidecar_desired_precedes_effective_payload_access() {
    fixture_step(fixture_future(|| async {

        use coland_storage::AgentStore;
        let fixture = boxed_owned_consumer_fixture(1).await;
        let request = content_session_request(&fixture, None);
        let project_strand=Box::pin(ordinary_realm::sidecar_project_strand(&fixture.pool,&fixture.head,&fixture.founder)).await;
    let source_strand=arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
            &fixture.pool,
            &project_strand.authority_commit,
            &fixture.controller.history.account,
        ))
        .await;
        let home = &ordinary_realm::source_realm(&create);
        Box::pin(ordinary_realm::ensure_private(&fixture.pool,&create,&source_strand)).await;
        let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
        let cut = read(
            &fixture.pool,
            home,
            &sidecar,
            &fixture.controller.history.account,
        )
        .await
        .unwrap()
        .unwrap();
        let agent = &fixture.agents[0];
        assert_eq!(&agent.join.event.require_realm_id().expect("Realm fixture"), home);
        assert_eq!(agent.join.event.kind, EventKind::MemberState);
let admitted=&cut;
assert_eq!(admitted.desired_agents.len(),1);
assert_eq!(admitted.desired_agents[0].agent_account_id,agent.account);
assert_eq!(admitted.desired_agents[0].agent_join_event_ref,agent.join.event.event_id);
        let source = content_session_source(&fixture.pool, &request)
            .await
            .unwrap();
        assert_eq!(source.granted_scope, request.requested_scope);
        assert!(source.capability_grant_refs.is_empty());
        let access = coland_storage_postgres::sidecar_authority_cut::read_access(
            &fixture.pool,
            home,
            &sidecar,
            &fixture.controller.history.account,
            &fixture.controller.history.founding_device_id,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            access.1.is_empty(),
            "session issuance does not make a pending endpoint effective"
        );
        assert!(access.2.is_none());
        let evidence = Box::pin(agent._vault.state.qualified_agent_scope_evidence(&agent.endpoint))
            .await
            .unwrap();
        let details = serde_json::from_value(serde_json::json!({
            "controller_principal_id": fixture.controller.history.account.principal_id,
            "agent_key_authorization_event_id": agent.endpoint.authorization_ref.event_id,
            "realm_ids": [home], "strand_ids": [],
            "resources": {"realm_ids": [home], "strand_ids": []},
            "constraints": {"allowed_tracks": [], "allowed_data_labels": [], "allowed_endpoints": []},
            "capability_grant_ids": [], "policy_refs": [],
        })).unwrap();
        let credentials = coland_storage::AccountContentDeliveryInput {
            credential_expires_at: Some(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10)),
            agent_session_scope: Some((vec![arkret_wire::CapabilityActionId::EVENT_READ.to_owned()], details)),
            agent_endpoint: Some(agent.endpoint.clone()),
            qualified_agent_scope_evidence: Some(evidence),
            ..Default::default()
        };
        let reader = coland_storage::OwnerSidecarHistoryReader {
            holder: coland_storage::SidecarHistoryHolder::Agent {
                account: agent.account.clone(),
                controller: fixture.controller.history.account.clone(),
                credentials: Box::new(credentials),
            },
            station_history: fixture.station.history.clone(),
        };
        let store = PgAuthorityCommitStore { pool: fixture.pool.clone() };
        let target = arkret_wire::StreamRef::Realm {
            realm_id: sidecar.clone(),
        };
        assert!(
            store.owner_sidecar_history_material(&reader, &target, &fixture.station.core).await.is_err(),
            "a pending enrollment cannot sign a history basis"
        );
        let original = store.private_sidecar_originals(
            &reader, home, std::slice::from_ref(&create.authority_commit.event.event_id),
            &[], &fixture.station.core,
        ).await;
        assert!(
            !matches!(original, Ok(Some(_))),
            "an exact create id never grants an Agent an original"
        );
let leave=project_agent_change(&fixture.pool,&project_strand.authority_commit,&fixture.founder,&agent.account,None,arkret_canonical::Timestamp::now()).await;
        let disabled = read(
            &fixture.pool,
            home,
            &sidecar,
            &fixture.controller.history.account,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(disabled.desired_agents.is_empty());
assert_ne!(cut.participant_authority_digest,disabled.participant_authority_digest);
let rejoin=project_agent_change(&fixture.pool,&leave.authority_commit,&fixture.controller.history.account,&agent.account,Some(&fixture.controller_join.event.event_id),arkret_canonical::Timestamp::now()).await;
assert_ne!(agent.join.event.event_id,rejoin.authority_commit.event.event_id);
        let access = coland_storage_postgres::sidecar_authority_cut::read_access(
            &fixture.pool,
            home,
            &sidecar,
            &fixture.controller.history.account,
            &fixture.controller.history.founding_device_id,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(access.0.desired_agents.len(),1);
        assert_eq!(access.0.desired_agents[0].agent_join_event_ref,rejoin.authority_commit.event.event_id);
        assert_ne!(
            access.0.participant_authority_digest,
            admitted.participant_authority_digest
        );
        assert!(
            access.1.is_empty(),
            "enrollment alone cannot make an Agent effective"
        );
        assert!(access.2.is_none());
        let agent_store = coland_storage_postgres::PgAgentStore {
            pool: fixture.pool.clone(),
        };
        assert!(
            agent_store
                .get(fixture.agents[0].account.principal_id.as_str())
                .await
                .unwrap()
                .is_some()
        );
    }))
    .await;
}

#[tokio::test]
async fn agent_content_session_owned_grant_requires_current_source_and_never_revives_on_rejoin() {
    fixture_step(fixture_future(|| async {
        use arkret_wire::ActorId;
        let fixture = fixture_step(boxed_owned_consumer_fixture(1)).await;
        let pool = &fixture.pool;
        let realm = &fixture.head.event.require_realm_id().expect("Realm fixture");
        let controller = ActorId::account(fixture.controller.history.account.clone());
        let agent = &fixture.agents[0];
        let mut at = fixture.head.commit.committed_at + jiff::SignedDuration::from_millis(1);
        let create = ordinary_realm::next_request_for_actor(&fixture.head, EventKind::StrandCreate,
            ActorId::account(fixture.founder.clone()), serde_json::json!({"object":{
                "schema":"ak.schema.strand.v1","realm_id":realm,"tracks":{"discussion":{"primary":true,"profile":"discussion"}},
                "metadata":{"title":"Owned confirmation"},"state":"active","created_by":ActorId::account(fixture.founder.clone()),
                "created_at":arkret_canonical::format_timestamp_canonical(at)}}), at);
        let create = Box::pin(ordinary_realm::source_request(pool, create)).await;
        fixture_commit_step(pool, create.clone()).await.unwrap();
        let strand = arkret_wire::StrandId::from_event_id(&create.authority_commit.event.event_id);
        let target = serde_json::json!([{"kind":"strand","realm_id":realm,"strand_id":strand}]);
        let parent = Box::pin(owned_consumer_root_grant(&fixture, &create.authority_commit, &controller,
            &["ak.message.create"], target.clone(), None)).await;
        fixture_commit_step(pool, parent.clone()).await.unwrap();
        let mut request = content_session_request(&fixture, Some(strand));
        request.requested_scope = vec!["ak.message.create".to_owned()];
        assert!(content_session_source(pool, &request).await.unwrap().granted_scope.is_empty());
        at = parent.authority_commit.commit.committed_at + jiff::SignedDuration::from_millis(1);
        let source = arkret_models_kernel::governance::grant_constraint::IssuerAuthorityRef::OwnedAgent {
            realm_id: realm.clone(), controller_account_id: fixture.controller.history.account.clone(),
            controller_join_event_id: fixture.controller_join.event.event_id.clone(), agent_join_event_id: agent.join.event.event_id.clone(),
        };
        let granted = ordinary_realm::next_request_for_actor(&parent.authority_commit, EventKind::CapabilityGrant, controller.clone(),
            serde_json::json!({"grant":{"schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":controller,
                "subject":ActorId::account(agent.account.clone()),"actions":["ak.message.create"],"resources":target,
                "constraints":[{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0,"authority_regrant_allowed":false}],
                "issuer_authority_refs":[source],"issued_at":arkret_canonical::format_timestamp_canonical(at)}}), at);
        let mut granted = Box::pin(ordinary_realm::source_request(pool, granted)).await;
        granted.agent_grant_scope_evidence = Some(owned_consumer_grant_scope_step(agent._vault.state.clone(), agent.endpoint.clone()).await);
        fixture_commit_step(pool, granted.clone()).await.unwrap();
        let actual = content_session_source(pool, &request).await.unwrap();
        assert_eq!(actual.granted_scope, request.requested_scope);
        assert_eq!(actual.capability_grant_refs, vec![arkret_wire::GrantId::from_event_id(&granted.authority_commit.event.event_id)]);
        at += jiff::SignedDuration::from_millis(1);
        let leave = ordinary_realm::next_request_for_actor(&granted.authority_commit, EventKind::MemberState, controller.clone(),
            serde_json::json!({"member_actor_id":controller,"membership":"leave"}), at);
        let leave = Box::pin(ordinary_realm::source_request(pool, leave)).await;
        fixture_commit_step(pool, leave.clone()).await.unwrap();
        expect_content_session_current_denial(pool, &request).await;
        at += jiff::SignedDuration::from_millis(1);
        let rejoin = ordinary_realm::next_request_for_actor(&leave.authority_commit, EventKind::MemberState, controller.clone(),
            serde_json::json!({"realm_id":leave.authority_commit.event.require_realm_id().unwrap(),"member_actor_id":controller,"membership":"join"}), at);
        let rejoin = Box::pin(ordinary_realm::source_request(pool, rejoin)).await;
        fixture_commit_step(pool, rejoin).await.unwrap();
        expect_content_session_current_denial(pool, &request).await;
    })).await;
}

#[tokio::test]
async fn owned_agent_signed_current_source_is_terminal_and_issuer_can_revoke_after_leave() {
    Box::pin(owned_agent_signed_current_source_journey()).await;
}

mod authority_cases;
use authority_cases::{
    boxed_consumed_sidecar_agent,
    case_pending_sidecar_handshake_reads_keep_content_private_and_reject_stale_authority,
    case_sidecar_cut_requires_exact_controller_and_survives_source_project_leave,
    case_sidecar_eligibility_tracks_project_membership_generation,
};
mod welcome_cases;
use welcome_cases::{
    boxed_owned_welcome, confirm_welcome_audience, owned_welcome_footprint,
    owned_welcome_held_delivery_scenario,
};
mod consumption;
use consumption::consumed_sidecar_agent_scenario;
mod snapshots;
use snapshots::case_sidecar_snapshot_lists_and_scans_keep_private_stream_coordinates;
mod membership;
use membership::{
    case_administrator_can_remove_agent_without_controller_join_binding,
    case_encrypted_agent_join_rechecks_claimability_and_writes_nothing_on_refusal,
    case_ordinary_member_can_join_own_agent_without_permission_to_add_humans,
};
mod mode_changes;
use mode_changes::{
    agent_mode_controller_cas_scenario, agent_publish_policy_scenario,
    sidecar_post_tree_preserves_historical_endpoint_and_rejects_paused_self_update,
};
mod delivery_cases;
use delivery_cases::{
    case_owned_agent_delivery_holds_current_cut_until_finish_and_cancel,
    case_owned_agent_delivery_rechecks_key_expiry_after_waiting_for_producer_lock,
    case_owned_agent_delivery_rechecks_key_expiry_at_physical_handoff,
};
mod incomplete_binding;
use incomplete_binding::case_owned_agent_join_requires_complete_binding_after_active_genesis;
mod account_status;
use account_status::{
    management_append_status, management_current_for_accounts, management_signed_status,
};
mod quota;
use quota::owned_consumer_quota_scenario;
mod subscriptions;
use subscriptions::owned_consumer_subscription_scenario;
mod blob_access;
use blob_access::{
    case_owned_agent_device_messages_rechecks_owner_leave_before_signed_welcome_bytes,
    case_owned_agent_device_messages_rechecks_policy_deny_before_signed_welcome_bytes,
    owned_consumer_blob_held_writer_scenario, owned_consumer_blob_scenario,
    owned_consumer_device_flow,
};
mod socket;
use socket::{owned_consumer_remote_barrier_scenario, owned_consumer_websocket_scenario};
mod welcome_queue;
use welcome_queue::{
    case_owned_agent_device_messages_continuation_owner_leave_allocates_no_new_cut,
    case_owned_agent_device_messages_continuation_policy_deny_allocates_no_new_cut,
    claim_owned_welcome_package, owned_consumer_exact_welcome_cursor,
    owned_consumer_private_queue_cut_footprint, owned_consumer_queue_later_welcome,
    welcome_public_blobs,
};
mod blob_expiry;
use blob_expiry::{
    owned_consumer_blob_issuer_unavailable_scenario, owned_consumer_blob_two_chunk_expiry_scenario,
};
mod native_reply;
use native_reply::{
    fixture_agent_control_step, native_reply_human_scoped_request, native_reply_key_revoke_request,
    native_reply_policy_deny, native_reply_preparation_fixture,
    native_reply_preparation_fixture_with_body, native_reply_preparation_step,
    native_reply_refused_unchanged,
};
mod session_cut;
use session_cut::{
    content_session_request, content_session_source, expect_content_session_current_denial,
    project_agent_change,
};
mod current_source;
use current_source::owned_agent_signed_current_source_journey;
