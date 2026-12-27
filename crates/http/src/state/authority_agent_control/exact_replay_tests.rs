//! Actual state-port dispatcher and dedicated handlers over real PG.
//! The fixture accepts original controls through the native atomic stores;
//! it never treats a staged candidate as an accepted original. Middleware/TCP
//! authentication itself is outside this selector's proof scope.
use arkret_wire::{
    ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, Did, DidUrl, Event,
    EventAdmissionSubmission, EventKind, ScopeRef, StreamCommit,
};
use coland_services::authority_commit::AuthorityProtocolPort;
use coland_services::identity::{SessionEndpointState, SessionIdentityState};
use coland_storage::authority_ports::*;
use coland_storage::{
    AccountPk, AccountRecord, ActorProfileStore, AgentControlAdmissionWrite,
    AgentPcrGenesisAdmissionWrite, AgentProvisionAdmissionWrite, AuthorityCommitTransaction,
    IdentityStoreRegistry,
};
use coland_storage_postgres::{
    PgActorProfileStore, PgAuthorityCommitStore, PgPersistenceStore, PgPool,
};
use coland_test_support::device_authorization_history::sign_event;
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;

use crate::state::AppState;

fn seal(commit: &mut StreamCommit, method: &DidUrl) {
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(
            &arkret_canonical::canonical::unsigned_value(commit, &["commit_id", "signature"])
                .unwrap(),
        )
        .unwrap(),
    ));
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::StreamCommit,
        method.clone(),
        commit.committed_at,
        &SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit.validate_content_address().unwrap();
}

struct Fixture {
    state: AppState,
    // Own the leased external fixture until this local libtest state is dropped.
    _database_lease: Box<dyn Send + Sync>,
    pool: PgPool,
    pcr: PcrGenesisFixture,
    session: SessionIdentityState,
    method: DidUrl,
    history: arkret_models_identity::AuthenticatedServiceResolution,
    agent: arkret_wire::AccountId,
    agent_did: Did,
    delegation: String,
    provision_event_id: arkret_wire::EventId,
    genesis: Event,
    originals: Vec<(Event, StreamCommit)>,
}
impl Fixture {
    async fn new() -> Self {
        let mut config = coland_test_support::app_config();
        config.station_signing_key_seed = Some([83; 32]);
        config.seed_demo_data = false;
        let (leased_state, pool) = coland_test_support::app_state_with_pool(config.clone());
        let identity = coland_test_support::fixture_service_identity(&config);
        let commitment = leased_state
            .service_resolution_commitment()
            .as_ref()
            .clone();
        // Both crates use the same official test_default constructor. Mirror
        // every override of app_config and this fixture into the local type;
        // the accepted service identity/commitment and PG pool are unchanged.
        let local_config = crate::config::AppConfig {
            public_base_url: config.public_base_url.clone(),
            station_signing_key_seed: config.station_signing_key_seed,
            seed_demo_data: config.seed_demo_data,
            ..crate::config::AppConfig::test_default()
        };
        assert_eq!(local_config.trust_domain, config.trust_domain);
        let state = AppState::new_with_service_identity(
            local_config,
            coland_storage_postgres::Db { pool: pool.clone() },
            std::sync::Arc::new(PgPersistenceStore::new(pool.clone())),
            identity,
            commitment,
            [83; 32],
        );
        let method = DidUrl::new(
            crate::routing::federation::federation_service_signature_key_id(
                state.service_did().as_str(),
            ),
        )
        .unwrap();
        let history =
            crate::routing::system::service_resolution::current_authenticated_service_resolution(
                &state,
            )
            .await
            .unwrap();
        let mut pcr = PcrGenesisFixture::new(state.service_did());
        let mut previous = None;
        for (index, tx) in pcr.unit.transactions.iter_mut().enumerate() {
            tx.commit.previous_commit_ref = previous;
            seal(&mut tx.commit, &method);
            previous = Some(tx.commit.commit_id.clone());
            pcr.history.commits[index] = tx.commit.clone();
        }
        pcr.admit_founding_device(&PgPersistenceStore::new(pool.clone()))
            .await
            .unwrap();
        coland_test_support::sidecar_agent::controller_recovery_recipient(&pool, &pcr).await;
        let controller = &pcr.history.account;
        let persistence = PgPersistenceStore::new(pool.clone());
        let account_pk = persistence
            .accounts()
            .put(&AccountRecord {
                pk: AccountPk(0),
                principal_id: controller.principal_id.clone(),
                station_id: controller.station_id.clone(),
                localpart: "native-replay-controller".into(),
                display_name: None,
                biography: None,
                avatar_blob_ref: None,
                created_at: arkret_canonical::Timestamp::now(),
            })
            .await
            .unwrap();
        let at = arkret_canonical::Timestamp::from_millisecond(
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .ok()
        .unwrap();
        let session = SessionIdentityState {
            token_hash: "native-replay-public-fixture".into(),
            account_pk: Some(account_pk),
            actor: controller.principal_id.to_string(),
            endpoint: SessionEndpointState::HumanDevice {
                device_id: pcr.history.founding_device_id.to_string(),
            },
            audience: controller.station_id.to_string(),
            session_public_key: None,
            issuer_clock: None,
            session_grant: None,
            expires_at: at + SignedDuration::from_hours(1),
            created_at: at,
            revoked_at: None,
        };
        let birth_key = SigningKey::from_bytes(&[101; 32]);
        let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            birth_key.verifying_key().as_bytes(),
        );
        let agent_did = Did::new(format!("did:key:{multibase}")).unwrap();
        let agent = arkret_wire::AccountId::new(
            arkret_wire::project_did_to_core_id(&agent_did).unwrap(),
            state.service_core_id(),
        );
        let requested_scope_digest =
            arkret_wire::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
        let genesis_salt =
            arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let method_history_head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
        let mut create_payload = arkret_event_draft::bootstrap::build_agent_pcr_create_payload(
            arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
                agent_id: agent.principal_id.clone(),
                governance_station_id: state.service_core_id(),
                initial_resolution: arkret_models_identity::ResolutionCommitment {
                    did: agent_did.clone(),
                    method_history_head: method_history_head.clone(),
                    version_id: format!("synthetic-did-{method_history_head}"),
                },
                genesis_salt: genesis_salt.clone(),
                trust_domain: state.config().trust_domain.clone(),
                initial_join_rule: arkret_wire::JoinRule::Closed,
                initial_history_access: arkret_wire::HistoryAccess::SinceJoin,
                initial_discoverability: arkret_wire::Discoverability::Secret,
            },
        )
        .unwrap();
        let birth_transcript = serde_json::json!({
            "signature_algorithm": "Ed25519",
            "agent_id": agent.principal_id,
            "controller_account_id": controller,
            "station_id": agent.station_id,
            "genesis_salt": genesis_salt,
            "requested_scope_digest": requested_scope_digest,
        });
        let birth_jcs = arkret_canonical::canonical_json_bytes(&birth_transcript).unwrap();
        let birth_domain = arkret_wire::DomainSeparationId::AGENT_BIRTH_ANCHOR_BINDING_V1;
        let mut birth_signing_bytes = Vec::with_capacity(birth_domain.len() + 1 + birth_jcs.len());
        birth_signing_bytes.extend_from_slice(birth_domain.as_bytes());
        birth_signing_bytes.push(b'\n');
        birth_signing_bytes.extend_from_slice(&birth_jcs);
        let birth_sig = arkret_canonical::base64url_encode(
            ed25519_dalek::Signer::sign(&birth_key, &birth_signing_bytes).to_bytes(),
        );
        create_payload.birth_anchor_assertion = Some(
            arkret_models_kernel::events_payloads::realm::BirthAnchorAssertion {
                requested_scope_digest: requested_scope_digest.clone(),
                signature_algorithm: "Ed25519".to_owned(),
                signature: arkret_wire::Base64UrlString::new(birth_sig).unwrap(),
            },
        );
        let mut genesis = arkret_wire::test_support::raw_event_at(
            EventKind::RealmCreate.as_str(),
            ScopeRef::RealmGenesis,
            agent.principal_id.clone(),
            agent.station_id.clone(),
            serde_json::to_value(create_payload).unwrap(),
            at,
        )
        .unwrap();
        genesis.executed_by = Some(ActorId::account(controller.clone()));
        genesis.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
                .unwrap(),
        );
        genesis
            .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let genesis = sign_event(
            genesis,
            pcr.history.device_verification_method.clone(),
            pcr.history.founding_device_signing_seed,
        );
        let delegation = genesis.event_id.to_string();
        let provision=sign_event(arkret_wire::test_support::raw_event_for_actor_at(EventKind::AgentProvision.as_str(),
            ScopeRef::Realm {realm_id:pcr.unit.transactions[0].event.require_realm_id().expect("Realm fixture")},ActorId::account(controller.clone()),
            serde_json::json!({"schema":"ak.schema.agent_provision.v1","agent_id":agent.principal_id,"controller_principal_id":controller.principal_id,
              "principal_control_realm_id":genesis.require_realm_id().unwrap(),"agent_slug":"native-replay-agent",
              "accountability_scope":"agent_operator","requested_scope_digest":format!("sha256:{}","b".repeat(64)),"selector_visibility":"private",
              "created_at":arkret_canonical::format_timestamp_canonical(at)}),at).unwrap(),
            pcr.history.device_verification_method.clone(),pcr.history.founding_device_signing_seed);
        let application = state.authority_commits();
        let provision_tx = application
            .prepare_self_event_transaction(
                &provision,
                &state.service_core_id(),
                method.clone(),
                state.station_signing_key().as_ref(),
                at,
            )
            .await
            .unwrap();
        let profiles = PgActorProfileStore { pool: pool.clone() };
        let before = coland_test_support::native_control_source_footprint(&pool).await;
        // Neither a single signed half nor a combined wrapper may be
        // admitted through the generic Self Event protocol.
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitHttpBody;
        let provision_body = arkret_wire::EventAdmissionSubmission::new(provision.clone());
        let genesis_body = arkret_wire::EventAdmissionSubmission::new(genesis.clone());
        for wrapper in [
            serde_json::json!({"events":[provision_body,genesis_body]}),
            serde_json::json!({"provision_event":provision_body,"genesis_event":genesis_body}),
        ] {
            assert!(serde_json::from_value::<SelfAuthoritySubmitHttpBody>(wrapper).is_err());
        }
        for half in [&provision_body, &genesis_body] {
            let result = serde_json::from_value::<SelfAuthoritySubmitHttpBody>(
                serde_json::to_value(half).unwrap(),
            );
            assert!(result.is_err() || result.unwrap().into_submission(None).is_err());
        }
        for half in [&provision, &genesis] {
            let rejected = state
                .submit_self_event(&session, EventAdmissionSubmission::new(half.clone()))
                .await
                .unwrap_err();
            assert!(matches!(
                rejected,
                coland_services::ServiceError::SchemaViolation(_)
            ));
        }
        assert_eq!(
            coland_test_support::native_control_source_footprint(&pool).await,
            before
        );
        profiles
            .admit_agent_provision(AgentProvisionAdmissionWrite {
                commit: provision_tx,
                queued_at: at,
            })
            .await
            .unwrap();
        let genesis_tx = application
            .prepare_genesis_transaction(
                &genesis,
                &state.service_core_id(),
                method.clone(),
                state.station_signing_key().as_ref(),
                at,
            )
            .unwrap();
        let mut f = Self {
            state,
            _database_lease: Box::new(leased_state),
            pool,
            pcr,
            session,
            method,
            history,
            agent,
            agent_did,
            delegation,
            provision_event_id: provision.event_id,
            genesis: genesis.clone(),
            originals: Vec::new(),
        };
        f.stage(&genesis_tx).await;
        profiles
            .admit_agent_pcr_genesis(AgentPcrGenesisAdmissionWrite {
                commit: genesis_tx.clone(),
                queued_at: at,
            })
            .await
            .unwrap();
        f.originals.push((genesis, genesis_tx.commit));
        f
    }
    async fn stage(&self, tx: &AuthorityCommitTransaction) {
        let original = PgAuthorityCommitStore {
            pool: self.pool.clone(),
        }
        .committed_event(&self.pcr.history.events[1].event_id)
        .await
        .unwrap()
        .unwrap();
        let p: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(&original.event.payload).unwrap()).unwrap();
        let founding_bundle = self.pcr.history.founding_endpoint();
        let min_chain_cert_expires_at = founding_bundle
            .bundle
            .capability_certificates
            .iter()
            .map(|c| c.expires_at)
            .min();
        let expires_at = (tx.commit.committed_at + SignedDuration::from_secs(30))
            .min(p.expires_at.unwrap_or(arkret_canonical::Timestamp::MAX))
            .min(min_chain_cert_expires_at.unwrap_or(arkret_canonical::Timestamp::MAX));
        let root = arkret_models_identity::AccountDeviceSignerEvidence {
            endpoint_liveness_attestation:
                arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
                    founding_bundle.endpoint_bundle_ref.clone(),
                    original.event.event_id,
                    tx.commit.committed_at,
                    expires_at,
                    min_chain_cert_expires_at,
                    None,
                    self.method.clone(),
                    self.state.station_signing_key().as_ref(),
                )
                .unwrap(),
            service_resolution: self.history.clone(),
        };
        arkret_identity::account_device_signer_evidence::verify_historical_account_device_signer_evidence_with_bundle(
            &root,
            &founding_bundle,
            &self.pcr.history.account,
            &self.pcr.history.founding_device_id,
        )
        .unwrap();
        let dependency = arkret_models_identity::AgentSignerDependency::AccountDevice {
            signer_resolution_evidence_ref: root.signer_evidence_ref().unwrap(),
            account_device_signer_evidence: root.into(),
        };
        PgAuthorityCommitStore {
            pool: self.pool.clone(),
        }
        .stage_agent_control_source(
            &arkret_wire::CommittedEventFullView {
                event: tx.event.clone(),
                commit: tx.commit.clone(),
            },
            &dependency,
            &self.history,
        )
        .await
        .unwrap();
    }
    fn control(&self, kind: EventKind, payload: serde_json::Value) -> Event {
        let at = arkret_canonical::Timestamp::from_millisecond(
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .ok()
        .unwrap();
        let mut event = arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            ScopeRef::Realm {
                realm_id: self.genesis.require_realm_id().unwrap().clone(),
            },
            ActorId::account(self.agent.clone()),
            payload,
            at,
        )
        .unwrap();
        event.executed_by = Some(ActorId::account(self.pcr.history.account.clone()));
        event.authorization_ref =
            Some(arkret_wire::AuthorizationRef::new(self.delegation.clone()).unwrap());
        sign_event(
            event,
            self.pcr.history.device_verification_method.clone(),
            self.pcr.history.founding_device_signing_seed,
        )
    }
    async fn accept(&mut self, event: Event) {
        let at = arkret_canonical::Timestamp::from_millisecond(
            arkret_canonical::Timestamp::now().as_millisecond(),
        )
        .ok()
        .unwrap();
        let tx = self
            .state
            .authority_commits()
            .prepare_self_event_transaction(
                &event,
                &self.state.service_core_id(),
                self.method.clone(),
                self.state.station_signing_key().as_ref(),
                at,
            )
            .await
            .unwrap();
        self.stage(&tx).await;
        PgActorProfileStore {
            pool: self.pool.clone(),
        }
        .admit_agent_control_event(AgentControlAdmissionWrite {
            commit: tx.clone(),
            queued_at: at,
            agent_runtime_key_claim: (event.kind == EventKind::AgentKeyAuthorize).then(|| {
                coland_test_support::sidecar_agent::first_runtime_key_claim(
                    &self.agent,
                    &self.pcr.history.account,
                    &self.genesis.require_realm_id().unwrap(),
                    event.created_at,
                )
            }),
        })
        .await
        .unwrap();
        self.originals.push((event, tx.commit));
    }
}

#[tokio::test]
async fn native_control_exact_replay_uses_originals_after_runtime_revocation_and_pause() {
    use arkret_models_collaboration::agent_operations::AgentLifecycleState;
    let mut f = Fixture::new().await;
    assert!(
        f.state
            .agent_principals()
            .agent(f.agent.principal_id.as_str())
            .await
            .unwrap()
            .is_none(),
        "the serving pairing pin is absent despite actual immutable provision/genesis acceptance"
    );
    // The first authorization updates the projection only after the store
    // has checked the accepted controller and the Agent's exact PCR.
    let mut principal = coland_storage::AgentPrincipalRecord::new(
        f.agent.principal_id.to_string(),
        f.pcr.history.account.principal_id.to_string(),
        f.genesis.require_realm_id().unwrap().to_string(),
        AgentLifecycleState::Active,
        f.originals[0].1.committed_at,
    );
    principal.provision_event_refs = Some(serde_json::json!({
        "provision_event_id": f.provision_event_id,
        "initial_resolution": f.genesis.payload["object"]["initial_resolution"],
    }));
    f.state
        .agent_principals()
        .save_agent(principal)
        .await
        .unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let payload = coland_test_support::sidecar_agent::runtime_key_authorization(
        &f.agent_did,
        &f.pcr.history.account,
        &f.originals.last().unwrap().1.commit_id,
        at,
    );
    let authorize = coland_test_support::sidecar_agent::agent_control_event(
        &f.pcr.history,
        &f.agent,
        &f.genesis.require_realm_id().unwrap(),
        &f.delegation,
        payload,
        at,
    );
    f.accept(authorize).await;
    let revoke=f.control(EventKind::AgentKeyRevoke,serde_json::json!({"agent_id":f.agent.principal_id,"key_id":"runtime-1","revoked_by":f.pcr.history.account.principal_id,"revoked_at":arkret_canonical::format_timestamp_canonical(at)}));
    f.accept(revoke).await;
    let pause = f.control(
        EventKind::AgentPause,
        serde_json::json!({
            "expected_commit_id": f.originals[0].1.commit_id,
            "status_changed_at": arkret_canonical::format_timestamp_canonical(at),
        }),
    );
    f.accept(pause).await;
    let paused = f
        .state
        .agent_principals()
        .agent(f.agent.principal_id.as_str())
        .await
        .unwrap()
        .expect("the accepted Agent principal is retained");
    assert_eq!(paused.state, AgentLifecycleState::Paused);
    assert_eq!(
        paused.genesis_event_id().as_ref(),
        Some(&f.genesis.event_id)
    );
    assert_eq!(
        paused.controller_principal_id,
        f.pcr.history.account.principal_id.as_str()
    );
    let before = coland_test_support::native_control_source_footprint(&f.pool).await;
    for (event, commit) in &f.originals {
        if event.kind == EventKind::RealmCreate {
            let rejected = f
                .state
                .submit_self_event(&f.session, EventAdmissionSubmission::new(event.clone()))
                .await
                .unwrap_err();
            assert!(matches!(
                rejected,
                coland_services::ServiceError::SchemaViolation(_)
            ));
            continue;
        }

        let outcome = f
            .state
            .submit_self_event(&f.session, EventAdmissionSubmission::new(event.clone()))
            .await
            .unwrap();
        assert!(
            matches!(outcome,AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Duplicate,commit:ref original} if original==commit)
        );
    }
    assert_eq!(
        coland_test_support::native_control_source_footprint(&f.pool).await,
        before
    );
    let (event, _) = f.originals.last().unwrap();
    let mut changed = event.clone();
    changed
        .payload
        .insert("expected_status".into(), serde_json::json!("paused"));
    let error = f
        .state
        .submit_self_event(&f.session, EventAdmissionSubmission::new(changed))
        .await
        .unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::EventIdDigestMismatch)
    );
    let mut foreign = f.session.clone();
    foreign.audience = "ak:did_core:web:other-station.example".into();
    assert!(
        f.state
            .submit_self_event(&foreign, EventAdmissionSubmission::new(event.clone()))
            .await
            .is_err()
    );
    assert_eq!(
        coland_test_support::native_control_source_footprint(&f.pool).await,
        before
    );
    // A fresh controller-signed resume follows the registered transition even
    // after runtime-key revocation. Only its exact retry is a duplicate.
    let fresh = f.control(
        EventKind::AgentResume,
        serde_json::json!({
            "expected_commit_id": f.originals.last().unwrap().1.commit_id,
            "status_changed_at": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }),
    );
    let request = EventAdmissionSubmission::new(fresh.clone());
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = f
        .state
        .submit_self_event(&f.session, request.clone())
        .await
        .unwrap()
    else {
        panic!("fresh controller resume must commit")
    };
    assert_eq!(commit.event_ref, fresh.event_id);
    let resumed = coland_test_support::native_control_source_footprint(&f.pool).await;
    assert_ne!(resumed, before);
    let retry = f
        .state
        .submit_self_event(&f.session, request)
        .await
        .unwrap();
    assert!(matches!(retry, AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Duplicate, commit: ref original
    } if original == &commit));
    assert_eq!(
        coland_test_support::native_control_source_footprint(&f.pool).await,
        resumed
    );
}

async fn complete_database_digest(pool: &PgPool) -> serde_json::Value {
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Table {
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
    }
    #[derive(diesel::QueryableByName)]
    struct Rows {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let tables = diesel::sql_query(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .get_results::<Table>(&mut conn)
    .await
    .unwrap();
    let mut result = serde_json::Map::new();
    for table in tables {
        let name = table.name.replace('"', "\"\"");
        let rows = diesel::sql_query(format!("SELECT COALESCE(jsonb_agg(value ORDER BY value::text),'[]'::jsonb) AS value FROM (SELECT to_jsonb(t) AS value FROM \"{name}\" t) r"))
            .get_result::<Rows>(&mut conn).await.unwrap();
        result.insert(table.name, serde_json::json!({"count":rows.value.as_array().unwrap().len(),"digest":arkret_canonical::canonical_sha256(&rows.value).unwrap()}));
    }
    serde_json::Value::Object(result)
}

#[tokio::test]
async fn accepted_agent_pcr_rejects_every_independent_handoff_entry_without_effects() {
    use arkret_models_kernel::authority_commit::{
        PeerAuthorityForwardEventRequestBody, PrivateHandoffManifest,
    };
    use arkret_wire::{
        CommitStreamHead, DetachedSignatureContext, Hash, RealmAuthorityHandoff,
        RealmAuthorityHandoffId,
    };
    let mut f = Fixture::new().await;
    let store = PgAuthorityCommitStore {
        pool: f.pool.clone(),
    };
    let tail = &f.originals.last().unwrap().1;
    let current = store
        .current_authority(&f.genesis.require_realm_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.generation, 0);
    assert_eq!(current.service_id, f.agent.station_id);
    assert_eq!(f.agent.station_id, f.pcr.history.account.station_id);
    let change = f.control(
        EventKind::RealmGovernanceStationChange,
        serde_json::json!({
            "expected_governance_generation":"0","expected_realm_stream_commit_id":tail.commit_id,
            "new_governance_station_id":"ak:did_core:web:other.example"
        }),
    );
    arkret_event_draft::validate_event_for_submit(&change).unwrap();
    let submission = EventAdmissionSubmission::new(change.clone());
    let transaction = f
        .state
        .authority_commits()
        .prepare_self_event_transaction(
            &change,
            &f.state.service_core_id(),
            f.method.clone(),
            f.state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap();
    let before = complete_database_digest(&f.pool).await;
    let error = f
        .state
        .submit_self_event(&f.session, submission.clone())
        .await
        .unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::FailedPrecondition)
    );
    assert!(
        error.to_string().contains("failed_precondition")
            && error.to_string().contains("Agent PCR"),
        "{error}"
    );
    let error = store
        .admit_pcr_governance_change(&transaction)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    let peer = coland_services::authority_commit::AuthenticatedPeerContext {
        source_service_id: f.agent.station_id.clone(),
        replay_receipt: None,
    };
    let forward = PeerAuthorityForwardEventRequestBody::new(submission, None, None, None).unwrap();
    let error = super::super::authority_pcr::admit_forwarded(&f.state, &peer, &forward)
        .await
        .unwrap_err();
    assert_eq!(
        error.conflict_code(),
        Some(coland_storage::ConflictCode::FailedPrecondition)
    );
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    let error = store.export_pcr_private_state(&f.agent).await.unwrap_err();
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    // Complete format/inventory, but the exact genesis is a genuinely accepted
    // Agent original. Policy must reject before looking at or inserting rows.
    let mut tables = serde_json::Map::new();
    for table in [
        "accounts",
        "canonical_realms",
        "canonical_events",
        "realm_authorities",
        "stream_commits",
        "stream_commit_event_kinds",
        "realm_authority_handoffs",
        "pcr_private_handoff_imports",
        "realm_state_snapshots",
        "realm_bootstrap_current_states",
        "realm_authority_root_current_states",
        "realm_policy_bundle_current_states",
        "member_state_current_states",
        "current_state_heads",
        "current_state_versions",
        "relation_current_states",
        "governance_current_ready",
        "realm_meta",
        "principal_resolutions",
        "principal_resolution_current_states",
        "organization_pcr_genesis_sources",
        "event_approval_private_audit",
        "principal_resolution_events",
        "pcr_device_generation_current_states",
        "pcr_device_authorization_current_states",
        "pcr_device_revocations",
        "device_revoke_approvals",
        "secret_storage_rotation_needed",
        "superseded_secret_storage",
        "secret_storage_erase_receipts",
        "actor_profile_current_states",
        "actor_profile_result_versions",
        "consent_current_states",
        "consent_result_versions",
        "producer_signer_keys",
        "account_datas",
        "actor_private_events",
        "account_global_versions",
        "invite_receive_policies",
        "invite_new_source_hmac_keys",
        "invite_new_source_ledgers",
        "consent_private_effect_jobs",
        "consent_private_proxy_fences",
        "mimi_consent_correlations",
        "mimi_consent_decision_attempts",
    ] {
        tables.insert(table.into(), serde_json::json!([]));
    }
    tables["canonical_events"] = serde_json::json!([{"envelope":f.genesis}]);
    let archive = serde_json::json!({"format":"postgres-native-v1","holder_account_id":f.agent,"realm_id":f.genesis.require_realm_id().unwrap(),"tables":tables});
    let bytes = arkret_canonical::canonical_json_bytes(&archive).unwrap();
    let manifest = PrivateHandoffManifest {
        realm_id: f.genesis.require_realm_id().unwrap().clone(),
        governance_generation: 0,
        final_stream_heads_digest: Hash::new(
            arkret_canonical::canonical_sha256(&[CommitStreamHead {
                stream_ref: tail.stream_ref.clone(),
                stream_position: tail.stream_position,
                commit_id: tail.commit_id.clone(),
            }])
            .unwrap(),
        )
        .unwrap(),
        nonce: arkret_canonical::base64url_encode([9u8; 32]),
        state_digest: Hash::new(arkret_canonical::sha256_digest(&bytes)).unwrap(),
    };
    let (_target_lease, target_pool) =
        coland_test_support::app_state_with_pool(coland_test_support::app_config());
    let target_before = complete_database_digest(&target_pool).await;
    let target = PgAuthorityCommitStore {
        pool: target_pool.clone(),
    };
    let error = target
        .import_pcr_private_state(&manifest, &bytes)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    assert_eq!(complete_database_digest(&target_pool).await, target_before);
    let material = store
        .realm_state_snapshot_material(&f.genesis.require_realm_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &material,
        f.method.clone(),
        f.state.station_signing_key().as_ref(),
        now,
    )
    .unwrap();
    let heads = material.visible_stream_heads.clone();
    let management = PrivateHandoffManifest {
        realm_id: f.genesis.require_realm_id().unwrap().clone(),
        governance_generation: 0,
        final_stream_heads_digest: Hash::new(arkret_canonical::canonical_sha256(&heads).unwrap())
            .unwrap(),
        nonce: arkret_canonical::base64url_encode([8u8; 32]),
        state_digest: Hash::new(arkret_canonical::sha256_digest(b"{}")).unwrap(),
    };
    let mut handoff = RealmAuthorityHandoff {
        private_state_digest: management.digest().unwrap().to_string(),
        mls_admission_floor_at: None,
        handoff_id: RealmAuthorityHandoffId::from_digest([0x43; 32]),
        realm_id: f.genesis.require_realm_id().unwrap().clone(),
        from_generation: 0,
        to_generation: 1,
        from_service_id: f.agent.station_id.clone(),
        to_service_id: "ak:did_core:web:other.example".parse().unwrap(),
        change_event_ref: change.event_id,
        change_commit_id: transaction.commit.commit_id,
        final_stream_heads_digest: management.final_stream_heads_digest.clone(),
        snapshot_ref: snapshot.snapshot_id.clone(),
        old_authority_signature: tail.signature.clone(),
        new_authority_acceptance_signature: tail.signature.clone(),
    };
    let core = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "handoff_id",
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.handoff_id = RealmAuthorityHandoffId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&core).unwrap(),
    ));
    let unsigned = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )
    .unwrap();
    handoff.old_authority_signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        f.method.clone(),
        now,
        f.state.station_signing_key().as_ref(),
    )
    .unwrap();
    handoff.new_authority_acceptance_signature =
        arkret_signatures::detached_object::sign_detached_object(
            &unsigned,
            DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
            DidUrl::new("did:web:other.example#authority").unwrap(),
            now,
            &SigningKey::from_bytes(&[0xb2; 32]),
        )
        .unwrap();
    handoff.validate_shape().unwrap();
    let error = store
        .install_handoff_with_private_state(
            &handoff,
            &heads,
            &snapshot.manifest().unwrap(),
            &management,
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    assert_eq!(
        store
            .current_authority(&f.genesis.require_realm_id().unwrap())
            .await
            .unwrap()
            .unwrap(),
        current
    );
    assert_eq!(complete_database_digest(&f.pool).await, before);
    // A refused transfer never freezes the real Agent. A subsequent native
    // controller lifecycle write and its immutable retry remain available.
    let at = arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now());
    let pause = f.control(
        EventKind::AgentPause,
        serde_json::json!({
            "expected_commit_id": f.originals[0].1.commit_id,
            "status_changed_at": at,
        }),
    );
    let pause_transaction = f
        .state
        .authority_commits()
        .prepare_self_event_transaction(
            &pause,
            &f.state.service_core_id(),
            f.method.clone(),
            f.state.station_signing_key().as_ref(),
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap();
    // Adversarial persisted tuples do not turn a fixed Agent into a mobile
    // authority. The mutation itself is outside the zero-effect measurement.
    for (service, generation) in [
        ("ak:did_core:web:other.example", 0_i64),
        (f.agent.station_id.as_str(), 1_i64),
    ] {
        use diesel::sql_types::{BigInt, Text};
        use diesel_async::RunQueryDsl;
        let mut conn = f.pool.get().await.unwrap();
        diesel::sql_query(
            "UPDATE realm_authorities SET service_id=$2,generation=$3,last_handoff_ref=CASE WHEN $3>0 THEN $4 ELSE NULL END WHERE realm_id=$1",
        )
        .bind::<Text, _>(f.genesis.require_realm_id().unwrap().as_str())
        .bind::<Text, _>(service)
        .bind::<BigInt, _>(generation)
        .bind::<Text, _>(RealmAuthorityHandoffId::from_digest([0xd4; 32]).as_str())
        .execute(&mut conn)
        .await
        .unwrap();
        drop(conn);
        let corrupted = complete_database_digest(&f.pool).await;
        let error = store
            .current_authority(&f.genesis.require_realm_id().unwrap())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Agent PCR"), "{error}");
        let error = PgActorProfileStore {
            pool: f.pool.clone(),
        }
        .admit_agent_control_event(AgentControlAdmissionWrite {
            commit: pause_transaction.clone(),
            queued_at: arkret_canonical::Timestamp::now(),
            agent_runtime_key_claim: None,
        })
        .await
        .unwrap_err();
        assert!(error.to_string().contains("Agent PCR"), "{error}");
        assert_eq!(complete_database_digest(&f.pool).await, corrupted);
    }
    {
        use diesel::sql_types::Text;
        use diesel_async::RunQueryDsl;
        let mut conn = f.pool.get().await.unwrap();
        diesel::sql_query(
            "UPDATE realm_authorities SET service_id=$2,generation=0,last_handoff_ref=NULL WHERE realm_id=$1",
        )
        .bind::<Text, _>(f.genesis.require_realm_id().unwrap().as_str())
        .bind::<Text, _>(f.agent.station_id.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    }
    assert_eq!(complete_database_digest(&f.pool).await, before);
    f.accept(pause.clone()).await;
    let expected = f.originals.last().unwrap().1.clone();
    let after_control = complete_database_digest(&f.pool).await;
    let outcome = f
        .state
        .submit_self_event(&f.session, EventAdmissionSubmission::new(pause))
        .await
        .unwrap();
    assert!(
        matches!(outcome,AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Duplicate,commit} if commit==expected)
    );
    assert_eq!(complete_database_digest(&f.pool).await, after_control);
}

#[tokio::test]
async fn accepted_agent_rejects_private_proxy_and_effect_publication_without_effects() {
    use arkret_models_collaboration::consent_private::*;
    let f = Fixture::new().await;
    let store = PgAuthorityCommitStore {
        pool: f.pool.clone(),
    };
    let authority = store
        .current_authority(&f.genesis.require_realm_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    let tail = &f.originals.last().unwrap().1;
    let head = arkret_wire::CommitStreamHead {
        stream_ref: tail.stream_ref.clone(),
        stream_position: tail.stream_position,
        commit_id: tail.commit_id.clone(),
    };
    let before = complete_database_digest(&f.pool).await;
    // A structural candidate is not an accepted Agent Device/session. The
    // fixed-PCR eligibility gate must reject before any remote lookup or
    // downstream device gate can confer such a capability.
    let context = ConsentPrivateContext::HolderSession(ConsentPrivateHolderSessionContext {
        kind: ConsentPrivateHolderSessionContextKind::HolderSession,
        actor_id: ActorId::account(f.agent.clone()),
        device_id: f.pcr.history.founding_device_id.clone(),
    });
    let command = ConsentPrivateCommand::List(ConsentPrivateListCommand {
        kind: ConsentPrivateListCommandKind::List,
        body: arkret_models_collaboration::consent_private::ConsentPrivateListBody {
            cursor: None,
            limit: None,
        },
    });
    let error = crate::routing::consent_private::execute(&f.state, &f.agent, context, command)
        .await
        .unwrap_err();
    assert_eq!(error.code, crate::error::ErrorCode::FailedPrecondition);
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    assert_eq!(complete_database_digest(&f.pool).await, before);
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let publication = ConsentPrivateEffectsPublishRequestBody {
        holder_account_id: f.agent.clone(),
        realm_id: f.genesis.require_realm_id().unwrap().clone(),
        governance_generation: 0,
        nonce: arkret_canonical::base64url_encode([0xe9; 32]),
        effective_stream_head: head.clone(),
        evaluated_at: at,
        expires_at: at + SignedDuration::from_secs(30),
        effects: ConsentPrivateEffects {
            holder_quarantine: None,
            invite_delivery: None,
            invite_receive_policy: None,
        },
    };
    publication
        .validate_for_authority(
            &f.agent.station_id,
            &f.agent.station_id,
            &f.genesis.require_realm_id().unwrap(),
            &authority.service_id,
            0,
            at,
        )
        .unwrap();
    let error = f
        .state
        .consent_requests()
        .project_consent_effect_publication(
            &publication,
            &f.agent.station_id,
            &f.agent.station_id,
            &authority,
            &head,
        )
        .await
        .err()
        .expect("fixed Agent publication must be refused");
    assert!(error.to_string().contains("Agent PCR"), "{error}");
    assert!(
        matches!(&error, coland_storage::PersistenceError::Conflict(detail)
        if detail.starts_with("failed_precondition:"))
    );
    assert_eq!(complete_database_digest(&f.pool).await, before);
}
