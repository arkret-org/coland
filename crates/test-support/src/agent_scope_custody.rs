//! Verify delivery against the accepted Agent key and provision.
use coland_storage_postgres::PgPersistenceStore;

use super::{device_authorization_history, historical_control_source};
pub struct DeliveryScopeVault {
    pub state: coland_http::state::AppState,
    pub config: coland_http::config::KeyStoreConfig,
    pub directory: std::path::PathBuf,
}
impl Drop for DeliveryScopeVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
#[derive(Clone, Copy)]
pub struct DeliveryScopeFixture<'a> {
    pub pool: &'a coland_storage_postgres::PgPool,
    pub station: &'a historical_control_source::HistoricalControlStation,
    pub principal: &'a device_authorization_history::DeviceHistoryFixture,
    pub agent: &'a arkret_wire::AccountId,
    pub key_event: &'a arkret_wire::Event,
    pub scope: &'a arkret_models_collaboration::events_payloads::agent::AgentKeyScope,
    pub endpoint: &'a coland_storage::AgentEndpointGuard,
}

pub async fn retain_delivery_scope(
    fixture: DeliveryScopeFixture<'_>,
) -> (
    DeliveryScopeVault,
    coland_storage::VerifiedAgentScopeEvidence,
) {
    let DeliveryScopeFixture {
        pool,
        station,
        principal,
        agent,
        key_event,
        scope,
        endpoint,
    } = fixture;
    use std::sync::Arc;

    use base64::Engine as _;
    use diesel::sql_types::{Jsonb, Text};
    use diesel_async::RunQueryDsl as _;
    let directory =
        std::env::temp_dir().join(format!("arkret-delivery-vault-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&directory).unwrap();
    protect_owned_test_path(&directory, 0o700);
    let vault_path = directory.join("private-vault.enc");
    let values = std::collections::BTreeMap::from([
        (
            "COLAND_KEYSTORE_BACKEND".to_owned(),
            "encrypted_file".to_owned(),
        ),
        (
            "COLAND_KEYSTORE_PATH".to_owned(),
            vault_path.to_str().unwrap().to_owned(),
        ),
        (
            "COLAND_KEYSTORE_MASTER_KEY".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 32]>()),
        ),
    ]);
    let key_store_config = coland_http::config::KeyStoreConfig::from_values(&values).unwrap();
    let mut config = crate::app_config();
    config.public_base_url = "https://agent-delivery-cut.example/".to_owned();
    #[derive(diesel::QueryableByName)]
    struct Genesis {
        #[diesel(sql_type = Jsonb)]
        payload: serde_json::Value,
    }
    let mut connection = pool.get().await.unwrap();
    let genesis = diesel::sql_query("SELECT e.envelope->'payload' AS payload FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE e.state='committed' AND e.kind='ak.realm.create' AND c.realm_id=$1 AND c.stream_position=0")
        .bind::<Text, _>(endpoint.pcr_realm_id.as_str())
        .get_result::<Genesis>(&mut connection).await.unwrap();
    drop(connection);
    let genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(genesis.payload).unwrap();
    config.trust_domain = genesis.object.trust_domain;
    config.key_store = key_store_config.clone();
    let persistence = Arc::new(PgPersistenceStore::new(pool.clone()));
    let identity = station.install_runtime_identity(persistence.as_ref()).await;
    let verifier_store = key_store_config
        .open(coland_http::config::SERVICE_IDENTITY_KEYSTORE_APP)
        .unwrap()
        .unwrap();
    // Explicit first-owner provisioning, never an implicit request fallback.
    coland_http::config::provision_service_custody_key(&*verifier_store).unwrap();
    let state = crate::app_state_with_identity(config, persistence.clone(), identity, [83; 32])
        .with_verifier_private_keystore(Arc::from(verifier_store));
    let key =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            key_event,
        )
        .unwrap();
    assert_eq!(&key.agent_id, &agent.principal_id);
    assert_eq!(key.accountable_principal_id, principal.account.principal_id);
    assert_eq!(&key.agent_key_scope, scope);
    let evidence = Box::pin(state.qualified_agent_scope_evidence(endpoint))
        .await
        .unwrap();
    assert_eq!(evidence.authorization_event(), key_event);
    assert_eq!(
        evidence.accepted_authorization_ref(),
        &endpoint.authorization_ref
    );
    (
        DeliveryScopeVault {
            state,
            config: key_store_config,
            directory,
        },
        evidence,
    )
}

pub fn protect_owned_test_path(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = mode;
        let identity = std::process::Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        assert!(identity.status.success(), "actual test user SID lookup");
        let identity = String::from_utf8(identity.stdout).unwrap();
        let sid = identity.split(',').last().unwrap().trim().trim_matches('"');
        assert!(sid.starts_with("S-1-"), "test user SID is malformed");
        let grant = if path.is_dir() {
            format!("*{sid}:(OI)(CI)F")
        } else {
            format!("*{sid}:F")
        };
        let protection = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(grant)
            .output()
            .unwrap();
        assert!(
            protection.status.success(),
            "owned test ACL protection failed"
        );
    }
}
