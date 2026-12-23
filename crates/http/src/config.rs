/// Reserved file in the root of the shared Tus staging directory.
pub const TUS_VOLUME_MARKER: &str = ".coland-tus-volume";
pub const SERVICE_IDENTITY_KEYSTORE_APP: &str = "coland.service-identity";
/// Explicitly provisioned Service secret; runtime paths only load this key.
pub const SERVICE_CUSTODY_KEY_REF: &str = "coland:service:scope-custody:v1";
pub const CONFIGURED_SIGNING_KEY_REF: &str = "secret:COLAND_STATION_SIGNING_KEY";

/// Explicit provisioning only. Runtime requests must never call this helper
/// or infer a new deployment from the absence of private evidence rows.
pub fn provision_service_custody_key(store: &dyn arkret_keystore::KeyStore) -> anyhow::Result<()> {
    use rand::RngExt as _;
    let mut bytes = zeroize::Zeroizing::new(vec![0u8; 32]);
    rand::rng().fill(bytes.as_mut_slice());
    let key = arkret_keystore::KeyBytes::new(std::mem::take(&mut *bytes));
    if !store.compare_exchange(SERVICE_CUSTODY_KEY_REF, None, key.as_ref())? {
        anyhow::bail!("Service custody key already exists; refusing to replace its original bytes");
    }
    Ok(())
}

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkret_identifiers::{DidCoreId, TrustDomainId};
use zeroize::{Zeroize, Zeroizing};

/// v1 interoperability bound for HTTP message content of a non-streaming JSON operation, from
/// `zh/conformance/scalability-constraints.md` §2.1.3. A deployment MUST NOT declare a lower
/// global value (§2.1.6): a legal 8 MiB canonical body has to stay portable across services, and
/// a federation origin cannot split batches safely if peers cap the wire below the constant.
pub const DEFAULT_MAX_REQUEST_SIZE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_TO_DEVICE_QUEUE_CAPACITY: usize = 10_000;
/// Concurrent Applet edge transactions this Station admits before it
/// sheds load. applet-integration.md 7.3 requires the excess to come back
/// as per-event `queue_full` rejections with `retry_after_ms`, not as a
/// timeout or an unbounded backlog.
pub const DEFAULT_APPLET_TRANSACTION_INFLIGHT_CAPACITY: usize = 64;
pub const PQ_HYBRID_TLS_DEPLOYMENT_PROBE_ENV: &str = "ARKRET_PQ_TLS_DEPLOYMENT_PROBE";

/// Private scheduling controls exist only on a development harness.
#[cfg(feature = "conformance-harness")]
#[derive(Clone, Debug, Default)]
pub struct ConformanceProbes {
    pub invite_delivery: Option<PathBuf>,
    pub media_release: Option<PathBuf>,
    pub signal_emission: Option<PathBuf>,
    pub cursor_emission: Option<PathBuf>,
    pub private_effects: Option<PathBuf>,
    pub agent_history_handoff: Option<std::net::SocketAddr>,
}

#[cfg(feature = "conformance-harness")]
impl ConformanceProbes {
    fn resolve(values: &BTreeMap<String, String>, development: bool) -> anyhow::Result<Self> {
        if !development {
            return Ok(Self::default());
        }
        let agent_history_handoff = env_non_empty(values, "COTEST_AGENT_HISTORY_HANDOFF")
            .map(|raw| raw.parse::<std::net::SocketAddr>())
            .transpose()?;
        anyhow::ensure!(
            agent_history_handoff.is_none_or(|addr| addr.ip().is_loopback()),
            "history timing observer requires loopback"
        );
        Ok(Self {
            invite_delivery: env_non_empty(values, "COLAND_CONFORMANCE_INVITE_DELIVERY_PAUSE_FILE")
                .map(PathBuf::from),
            media_release: env_non_empty(
                values,
                "COLAND_CONFORMANCE_MEDIA_TOKEN_RELEASE_PAUSE_FILE",
            )
            .map(PathBuf::from),
            signal_emission: env_non_empty(values, "COLAND_CONFORMANCE_SIGNAL_EMISSION_PAUSE_FILE")
                .map(PathBuf::from),
            cursor_emission: env_non_empty(values, "COLAND_CONFORMANCE_CURSOR_EMISSION_PAUSE_FILE")
                .map(PathBuf::from),
            private_effects: env_non_empty(values, "COLAND_CONFORMANCE_PRIVATE_EFFECTS_PAUSE_FILE")
                .map(PathBuf::from),
            agent_history_handoff,
        })
    }
}

/// Command-line-only startup choices supplied by the executable layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupOverrides {
    pub bind: Option<String>,
    pub first_provisioning: bool,
}

/// Durable key-custody backend used by every Coland KeyStore namespace.
#[derive(Clone, Default)]
pub enum KeyStoreConfig {
    /// No durable key custody. This is valid only for fully in-memory tests and
    /// local development; a persistent database must never use it.
    #[default]
    Disabled,
    /// Native operating-system credential storage for the current user.
    Platform,
    /// Authenticated encrypted file with a separately custodied master key.
    EncryptedFile {
        path: PathBuf,
        master_key: Arc<Zeroizing<[u8; 32]>>,
    },
}

impl fmt::Debug for KeyStoreConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => formatter.write_str("Disabled"),
            Self::Platform => formatter.write_str("Platform"),
            Self::EncryptedFile { path, .. } => formatter
                .debug_struct("EncryptedFile")
                .field("path", path)
                .field("master_key", &"<redacted>")
                .finish(),
        }
    }
}

impl KeyStoreConfig {
    /// Parse and validate key-store settings from already-resolved values.
    pub fn from_values(values: &BTreeMap<String, String>) -> anyhow::Result<Self> {
        Self::resolve(
            env_non_empty(values, "COLAND_KEYSTORE_BACKEND")
                .map(|value| value.to_ascii_lowercase())
                .as_deref(),
            env_non_empty(values, "COLAND_KEYSTORE_PATH").map(PathBuf::from),
            env_non_empty(values, "COLAND_KEYSTORE_MASTER_KEY_FILE").as_deref(),
            env_non_empty(values, "COLAND_KEYSTORE_MASTER_KEY").map(Zeroizing::new),
        )
    }

    /// Validate an already-read backend selection.
    fn resolve(
        backend: Option<&str>,
        path: Option<PathBuf>,
        master_key_file: Option<&str>,
        raw_master_key: Option<Zeroizing<String>>,
    ) -> anyhow::Result<Self> {
        let backend = backend.map(str::to_owned);
        let master_key_file = master_key_file.map(str::to_owned);

        match backend.as_deref() {
            None => {
                if path.is_some() || raw_master_key.is_some() {
                    anyhow::bail!(
                        "COLAND_KEYSTORE_BACKEND is required when encrypted-file KeyStore settings are configured"
                    );
                }
                Ok(Self::Disabled)
            }
            Some("platform") => {
                if path.is_some() || raw_master_key.is_some() {
                    anyhow::bail!(
                        "COLAND_KEYSTORE_PATH and COLAND_KEYSTORE_MASTER_KEY(_FILE) are only valid with COLAND_KEYSTORE_BACKEND=encrypted_file"
                    );
                }
                Ok(Self::Platform)
            }
            Some("encrypted_file") => {
                let path = path.ok_or_else(|| {
                    anyhow::anyhow!(
                        "COLAND_KEYSTORE_PATH is required with COLAND_KEYSTORE_BACKEND=encrypted_file"
                    )
                })?;
                if master_key_file
                    .as_ref()
                    .is_some_and(|key_path| paths_refer_to_same_file(Path::new(key_path), &path))
                {
                    anyhow::bail!(
                        "COLAND_KEYSTORE_MASTER_KEY_FILE must be separate from COLAND_KEYSTORE_PATH"
                    );
                }
                let raw_master_key = raw_master_key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "COLAND_KEYSTORE_MASTER_KEY or COLAND_KEYSTORE_MASTER_KEY_FILE is required with COLAND_KEYSTORE_BACKEND=encrypted_file"
                    )
                })?;
                use base64::Engine as _;
                let mut decoded = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD
                        .decode(raw_master_key.as_bytes())
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "COLAND_KEYSTORE_MASTER_KEY must be standard padded base64: {error}"
                            )
                        })?,
                );
                if decoded.len() != 32 {
                    anyhow::bail!(
                        "COLAND_KEYSTORE_MASTER_KEY must decode to exactly 32 bytes (got {})",
                        decoded.len()
                    );
                }
                let mut master_key = [0u8; 32];
                master_key.copy_from_slice(&decoded);
                decoded.zeroize();
                Ok(Self::EncryptedFile {
                    path,
                    master_key: Arc::new(Zeroizing::new(master_key)),
                })
            }
            Some(other) => anyhow::bail!(
                "COLAND_KEYSTORE_BACKEND must be platform or encrypted_file; got {other}"
            ),
        }
    }

    #[inline]
    pub fn is_durable(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub fn backend_name(&self) -> Option<&'static str> {
        match self {
            Self::Disabled => None,
            Self::Platform => Some("platform"),
            Self::EncryptedFile { .. } => Some("encrypted_file"),
        }
    }

    /// Open one application namespace in the configured durable backend.
    pub fn open(
        &self,
        application_id: &str,
    ) -> anyhow::Result<Option<Box<dyn arkret_keystore::KeyStore>>> {
        match self {
            Self::Disabled => Ok(None),
            Self::Platform => arkret_keystore::durable_platform_keystore(application_id)
                .map(Some)
                .map_err(|error| anyhow::anyhow!("opening platform KeyStore failed: {error}")),
            Self::EncryptedFile { path, master_key } => {
                let mut key = **master_key.as_ref();
                let store = arkret_keystore::EncryptedFileKeyStore::new(path, application_id, key);
                key.zeroize();
                store
                    .map(|store| Some(Box::new(store) as Box<dyn arkret_keystore::KeyStore>))
                    .map_err(|error| {
                        anyhow::anyhow!("opening encrypted-file KeyStore failed: {error}")
                    })
            }
        }
    }
}

fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    left == right
        || std::fs::canonicalize(left)
            .ok()
            .zip(std::fs::canonicalize(right).ok())
            .is_some_and(|(left, right)| left == right)
}

fn validate_persistence_key_store(
    database_url: Option<&str>,
    key_store: &KeyStoreConfig,
) -> anyhow::Result<()> {
    if database_url.is_some() && !key_store.is_durable() {
        anyhow::bail!(
            "DATABASE_URL requires a durable KeyStore; set COLAND_KEYSTORE_BACKEND=platform or encrypted_file"
        );
    }
    Ok(())
}

/// The four registered facts and credential of one
/// deployment-internal authenticated channel (`sync/service-http-binding.md`
/// §2.2.3).
///
/// Service identities are resolved where the channel is used rather than
/// copied here: a split Account Authority signs as this Station, so both ends
/// use this Station's service `did_core_id`. Trust domains are not collapsed:
/// the Account Authority/source domain is explicit here and the
/// Station/destination domain comes from `AppConfig::trust_domain`. The fixed
/// product-private adapter paths remain compile-time facts, while this struct
/// carries the shared per-edge secret. Operators cannot widen the credential
/// into a bearer-protected canonical path group.
#[derive(Clone)]
pub struct InternalAuthorityChannelConfig {
    /// Shared per-edge credential, byte-identical to the Account Authority's
    /// `stations[].internal_authority_shared_secret` for this Station. The
    /// same secret authenticates both directions of this one edge; it is not a
    /// general deployment bearer and grants nothing outside the fixed private
    /// adapters.
    credential: String,
    /// Account Authority/source trust domain from explicit deployment config.
    account_authority_trust_domain: TrustDomainId,
    /// Exact controller-gate operation endpoint derived from the canonical
    /// Account Authority base at startup.
    controller_gate_url: String,
    authority_url: String,
}

impl InternalAuthorityChannelConfig {
    /// The shared credential. Kept behind an accessor so it is never printed:
    /// [`std::fmt::Debug`] is implemented by hand to redact it.
    #[must_use]
    pub fn credential(&self) -> &str {
        &self.credential
    }

    pub(crate) fn operation_url(&self, path: &'static str) -> anyhow::Result<String> {
        internal_authority_operation_url(&self.authority_url, path)
    }

    /// Exact controller-gate operation endpoint bound to the Authority origin.
    #[must_use]
    pub fn controller_gate_url(&self) -> &str {
        &self.controller_gate_url
    }

    /// Account Authority trust domain bound by deployment configuration.
    #[must_use]
    pub fn account_authority_trust_domain(&self) -> &TrustDomainId {
        &self.account_authority_trust_domain
    }
}

impl std::fmt::Debug for InternalAuthorityChannelConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("InternalAuthorityChannelConfig")
            .field("credential", &"<redacted>")
            .field(
                "account_authority_trust_domain",
                &self.account_authority_trust_domain,
            )
            .field("controller_gate_url", &self.controller_gate_url)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub bind: SocketAddr,
    pub metrics_bind: SocketAddr,
    pub public_base_url: String,
    /// Explicit one-shot authorization for a new class-B deployment to mint
    /// its first service identity. The resulting DID is persisted and never
    /// copied back into configuration.
    pub first_provisioning: bool,
    /// Optional TLS certificate PEM path. When both this and
    /// [`tls_key_path`] are configured, coland starts an HTTPS listener using
    /// Salvo's rustls integration instead of plain TCP.
    pub tls_cert_path: Option<PathBuf>,
    /// Optional TLS private-key PEM path paired with [`tls_cert_path`].
    pub tls_key_path: Option<PathBuf>,
    pub database_url: Option<String>,
    pub object_storage: ObjectStorageConfig,
    /// ICE/STUN/TURN servers and credential lifetimes advertised by the
    /// RTC ice-config endpoint. No external servers are assumed.
    pub ice: IceServersConfig,
    /// LiveKit API Key/Secret for `bindings/livekit.md` §2 backend tokens.
    /// When set, the `livekit` media focus issues a standard LiveKit JWT
    /// (`HS256` over `header.payload`, signed with the API Secret) instead
    /// of failing closed. `COLAND_LIVEKIT_API_KEY` /
    /// Shared cluster only. The API key identifies LiveKit, separately
    /// from the Station verification method that signs participant bindings.
    pub livekit: LiveKitConfig,
    /// Explicit per-focus credentials. Mutually exclusive with a shared cluster.
    pub livekit_foci: BTreeMap<String, LiveKitConfig>,
    /// Offer the independent producer upload operation on an HTTPS Station.
    pub capture_blob_upload: bool,
    pub capture_host_policy: Option<std::path::PathBuf>,
    pub capture_host_inbox: Option<std::path::PathBuf>,
    pub capture_lease_inbox: Option<std::path::PathBuf>,
    /// Media token issuance configuration for this deployment.
    ///
    /// It is deliberately configuration and not Realm state: the signed
    /// `ak.realm.media_service` cell describes which foci exist and where their
    /// token endpoints are, while the signing key and TTL belong to the service
    /// those endpoints name (`media-service-binding.md` §2).
    pub media: MediaIssuerConfig,
    /// Explicit comma-separated browser origin allowlist. Wildcards are invalid
    /// because this service also exposes authenticated protocol operations.
    pub cors_allow_origin: Option<String>,
    /// Exact TCP peers allowed to attest TLS termination with a single
    /// `X-Forwarded-Proto: https`. Empty by default; proxies must overwrite it.
    pub tls_termination_proxy_ips: Vec<IpAddr>,
    /// Public Account Authority base URL advertised to browser clients in
    /// `/_arkret/describe.authentication_metadata.account_authority`. Registration,
    /// password recovery, passkey, OIDC, and email verification live there;
    /// coland consumes the resulting session grants and may expose DID provider
    /// primitives for trusted server-to-server calls.
    pub account_authority_url: Option<String>,
    /// Explicit delegation of the complete IVS lifecycle to this Station's
    /// Account Authority. Disabled deployments do not advertise or mount it.
    /// Explicit destination trust domain for signed Station -> Account
    /// Authority requests. It is independent of the older shared-secret
    /// channel: RFC 9421 transport requires this value even when that channel
    /// is absent.
    pub account_authority_trust_domain: Option<TrustDomainId>,
    /// Public assertion key delegated in this Station's signed DID inception.
    /// Changing this pin requires an authorized DID history update.
    pub account_authority_public_key_multibase: Option<String>,
    /// OAuth/OIDC `client_id` this coland deployment is registered as at the
    /// Authentication Method Provider, advertised to browser clients in
    /// `/_arkret/describe.authentication_metadata.methods[].oidc.client_id`. The web
    /// client uses it verbatim as the `client_id` in its OIDC authorize
    /// request; coauth keys clients by ULID, so this MUST be the registered
    /// client ULID (e.g. the dev `config.dev.yaml` client). When unset the
    /// OIDC method advertises no `client_id` and the client has nothing valid
    /// to fall back to.
    pub oidc_client_id: Option<String>,
    pub development_mode: bool,
    #[cfg(feature = "conformance-harness")]
    pub probes: ConformanceProbes,
    /// Typed fault-injection points for durable-workflow crash-consistency
    /// tests. Parsed once here from `COLAND_FAILPOINTS` and always empty
    /// unless `development_mode` is on. See [`crate::failpoints`].
    pub failpoints: crate::failpoints::FailpointRegistry,
    pub session_grant_introspection_url: Option<String>,
    /// Only supply bounds guaranteed across requests to this Account Authority.
    pub issuer_clock_bounds: coland_storage::session_budget::IssuerClockBounds,
    /// Fixed logout endpoint on the registered Authority origin.
    pub auth_session_logout_url: Option<String>,
    pub internal_authority_shared_secret: Option<String>,
    /// The registered deployment-internal authenticated channel between this
    /// Station and its Account Authority (`sync/service-http-binding.md`
    /// §2.2.3), or `None` when no such channel is registered.
    ///
    /// Registering the channel adopts §2.2.3's deployment premise that every
    /// proxy which decrypts or forwards its plaintext is a trusted member of
    /// the same TCB. The application does not model or inspect the proxy chain.
    pub internal_authority_channel: Option<InternalAuthorityChannelConfig>,
    /// Target-local participation ceiling, independent of controller selection.
    pub agent_participation_ceiling:
        arkret_models_kernel::governance::agent_participation::ParticipationBits,
    pub did_resolver_allow_methods: Vec<String>,
    /// Enable coland's built-in `did:webvh` provider. This is intended for
    /// ordinary self-hosted deployments and tests: coauth can discover it via
    /// `/_arkret/root/identity/describe`, register a user DID through coland, then
    /// resolve the resulting document through coland's local identity store.
    pub embedded_webvh_provider_enabled: bool,
    /// Shared bearer token required to write embedded `did:webvh` records.
    /// Read endpoints remain public because DID resolution needs them, but
    /// registration must be restricted to the trusted registration service
    /// (normally coauth).
    pub embedded_webvh_registration_bearer: Option<String>,
    /// Optional external `did:webvh` provider URL. This can point at any
    /// compatible provider. It records admin intent and is surfaced in
    /// `/identity/describe` even when the boot probe fails.
    pub external_webvh_provider_url: Option<String>,
    /// Registration credential for using the configured external WebVH
    /// service as this deployment's Service Identity Provider. When present,
    /// service identity is class-A/provider-backed and first provisioning does
    /// not require `COLAND_FIRST_PROVISIONING`.
    pub external_webvh_registration_bearer: Option<String>,
    /// Runtime liveness for the external provider. `true` only when the
    /// external provider's `/describe` probe succeeds at boot.
    pub external_webvh_provider_active: bool,
    /// Provider id coauth should preselect. When unset, coland chooses
    /// `coland.embedded` if the embedded provider is enabled, otherwise the
    /// first configured external provider.
    pub default_webvh_provider_id: Option<String>,
    /// Base64-encoded 32-byte ed25519 seed for the StationSigningAuthority
    /// signing identity (env `COLAND_STATION_SIGNING_KEY`). When `Some(_)`
    /// the worker uses a deterministic ed25519-dalek signing key derived
    /// from this seed; when `None` the worker boots with an in-process
    /// random ephemeral key and a sticky-warn log line on every signing
    /// pass, matching the [`StationSigningKeyOrigin::Ephemeral`] branch.
    ///
    /// Loading is identical to coauth's session-grant signing-key pattern
    /// — the env var holds the raw seed, base64-standard-padded; bad shape
    /// fails fast at startup with a clear error.
    pub station_signing_key_seed: Option<[u8; 32]>,
    /// Durable key custody shared by service identity, Station signing, and admin
    /// KeyStore namespaces. Signing and WebVH
    /// control secrets are addressed exclusively by the opaque KeyRefs in
    /// the verified `LocalDidCoreIdentity`; AppState neither derives a key id
    /// from the service DID nor independently mints a runtime signer.
    ///
    /// When disabled, an explicit `COLAND_STATION_SIGNING_KEY` may supply the
    /// signing secret, but WebVH control-key custody still requires a durable
    /// KeyStore. Service signing-key rotation fails closed until the WebVH
    /// history, DID document, stored identity, KeyStore, and recovery bundle
    /// can be updated as one recoverable transition.
    pub key_store: KeyStoreConfig,
    /// Federation fanout topology. The on-the-wire shape is `ak.peer.events.command.submit.v1`
    /// under `/_arkret/peer/events`; the topology only changes which peer set
    /// receives accepted Event fanout.
    ///
    /// - [`FederationFanoutTopology::Mesh`] — broadcast each accepted Event to every known peer.
    /// - [`FederationFanoutTopology::Hub`] — push only to a single configured upstream hub; rely
    ///   on the hub for outbound dissemination.
    pub federation_fanout_topology: FederationFanoutTopology,
    /// Federation peer endpoints the outbound layer considers as broadcast
    /// targets (mesh) or hub upstream (hub). The resolved form is
    /// `url|service_id|trust_domain`, where `service_id` is a `DidCoreId`.
    /// Endpoint-only entries are resolved
    /// through `/_arkret/describe`; the discovered service DID and trust
    /// domain are kept in runtime state rather than copied into deployment
    /// config. Sovereign outbound fails closed until that binding is present.
    /// Empty disables federation outbound.
    pub federation_peers: Vec<String>,
    /// Explicit onboarding trust roots for independently operated public Push
    /// Gateways.  Each entry binds one canonical HTTPS origin to the exact
    /// Gateway service DID and its current receipt assertion method/key.
    ///
    /// Env: `COLAND_TRUSTED_PUSH_GATEWAYS`, a closed JSON array.  This is not
    /// derived from `federation_peers`: that registry admits only Station peers
    /// and does not establish Push Gateway receipt trust.
    pub trusted_push_gateways: crate::push_gateway_registry::TrustedPushGatewayRegistry,
    /// G3.S0 — when true (default), `main.rs` spawns the
    /// `FederationDispatcher` background worker that drains the
    /// `federation_outbox` table and POSTs each pending row to its peer
    /// with `Idempotency-Key` + `Content-Digest` headers. Set
    /// `COLAND_FEDERATION_OUTBOUND=false` to disable for integration tests
    /// that don't want background HTTP traffic (the in-process `enqueue`
    /// path still writes outbox rows so cotest can observe the boundary).
    pub federation_outbound_enabled: bool,
    /// Maximum time the source Station waits for every affected Station to
    /// acknowledge an exact deactivation record before the mutable
    /// propagation projection becomes `incomplete`.
    /// Env: `COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS` (default 86_400_000).
    pub deactivation_propagation_window_ms: u64,
    /// Cadence of the durable SecurityRotation worker sweep in seconds.
    /// Env: `COLAND_SECURITY_ROTATION_WORKER_INTERVAL_SECONDS` (default `5`,
    /// `1..=3600`).
    pub security_rotation_worker_interval_seconds: u64,
    /// Default page size for `GET /_coland/admin/cells` and the rest of
    /// the admin paginated read surfaces when the caller omits `limit`.
    /// Env: `COLAND_ADMIN_PAGE_LIMIT` (default `100`).
    pub admin_default_page_limit: usize,
    /// Hard cap on `limit` query for the admin paginated read surfaces;
    /// requests asking for a larger page are clamped down. Defends
    /// against a misbehaving client exhausting in-memory projection state.
    /// Env: `COLAND_ADMIN_MAX_PAGE_LIMIT` (default `1000`).
    pub admin_max_page_limit: usize,
    /// Stable principal IDs allowed to call `GET /_coland/admin/{resource}` and the
    /// other production-gated admin read surfaces when `development_mode` is
    /// false. Empty (default) keeps the previous "dev-mode only" posture for
    /// these endpoints. Env: `COLAND_ADMIN_PRINCIPAL_IDS` (comma-separated).
    pub admin_principal_ids: Vec<DidCoreId>,
    /// Maximum unacknowledged to-device messages retained per
    /// `(recipient_account_id, device_id)`. Older messages beyond this
    /// capacity are dropped, and the device lost watermark is advanced so the
    /// next to-device response can carry `lost=true`.
    /// Env: `COLAND_TO_DEVICE_QUEUE_CAPACITY` (default 10_000).
    pub to_device_queue_capacity: usize,
    /// Unacknowledged MLS Welcomes per endpoint, independent of ordinary messages.
    /// Env: COLAND_MLS_WELCOME_QUEUE_CAPACITY (default 10_000).
    pub mls_welcome_queue_capacity: usize,
    /// Concurrent `ak.edge.applet.transaction.command.submit.v1` deliveries this
    /// Station processes before shedding load with `queue_full`.
    /// Env: `COLAND_APPLET_TRANSACTION_INFLIGHT_CAPACITY` (default 64).
    pub applet_transaction_inflight_capacity: usize,
    /// Rolling-24h per-principal cap on full-ciphertext key-backup downloads
    /// (`key-management.md` §7.8), validated against the range
    /// `coland_services::runtime_guards` allows.
    /// Env: `COLAND_KEY_BACKUP_DAILY_DOWNLOAD_LIMIT`.
    pub key_backup_daily_download_limit: u32,
    /// Directory holding the service-identity bundle, when the deployment
    /// provisions identity from files rather than from the database.
    /// Env: `COLAND_SERVICE_IDENTITY_BUNDLE_DIR`.
    pub service_identity_bundle_dir: Option<String>,
    /// Path to the verified-profile artifact. Absence is the feature flag:
    /// no artifact keeps the dev-mode `verified_profiles = []` invariant.
    /// Env: `COLAND_VERIFIED_PROFILES_ARTIFACT`.
    pub verified_profiles_artifact: Option<String>,
    /// Trust domain the external webvh provider's `/describe` must present.
    /// Falls back to this deployment's own trust domain when unset.
    /// Env: `COLAND_EXTERNAL_WEBVH_PROVIDER_TRUST_DOMAIN`.
    pub external_webvh_provider_trust_domain: Option<String>,
    /// Per-class rate-limit ceilings, parsed once so the enforced quota and
    /// the ceilings `describe` advertises cannot disagree.
    /// Env: `COLAND_RATE_LIMIT_*`.
    pub rate_limiter: crate::ratelimit::RateLimiterConfig,
    /// Env: `COLAND_MAX_REQUEST_SIZE`, at least the v1 interoperability
    /// floor.
    pub max_request_size_bytes: usize,
    /// Result of the deployment's PQ-hybrid TLS handshake probe.
    /// Env: `ARKRET_PQ_TLS_DEPLOYMENT_PROBE`.
    pub pq_hybrid_tls_probe: Option<String>,
    /// Bounded drain: how long a graceful shutdown waits for in-flight
    /// requests. `None` keeps the "wait indefinitely" behaviour.
    /// Env: `COLAND_SHUTDOWN_GRACE_SECS`.
    pub shutdown_grace_seconds: Option<u64>,
    /// Delay between marking `/readyz` unready (`503 shutting_down`) and
    /// calling `stop_graceful` to stop accepting new TCP connections.
    /// Env: `COLAND_READINESS_DRAIN_DELAY_SECS` (default `0`, `0..=300`).
    pub readiness_drain_delay_seconds: u64,
    /// Global bounded deadline for background workers to stop after serving
    /// ends before remaining tasks are aborted and awaited.
    /// Env: `COLAND_WORKER_DRAIN_SECS` (default `15`, `1..=300`).
    pub worker_drain_seconds: u64,
    /// Maximum physical WebSocket lifetime before bounded drain (1..=600s).
    /// Env: `COLAND_WEBSOCKET_MAX_LIFETIME_SECS`.
    pub websocket_max_lifetime_seconds: u64,
    /// Resolved `RUST_LOG` directive.
    ///
    /// Resolved here rather than by `EnvFilter::from_default_env()` so a
    /// `RUST_LOG` supplied through `--config` is honoured: the file never
    /// reaches the process environment, so the subscriber cannot find it there.
    pub log_filter: Option<String>,
    /// Env: `COLAND_LOG_FILE`. Logs are teed to this path when set.
    pub log_file: Option<PathBuf>,
    /// OpenTelemetry export settings.
    pub otel: OtelConfig,
    /// Connection-pool sizing for the Postgres backend. Held as plain values
    /// rather than `coland_storage_postgres::PoolTuning` because `coland-http`
    /// must not depend on a storage backend; `coland-server` assembles them.
    /// Env: `COLAND_DB_POOL_MAX_SIZE`.
    pub db_pool_max_size: Option<usize>,
    /// Env: `COLAND_DB_POOL_ACQUIRE_TIMEOUT_SECS`.
    pub db_pool_acquire_timeout_seconds: Option<u64>,
    /// Env: `COLAND_DB_DELIVERY_MAX_CONCURRENT`.
    pub db_delivery_max_concurrent: Option<usize>,
    /// Env: `COLAND_DB_DELIVERY_WAIT_TIMEOUT_MS`.
    pub db_delivery_acquire_timeout_ms: Option<u64>,
    /// Resumable (tus) blob upload — staging directory for in-progress
    /// upload parts before they are completed into the blob store. See
    /// spec crypto-media/media-and-blob.md §2.1.
    /// Env: `COLAND_RESUMABLE_UPLOAD_DIR` (default `./coland-resumable-uploads`).
    pub resumable_upload_dir: PathBuf,
    /// Exact deployment-public/global native Blob references. Empty is closed.
    /// Absence of a Realm association never grants public sharing by itself.
    /// Env: `COLAND_PUBLIC_BLOB_REFS`, a JSON array of canonical BlobRef values.
    pub public_blob_refs: std::collections::BTreeSet<arkret_wire::BlobRef>,
    /// Resumable (tus) blob upload — maximum lifetime of an incomplete
    /// upload part, in seconds. Expired parts are garbage-collected and
    /// never produce a referencable `blob_ref`. Advertised in
    /// `describe.limits.resumable_upload_incomplete_ttl_ms` in milliseconds.
    /// Env: `COLAND_RESUMABLE_UPLOAD_TTL_SECS` (default 86_400 = 24h).
    pub resumable_upload_incomplete_ttl_seconds: u64,
    /// Deployment trust domain id, used to bind peer authorization and
    /// recovery transcripts to this Station so the same proof bytes
    /// cannot be replayed cross-domain. Loaded from
    /// `COLAND_TRUST_DOMAIN` (must match `ak:trust_domain:<scope>`,
    /// scope = lowercase alphanumerics/dot/dash/underscore/colon ≤128 chars).
    /// This is explicit deployment identity configuration: a stable service
    /// core id cannot be reversed into a host or trust domain.
    pub trust_domain: TrustDomainId,
    /// Deployment/admin upper bound for invite/contact receive policies.
    /// Constraints can only reduce holder reachability. Loaded from
    /// `COLAND_RECEIVE_POLICY_*` env vars and advertised on ServiceDescribe.
    pub receive_policy_constraints: Option<arkret_wire::receive_policy::ReceivePolicyConstraints>,
    /// When true, `AppState::new` seeds a deterministic demo Realm
    /// (`ak:realm:<44-char event token>`), demo account (`did:web:alice.example`),
    /// and matching space_meta record on boot. Off by default so
    /// production deployments don't ship a globally-shared demo Realm
    /// that collides across federated peers. Test harnesses opt in via
    /// `test_config()` to keep their fixture IDs stable.
    /// Env: `COLAND_SEED_DEMO_DATA` (default false).
    pub seed_demo_data: bool,
    /// Enables the sovereign-enclave startup and egress security posture.
    /// Startup validates it through [`crate::security::assert_enclave_invariants`]:
    /// outbound federation OFF, DID resolver method allow-list
    /// non-empty, every outbound HTTP call gated through the shared
    /// [`crate::security`] egress validation layer.
    /// Env: `COLAND_SOVEREIGN_ENCLAVE` (default false).
    pub sovereign_enclave_enabled: bool,
    /// Explicit standard deployment opt-in. Never enabled in an enclave.
    pub mls_last_resort_enabled: bool,
    /// Host allow-list for outbound HTTP when the enclave security posture
    /// is enabled. Hosts are matched case-insensitively.
    /// Comma-separated env var
    /// `COLAND_SOVEREIGN_ENCLAVE_ALLOWED_OUTBOUND_HOSTS`.
    ///
    /// This is a read-back of the list
    /// [`crate::security::validate_url_for_egress`] enforces, not a parallel
    /// copy of it — see
    /// [`crate::security::sovereign_enclave_allowed_outbound_hosts`].
    pub sovereign_enclave_allowed_outbound_hosts: Vec<String>,
    pub egress_policy: crate::security::EgressPolicy,
    pub trust_forwarded_for: bool,
    /// P5 (5.4) — structured-logging output format. Defaults to
    /// [`LogFormat::Json`] in production (`COLAND_DEVELOPMENT_MODE=false`)
    /// and [`LogFormat::Plain`] in development. Override at any time via
    /// `COLAND_LOG_FORMAT=json|plain`. JSON output is the format on-call
    /// runbooks assume (the `runbook.md` log-search recipes use
    /// `jq`-friendly field names).
    pub log_format: LogFormat,
}

/// OpenTelemetry span export settings.
///
/// Parsed and validated with the rest of the configuration. The exporter is
/// built after `AppConfig` exists, so it has no reason to reach for the
/// process environment itself.
#[derive(Clone, Debug, PartialEq)]
pub struct OtelConfig {
    /// Env: `COLAND_OTEL_EXPORTER` — `otlp` enables export.
    pub exporter_enabled: bool,
    /// Env: `COLAND_OTEL_ENDPOINT`.
    pub endpoint: String,
    /// Env: `COLAND_OTEL_TIMEOUT_SECS`, at least 1.
    pub timeout_seconds: u64,
    /// Env: `COLAND_OTEL_SAMPLE_RATIO`, validated to `0.0..=1.0` at load.
    pub sample_ratio: f64,
    /// Env: `COLAND_OTEL_SERVICE_NAME`; the caller's default when unset.
    pub service_name: Option<String>,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            exporter_enabled: false,
            endpoint: "http://127.0.0.1:4317".to_owned(),
            timeout_seconds: 3,
            sample_ratio: 1.0,
            service_name: None,
        }
    }
}

/// Tracing-subscriber output format. See [`AppConfig::log_format`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable ANSI-decorated logs. Default in development mode.
    Plain,
    /// One JSON object per event. Default in production so
    /// log-aggregation pipelines (Loki, OpenSearch, Cloud Logging)
    /// see structured fields without bespoke parsers.
    Json,
}

impl LogFormat {
    fn from_values(
        values: &BTreeMap<String, String>,
        development_mode: bool,
    ) -> anyhow::Result<Self> {
        match values.get("COLAND_LOG_FORMAT").map(String::as_str) {
            Some("json" | "JSON") => Ok(Self::Json),
            Some("plain" | "PLAIN" | "text" | "TEXT") => Ok(Self::Plain),
            Some(_) => anyhow::bail!("COLAND_LOG_FORMAT must be json or plain"),
            None if development_mode => Ok(Self::Plain),
            None => Ok(Self::Json),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectStorageConfig {
    Local {
        root: PathBuf,
        prefix: String,
    },
    S3Compatible {
        bucket: String,
        region: String,
        endpoint: Option<String>,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        session_token: Option<String>,
        prefix: String,
        force_path_style: bool,
        allow_http: bool,
        skip_signature: bool,
    },
}

impl ObjectStorageConfig {
    pub fn local(root: impl Into<PathBuf>) -> Self {
        Self::Local {
            root: root.into(),
            prefix: String::new(),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::Local { .. } => "filesystem",
            Self::S3Compatible { .. } => "s3",
        }
    }

    pub fn log_target(&self) -> String {
        match self {
            Self::Local { root, prefix } => {
                if prefix.is_empty() {
                    root.display().to_string()
                } else {
                    format!("{}:{}", root.display(), prefix)
                }
            }
            Self::S3Compatible {
                bucket,
                endpoint,
                prefix,
                ..
            } => {
                let endpoint = endpoint.as_deref().unwrap_or("aws-region-endpoint");
                if prefix.is_empty() {
                    format!("{endpoint}/{bucket}")
                } else {
                    format!("{endpoint}/{bucket}/{prefix}")
                }
            }
        }
    }
}

/// ICE/STUN/TURN configuration advertised by
/// `POST /_arkret/self/calls/ice-configurations/resolve`. Externalized from hardcoded
/// defaults so operators can point clients at their own STUN/TURN
/// infrastructure and tune credential lifetimes per deployment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IceServersConfig {
    /// Require relay candidates on this Station.
    pub relay_only: bool,
    /// STUN server URLs advertised to clients (e.g. `stun:host:3478`).
    pub stun_urls: Vec<String>,
    /// TURN server URLs advertised to clients (e.g.
    /// `turn:host:3478?transport=udp`).
    pub turn_urls: Vec<String>,
    /// Lifetime in seconds of an issued ICE configuration / TURN
    /// credential before clients must request a refresh.
    pub ttl_seconds: u32,
    /// Lead time in seconds before `ttl_seconds` at which clients should
    /// proactively refresh the ICE configuration.
    pub refresh_lead_seconds: u32,
    /// Rotation window in seconds for the TURN shared secret. Reserved for
    /// time-windowed TURN credential derivation.
    pub turn_secret_rotation_window_seconds: u64,
    /// Optional REST-style (draft-uberti) TURN shared secret. The advertised
    /// TURN credential is `base64(HMAC-SHA256(turn_shared_secret, username))`
    /// over the `<expiry-unix>:<pseudonym>` username, so an external coturn
    /// configured with the same secret validates it. Required outside
    /// development mode whenever `COLAND_TURN_URLS` is configured.
    pub turn_shared_secret: Option<String>,
    /// Optional dedicated HMAC key for pairwise TURN pseudonym derivation
    /// (`COLAND_TURN_PSEUDONYM_SECRET`). Never falls back to the Station
    /// signing seed.
    pub turn_pseudonym_secret: Option<String>,
}

impl Default for IceServersConfig {
    fn default() -> Self {
        Self {
            relay_only: false,
            stun_urls: Vec::new(),
            turn_urls: Vec::new(),
            ttl_seconds: 300,
            refresh_lead_seconds: 75,
            turn_secret_rotation_window_seconds: 86_400,
            turn_shared_secret: None,
            turn_pseudonym_secret: None,
        }
    }
}

/// LiveKit API credentials used to mint `bindings/livekit.md` §2 backend
/// tokens (standard LiveKit JWT, `HS256` signed with the API Secret).
///
/// API keys identify backend credentials. The protocol issuer_kid remains a
/// separate verification method of the current media service.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LiveKitConfig {
    /// LiveKit API key for this execution deployment.
    pub api_key: Option<String>,
    /// LiveKit API Secret. HMAC-SHA256 signing key for the JWT. Never
    /// surfaced in any public cell, `/health`, or describe payload.
    pub api_secret: Option<String>,
    /// Shared only with the deployed LiveKit admission hook.
    pub admission_token: Option<String>,
    /// The focus URL served by the deployment with the admission hook enabled.
    pub execution_connect_url: Option<String>,
}

impl std::fmt::Debug for LiveKitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveKitConfig")
            .field("api_key", &self.api_key)
            .field("api_secret_configured", &self.api_secret.is_some())
            .field(
                "admission_token_configured",
                &self.admission_token.is_some(),
            )
            .field("execution_connect_url", &self.execution_connect_url)
            .finish()
    }
}

/// Media token issuer configuration.
///
/// `media-service-binding.md` §3 anchors an issued token by requiring the bare
/// controller of `participant_binding.issuer_kid` to equal a current-epoch
/// `ak.realm.media_service.service_id`. The key itself is this deployment's,
/// so it is configured here: putting it in the Realm cell would make an issuer
/// key rotation require a capability-holding Realm Event and would publish
/// issuer internals to every member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaIssuerConfig {
    /// DID URL (with verification-method fragment) this service signs media
    /// participant bindings with. Its bare controller MUST be a current-epoch
    /// `service_id`, which the token issuer re-checks before signing.
    pub issuer_kid: String,
    /// Issued token lifetime. `media-service-binding.md` §3 caps it at 600s and
    /// recommends 300s; the issuer clamps to the hard ceiling regardless.
    pub token_ttl_seconds: u64,
}

impl MediaIssuerConfig {
    #[cfg(any(test, feature = "test-support"))]
    fn test_default() -> Self {
        Self {
            issuer_kid: String::new(),
            token_ttl_seconds: arkret_wire::MEDIA_TOKEN_TTL_SHOULD_SECS,
        }
    }
}

/// Load the media issuer configuration. `issuer_kid` defaults to
/// `<service DID>#station-signing` at request time when unset, so a single-key
/// deployment needs no extra environment variable.
fn load_media_issuer_config(
    values: &BTreeMap<String, String>,
) -> anyhow::Result<MediaIssuerConfig> {
    let token_ttl_seconds = env_u64(values, "COLAND_MEDIA_TOKEN_TTL_SECONDS")?
        .unwrap_or(arkret_wire::MEDIA_TOKEN_TTL_SHOULD_SECS);
    anyhow::ensure!(
        token_ttl_seconds > 0,
        "COLAND_MEDIA_TOKEN_TTL_SECONDS must be positive"
    );
    Ok(MediaIssuerConfig {
        issuer_kid: env_non_empty(values, "COLAND_MEDIA_ISSUER_KID").unwrap_or_default(),
        token_ttl_seconds,
    })
}

/// Load LiveKit API credentials. The secret accepts the `_FILE` indirection
/// so operators can mount it via Kubernetes / Docker / systemd secrets.
fn load_livekit_config(values: &BTreeMap<String, String>) -> anyhow::Result<LiveKitConfig> {
    let admission_token = values.get("COLAND_LIVEKIT_ADMISSION_TOKEN").cloned();
    if let Some(token) = &admission_token {
        anyhow::ensure!(
            token.len() >= 32 && token.bytes().all(|b| b.is_ascii_graphic()),
            "COLAND_LIVEKIT_ADMISSION_TOKEN requires at least 32 visible ASCII characters"
        );
    }
    Ok(LiveKitConfig {
        api_key: env_non_empty(values, "COLAND_LIVEKIT_API_KEY"),
        api_secret: env_non_empty(values, "COLAND_LIVEKIT_API_SECRET"),
        admission_token,
        execution_connect_url: env_non_empty(values, "COLAND_LIVEKIT_EXECUTION_CONNECT_URL"),
    })
}

/// Federation fanout topology. Selected at config-load
/// time via `COLAND_FEDERATION_FANOUT_TOPOLOGY` env var (`mesh` | `hub`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(salvo::oapi::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum FederationFanoutTopology {
    /// Default — broadcast every accepted Event to every peer in
    /// [`AppConfig::federation_peers`].
    Mesh,
    /// Push to a single upstream hub. The first entry in
    /// [`AppConfig::federation_peers`] is the hub.
    Hub,
}

impl FederationFanoutTopology {
    fn from_env_value(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "hub" => Ok(Self::Hub),
            "mesh" => Ok(Self::Mesh),
            _ => anyhow::bail!("COLAND_FEDERATION_FANOUT_TOPOLOGY must be mesh or hub"),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::Hub => "hub",
        }
    }
}

/// Provenance tag for the StationSigningAuthority's signing key. Surfaced
/// on each signing pass so logs flag the dev-only ephemeral path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationSigningKeyOrigin {
    /// Loaded from `COLAND_STATION_SIGNING_KEY` (production-grade
    /// persistent identity).
    Configured,
    /// In-process random seed — fine for tests, **never** for production:
    /// every restart changes the Station signer DID and breaks authority
    /// commit verification.
    Ephemeral,
}

impl AppConfig {
    /// Project the configured authority base into the proof's Web origin.
    /// Operation URLs and OIDC issuers retain their deployment path separately.
    pub fn account_authority_origin(&self) -> anyhow::Result<arkret_wire::WebOrigin> {
        let base = self
            .account_authority_url
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(&self.public_base_url);
        let canonical =
            arkret_models_identity::service_identity::CanonicalServiceUrl::canonicalize(base)
                .map_err(|error| anyhow::anyhow!("Account Authority base is invalid: {error}"))?;
        let parsed = url::Url::parse(canonical.as_str())?;
        arkret_wire::WebOrigin::new(parsed.origin().ascii_serialization())
            .map_err(|error| anyhow::anyhow!("Account Authority Web origin is invalid: {error}"))
    }

    /// Single source of truth for test configs. Defaults take the
    /// production posture (`development_mode = false`, per-family
    /// validation on, demo seeding off);
    /// individual tests opt into relaxed settings explicitly via
    /// struct-update syntax:
    ///
    /// ```ignore
    /// let config = AppConfig {
    ///     development_mode: true,
    ///     ..AppConfig::test_default()
    /// };
    /// ```
    #[cfg(any(test, feature = "test-support"))]
    pub fn test_default() -> Self {
        Self {
            bind: "127.0.0.1:0".parse().unwrap(),
            metrics_bind: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "http://server".to_owned(),
            first_provisioning: false,
            tls_cert_path: None,
            tls_key_path: None,
            database_url: None,
            object_storage: ObjectStorageConfig::local(
                std::env::temp_dir().join("coland-test-blobs"),
            ),
            ice: IceServersConfig::default(),
            livekit: LiveKitConfig::default(),
            livekit_foci: Default::default(),
            capture_blob_upload: false,
            capture_host_policy: None,
            capture_host_inbox: None,
            capture_lease_inbox: None,
            media: MediaIssuerConfig::test_default(),
            cors_allow_origin: None,
            tls_termination_proxy_ips: Vec::new(),
            account_authority_url: None,
            account_authority_trust_domain: None,
            account_authority_public_key_multibase: None,
            oidc_client_id: None,
            development_mode: false,
            #[cfg(feature = "conformance-harness")]
            probes: ConformanceProbes::default(),
            failpoints: crate::failpoints::FailpointRegistry::disabled(),
            session_grant_introspection_url: None,
            issuer_clock_bounds: Default::default(),
            auth_session_logout_url: None,
            internal_authority_shared_secret: None,
            internal_authority_channel: None,
            agent_participation_ceiling:
                arkret_models_kernel::governance::agent_participation::ParticipationBits::ALL,
            // Test fixtures intentionally allow bare `did:web` — the spec
            // conformance vectors use it. The production default
            // (`default_did_resolver_allow_methods`) is webvh-only.
            did_resolver_allow_methods: vec!["web".to_owned(), "key".to_owned(), "uuid".to_owned()],
            embedded_webvh_provider_enabled: false,
            embedded_webvh_registration_bearer: None,
            external_webvh_provider_url: None,
            external_webvh_registration_bearer: None,
            external_webvh_provider_active: false,
            default_webvh_provider_id: None,
            station_signing_key_seed: None,
            key_store: KeyStoreConfig::Disabled,
            federation_fanout_topology: FederationFanoutTopology::Mesh,
            federation_peers: Vec::new(),
            trusted_push_gateways:
                crate::push_gateway_registry::TrustedPushGatewayRegistry::default(),
            // Off so test binaries never spawn background federation HTTP
            // traffic; the in-process enqueue path still writes outbox rows.
            federation_outbound_enabled: false,
            deactivation_propagation_window_ms: 86_400_000,
            security_rotation_worker_interval_seconds: 5,
            admin_default_page_limit: 100,
            admin_max_page_limit: 1000,
            admin_principal_ids: Vec::new(),
            to_device_queue_capacity: 10_000,
            mls_welcome_queue_capacity: 10_000,
            applet_transaction_inflight_capacity: DEFAULT_APPLET_TRANSACTION_INFLIGHT_CAPACITY,
            key_backup_daily_download_limit:
                coland_services::runtime_guards::clamp_key_backup_daily_download_limit(None),
            service_identity_bundle_dir: None,
            verified_profiles_artifact: None,
            external_webvh_provider_trust_domain: None,
            rate_limiter: crate::ratelimit::RateLimiterConfig::default(),
            max_request_size_bytes: DEFAULT_MAX_REQUEST_SIZE_BYTES,
            pq_hybrid_tls_probe: None,
            shutdown_grace_seconds: None,
            readiness_drain_delay_seconds: 0,
            worker_drain_seconds: 15,
            websocket_max_lifetime_seconds: 600,
            log_filter: None,
            log_file: None,
            otel: OtelConfig::default(),
            db_pool_max_size: None,
            db_pool_acquire_timeout_seconds: None,
            db_delivery_max_concurrent: None,
            db_delivery_acquire_timeout_ms: None,
            resumable_upload_dir: PathBuf::from("./coland-resumable-uploads"),
            public_blob_refs: Default::default(),
            resumable_upload_incomplete_ttl_seconds: 86_400,
            seed_demo_data: false,
            trust_domain: TrustDomainId::new("ak:trust_domain:coland.local")
                .expect("static trust domain"),
            receive_policy_constraints: None,
            sovereign_enclave_enabled: false,
            mls_last_resort_enabled: false,
            sovereign_enclave_allowed_outbound_hosts: Vec::new(),
            egress_policy: Default::default(),
            trust_forwarded_for: false,
            log_format: LogFormat::Plain,
        }
    }

    /// Register an internal authority channel in integration fixtures without
    /// exposing unchecked production constructors for the channel types.
    #[cfg(any(test, feature = "test-support"))]
    pub fn register_test_internal_authority_channel(&mut self, credential: impl Into<String>) {
        assert!(
            self.account_authority_url.is_some(),
            "test internal channel requires an Account Authority URL"
        );
        let credential = credential.into();
        self.account_authority_trust_domain = Some(self.trust_domain.clone());
        self.internal_authority_shared_secret = Some(credential.clone());
        self.internal_authority_channel = Some(InternalAuthorityChannelConfig {
            credential,
            account_authority_trust_domain: self.trust_domain.clone(),
            authority_url: self.account_authority_url.clone().expect("checked above"),
            controller_gate_url: internal_authority_operation_url(
                self.account_authority_url
                    .as_deref()
                    .expect("checked above"),
                INTERNAL_CONTROLLER_GATE_PATH,
            )
            .expect("test Account Authority URL must be valid"),
        });
    }
}

impl AppConfig {
    /// Parse and validate deployment configuration from explicit values.
    ///
    /// Reading process arguments, environment variables and files belongs to
    /// the executable layer. This library function has no process-global input.
    pub fn from_values(
        values: &BTreeMap<String, String>,
        startup: StartupOverrides,
    ) -> anyhow::Result<Self> {
        let bind = startup
            .bind
            .or_else(|| lookup(values, "COLAND_BIND").ok())
            .unwrap_or_else(|| "127.0.0.1:8698".to_owned())
            .parse()?;
        let metrics_bind = lookup(values, "COLAND_METRICS_BIND")
            .unwrap_or_else(|_| "127.0.0.1:9090".to_owned())
            .parse()?;
        let public_base_url =
            lookup(values, "COLAND_PUBLIC_BASE_URL").unwrap_or_else(|_| format!("http://{bind}"));
        let first_provisioning = startup.first_provisioning
            || env_bool(values, "COLAND_FIRST_PROVISIONING")?.unwrap_or(false);
        let tls_cert_path = env_non_empty(values, "COLAND_TLS_CERT_PATH").map(PathBuf::from);
        let tls_key_path = env_non_empty(values, "COLAND_TLS_KEY_PATH").map(PathBuf::from);
        if tls_cert_path.is_some() != tls_key_path.is_some() {
            anyhow::bail!("COLAND_TLS_CERT_PATH and COLAND_TLS_KEY_PATH must be set together");
        }
        let database_url = lookup(values, "DATABASE_URL")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let object_storage = load_object_storage_config(values)?;
        let ice = load_ice_servers_config(values)?;
        let livekit = load_livekit_config(values)?;
        let livekit_foci = load_livekit_foci(values, &livekit)?;
        let media = load_media_issuer_config(values)?;
        let account_authority_url = env_non_empty(values, "COLAND_ACCOUNT_AUTHORITY_URL")
            .map(|value| {
                arkret_models_identity::service_identity::CanonicalServiceUrl::canonicalize(value)
                    .map(|url| url.as_str().to_owned())
                    .map_err(|error| {
                        anyhow::anyhow!("COLAND_ACCOUNT_AUTHORITY_URL is invalid: {error}")
                    })
            })
            .transpose()?;
        let account_authority_public_key_multibase =
            env_non_empty(values, "COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE");
        if let Some(key) = &account_authority_public_key_multibase {
            arkret_canonical::multibase::decode_ed25519_multibase(key).map_err(|error| {
                anyhow::anyhow!("COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE is invalid: {error}")
            })?;
        }
        // A separate Account Authority process still signs as this Station.
        // Its public key is delegated by the Station's signed DID history;
        // the optional key pin controls that delegation, not another identity.
        if account_authority_url.is_none() && account_authority_public_key_multibase.is_some() {
            anyhow::bail!(
                "COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE requires COLAND_ACCOUNT_AUTHORITY_URL"
            );
        }
        let oidc_client_id = env_non_empty(values, "COLAND_OAUTH_CLIENT_ID");
        // Formal signature and DID validation never depend on this flag.
        // Local network development must opt
        // in explicitly via `COLAND_DEVELOPMENT_MODE=true`.
        let development_mode = env_bool(values, "COLAND_DEVELOPMENT_MODE")?.unwrap_or(false);
        if !development_mode
            && env_non_empty(values, "COLAND_TURN_URLS").is_some()
            && ice.turn_shared_secret.is_none()
        {
            anyhow::bail!(
                "COLAND_TURN_SHARED_SECRET is required when COLAND_TURN_URLS is configured outside development mode"
            );
        }
        // Production first provisioning is authorized later, after the
        // durable identity stores are open, by `first_provisioning`.
        // Development mode may provision automatically. Config never carries
        // or pins the resulting DID (identity-did.md §3.7 I-2/I-3).
        // API conventions section 10 requires explicit origins for endpoints
        // carrying Authorization, device proof or session semantics. Development
        // mode has the same boundary; operators opt in to browser origins.
        let cors_allow_origin = lookup(values, "COLAND_CORS_ALLOW_ORIGIN")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        if cors_allow_origin
            .as_deref()
            .is_some_and(|raw| raw.split(',').any(|origin| origin.trim() == "*"))
        {
            anyhow::bail!(
                "COLAND_CORS_ALLOW_ORIGIN requires explicit origins; wildcard is invalid"
            );
        }
        let tls_termination_proxy_ips = env_non_empty(values, "COLAND_TLS_TERMINATION_PROXY_IPS")
            .map(|raw| {
                raw.split(',')
                    .map(|ip| {
                        ip.trim().parse::<IpAddr>().map_err(|error| {
                            anyhow::anyhow!("COLAND_TLS_TERMINATION_PROXY_IPS requires exact IP addresses: {error}")
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();
        let internal_authority_shared_secret =
            env_non_empty(values, "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET");
        let account_authority_trust_domain =
            env_non_empty(values, "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN")
                .map(|value| {
                    TrustDomainId::new(value).map_err(|error| {
                anyhow::anyhow!(
                    "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN must be ak:trust_domain:<scope>: {error}"
                )
            })
                })
                .transpose()?;
        // `service-http-binding.md` §2.2.3 — register the deployment-internal
        // authenticated channel to this Station's Account Authority.
        //
        // All three inputs are required and none is guessed: the Account
        // Authority endpoint names the peer this channel is registered with,
        // its trust domain binds the source side independently from this
        // Station's destination trust domain, and the shared credential
        // authenticates it. Any one missing leaves the
        // channel unregistered, and the operations that travel on it then fail
        // closed rather than falling back to an anonymous or relaxed path.
        // There is deliberately no fallback to `describe`, a hostname-derived
        // trust domain, a first configured peer, or an unauthenticated call.
        //
        // The credential is the same per-edge secret the Account Authority
        // holds as `stations[].internal_authority_shared_secret`; both
        // directions of this one edge use it, exactly as coauth does. See
        // `AppConfig::internal_authority_channel` for what registering the
        // channel asserts about the link.
        let internal_authority_channel = match (
            account_authority_url.as_deref(),
            internal_authority_shared_secret.as_deref(),
            account_authority_trust_domain.as_ref(),
        ) {
            (Some(authority_url), Some(credential), Some(account_authority_trust_domain)) => {
                Some(InternalAuthorityChannelConfig {
                    credential: credential.to_owned(),
                    account_authority_trust_domain: account_authority_trust_domain.clone(),
                    authority_url: authority_url.to_owned(),
                    controller_gate_url: internal_authority_operation_url(
                        authority_url,
                        INTERNAL_CONTROLLER_GATE_PATH,
                    )?,
                })
            }
            _ => None,
        };
        let operation_url = |path| {
            account_authority_url
                .as_deref()
                .filter(|_| internal_authority_channel.is_some())
                .map(|origin| internal_authority_operation_url(origin, path))
                .transpose()
        };
        let session_grant_introspection_url =
            operation_url(INTERNAL_SESSION_GRANT_INTROSPECTION_PATH)?;
        let auth_session_logout_url = operation_url(INTERNAL_AUTH_SESSION_LOGOUT_PATH)?;
        let did_resolver_allow_methods =
            did_methods(values)?.unwrap_or_else(default_did_resolver_allow_methods);
        let embedded_webvh_provider_enabled =
            env_bool(values, "COLAND_EMBEDDED_WEBVH_PROVIDER_ENABLED")?.unwrap_or(true);
        let embedded_webvh_registration_bearer =
            env_non_empty(values, "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER");
        let external_webvh_provider_url =
            env_non_empty(values, "COLAND_EXTERNAL_WEBVH_PROVIDER_URL");
        let external_webvh_registration_bearer =
            env_non_empty(values, "COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER");
        if external_webvh_registration_bearer.is_some() && external_webvh_provider_url.is_none() {
            anyhow::bail!(
                "COLAND_EXTERNAL_WEBVH_PROVIDER_URL is required when \
                 COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER is configured"
            );
        }
        let default_webvh_provider_id = env_non_empty(values, "COLAND_DEFAULT_WEBVH_PROVIDER_ID");
        let station_signing_key_seed = load_station_signing_key_seed(values)?;
        let key_store = KeyStoreConfig::from_values(values)?;
        validate_persistence_key_store(database_url.as_deref(), &key_store)?;
        // T2 — without a persistent Station signing seed (env or KeyStore) the worker
        // mints a fresh ephemeral ed25519 identity on every restart, which
        // breaks the authority signature chain. Match the `agent_audit_binding`
        // fail-fast posture; the Station signing key is at least as critical.
        if !development_mode && station_signing_key_seed.is_none() && !key_store.is_durable() {
            anyhow::bail!(
                "COLAND_STATION_SIGNING_KEY (or a durable COLAND_KEYSTORE_BACKEND) is required when COLAND_DEVELOPMENT_MODE is false; an ephemeral Station signing key breaks the authority signature chain across restarts"
            );
        }
        let federation_fanout_topology = lookup(values, "COLAND_FEDERATION_FANOUT_TOPOLOGY")
            .ok()
            .map(|value| FederationFanoutTopology::from_env_value(&value))
            .transpose()?
            .unwrap_or(FederationFanoutTopology::Mesh);
        let federation_peers = lookup(values, "COLAND_FEDERATION_PEERS")
            .ok()
            .map(|value| {
                value
                    .split(',')
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for peer in &federation_peers {
            anyhow::ensure!(
                federation_peer_parts(peer).is_some(),
                "COLAND_FEDERATION_PEERS requires URL[|service_id[|trust_domain]]"
            );
        }
        let trusted_push_gateways = env_non_empty(values, "COLAND_TRUSTED_PUSH_GATEWAYS")
            .map(|value| {
                crate::push_gateway_registry::TrustedPushGatewayRegistry::from_json(&value).map_err(
                    |error| anyhow::anyhow!("COLAND_TRUSTED_PUSH_GATEWAYS is invalid: {error}"),
                )
            })
            .transpose()?
            .unwrap_or_default();
        // G3.S0 — outbound dispatcher toggle. Defaults to enabled so the
        // background worker drains the outbox; tests that don't want
        // unsolicited HTTP traffic set `COLAND_FEDERATION_OUTBOUND=false`.
        let federation_outbound_enabled =
            env_bool(values, "COLAND_FEDERATION_OUTBOUND")?.unwrap_or(true);
        let deactivation_propagation_window_ms = match lookup(
            values,
            "COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS",
        ) {
            Ok(value) => value.trim().parse::<u64>().map_err(|error| {
                anyhow::anyhow!(
                    "COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS must be a positive integer: {error}"
                )
            })?,
            Err(_) => 86_400_000,
        };
        if deactivation_propagation_window_ms == 0
            || deactivation_propagation_window_ms > i64::MAX as u64
        {
            anyhow::bail!(
                "COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS must be in 1..={} milliseconds",
                i64::MAX
            );
        }
        let security_rotation_worker_interval_seconds =
            match env_non_empty(values, "COLAND_SECURITY_ROTATION_WORKER_INTERVAL_SECONDS") {
                None => 5,
                Some(raw) => raw
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|seconds| (1..=3_600).contains(seconds))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "COLAND_SECURITY_ROTATION_WORKER_INTERVAL_SECONDS must be in 1..=3600"
                        )
                    })?,
            };
        let admin_default_page_limit =
            bounded_number(values, "COLAND_ADMIN_PAGE_LIMIT", 1, usize::MAX)?.unwrap_or(100);
        let admin_max_page_limit =
            bounded_number(values, "COLAND_ADMIN_MAX_PAGE_LIMIT", 1, usize::MAX)?.unwrap_or(1000);
        anyhow::ensure!(
            admin_default_page_limit <= admin_max_page_limit,
            "COLAND_ADMIN_PAGE_LIMIT exceeds COLAND_ADMIN_MAX_PAGE_LIMIT"
        );
        let admin_principal_ids = lookup(values, "COLAND_ADMIN_PRINCIPAL_IDS")
            .ok()
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|value| {
                        DidCoreId::new(value.to_owned()).map_err(|error| {
                            anyhow::anyhow!("COLAND_ADMIN_PRINCIPAL_IDS is invalid: {error}")
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default();
        let to_device_queue_capacity =
            bounded_number(values, "COLAND_TO_DEVICE_QUEUE_CAPACITY", 1, usize::MAX)?
                .unwrap_or(DEFAULT_TO_DEVICE_QUEUE_CAPACITY);
        let mls_welcome_queue_capacity =
            bounded_number(values, "COLAND_MLS_WELCOME_QUEUE_CAPACITY", 1, usize::MAX)?
                .unwrap_or(10_000);
        let applet_transaction_inflight_capacity = bounded_number(
            values,
            "COLAND_APPLET_TRANSACTION_INFLIGHT_CAPACITY",
            1,
            usize::MAX,
        )?
        .unwrap_or(DEFAULT_APPLET_TRANSACTION_INFLIGHT_CAPACITY);
        use coland_services::runtime_guards::{
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_DEFAULT, KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MAX,
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MIN,
        };
        let key_backup_daily_download_limit = bounded_number(
            values,
            "COLAND_KEY_BACKUP_DAILY_DOWNLOAD_LIMIT",
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MIN,
            KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_MAX,
        )?
        .unwrap_or(KEY_BACKUP_DAILY_DOWNLOAD_LIMIT_DEFAULT);
        let service_identity_bundle_dir =
            env_non_empty(values, "COLAND_SERVICE_IDENTITY_BUNDLE_DIR");
        let verified_profiles_artifact = env_non_empty(values, "COLAND_VERIFIED_PROFILES_ARTIFACT");
        let external_webvh_provider_trust_domain =
            env_non_empty(values, "COLAND_EXTERNAL_WEBVH_PROVIDER_TRUST_DOMAIN");
        let rate_limiter = crate::ratelimit::RateLimiterConfig::resolve(
            development_mode,
            crate::ratelimit::RateLimitOverrides {
                window_seconds: bounded_number(
                    values,
                    "COLAND_RATE_LIMIT_WINDOW_SECONDS",
                    1,
                    u32::MAX,
                )?,
                default_per_minute: bounded_number(
                    values,
                    "COLAND_RATE_LIMIT_DEFAULT_PER_MINUTE",
                    0,
                    u32::MAX,
                )?,
                auth_per_minute: bounded_number(
                    values,
                    "COLAND_RATE_LIMIT_AUTH_PER_MINUTE",
                    0,
                    u32::MAX,
                )?,
                api_per_minute: bounded_number(
                    values,
                    "COLAND_RATE_LIMIT_API_PER_MINUTE",
                    0,
                    u32::MAX,
                )?,
                probe_per_minute: bounded_number(
                    values,
                    "COLAND_RATE_LIMIT_PROBE_PER_MINUTE",
                    0,
                    u32::MAX,
                )?,
            },
        );
        let max_request_size_bytes = bounded_number(
            values,
            "COLAND_MAX_REQUEST_SIZE",
            DEFAULT_MAX_REQUEST_SIZE_BYTES,
            usize::MAX,
        )?
        .unwrap_or(DEFAULT_MAX_REQUEST_SIZE_BYTES);
        let pq_hybrid_tls_probe = env_non_empty(values, PQ_HYBRID_TLS_DEPLOYMENT_PROBE_ENV);
        let shutdown_grace_seconds =
            bounded_number(values, "COLAND_SHUTDOWN_GRACE_SECS", 1, u64::MAX)?;
        let readiness_drain_delay_seconds =
            match env_non_empty(values, "COLAND_READINESS_DRAIN_DELAY_SECS") {
                None => 0,
                Some(raw) => raw
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|seconds| *seconds <= 300)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "COLAND_READINESS_DRAIN_DELAY_SECS must be an integer in 0..=300"
                        )
                    })?,
            };
        let worker_drain_seconds = match env_non_empty(values, "COLAND_WORKER_DRAIN_SECS") {
            None => 15,
            Some(raw) => raw
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|seconds| (1..=300).contains(seconds))
                .ok_or_else(|| {
                    anyhow::anyhow!("COLAND_WORKER_DRAIN_SECS must be an integer in 1..=300")
                })?,
        };
        let log_filter = env_non_empty(values, "RUST_LOG");
        let websocket_max_lifetime_seconds =
            bounded_number(values, "COLAND_WEBSOCKET_MAX_LIFETIME_SECS", 1, 600u64)?.unwrap_or(600);
        let log_file = env_non_empty(values, "COLAND_LOG_FILE").map(PathBuf::from);
        let otel = load_otel_config(values)?;
        let db_pool_max_size = bounded_number(values, "COLAND_DB_POOL_MAX_SIZE", 1, usize::MAX)?;
        let db_pool_acquire_timeout_seconds =
            bounded_number(values, "COLAND_DB_POOL_ACQUIRE_TIMEOUT_SECS", 1, u64::MAX)?;
        let db_delivery_max_concurrent = env_non_empty(values, "COLAND_DB_DELIVERY_MAX_CONCURRENT")
            .map(|value| {
                value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "COLAND_DB_DELIVERY_MAX_CONCURRENT must be a positive integer"
                        )
                    })
            })
            .transpose()?;
        let db_delivery_acquire_timeout_ms =
            env_non_empty(values, "COLAND_DB_DELIVERY_WAIT_TIMEOUT_MS")
                .map(|value| {
                    value
                        .parse::<u64>()
                        .ok()
                        .filter(|ms| *ms > 0)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "COLAND_DB_DELIVERY_WAIT_TIMEOUT_MS must be a positive integer"
                            )
                        })
                })
                .transpose()?;
        let resumable_upload_dir = env_non_empty(values, "COLAND_RESUMABLE_UPLOAD_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./coland-resumable-uploads"));
        let resumable_upload_incomplete_ttl_seconds =
            bounded_number(values, "COLAND_RESUMABLE_UPLOAD_TTL_SECS", 60, u64::MAX)?
                .unwrap_or(86_400);
        let public_blob_refs = env_non_empty(values, "COLAND_PUBLIC_BLOB_REFS")
            .map(|raw| serde_json::from_str::<Vec<arkret_wire::BlobRef>>(&raw))
            .transpose()
            .map_err(|error| {
                anyhow::anyhow!(
                    "COLAND_PUBLIC_BLOB_REFS must be canonical Blob references: {error}"
                )
            })?
            .unwrap_or_default()
            .into_iter()
            .collect();
        let seed_demo_data = env_bool(values, "COLAND_SEED_DEMO_DATA")?.unwrap_or(false);
        // G3.S9 — sovereign enclave toggle + outbound host allow-list.
        //
        // Startup installs the parsed outbound policy once.
        let sovereign_enclave_enabled =
            env_bool(values, "COLAND_SOVEREIGN_ENCLAVE")?.unwrap_or(false);
        let egress_policy = crate::security::EgressPolicy {
            tls_roots: None,
            allow_private_networks: env_bool(values, "COLAND_EGRESS_ALLOW_PRIVATE_NETWORKS")?,
            allowed_hosts: crate::security::split_host_policy_entries(
                env_non_empty(values, "COLAND_EGRESS_ALLOWED_HOSTS").as_deref(),
            ),
            denylist: crate::security::split_host_policy_entries(
                env_non_empty(values, "COLAND_EGRESS_DENYLIST").as_deref(),
            ),
            federation_denylist: crate::security::split_federation_denylist_entries(
                env_non_empty(values, "COLAND_FEDERATION_DENYLIST").as_deref(),
            ),
            federation_trust_domain_allowlist: crate::security::split_host_policy_entries(
                env_non_empty(values, "COLAND_FEDERATION_TRUST_DOMAIN_ALLOWLIST").as_deref(),
            ),
            sovereign_enclave_enabled,
            sovereign_enclave_allowed_outbound_hosts: crate::security::split_host_policy_entries(
                env_non_empty(values, "COLAND_SOVEREIGN_ENCLAVE_ALLOWED_OUTBOUND_HOSTS").as_deref(),
            ),
        };
        let sovereign_enclave_allowed_outbound_hosts = egress_policy
            .sovereign_enclave_allowed_outbound_hosts
            .clone();
        let trust_forwarded_for =
            env_bool(values, "COLAND_RATE_LIMIT_TRUST_X_FORWARDED_FOR")?.unwrap_or(false);
        let trust_domain = env_non_empty(values, "COLAND_TRUST_DOMAIN").ok_or_else(|| {
            anyhow::anyhow!(
                "COLAND_TRUST_DOMAIN is required; it cannot be derived from the service core id"
            )
        })?;
        let trust_domain = TrustDomainId::new(trust_domain).map_err(|error| {
            anyhow::anyhow!("COLAND_TRUST_DOMAIN must be ak:trust_domain:<scope>: {error}")
        })?;
        let receive_policy_constraints = load_receive_policy_constraints(values)?;
        let failpoints = crate::failpoints::FailpointRegistry::parse(
            env_non_empty(values, crate::failpoints::FAILPOINTS_ENV).as_deref(),
            development_mode,
        )?;
        let log_format = LogFormat::from_values(values, development_mode)?;

        Ok(Self {
            bind,
            metrics_bind,
            public_base_url,
            first_provisioning,
            tls_cert_path,
            tls_key_path,
            database_url,
            object_storage,
            ice,
            livekit,
            livekit_foci,
            capture_host_policy: values
                .get("COLAND_CAPTURE_HOST_POLICY")
                .map(std::path::PathBuf::from),
            capture_lease_inbox: values
                .get("COLAND_CAPTURE_LEASE_INBOX")
                .map(std::path::PathBuf::from),
            capture_host_inbox: values
                .get("COLAND_CAPTURE_HOST_INBOX")
                .map(std::path::PathBuf::from),
            capture_blob_upload: env_bool(values, "COLAND_CAPTURE_BLOB_UPLOAD")?.unwrap_or(false),
            media,
            cors_allow_origin,
            tls_termination_proxy_ips,
            account_authority_url,
            account_authority_trust_domain,
            account_authority_public_key_multibase,
            oidc_client_id,
            development_mode,
            #[cfg(feature = "conformance-harness")]
            probes: ConformanceProbes::resolve(values, development_mode)?,
            failpoints,
            session_grant_introspection_url,
            issuer_clock_bounds: coland_storage::session_budget::IssuerClockBounds {
                sample: match (
                    env_u64(values, "COLAND_ISSUER_RATE_ERROR_PPM")?,
                    env_u64(values, "COLAND_ISSUER_SAMPLE_ERROR_MS")?,
                ) {
                    (None, None) => None,
                    (Some(ppm), Some(ms)) if ppm < 1_000_000 && ms > 0 => {
                        Some((u32::try_from(ppm)?, u32::try_from(ms)?))
                    }
                    _ => anyhow::bail!(
                        "issuer sampling requires both rate error below 1000000 ppm and positive sample error in ms"
                    ),
                },
                sync_error_ms: env_u64(values, "COLAND_ISSUER_SYNC_ERROR_MS")?,
            },
            auth_session_logout_url,
            internal_authority_shared_secret,
            internal_authority_channel,
            agent_participation_ceiling: env_non_empty(
                values,
                "COLAND_AGENT_PARTICIPATION_CEILING",
            )
            .map(|value| serde_json::from_str(&value))
            .transpose()?
            .unwrap_or(
                arkret_models_kernel::governance::agent_participation::ParticipationBits::ALL,
            ),
            did_resolver_allow_methods,
            embedded_webvh_provider_enabled,
            embedded_webvh_registration_bearer,
            external_webvh_provider_url,
            external_webvh_registration_bearer,
            // `main.rs` flips this to true after a successful boot probe.
            external_webvh_provider_active: false,
            default_webvh_provider_id,
            station_signing_key_seed,
            key_store,
            federation_fanout_topology,
            federation_peers,
            trusted_push_gateways,
            federation_outbound_enabled,
            deactivation_propagation_window_ms,
            security_rotation_worker_interval_seconds,
            admin_default_page_limit,
            admin_max_page_limit,
            admin_principal_ids,
            to_device_queue_capacity,
            mls_welcome_queue_capacity,
            applet_transaction_inflight_capacity,
            key_backup_daily_download_limit,
            service_identity_bundle_dir,
            verified_profiles_artifact,
            external_webvh_provider_trust_domain,
            rate_limiter,
            max_request_size_bytes,
            pq_hybrid_tls_probe,
            shutdown_grace_seconds,
            readiness_drain_delay_seconds,
            worker_drain_seconds,
            websocket_max_lifetime_seconds,
            log_filter,
            log_file,
            otel,
            db_pool_max_size,
            db_pool_acquire_timeout_seconds,
            db_delivery_max_concurrent,
            db_delivery_acquire_timeout_ms,
            resumable_upload_dir,
            public_blob_refs,
            resumable_upload_incomplete_ttl_seconds,
            seed_demo_data,
            trust_domain,
            receive_policy_constraints,
            sovereign_enclave_enabled,
            mls_last_resort_enabled: last_resort_enabled(values, sovereign_enclave_enabled)?,
            sovereign_enclave_allowed_outbound_hosts,
            egress_policy,
            trust_forwarded_for,
            log_format,
        })
    }

    /// Returns true when `actor` is configured as an admin principal in
    /// production mode via `COLAND_ADMIN_PRINCIPAL_IDS`.
    pub fn is_admin_principal(&self, actor: &str) -> bool {
        self.admin_principal_ids
            .iter()
            .any(|configured| configured.as_str() == actor)
    }

    /// Derive the effective admin-API authentication posture from the
    /// current config. Returned values are stable strings safe to surface
    /// in `/health` and the coland-local `/_coland/describe`:
    ///
    ///   - `"development"` — an explicit harness build with `COLAND_DEVELOPMENT_MODE=true`; a local
    ///     harness session may call admin endpoints.
    ///   - `"principal_id_allowlist"` — production mode, `COLAND_ADMIN_PRINCIPAL_IDS` is non-empty;
    ///     admin endpoints accept calls whose session actor appears in the allowlist.
    ///   - `"closed"` — production mode with neither admin allowlist nor introspection configured;
    ///     admin endpoints are effectively locked.
    pub fn admin_auth_mode(&self) -> &'static str {
        if self.development_harness_enabled() {
            "development"
        } else if !self.admin_principal_ids.is_empty() {
            "principal_id_allowlist"
        } else {
            "closed"
        }
    }

    /// The formal verifier always validates cryptographic proofs and rejects
    /// registered public test material, including inside a harness build.
    #[inline]
    pub fn proof_verifier_mode(&self) -> &'static str {
        "production"
    }

    /// Synthetic local credentials exist only in an isolated harness build.
    /// Development network and diagnostic settings do not enable them.
    #[inline]
    pub fn development_harness_enabled(&self) -> bool {
        cfg!(any(test, feature = "conformance-harness")) && self.development_mode
    }

    #[inline]
    pub fn tls_enabled(&self) -> bool {
        self.tls_cert_path.is_some() && self.tls_key_path.is_some()
    }

    pub fn pq_hybrid_tls_probe_verified_from_value(value: Option<&str>) -> bool {
        value == Some("verified")
    }

    pub fn pq_hybrid_tls_probe_verified(&self) -> bool {
        Self::pq_hybrid_tls_probe_verified_from_value(self.pq_hybrid_tls_probe.as_deref())
    }

    pub fn pq_hybrid_tls_probe_configured(&self) -> bool {
        self.pq_hybrid_tls_probe.is_some()
    }

    pub fn pq_hybrid_tls_ready(&self) -> bool {
        self.development_mode || self.pq_hybrid_tls_probe_verified()
    }

    /// T8.3 — derive a non-sensitive production hardening snapshot from
    /// the live config. Values are environment-detected (no operator
    /// hand-holding required); `warnings[]` enumerates the failing
    /// checklist items so codmin can render them inline.
    ///
    /// The returned struct deliberately keeps only booleans / coarse
    /// enums — no secret material, URLs, paths, or token tails — so it
    /// is safe to publish on the unauthenticated `/health` endpoint.
    pub fn hardening_status(&self) -> crate::wire::HardeningStatus {
        let development_mode = self.development_mode;
        let tls_enabled = self.tls_enabled();
        let pq_hybrid_tls_required_group =
            coland_services::protocol_artifacts::pq_hybrid_tls_required_group();
        let pq_hybrid_tls_probe_artifact =
            coland_services::protocol_artifacts::PQ_HYBRID_TLS_DEPLOYMENT_PROBE_ARTIFACT_REF;
        let pq_hybrid_tls_probe_verified = self.pq_hybrid_tls_probe_verified();
        // CSP is enforced upstream by the reverse proxy (Caddyfile /
        // nginx); we can't probe the live header from inside the app,
        // but a configured `cors_allow_origin` is a strong signal that
        // the operator has wired up the proxy layer for browser clients.
        let csp_header_configured = self.cors_allow_origin.is_some();
        // CORS is "strict" when it is either unset (no cross-origin
        // browser access) or set to a concrete origin list rather than
        // the `*` wildcard.
        let cors_strict = match self.cors_allow_origin.as_deref() {
            None => true,
            Some(value) => !value.trim().split(',').any(|origin| origin.trim() == "*"),
        };
        // A configured durable KeyStore or an explicit signing seed is the
        // minimum acceptable production posture.
        let secret_manager_in_use =
            self.station_signing_key_seed.is_some() || self.key_store.is_durable();
        // Log redaction is structurally enforced by the tracing layer
        // (no PII fields are logged at INFO); we report true unless dev
        // mode flips us into the chatty path.
        let log_redaction_enabled = !development_mode;
        let admin_auth_mode = self.admin_auth_mode().to_owned();
        // The rate limiter middleware is unconditionally installed by
        // `router()` in every mode (only the per-class ceilings vary with the
        // deployment posture; see `crate::ratelimit::RateLimiterConfig::from_env`).
        let rate_limit_enabled = true;
        // Provider credential rotation: coland's only signing identity
        // is the Station signing key; rotation is manual today. The KeyStore
        // path is the closest thing to "scheduled" we ship.
        let provider_credential_rotation = if self.key_store.is_durable() {
            "scheduled".to_owned()
        } else if self.station_signing_key_seed.is_some() {
            "manual".to_owned()
        } else {
            "none".to_owned()
        };

        let checks = [
            ("development_mode_disabled", !development_mode),
            ("tls_enabled", tls_enabled),
            ("pq_hybrid_tls_probe_verified", pq_hybrid_tls_probe_verified),
            ("csp_header_configured", csp_header_configured),
            ("cors_strict", cors_strict),
            ("secret_manager_in_use", secret_manager_in_use),
            ("log_redaction_enabled", log_redaction_enabled),
            (
                "admin_auth_mode_production",
                admin_auth_mode != "development",
            ),
            ("rate_limit_enabled", rate_limit_enabled),
            (
                "provider_credential_rotation",
                provider_credential_rotation != "none",
            ),
            (
                "demo_data_disabled",
                !self.seed_demo_data || development_mode,
            ),
        ];
        let checklist_max = checks.len() as u32;
        let mut checklist_score: u32 = 0;
        let mut warnings: Vec<String> = Vec::new();
        for (label, ok) in checks {
            if ok {
                checklist_score += 1;
            } else {
                warnings.push((*label).to_owned());
            }
        }

        crate::wire::HardeningStatus {
            development_mode,
            tls_enabled,
            pq_hybrid_tls_required_group: pq_hybrid_tls_required_group.to_owned(),
            pq_hybrid_tls_probe_artifact: pq_hybrid_tls_probe_artifact.to_owned(),
            pq_hybrid_tls_probe_verified,
            csp_header_configured,
            cors_strict,
            secret_manager_in_use,
            log_redaction_enabled,
            admin_auth_mode,
            rate_limit_enabled,
            provider_credential_rotation,
            checklist_score,
            checklist_max,
            warnings,
        }
    }
}

const INTERNAL_SESSION_GRANT_INTROSPECTION_PATH: &str =
    "/_coauth/internal/session-grants/introspect";
const INTERNAL_AUTH_SESSION_LOGOUT_PATH: &str = "/_coauth/internal/auth-sessions/logout";
const INTERNAL_CONTROLLER_GATE_PATH: &str = "/_coauth/internal/controller-gate-attestations";

fn internal_authority_operation_url(
    authority_url: &str,
    expected_path: &str,
) -> anyhow::Result<String> {
    let authority = url::Url::parse(authority_url).map_err(|error| {
        anyhow::anyhow!("canonical COLAND_ACCOUNT_AUTHORITY_URL is invalid: {error}")
    })?;
    let target = authority.join(expected_path).map_err(|error| {
        anyhow::anyhow!("Account Authority operation URL cannot be derived: {error}")
    })?;
    anyhow::ensure!(
        target.origin() == authority.origin(),
        "Account Authority operation must stay on the registered origin"
    );
    Ok(target.to_string())
}

fn load_object_storage_config(
    values: &BTreeMap<String, String>,
) -> anyhow::Result<ObjectStorageConfig> {
    let backend = values
        .get("COLAND_OBJECT_STORAGE_BACKEND")
        .map_or("filesystem", String::as_str);
    let prefix = normalized_storage_prefix(env_non_empty(values, "COLAND_OBJECT_STORAGE_PREFIX"));
    match backend {
        "filesystem" => {
            let root = env_non_empty(values, "COLAND_OBJECT_STORAGE_LOCAL_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|| std::env::temp_dir().join("coland-objects"));
            Ok(ObjectStorageConfig::Local { root, prefix })
        }
        "s3" | "s3-compatible" => {
            let bucket = required_env(values, "COLAND_OBJECT_STORAGE_S3_BUCKET")?;
            let region = env_non_empty(values, "COLAND_OBJECT_STORAGE_S3_REGION")
                .unwrap_or_else(|| "us-east-1".to_owned());
            let access_key_id = env_non_empty(values, "COLAND_OBJECT_STORAGE_S3_ACCESS_KEY_ID");
            let secret_access_key =
                env_non_empty(values, "COLAND_OBJECT_STORAGE_S3_SECRET_ACCESS_KEY");
            if access_key_id.is_some() != secret_access_key.is_some() {
                anyhow::bail!(
                    "COLAND_OBJECT_STORAGE_S3_ACCESS_KEY_ID and COLAND_OBJECT_STORAGE_S3_SECRET_ACCESS_KEY must be set together"
                );
            }
            Ok(ObjectStorageConfig::S3Compatible {
                bucket,
                region,
                endpoint: env_non_empty(values, "COLAND_OBJECT_STORAGE_S3_ENDPOINT"),
                access_key_id,
                secret_access_key,
                session_token: env_non_empty(values, "COLAND_OBJECT_STORAGE_S3_SESSION_TOKEN"),
                prefix,
                force_path_style: env_bool(values, "COLAND_OBJECT_STORAGE_S3_FORCE_PATH_STYLE")?
                    .unwrap_or(true),
                allow_http: env_bool(values, "COLAND_OBJECT_STORAGE_S3_ALLOW_HTTP")?
                    .unwrap_or(false),
                skip_signature: env_bool(values, "COLAND_OBJECT_STORAGE_S3_SKIP_SIGNATURE")?
                    .unwrap_or(false),
            })
        }
        other => {
            anyhow::bail!(
                "COLAND_OBJECT_STORAGE_BACKEND must be filesystem, s3 or s3-compatible, got {other}"
            )
        }
    }
}

fn load_ice_servers_config(values: &BTreeMap<String, String>) -> anyhow::Result<IceServersConfig> {
    let urls = |name: &str, schemes: &[&str]| -> anyhow::Result<Vec<String>> {
        let Some(raw) = values.get(name) else {
            return Ok(Vec::new());
        };
        raw.split(',')
            .map(|part| {
                let url = part.trim();
                anyhow::ensure!(
                    url.split_once(':')
                        .is_some_and(|(scheme, host)| schemes.contains(&scheme)
                            && !host.is_empty()
                            && !host.contains(char::is_whitespace)),
                    "invalid {name} URL"
                );
                Ok(url.to_owned())
            })
            .collect()
    };
    let defaults = IceServersConfig::default();
    let ttl = env_u64(values, "COLAND_ICE_TTL_SECONDS")?.unwrap_or(u64::from(defaults.ttl_seconds));
    anyhow::ensure!(
        (60..=86400).contains(&ttl),
        "COLAND_ICE_TTL_SECONDS must be 60..=86400"
    );
    let lead = env_u64(values, "COLAND_ICE_REFRESH_LEAD_SECONDS")?.unwrap_or((ttl / 4).min(1800));
    anyhow::ensure!(
        (10..=1800).contains(&lead) && lead < ttl,
        "COLAND_ICE_REFRESH_LEAD_SECONDS must be 10..=1800 and less than TTL"
    );
    let relay_only = env_bool(values, "COLAND_ICE_RELAY_ONLY")?.unwrap_or(false);
    let turn_urls = urls("COLAND_TURN_URLS", &["turn", "turns"])?;
    anyhow::ensure!(
        !relay_only || !turn_urls.is_empty(),
        "COLAND_ICE_RELAY_ONLY requires COLAND_TURN_URLS"
    );
    Ok(IceServersConfig {
        relay_only,
        stun_urls: urls("COLAND_ICE_STUN_URLS", &["stun", "stuns"])?,
        turn_urls,
        ttl_seconds: u32::try_from(ttl)?,
        refresh_lead_seconds: u32::try_from(lead)?,
        turn_secret_rotation_window_seconds: env_u64(
            values,
            "COLAND_TURN_SECRET_ROTATION_WINDOW_SECS",
        )?
        .unwrap_or(defaults.turn_secret_rotation_window_seconds),
        turn_shared_secret: env_non_empty(values, "COLAND_TURN_SHARED_SECRET"),
        turn_pseudonym_secret: env_non_empty(values, "COLAND_TURN_PSEUDONYM_SECRET"),
    })
}

fn normalized_storage_prefix(prefix: Option<String>) -> String {
    prefix
        .map(|value| {
            value
                .trim()
                .trim_matches('/')
                .split('/')
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// Load the StationSigningAuthority signing seed from
/// `COLAND_STATION_SIGNING_KEY` (base64-standard encoded 32 bytes).
/// Returns `Ok(None)` when the env var is absent or empty (the
/// StationSigningAuthority then mints an ephemeral key with a sticky-warn).
/// Returns `Err(_)` when the env var is set but malformed — fail-fast at
/// startup rather than silently downgrading to ephemeral.
fn load_station_signing_key_seed(
    values: &BTreeMap<String, String>,
) -> anyhow::Result<Option<[u8; 32]>> {
    let raw = match lookup(values, "COLAND_STATION_SIGNING_KEY") {
        Ok(value) => value.trim().to_owned(),
        Err(_) => return Ok(None),
    };
    if raw.is_empty() {
        return Ok(None);
    }
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map_err(|e| {
            anyhow::anyhow!("COLAND_STATION_SIGNING_KEY must be standard padded base64: {e}")
        })?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "COLAND_STATION_SIGNING_KEY must decode to exactly 32 bytes (got {})",
            bytes.len()
        );
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(Some(seed))
}

/// Deployment carrier for the per-holder new-source quota
/// (`identity/consent-model.md` section 6.1.1.1).
///
/// An omitted variable is NOT "quota off": the omitted member simply falls back
/// to the specification default inside
/// `NewSourceQuotaConstraints::effective`, because the quota itself is a MUST.
/// Declaring the values here is what makes them reachable from `describe`,
/// which is the only place a holder UI can learn its own ceiling.
fn load_new_source_quota(
    values: &BTreeMap<String, String>,
) -> anyhow::Result<Option<arkret_wire::receive_policy::NewSourceQuotaConstraints>> {
    let quota = arkret_wire::receive_policy::NewSourceQuotaConstraints {
        window_ms: env_u64(values, "COLAND_RECEIVE_POLICY_NEW_SOURCE_WINDOW_SECONDS")?
            .map(|s| s.saturating_mul(1000)),
        default_source_count_per_window: env_u64(
            values,
            "COLAND_RECEIVE_POLICY_NEW_SOURCE_DEFAULT_PER_WINDOW",
        )?,
        max_source_count_per_window: env_u64(
            values,
            "COLAND_RECEIVE_POLICY_NEW_SOURCE_MAX_PER_WINDOW",
        )?,
        retention_ms: env_u64(values, "COLAND_RECEIVE_POLICY_NEW_SOURCE_RETENTION_SECONDS")?
            .map(|s| s.saturating_mul(1000)),
        default_source_count_per_retention: env_u64(
            values,
            "COLAND_RECEIVE_POLICY_NEW_SOURCE_DEFAULT_PER_RETENTION",
        )?,
        max_source_count_per_retention: env_u64(
            values,
            "COLAND_RECEIVE_POLICY_NEW_SOURCE_MAX_PER_RETENTION",
        )?,
    };
    if quota == arkret_wire::receive_policy::NewSourceQuotaConstraints::default() {
        return Ok(None);
    }
    // Reject a deployment that violates the cross-field invariants at boot
    // rather than silently advertising a quota the admission path would refuse.
    quota.effective(None).map_err(|error| {
        anyhow::anyhow!("COLAND_RECEIVE_POLICY_NEW_SOURCE_* is invalid: {error}")
    })?;
    Ok(Some(quota))
}

fn env_u64(values: &BTreeMap<String, String>, name: &str) -> anyhow::Result<Option<u64>> {
    let Some(raw) = env_non_empty(values, name) else {
        return Ok(None);
    };
    raw.trim()
        .parse::<u64>()
        .map(Some)
        .map_err(|error| anyhow::anyhow!("{name} must be a non-negative integer: {error}"))
}

fn load_receive_policy_constraints(
    values: &BTreeMap<String, String>,
) -> anyhow::Result<Option<arkret_wire::receive_policy::ReceivePolicyConstraints>> {
    let applies_to = env_csv_cap(values, "COLAND_RECEIVE_POLICY_APPLIES_TO")
        .map(|values| {
            values
                .into_iter()
                .map(|value| match value.as_str() {
                    "invite_delivery" => {
                        Ok(arkret_wire::receive_policy::ReceivePolicySurface::InviteDelivery)
                    }
                    "contact_request" => {
                        Ok(arkret_wire::receive_policy::ReceivePolicySurface::ContactRequest)
                    }
                    other => anyhow::bail!(
                        "COLAND_RECEIVE_POLICY_APPLIES_TO contains unsupported surface {other}"
                    ),
                })
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()?;
    let deployment_allowed_introduction_kinds =
        env_csv_cap(values, "COLAND_RECEIVE_POLICY_PERMITTED_INTRODUCTION_KINDS");
    let deployment_denied_introduction_kinds =
        env_csv_cap(values, "COLAND_RECEIVE_POLICY_FORBIDDEN_INTRODUCTION_KINDS")
            .unwrap_or_default();
    let handle_claim_max_behavior =
        env_receive_action(values, "COLAND_RECEIVE_POLICY_HANDLE_CLAIM_MAX_BEHAVIOR")?;
    let explicit_address_max_behavior = env_receive_action(
        values,
        "COLAND_RECEIVE_POLICY_EXPLICIT_ADDRESS_MAX_BEHAVIOR",
    )?;
    let unknown_invites_max_behavior =
        env_unknown_action(values, "COLAND_RECEIVE_POLICY_UNKNOWN_INVITES_MAX_BEHAVIOR")?;
    let disclosure_max = {
        let high_trust_max =
            env_disclosure_level(values, "COLAND_RECEIVE_POLICY_DISCLOSURE_HIGH_TRUST_MAX")?;
        let discovery_trust_max = env_disclosure_level(
            values,
            "COLAND_RECEIVE_POLICY_DISCLOSURE_DISCOVERY_TRUST_MAX",
        )?;
        let low_trust_max =
            env_disclosure_level(values, "COLAND_RECEIVE_POLICY_DISCLOSURE_LOW_TRUST_MAX")?;
        if high_trust_max.is_some() || discovery_trust_max.is_some() || low_trust_max.is_some() {
            Some(arkret_wire::receive_policy::ReceiveDisclosureMax {
                high_trust_max,
                discovery_trust_max,
                low_trust_max,
            })
        } else {
            None
        }
    };
    let allowed_handle_domains =
        env_csv_cap(values, "COLAND_RECEIVE_POLICY_ALLOWED_HANDLE_DOMAINS")
            .map(|domains| {
                domains
                    .into_iter()
                    .map(|domain| {
                        arkret_wire::CanonicalDomain::new(arkret_wire::prepare_idna_domain(
                            &domain,
                        )?)
                        .map_err(anyhow::Error::msg)
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?;
    let trusted_handle_issuer_ids =
        env_did_csv_cap(values, "COLAND_RECEIVE_POLICY_TRUSTED_HANDLE_ISSUERS")?;
    let trusted_directory_ids =
        env_did_csv_cap(values, "COLAND_RECEIVE_POLICY_TRUSTED_DIRECTORY_SERVICES")?;
    let trusted_source_ids =
        env_did_csv_cap(values, "COLAND_RECEIVE_POLICY_TRUSTED_PRINCIPAL_SERVICES")?;
    let denied_source_ids =
        env_did_csv_cap(values, "COLAND_RECEIVE_POLICY_BLOCKED_PRINCIPAL_SERVICES")?;
    let accepted_subject_did_methods =
        env_csv_cap(values, "COLAND_RECEIVE_POLICY_ACCEPTED_SUBJECT_DID_METHODS");
    let new_source_quota = load_new_source_quota(values)?;

    let has_any_constraint = applies_to.is_some()
        || new_source_quota.is_some()
        || deployment_allowed_introduction_kinds.is_some()
        || !deployment_denied_introduction_kinds.is_empty()
        || handle_claim_max_behavior.is_some()
        || explicit_address_max_behavior.is_some()
        || unknown_invites_max_behavior.is_some()
        || disclosure_max.is_some()
        || allowed_handle_domains.is_some()
        || trusted_handle_issuer_ids.is_some()
        || trusted_directory_ids.is_some()
        || trusted_source_ids.is_some()
        || denied_source_ids.is_some()
        || accepted_subject_did_methods.is_some();
    if !has_any_constraint {
        return Ok(None);
    }

    Ok(Some(
        arkret_wire::receive_policy::ReceivePolicyConstraints {
            policy_tag: Some("env".to_owned()),
            applies_to,
            deployment_allowed_introduction_kinds,
            deployment_denied_introduction_kinds: deployment_denied_introduction_kinds.into(),
            handle_claim_max_behavior,
            explicit_address_max_behavior,
            unknown_invites_max_behavior,
            new_source_quota,
            disclosure_max,
            allowed_handle_domains,
            trusted_handle_issuer_ids,
            trusted_directory_ids,
            trusted_source_ids,
            denied_source_ids,
            accepted_subject_did_methods,
        },
    ))
}

fn env_disclosure_level(
    values: &BTreeMap<String, String>,
    name: &str,
) -> anyhow::Result<Option<arkret_wire::receive_policy::ReceiveDisclosureLevel>> {
    let Some(value) = env_non_empty(values, name) else {
        return Ok(None);
    };
    match value.as_str() {
        "opaque" => Ok(Some(
            arkret_wire::receive_policy::ReceiveDisclosureLevel::Opaque,
        )),
        "outcome" => Ok(Some(
            arkret_wire::receive_policy::ReceiveDisclosureLevel::Outcome,
        )),
        other => anyhow::bail!("{name} must be opaque or outcome; got {other}"),
    }
}

fn env_receive_action(
    values: &BTreeMap<String, String>,
    name: &str,
) -> anyhow::Result<Option<arkret_wire::receive_policy::InviteReceiveAction>> {
    let Some(value) = env_non_empty(values, name) else {
        return Ok(None);
    };
    match value.as_str() {
        "drop" => Ok(Some(arkret_wire::receive_policy::InviteReceiveAction::Drop)),
        "quarantine" => Ok(Some(
            arkret_wire::receive_policy::InviteReceiveAction::Quarantine,
        )),
        "notify" => Ok(Some(
            arkret_wire::receive_policy::InviteReceiveAction::Notify,
        )),
        other => anyhow::bail!("{name} must be drop, quarantine, or notify; got {other}"),
    }
}

fn env_unknown_action(
    values: &BTreeMap<String, String>,
    name: &str,
) -> anyhow::Result<Option<arkret_wire::receive_policy::UnknownInviteAction>> {
    let Some(value) = env_non_empty(values, name) else {
        return Ok(None);
    };
    match value.as_str() {
        "drop" => Ok(Some(arkret_wire::receive_policy::UnknownInviteAction::Drop)),
        "quarantine" => Ok(Some(
            arkret_wire::receive_policy::UnknownInviteAction::Quarantine,
        )),
        other => anyhow::bail!("{name} must be drop or quarantine; got {other}"),
    }
}

/// Parse a deployment seed or a discovered Station binding in canonical field order.
pub fn federation_peer_parts(entry: &str) -> Option<(&str, Option<DidCoreId>, Option<&str>)> {
    let mut fields = entry.split('|');
    let endpoint = fields.next()?.trim_end_matches('/');
    let parsed = url::Url::parse(endpoint).ok()?;
    if !matches!(parsed.scheme(), "https" | "http")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.query().is_some()
    {
        return None;
    }
    let service_id = fields
        .next()
        .map(|id| DidCoreId::new(id.to_owned()))
        .transpose()
        .ok()?;
    let domain = fields.next();
    if let Some(domain) = domain {
        arkret_identifiers::TrustDomainId::new(domain.to_owned()).ok()?;
    }
    fields
        .next()
        .is_none()
        .then_some((endpoint, service_id, domain))
}

fn bounded_number<T: std::str::FromStr + std::fmt::Display + PartialOrd>(
    values: &BTreeMap<String, String>,
    name: &str,
    min: T,
    max: T,
) -> anyhow::Result<Option<T>> {
    let Some(raw) = values.get(name) else {
        return Ok(None);
    };
    let parsed: T = raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{name} must be an integer in {min}..={max}"))?;
    anyhow::ensure!(
        min <= parsed && parsed <= max,
        "{name} must be in {min}..={max}"
    );
    Ok(Some(parsed))
}

fn load_otel_config(values: &BTreeMap<String, String>) -> anyhow::Result<OtelConfig> {
    let defaults = OtelConfig::default();
    let sample_ratio = env_non_empty(values, "COLAND_OTEL_SAMPLE_RATIO")
        .map(|value| value.parse::<f64>())
        .transpose()
        .map_err(|error| anyhow::anyhow!("COLAND_OTEL_SAMPLE_RATIO must be a number: {error}"))?
        .unwrap_or(defaults.sample_ratio);
    anyhow::ensure!(
        (0.0..=1.0).contains(&sample_ratio),
        "COLAND_OTEL_SAMPLE_RATIO must be between 0.0 and 1.0"
    );
    let timeout_seconds =
        env_u64(values, "COLAND_OTEL_TIMEOUT_SECS")?.unwrap_or(defaults.timeout_seconds);
    anyhow::ensure!(
        timeout_seconds > 0,
        "COLAND_OTEL_TIMEOUT_SECS must be positive"
    );
    Ok(OtelConfig {
        exporter_enabled: match values.get("COLAND_OTEL_EXPORTER").map(String::as_str) {
            None => false,
            Some("otlp") => true,
            Some(_) => anyhow::bail!("COLAND_OTEL_EXPORTER must be otlp"),
        },
        endpoint: env_non_empty(values, "COLAND_OTEL_ENDPOINT").unwrap_or(defaults.endpoint),
        timeout_seconds,
        sample_ratio,
        service_name: env_non_empty(values, "COLAND_OTEL_SERVICE_NAME"),
    })
}

fn env_csv_cap(values: &BTreeMap<String, String>, name: &str) -> Option<Vec<String>> {
    let raw = lookup(values, name).ok()?;
    Some(
        raw.split(',')
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect(),
    )
}

fn env_did_csv_cap(
    values: &BTreeMap<String, String>,
    name: &str,
) -> anyhow::Result<Option<Vec<arkret_identifiers::DidCoreId>>> {
    let Some(parsed) = env_csv_cap(values, name) else {
        return Ok(None);
    };
    parsed
        .into_iter()
        .map(|value| {
            arkret_identifiers::DidCoreId::new(value.clone()).map_err(|error| {
                anyhow::anyhow!("{name} contains invalid DID core id `{value}`: {error}")
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .map(Some)
}

fn did_methods(values: &BTreeMap<String, String>) -> anyhow::Result<Option<Vec<String>>> {
    let Some(raw) = values.get("COLAND_DID_RESOLVER_ALLOW_METHODS") else {
        return Ok(None);
    };
    let mut methods = Vec::new();
    for method in raw.split(',').map(str::trim) {
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            anyhow::bail!(
                "COLAND_DID_RESOLVER_ALLOW_METHODS requires comma-separated DID method names"
            );
        }
        methods.push(method.to_owned());
    }
    Ok(Some(methods))
}

fn default_did_resolver_allow_methods() -> Vec<String> {
    // did:webvh-only red line: `web` is intentionally absent from the default
    // resolver allow-list. Deployments that must interoperate with bare
    // did:web peers can opt in explicitly via COLAND_DID_RESOLVER_ALLOW_METHODS.
    vec!["webvh".to_owned(), "key".to_owned(), "uuid".to_owned()]
}

fn env_non_empty(values: &BTreeMap<String, String>, name: &str) -> Option<String> {
    lookup(values, name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn required_env(values: &BTreeMap<String, String>, name: &str) -> anyhow::Result<String> {
    env_non_empty(values, name).ok_or_else(|| anyhow::anyhow!("{name} is required"))
}

fn last_resort_enabled(values: &BTreeMap<String, String>, enclave: bool) -> anyhow::Result<bool> {
    let requested = env_bool(values, "COLAND_MLS_LAST_RESORT_ENABLED")?.unwrap_or(false);
    let high_security = env_bool(values, "COLAND_HIGH_SECURITY_ORGANIZATION")?.unwrap_or(false);
    Ok(requested && !enclave && !high_security)
}

fn env_bool(values: &BTreeMap<String, String>, name: &str) -> anyhow::Result<Option<bool>> {
    let Some(value) = env_non_empty(values, name) else {
        return Ok(None);
    };
    match value.as_str() {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => anyhow::bail!("{name} must be true or false"),
    }
}

fn lookup(values: &BTreeMap<String, String>, name: &str) -> Result<String, std::env::VarError> {
    values
        .get(name)
        .cloned()
        .ok_or(std::env::VarError::NotPresent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_compatible_alias_preserves_s3_config_and_validation() {
        let backend = "COLAND_OBJECT_STORAGE_BACKEND";
        let mut values = BTreeMap::from([
            (backend.to_owned(), "s3".to_owned()),
            ("COLAND_OBJECT_STORAGE_S3_BUCKET".into(), "media".into()),
            (
                "COLAND_OBJECT_STORAGE_S3_ENDPOINT".into(),
                "https://objects.example.com".into(),
            ),
            (
                "COLAND_OBJECT_STORAGE_S3_FORCE_PATH_STYLE".into(),
                "false".into(),
            ),
        ]);
        let expected = load_object_storage_config(&values).unwrap();
        values.insert(backend.into(), "s3-compatible".into());
        let actual = load_object_storage_config(&values).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.backend_name(), "s3");

        values.remove("COLAND_OBJECT_STORAGE_S3_BUCKET");
        let error = load_object_storage_config(&values).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("COLAND_OBJECT_STORAGE_S3_BUCKET")
        );
    }

    #[test]
    fn last_resort_requires_explicit_standard_deployment_consent() {
        let mut vars = BTreeMap::new();
        assert!(!last_resort_enabled(&vars, false).unwrap());
        vars.insert("COLAND_MLS_LAST_RESORT_ENABLED".into(), "true".into());
        assert!(last_resort_enabled(&vars, false).unwrap());
        assert!(!last_resort_enabled(&vars, true).unwrap());
        vars.insert("COLAND_HIGH_SECURITY_ORGANIZATION".into(), "true".into());
        assert!(!last_resort_enabled(&vars, false).unwrap());
        vars.insert("COLAND_HIGH_SECURITY_ORGANIZATION".into(), "unknown".into());
        assert!(last_resort_enabled(&vars, false).is_err());
    }

    #[test]
    fn explicit_invalid_log_and_fanout_values_are_not_defaulted() {
        for (name, invalid) in [
            ("COLAND_LOG_FORMAT", "jsonl"),
            ("COLAND_FEDERATION_FANOUT_TOPOLOGY", "hub-spoke"),
        ] {
            let mut values = registered_internal_channel_values();
            values.insert(name.to_owned(), invalid.to_owned());
            let error = AppConfig::from_values(&values, StartupOverrides::default())
                .expect_err("an invalid explicit setting must fail startup");
            assert!(error.to_string().contains(name), "{error:#}");
        }
        assert!(matches!(
            LogFormat::from_values(&BTreeMap::new(), false).unwrap(),
            LogFormat::Json
        ));
        for (value, expected) in [("MESH", "mesh"), ("hub", "hub")] {
            assert_eq!(
                FederationFanoutTopology::from_env_value(value)
                    .unwrap()
                    .as_str(),
                expected
            );
        }
    }

    #[test]
    fn global_public_blob_permission_is_closed_and_uses_exact_typed_references() {
        let mut values = registered_internal_channel_values();
        let load = |values: &BTreeMap<String, String>| {
            AppConfig::from_values(values, StartupOverrides::default())
        };
        assert!(load(&values).unwrap().public_blob_refs.is_empty());
        let first = format!("ak:blob:sha256:{}", "a".repeat(64));
        let other = format!("ak:blob:sha256:{}", "b".repeat(64));
        values.insert(
            "COLAND_PUBLIC_BLOB_REFS".into(),
            serde_json::json!([first]).to_string(),
        );
        let loaded = load(&values).unwrap();
        assert_eq!(loaded.public_blob_refs.len(), 1);
        assert!(
            loaded
                .public_blob_refs
                .contains(&arkret_wire::BlobRef::new(first).unwrap())
        );
        assert!(
            !loaded
                .public_blob_refs
                .contains(&arkret_wire::BlobRef::new(other).unwrap())
        );
        for invalid in [
            "true",
            "{}",
            "[true]",
            "[\"ak:blob:*\"]",
            "[\"https://example.com/blob\"]",
            "[\"ak:blob:abc\"]",
        ] {
            values.insert("COLAND_PUBLIC_BLOB_REFS".into(), invalid.into());
            assert!(
                load(&values).is_err(),
                "accepted an untyped public authorization: {invalid}"
            );
        }
    }

    #[test]
    fn account_authority_origin_excludes_mount_but_keeps_scheme_host_and_port() {
        for (base, expected) in [
            ("https://auth.example", "https://auth.example"),
            ("https://auth.example/auth/", "https://auth.example"),
            ("https://auth.example/tenant/auth/", "https://auth.example"),
            ("https://auth.example:443/auth", "https://auth.example"),
            (
                "https://auth.example:8443/auth",
                "https://auth.example:8443",
            ),
        ] {
            let config = AppConfig {
                account_authority_url: Some(base.to_owned()),
                ..AppConfig::test_default()
            };
            assert_eq!(
                config.account_authority_origin().unwrap().as_str(),
                expected
            );
        }
        let config = AppConfig {
            public_base_url: "https://station.example/".to_owned(),
            ..AppConfig::test_default()
        };
        assert_eq!(
            config.account_authority_origin().unwrap().as_str(),
            "https://station.example"
        );
    }

    #[test]
    fn tls_termination_proxies_are_explicit_exact_ip_addresses() {
        let mut values = registered_internal_channel_values();
        let load = |values: &BTreeMap<String, String>| {
            AppConfig::from_values(values, StartupOverrides::default())
        };
        assert!(load(&values).unwrap().tls_termination_proxy_ips.is_empty());
        values.insert(
            "COLAND_TLS_TERMINATION_PROXY_IPS".to_owned(),
            "127.0.0.1, ::1".to_owned(),
        );
        assert_eq!(
            load(&values).unwrap().tls_termination_proxy_ips,
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            ]
        );
        for invalid in ["*", "127.0.0.0/8", "localhost", "127.0.0.1,"] {
            values.insert(
                "COLAND_TLS_TERMINATION_PROXY_IPS".to_owned(),
                invalid.to_owned(),
            );
            assert!(load(&values).is_err(), "accepted {invalid}");
        }
    }

    fn test_ed25519_public_key_multibase(seed: u8) -> String {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        let mut multicodec = vec![0xed, 0x01];
        multicodec.extend_from_slice(key.as_bytes());
        format!("z{}", bs58::encode(multicodec).into_string())
    }

    fn registered_internal_channel_values() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "COLAND_TRUST_DOMAIN".to_owned(),
                "ak:trust_domain:station.example".to_owned(),
            ),
            ("COLAND_DEVELOPMENT_MODE".to_owned(), "true".to_owned()),
            (
                "COLAND_ACCOUNT_AUTHORITY_URL".to_owned(),
                "https://auth.example".to_owned(),
            ),
            (
                "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN".to_owned(),
                "ak:trust_domain:auth.example".to_owned(),
            ),
            (
                "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET".to_owned(),
                "test-internal-channel-secret".to_owned(),
            ),
        ])
    }

    #[test]
    fn registered_internal_channel_binds_every_bearer_target_to_authority_origin() {
        let config = AppConfig::from_values(
            &registered_internal_channel_values(),
            StartupOverrides::default(),
        )
        .unwrap();
        assert_eq!(
            config.session_grant_introspection_url.as_deref(),
            Some("https://auth.example/_coauth/internal/session-grants/introspect")
        );
        assert_eq!(
            config.auth_session_logout_url.as_deref(),
            Some("https://auth.example/_coauth/internal/auth-sessions/logout")
        );
        assert_eq!(
            config.account_authority_url.as_deref(),
            Some("https://auth.example/")
        );
        assert_eq!(
            config
                .internal_authority_channel
                .as_ref()
                .unwrap()
                .controller_gate_url(),
            "https://auth.example/_coauth/internal/controller-gate-attestations"
        );
    }

    #[test]
    fn trusted_push_gateway_registry_is_validated_and_injected_from_config() {
        let mut values = BTreeMap::from([
            ("COLAND_DEVELOPMENT_MODE".to_owned(), "true".to_owned()),
            (
                "COLAND_TRUST_DOMAIN".to_owned(),
                "ak:trust_domain:station.example".to_owned(),
            ),
        ]);
        values.insert(
            "COLAND_TRUSTED_PUSH_GATEWAYS".to_owned(),
            serde_json::json!([{
                "canonical_origin": "https://push.example",
                "service_did": "did:web:push.example",
                "receipt_verification_method": "did:web:push.example#receipt",
                "receipt_public_key_multibase": test_ed25519_public_key_multibase(9),
            }])
            .to_string(),
        );
        let config =
            AppConfig::from_values(&values, StartupOverrides::default()).expect("valid registry");
        let origin = arkret_wire::WebOrigin::new("https://push.example").unwrap();
        let gateway = config.trusted_push_gateways.get(&origin).unwrap();
        assert_eq!(gateway.service_did().as_str(), "did:web:push.example");
        assert_eq!(
            gateway.receipt_verification_method().as_str(),
            "did:web:push.example#receipt"
        );
    }

    #[test]
    fn signed_pairing_transport_does_not_require_the_shared_secret_channel() {
        let mut values = registered_internal_channel_values();
        values.remove("COLAND_INTERNAL_AUTHORITY_SHARED_SECRET");
        let config =
            AppConfig::from_values(&values, StartupOverrides::default()).expect("valid config");
        assert!(config.internal_authority_channel.is_none());
        assert!(config.session_grant_introspection_url.is_none());
        assert!(config.auth_session_logout_url.is_none());
        assert!(config.internal_authority_shared_secret.is_none());
        assert_eq!(
            config
                .account_authority_trust_domain
                .as_ref()
                .map(TrustDomainId::as_str),
            Some("ak:trust_domain:auth.example")
        );
    }

    #[test]
    fn deactivation_propagation_window_is_explicit_and_positive() {
        let mut values = registered_internal_channel_values();
        values.insert(
            "COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS".to_owned(),
            "1234".to_owned(),
        );
        let config =
            AppConfig::from_values(&values, StartupOverrides::default()).expect("valid window");
        assert_eq!(config.deactivation_propagation_window_ms, 1234);

        values.insert(
            "COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS".to_owned(),
            "0".to_owned(),
        );
        let error = AppConfig::from_values(&values, StartupOverrides::default())
            .expect_err("zero disables the normative timeout and must fail");
        assert!(
            error
                .to_string()
                .contains("COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS")
        );
    }

    #[test]
    fn registered_internal_channel_rejects_invalid_authority_urls() {
        let key = "COLAND_ACCOUNT_AUTHORITY_URL";
        for invalid in [
            "https://user@auth.example/",
            "https://auth.example/?routing=unsafe",
            "https://auth.example/#routing",
        ] {
            let mut values = registered_internal_channel_values();
            values.insert(key.to_owned(), invalid.to_owned());
            let error = AppConfig::from_values(&values, StartupOverrides::default())
                .expect_err("invalid Authority URL");
            assert!(error.to_string().contains(key), "{invalid}: {error}");
        }
    }

    #[test]
    fn key_store_config_selects_backends() {
        use base64::Engine as _;

        assert!(matches!(
            KeyStoreConfig::from_values(&BTreeMap::new()).unwrap(),
            KeyStoreConfig::Disabled
        ));

        let platform_values =
            BTreeMap::from([("COLAND_KEYSTORE_BACKEND".to_owned(), "platform".to_owned())]);
        assert!(matches!(
            KeyStoreConfig::from_values(&platform_values).unwrap(),
            KeyStoreConfig::Platform
        ));

        let encoded = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let encrypted_values = BTreeMap::from([
            (
                "COLAND_KEYSTORE_BACKEND".to_owned(),
                "encrypted_file".to_owned(),
            ),
            (
                "COLAND_KEYSTORE_PATH".to_owned(),
                "coland-test-keystore.v1".to_owned(),
            ),
            ("COLAND_KEYSTORE_MASTER_KEY".to_owned(), encoded.clone()),
        ]);
        let encrypted = KeyStoreConfig::from_values(&encrypted_values).unwrap();
        assert_eq!(encrypted.backend_name(), Some("encrypted_file"));
        assert!(!format!("{encrypted:?}").contains(&encoded));
    }

    #[test]
    fn persistent_database_requires_durable_key_store() {
        let error =
            validate_persistence_key_store(Some("postgres://example"), &KeyStoreConfig::Disabled)
                .expect_err("persistent database with ephemeral keys must fail");
        assert!(error.to_string().contains("DATABASE_URL requires"));
        validate_persistence_key_store(Some("postgres://example"), &KeyStoreConfig::Platform)
            .unwrap();
        validate_persistence_key_store(None, &KeyStoreConfig::Disabled).unwrap();
    }

    #[test]
    fn default_did_resolver_allow_methods_webvh_only_no_bare_web() {
        // did:webvh-only red line: bare `web` must never be in the default
        // resolver allow-list; it is opt-in via env override only.
        let methods = default_did_resolver_allow_methods();
        assert_eq!(methods, vec!["webvh", "key", "uuid"]);
        assert!(!methods.iter().any(|m| m == "web"));
    }

    #[test]
    fn load_ice_servers_config_parses_overrides() {
        let ice = load_ice_servers_config(&BTreeMap::from([
            (
                "COLAND_ICE_STUN_URLS".into(),
                "stun:stun.example:3478 , stun:stun2.example:3478".into(),
            ),
            (
                "COLAND_TURN_URLS".into(),
                "turn:turn.example:3478?transport=udp".into(),
            ),
            ("COLAND_ICE_TTL_SECONDS".into(), "120".into()),
            (
                "COLAND_TURN_SECRET_ROTATION_WINDOW_SECS".into(),
                "3600".into(),
            ),
        ]))
        .unwrap();
        assert_eq!(
            ice.stun_urls,
            vec!["stun:stun.example:3478", "stun:stun2.example:3478"]
        );
        assert_eq!(ice.turn_urls, vec!["turn:turn.example:3478?transport=udp"]);
        assert_eq!(ice.ttl_seconds, 120);
        assert_eq!(ice.refresh_lead_seconds, 30);
        assert_eq!(ice.turn_secret_rotation_window_seconds, 3600);
    }

    #[test]
    fn pq_hybrid_tls_probe_parser_accepts_only_artifact_success_values() {
        assert!(AppConfig::pq_hybrid_tls_probe_verified_from_value(Some(
            "verified"
        )));
        assert!(!AppConfig::pq_hybrid_tls_probe_verified_from_value(Some(
            "classical-x25519"
        )));
        assert!(!AppConfig::pq_hybrid_tls_probe_verified_from_value(None));
    }
}

#[cfg(test)]
mod service_custody_provision_tests {
    use arkret_keystore::{EncryptedFileKeyStore, KeyStore as _};

    use super::*;

    #[test]
    fn explicit_custody_provision_is_create_only_and_cold_reopen_keeps_original_secret() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault");
        let master = rand::random();
        let first =
            EncryptedFileKeyStore::new(&path, SERVICE_IDENTITY_KEYSTORE_APP, master).unwrap();
        provision_service_custody_key(&first).unwrap();
        let original = first.load(SERVICE_CUSTODY_KEY_REF).unwrap();
        assert_eq!(original.len(), 32);
        assert!(provision_service_custody_key(&first).is_err());
        assert_eq!(
            first.load(SERVICE_CUSTODY_KEY_REF).unwrap().as_ref(),
            original.as_ref()
        );
        drop(first);
        let cold =
            EncryptedFileKeyStore::new(&path, SERVICE_IDENTITY_KEYSTORE_APP, master).unwrap();
        assert_eq!(
            cold.load(SERVICE_CUSTODY_KEY_REF).unwrap().as_ref(),
            original.as_ref()
        );
        assert!(provision_service_custody_key(&cold).is_err());
    }

    #[test]
    fn custody_provision_preserves_corrupt_existing_value_and_real_backend_errors() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vault");
        let master = [27u8; 32];
        let store =
            EncryptedFileKeyStore::new(&path, SERVICE_IDENTITY_KEYSTORE_APP, master).unwrap();
        store
            .store(SERVICE_CUSTODY_KEY_REF, b"invalid original key")
            .unwrap();
        assert!(provision_service_custody_key(&store).is_err());
        assert_eq!(
            store.load(SERVICE_CUSTODY_KEY_REF).unwrap().as_ref(),
            b"invalid original key"
        );
        let before = std::fs::read(&path).unwrap();
        let wrong =
            EncryptedFileKeyStore::new(&path, SERVICE_IDENTITY_KEYSTORE_APP, [28u8; 32]).unwrap();
        assert!(provision_service_custody_key(&wrong).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

impl AppConfig {
    pub(crate) fn livekit_for(&self, focus: &str) -> Option<&LiveKitConfig> {
        if self.livekit_foci.is_empty() {
            Some(&self.livekit)
        } else {
            self.livekit_foci.get(focus)
        }
    }
}

fn load_livekit_foci(
    values: &BTreeMap<String, String>,
    shared: &LiveKitConfig,
) -> anyhow::Result<BTreeMap<String, LiveKitConfig>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cluster {
        focus_id: String,
        api_key: String,
        api_secret: String,
        admission_token: String,
        execution_connect_url: String,
    }
    let Some(raw) = values.get("COLAND_LIVEKIT_FOCI") else {
        return Ok(Default::default());
    };
    anyhow::ensure!(
        *shared == LiveKitConfig::default(),
        "shared and per-focus LiveKit credentials cannot be combined"
    );
    let entries: Vec<Cluster> =
        serde_json::from_str(raw).map_err(|_| anyhow::anyhow!("invalid COLAND_LIVEKIT_FOCI"))?;
    anyhow::ensure!(!entries.is_empty(), "COLAND_LIVEKIT_FOCI cannot be empty");
    let mut foci = BTreeMap::<String, LiveKitConfig>::new();
    for entry in entries {
        let url = url::Url::parse(&entry.execution_connect_url)
            .map_err(|_| anyhow::anyhow!("invalid LiveKit endpoint"))?;
        anyhow::ensure!(
            arkret_wire::validate_bounded_non_typed_identifier(&entry.focus_id, 64).is_ok()
                && url.scheme() == "wss"
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.query().is_none()
                && !entry.api_key.trim().is_empty()
                && entry.api_secret.len() >= 32
                && entry.admission_token.len() >= 32
                && entry.admission_token.bytes().all(|b| b.is_ascii_graphic())
                && entry.api_secret != entry.admission_token,
            "invalid LiveKit focus credentials"
        );
        anyhow::ensure!(
            !foci
                .values()
                .any(|v| v.api_key.as_ref() == Some(&entry.api_key)
                    || v.admission_token.as_ref() == Some(&entry.admission_token)
                    || v.api_secret.as_ref() == Some(&entry.api_secret)
                    || v.execution_connect_url
                        .as_deref()
                        .and_then(|u| url::Url::parse(u).ok())
                        .as_ref()
                        == Some(&url)),
            "LiveKit clusters require distinct credentials and URLs"
        );
        let config = LiveKitConfig {
            api_key: Some(entry.api_key),
            api_secret: Some(entry.api_secret),
            admission_token: Some(entry.admission_token),
            execution_connect_url: Some(entry.execution_connect_url),
        };
        anyhow::ensure!(
            foci.insert(entry.focus_id, config).is_none(),
            "duplicate LiveKit focus"
        );
    }
    Ok(foci)
}

#[cfg(all(test, feature = "conformance-harness"))]
#[test]
fn scheduling_controls_require_development_and_a_loopback_observer() {
    let values = BTreeMap::from([
        (
            "COLAND_CONFORMANCE_SIGNAL_EMISSION_PAUSE_FILE".into(),
            "pause".into(),
        ),
        (
            "COTEST_AGENT_HISTORY_HANDOFF".into(),
            "127.0.0.1:1234".into(),
        ),
    ]);
    let disabled = ConformanceProbes::resolve(&values, false).unwrap();
    assert!(disabled.signal_emission.is_none() && disabled.agent_history_handoff.is_none());
    let probes = ConformanceProbes::resolve(&values, true).unwrap();
    assert_eq!(probes.signal_emission, Some(PathBuf::from("pause")));
    assert_eq!(
        probes.agent_history_handoff,
        Some("127.0.0.1:1234".parse().unwrap())
    );
    let invalid = BTreeMap::from([(
        "COTEST_AGENT_HISTORY_HANDOFF".into(),
        "192.0.2.1:1234".into(),
    )]);
    assert!(ConformanceProbes::resolve(&invalid, true).is_err());
}
