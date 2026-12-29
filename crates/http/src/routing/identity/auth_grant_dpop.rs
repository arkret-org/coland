//! `/_arkret/self/*` inbound credential: `ak.session.grant` + DPoP (RFC 9449).
//!
//! Per api-conventions.md §3.3 the Station (coland) no longer mints a
//! local credential from a session grant. The client
//! presents the `ak.session.grant` directly on every `/_arkret/self/*` request
//! as `Authorization: DPoP <ak.session.grant>` plus a sender-constrained
//! `DPoP` proof. coland validates and serves; the resulting `SessionRecord` is
//! request-scoped and is NEVER persisted as a local bearer.
//!
//! `api-conventions.md` §3.1/§3.3 makes this an **exact-token introspection
//! authority**: the complete token bytes plus this Station's own `audience_id`
//! go to the issuer ledger over the deployment-internal channel, and the
//! returned metadata is the authority. This Station MUST NOT derive authority
//! from the opaque secret locally or interpret it as claims. The issuer-scoped UUID7
//! reference and all non-secret metadata come from that authenticated result.
//!
//! One HTTP request takes **one** authoritative result, at the strictest
//! freshness any of its consumers needs, and passes it to every later gate
//! (§3.3 ruling 5). The per-request memo below is that carrier; the RFC 9421
//! `session_public_key` is read from the same result rather than from a second
//! independent introspection.
//!
//! Validation pipeline (any failure → `unauthenticated`, fail closed):
//!   1. grant active via session-grant introspection at coauth, with a small TTL (≤120s) cache
//!      keyed by the presented grant; sensitive operations bypass the cache and force a fresh
//!      introspection.
//!   2. DPoP signature valid against the grant's `cnf.jkt` (JWK SHA-256 thumbprint, RFC 7638) read
//!      from the introspection result.
//!   3. DPoP `htm` == request method, `htu` == request URL, `ath` == base64url(sha256(grant)).
//!   4. DPoP `jti` + `iat` freshness window for replay defense.
//!   5. grant audience == this service's `service_id`.
//!   6. human grants carry the exact typed holder/device binding; agent grants carry current
//!      runtime-key authorization metadata. Grant not expired.
//!
//! DPoP does NOT bind the request body — body integrity rides on TLS, same as
//! Matrix (api-conventions.md §3.3). Body-bound integrity is layered separately
//! by the RFC 9421 PoP hoop (`session_pop`).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration as StdDuration, Instant};

use arkret_canonical::Timestamp;
use arkret_identifiers::{DeviceId, DidCoreId, SessionGrantSecret};
use arkret_models_identity::session_credential::SessionGrantHolderBinding;
use arkret_models_kernel::session_grants::{
    SessionGrantValidationBinding, SessionGrantValidationBySecret,
};
use arkret_wire::FreshnessState;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use coland_services::identity::{
    AgentSessionState as AgentSessionRecord, SessionEndpointState,
    SessionIdentityState as SessionRecord,
};
use coland_storage::session_budget::IssuerClock;
use jiff::SignedDuration;
use parking_lot::Mutex;
use salvo::http::StatusCode;
use salvo::prelude::Request;
use sha2::{Digest, Sha256};

use crate::state::AppState;
use crate::wire::{
    SessionGrantAdminIntrospectionStatus, SessionGrantValidationInput,
    SessionGrantValidationMetadata, SessionGrantValidationResponseBody,
};

/// TTL for the session-grant introspection cache (api-conventions.md §3.3 D2:
/// SHOULD ≤ 120s). The revocation-visibility upper bound equals this TTL;
/// sensitive operations bypass the cache entirely (`force_fresh`).
const INTROSPECTION_CACHE_TTL: StdDuration = StdDuration::from_secs(120);
const INTROSPECTION_CACHE_MAX_ENTRIES: usize = 4096;
const INTROSPECTION_HTTP_CLIENT_TTL: StdDuration = StdDuration::from_secs(300);
const INTROSPECTION_HTTP_CLIENT_MAX_ENTRIES: usize = 32;

/// DPoP proof freshness window (`ak.dpop.freshness.v1`). The proof's `iat`
/// MUST be within `[now - 30s, now + 30s]`; combined with PostgreSQL-backed
/// single-use `jti` retention (`>= 90s`), this prevents cross-request and
/// multi-worker replay.
const DPOP_MAX_AGE_SECONDS: i64 = coland_storage::DPOP_MAX_AGE_SECONDS;
const DPOP_MAX_FUTURE_SKEW_SECONDS: i64 = 30;
const DPOP_REPLAY_RETENTION_SECONDS: i64 = 90;

type AuthError = (StatusCode, &'static str, &'static str);

fn unauthenticated(message: &'static str) -> AuthError {
    (StatusCode::UNAUTHORIZED, "unauthenticated", message)
}

fn canonical_session_grant(secret: &str) -> Result<SessionGrantSecret, AuthError> {
    SessionGrantSecret::new(secret)
        .map_err(|_| unauthenticated("session grant is not a canonical opaque credential"))
}

async fn require_introspection_metadata_context(
    state: &AppState,
    grant: &SessionGrantValidationMetadata,
) -> Result<(), AuthError> {
    let issuer = crate::routing::events::peer::trusted_account_authority_id(state)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "trusted Account Authority binding is unavailable",
            )
        })?;
    if grant.issuer_id != issuer
        || grant.audience_id != configured_service_audience(state)?
        || grant.revoked_at.is_some()
        || grant.validate().is_err()
    {
        return Err(unauthenticated(
            "session grant issuer metadata does not bind this request",
        ));
    }
    let now = crate::wire::now();
    if !arkret_wire::ProtocolTimeToleranceScenario::SessionGrant.accepts_at(grant.not_before, now) {
        return Err(unauthenticated("session grant is not active yet"));
    }
    if grant.expires_at <= now {
        return Err((
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session grant has expired",
        ));
    }
    Ok(())
}

fn configured_service_audience(state: &AppState) -> Result<DidCoreId, AuthError> {
    DidCoreId::new(state.service_id().clone()).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "runtime principal service_id is not a core_id",
        )
    })
}

// ── Introspection cache ──────────────────────────────────────────────────────

#[derive(Clone)]
struct CachedIntrospection {
    issuer_clock: Option<IssuerClock>,
    grant: SessionGrantValidationMetadata,
    inserted_at: Instant,
}

struct IntrospectionCacheSlot {
    fill: Arc<tokio::sync::Mutex<()>>,
    identity: Arc<()>,
    last_used_at: Instant,
    cached: Option<CachedIntrospection>,
}

#[derive(Clone)]
struct IntrospectionReadLease {
    issuer_clock: Option<IssuerClock>,
    identity: Arc<()>,
    started_at: Instant,
}

/// Process-local introspection cache. Same in-memory trade-off as the other
/// coland reducer projections (`handle_releases`, `account_lifecycle`): a
/// restart drops the cache and the next request re-introspects. Keyed by a
/// service-DID-bound hash of the presented grant so cross-audience grants never
/// collide.
const CACHE_SHARDS: usize = 32;
// Reserve three quarters evenly. A cold insertion can borrow from the
// remainder without locking any other shard or waiting for a permit.
const RESERVED: usize = INTROSPECTION_CACHE_MAX_ENTRIES * 3 / 4 / CACHE_SHARDS;
static SPARE: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| {
    Arc::new(tokio::sync::Semaphore::new(
        INTROSPECTION_CACHE_MAX_ENTRIES - CACHE_SHARDS * RESERVED,
    ))
});

#[derive(Default)]
struct Shard {
    entries: HashMap<String, IntrospectionCacheSlot>,
    borrowed: Vec<tokio::sync::OwnedSemaphorePermit>,
}

impl Shard {
    fn release_unused(&mut self) {
        self.borrowed
            .truncate(self.entries.len().saturating_sub(RESERVED));
    }

    fn remove(&mut self, key: &str) {
        self.entries.remove(key);
        self.release_unused();
    }

    fn begin(
        &mut self,
        key: &str,
        now: Instant,
        spare: &Arc<tokio::sync::Semaphore>,
    ) -> IntrospectionReadLease {
        if !self.entries.contains_key(key) && self.entries.len() >= RESERVED {
            prune_introspection_cache_locked(&mut self.entries, now);
            self.release_unused();
            if self.entries.len() >= RESERVED
                && let Ok(permit) = Arc::clone(spare).try_acquire_owned()
            {
                self.borrowed.push(permit);
            }
        }
        begin_introspection_read_locked(&mut self.entries, key, now, RESERVED + self.borrowed.len())
    }
}

type CacheShard = Mutex<Shard>;
static INTROSPECTION_CACHE: LazyLock<[CacheShard; CACHE_SHARDS]> =
    LazyLock::new(|| std::array::from_fn(|_| Mutex::new(Shard::default())));

fn cache_shard(key: &str) -> &'static CacheShard {
    // The key ends in the base64url encoding of a SHA-256 digest.
    let hash = key
        .as_bytes()
        .iter()
        .rev()
        .take(4)
        .fold(0usize, |n, b| n * 31 + usize::from(*b));
    &INTROSPECTION_CACHE[hash % CACHE_SHARDS]
}

#[derive(Clone)]
struct CachedIntrospectionHttpClient {
    url: reqwest::Url,
    client: reqwest::Client,
    inserted_at: Instant,
}

/// Reuse the connection pool for the configured Account Authority process instead of
/// constructing a fresh reqwest client for every force-fresh introspection.
///
/// Sensitive self operations intentionally bypass the grant-result cache, so a
/// long-lived process can perform thousands of remote introspections. Creating
/// one client per request disables keep-alive and can exhaust ephemeral ports
/// under a full conformance run. The cache is bounded and keyed by the complete
/// configured URL plus the private-network posture; each cached client remains
/// pinned to the addresses that passed the egress guard when it was built.
static INTROSPECTION_HTTP_CLIENTS: LazyLock<Mutex<HashMap<String, CachedIntrospectionHttpClient>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// `api-conventions.md` §3.3: the cache key MUST isolate at least the exact
/// token, the expected `audience_id` and the authority configuration context.
/// It MUST NOT be the `jti` or the grant id — neither identifies the exact
/// credential that the ledger matched.
fn introspection_cache_key(grant_secret: &str, audience: &str, authority_context: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(audience.as_bytes());
    hasher.update(b":");
    hasher.update(authority_context.as_bytes());
    hasher.update(b":");
    hasher.update(grant_secret.as_bytes());
    format!(
        "grant-introspect:{}",
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    )
}

/// The configured introspection authority this result came from. A retargeted
/// or reconfigured Account Authority is a different authority context, so its
/// answers never collide with the previous one's in the cache.
pub(crate) fn introspection_authority_context(state: &AppState) -> String {
    format!(
        "url={}\nprivate_networks={}\nauthority_url={}\nissuer={}\nauthority_domain={}\nauthority_key={}\nissuer_clock={:?}\nchannel_credential_digest={}",
        state
            .config()
            .session_grant_introspection_url
            .as_deref()
            .unwrap_or_default(),
        crate::security::private_networks_allowed(state.config().development_mode),
        state
            .config()
            .account_authority_url
            .as_deref()
            .unwrap_or_default(),
        state.service_core_id(),
        state
            .config()
            .internal_authority_channel
            .as_ref()
            .map(|channel| channel.account_authority_trust_domain().as_str())
            .unwrap_or_default(),
        state
            .config()
            .account_authority_public_key_multibase
            .as_deref()
            .unwrap_or_default(),
        state.config().issuer_clock_bounds,
        state
            .config()
            .internal_authority_channel
            .as_ref()
            .map(
                |channel| arkret_canonical::sha256_digest(channel.credential().as_bytes())
                    .to_string()
            )
            .unwrap_or_default(),
    )
}

fn introspection_cache_key_for(state: &AppState, grant_secret: &str) -> String {
    introspection_cache_key(
        grant_secret,
        state.service_id(),
        state
            .introspection_context
            .get_or_init(|| introspection_authority_context(state)),
    )
}

fn cache_lookup(key: &str) -> Option<(SessionGrantValidationMetadata, IntrospectionReadLease)> {
    let mut cache = cache_shard(key).lock();
    // Sample after locking, so pruning cannot see a slot created by a later
    // clock sample while this reader was waiting for the lock.
    cache_lookup_locked(&mut cache.entries, key, Instant::now())
}

fn cache_lookup_locked(
    cache: &mut HashMap<String, IntrospectionCacheSlot>,
    key: &str,
    now: Instant,
) -> Option<(SessionGrantValidationMetadata, IntrospectionReadLease)> {
    let entry = cache.get_mut(key)?;
    let cached = entry.cached.as_ref()?;
    if cached.grant.expires_at <= crate::wire::now()
        || cached.issuer_clock.as_ref().is_some_and(|c| !c.valid())
    {
        entry.cached = None;
        return None;
    }
    if !now
        .checked_duration_since(cached.inserted_at)
        .is_some_and(|age| age < INTROSPECTION_CACHE_TTL)
    {
        entry.cached = None;
        return None;
    }
    Some((
        cached.grant.clone(),
        IntrospectionReadLease {
            identity: Arc::clone(&entry.identity),
            started_at: cached.inserted_at,
            issuer_clock: cached.issuer_clock.clone(),
        },
    ))
}

fn begin_introspection_read_locked(
    cache: &mut HashMap<String, IntrospectionCacheSlot>,
    key: &str,
    now: Instant,
    capacity: usize,
) -> IntrospectionReadLease {
    assert!(capacity > 0, "the introspection cache capacity is nonzero");
    if cache.get(key).is_some_and(|slot| {
        now.saturating_duration_since(slot.last_used_at) >= INTROSPECTION_CACHE_TTL
    }) {
        cache.remove(key);
    }
    if !cache.contains_key(key) {
        if cache.len() >= capacity {
            prune_introspection_cache_locked(cache, now);
        }
        while cache.len() >= capacity {
            let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            cache.remove(&oldest_key);
            crate::metrics::record_grant_cache("evicted");
        }
        cache.insert(
            key.to_owned(),
            IntrospectionCacheSlot {
                fill: Arc::default(),
                identity: Arc::new(()),
                last_used_at: now,
                cached: None,
            },
        );
    }
    let entry = cache
        .get_mut(key)
        .expect("the bounded read slot was inserted");
    entry.last_used_at = now;
    entry.cached = None;
    IntrospectionReadLease {
        identity: Arc::clone(&entry.identity),
        issuer_clock: None,
        started_at: now,
    }
}

fn introspection_read_is_current_locked(
    cache: &mut HashMap<String, IntrospectionCacheSlot>,
    key: &str,
    lease: &IntrospectionReadLease,
    now: Instant,
) -> bool {
    now.checked_duration_since(lease.started_at)
        .is_some_and(|age| age < INTROSPECTION_CACHE_TTL)
        && cache
            .get(key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.identity, &lease.identity))
}

fn publish_introspection_locked(
    cache: &mut HashMap<String, IntrospectionCacheSlot>,
    key: &str,
    lease: &IntrospectionReadLease,
    grant: SessionGrantValidationMetadata,
    now: Instant,
) -> bool {
    if !introspection_read_is_current_locked(cache, key, lease, now) {
        return false;
    }
    let entry = cache.get_mut(key).expect("the checked read slot exists");
    // A delayed response must not reset the lifetime of an older observation
    // or replace an already newer positive observation in this same epoch.
    if entry
        .cached
        .as_ref()
        .is_none_or(|cached| cached.inserted_at <= lease.started_at)
    {
        entry.cached = Some(CachedIntrospection {
            grant,
            inserted_at: lease.started_at,
            issuer_clock: lease.issuer_clock.clone(),
        });
    }
    entry.last_used_at = now;
    true
}

fn prune_introspection_cache_locked(
    cache: &mut HashMap<String, IntrospectionCacheSlot>,
    now: Instant,
) {
    cache.retain(|_, entry| {
        now.checked_duration_since(entry.last_used_at)
            .is_some_and(|age| age < INTROSPECTION_CACHE_TTL)
    });
}

pub(crate) fn introspection_http_client(
    raw_url: &str,
    development_mode: bool,
) -> Result<(reqwest::Url, reqwest::Client), String> {
    let cache_key = introspection_http_client_cache_key(raw_url, development_mode);
    let mut clients = INTROSPECTION_HTTP_CLIENTS.lock();
    let reusable = clients
        .get(&cache_key)
        .filter(|cached| cached.inserted_at.elapsed() < INTROSPECTION_HTTP_CLIENT_TTL)
        .map(|cached| (cached.url.clone(), cached.client.clone()));
    if let Some(cached) = reusable {
        return Ok(cached);
    }
    clients.remove(&cache_key);

    let (url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        raw_url,
        "session grant introspection",
        development_mode,
        StdDuration::from_secs(10),
    )?;
    while clients.len() >= INTROSPECTION_HTTP_CLIENT_MAX_ENTRIES {
        let Some(oldest_key) = clients
            .iter()
            .min_by_key(|(_, cached)| cached.inserted_at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        clients.remove(&oldest_key);
    }
    clients.insert(
        cache_key,
        CachedIntrospectionHttpClient {
            url: url.clone(),
            client: client.clone(),
            inserted_at: Instant::now(),
        },
    );
    Ok((url, client))
}

fn introspection_http_client_cache_key(raw_url: &str, development_mode: bool) -> String {
    let private_networks_allowed = crate::security::private_networks_allowed(development_mode);
    format!("{raw_url}\nprivate_networks={private_networks_allowed}")
}

fn invalidate_introspection_http_client(raw_url: &str, development_mode: bool) {
    let cache_key = introspection_http_client_cache_key(raw_url, development_mode);
    INTROSPECTION_HTTP_CLIENTS.lock().remove(&cache_key);
}

/// Drop any cached introspection entry for `grant_secret`. Called by logout so the
/// next introspection of that grant goes to coauth and observes `active=false`
/// (account-lifecycle.md §4.1 step 3 — the local-side invalidation).
pub(crate) fn invalidate_cached_grant(state: &AppState, grant_secret: &str) {
    let key = introspection_cache_key_for(state, grant_secret);
    {
        let mut cache = cache_shard(&key).lock();
        cache.remove(&key);
    }
}

/// Reusable coauth session-grant introspection with the ≤120s TTL cache.
///
/// `force_fresh = true` bypasses the cache (sensitive operations, §3.3 D2) and
/// re-introspects against coauth, refreshing the cached value on success.
/// Returns the active grant's full metadata (subject / device_id / audience /
/// scopes / expiry / session_public_key / cnf_jkt). An inactive / unknown grant
/// is an `unauthenticated` error, not `Ok(None)`.
pub(super) async fn introspect_with_clock(
    state: &AppState,
    grant_secret: &str,
    force_fresh: bool,
) -> Result<(SessionGrantValidationMetadata, Option<IssuerClock>), AuthError> {
    introspect_with_lease(state, grant_secret, force_fresh, Presentation::Lookup)
        .await
        .map(|(grant, lease)| (grant, lease.issuer_clock.map(|clock| clock.detached())))
}

#[cfg(test)]
pub(crate) async fn introspect_session_grant_cached(
    state: &AppState,
    grant_secret: &str,
    force_fresh: bool,
) -> Result<SessionGrantValidationMetadata, AuthError> {
    introspect_with_lease(state, grant_secret, force_fresh, Presentation::Lookup)
        .await
        .map(|(grant, _)| grant)
}

fn require_current_read(
    state: &AppState,
    secret: &str,
    lease: &IntrospectionReadLease,
) -> Result<(), AuthError> {
    let key = introspection_cache_key_for(state, secret);
    if !introspection_read_is_current_locked(
        &mut cache_shard(&key).lock().entries,
        &key,
        lease,
        Instant::now(),
    ) {
        return Err(retired_introspection_read());
    }
    Ok(())
}

enum Presentation<'a> {
    Lookup,
    Signed(&'a mut Request),
    Dpop(&'a Request),
}

enum IssuerObservation {
    Active(SessionGrantValidationMetadata, Timestamp),
    Inactive(Option<SessionGrantValidationMetadata>),
}

// An authenticated negative result can refine a refusal after holder proof.
// No inactive credential may yield a session, a cache entry or a read lease.
async fn inactive_rejection(
    state: &AppState,
    secret: &str,
    presentation: Presentation<'_>,
    rejected: Option<SessionGrantValidationMetadata>,
) -> AuthError {
    let inactive = unauthenticated("session grant is not active");
    let Some(grant) = rejected else {
        return inactive;
    };
    if let Err(error) = require_introspection_metadata_context(state, &grant).await {
        return error;
    }
    if !matches!(
        session_binding_from_introspection(&grant),
        Ok(SessionEndpointState::AgentRuntime { .. })
    ) {
        return inactive;
    }
    let req = match presentation {
        Presentation::Lookup => return inactive,
        Presentation::Dpop(req) => req,
        Presentation::Signed(req) => {
            if super::session_pop::verify_session_signature(
                state,
                req,
                grant.session_public_key.as_str(),
            )
            .await
            .is_err()
            {
                return inactive;
            }
            &*req
        }
    };
    if let Err(error) = verify_grant_dpop_request(state, req, secret, Some(&grant.cnf_jkt)).await {
        return error;
    }
    match super::auth::enforce_agent_binding(state, &grant, grant.account_id.principal_id.as_str())
        .await
    {
        Err(reason) if reason.0 == StatusCode::FORBIDDEN => reason,
        _ => inactive,
    }
}

async fn introspect_with_lease(
    state: &AppState,
    grant_secret: &str,
    force_fresh: bool,
    presentation: Presentation<'_>,
) -> Result<(SessionGrantValidationMetadata, IntrospectionReadLease), AuthError> {
    canonical_session_grant(grant_secret)?;
    let key = introspection_cache_key_for(state, grant_secret);
    // Only cacheable reads may share a fill. Sensitive reads must always
    // make their own observation, including during another in-flight read.
    let mut cached = (!force_fresh).then(|| cache_lookup(&key)).flatten();
    let fill_guard = if !force_fresh && cached.is_none() {
        let lock = {
            let mut shard = cache_shard(&key).lock();
            if shard
                .entries
                .get(&key)
                .is_none_or(|slot| slot.last_used_at.elapsed() >= INTROSPECTION_CACHE_TTL)
            {
                shard.begin(&key, Instant::now(), &SPARE);
            }
            shard.entries[&key].fill.clone()
        };
        let guard = lock.lock_owned().await;
        cached = cache_lookup(&key);
        Some(guard)
    } else {
        None
    };
    crate::metrics::record_grant_cache(
        match (force_fresh, cached.is_some(), fill_guard.is_some()) {
            (true, ..) => "bypass",
            (_, false, _) => "miss",
            (_, true, true) => "coalesced",
            (_, true, false) => "hit",
        },
    );
    if let Some((grant, lease)) = cached {
        // Cached grants can still expire between introspection and use.
        require_introspection_metadata_context(state, &grant).await?;
        if !introspection_read_is_current_locked(
            &mut cache_shard(&key).lock().entries,
            &key,
            &lease,
            Instant::now(),
        ) {
            return Err(retired_introspection_read());
        }
        return Ok((grant, lease));
    }
    let mut lease = cache_shard(&key).lock().begin(&key, Instant::now(), &SPARE);
    let (grant, evaluated_at) = match introspect_session_grant_remote(state, grant_secret).await? {
        IssuerObservation::Active(grant, at) => (grant, at),
        IssuerObservation::Inactive(rejected) => {
            // Retire all earlier reads before any further proof checks can yield.
            cache_shard(&key).lock().remove(&key);
            return Err(inactive_rejection(state, grant_secret, presentation, rejected).await);
        }
    };
    let bounds = state.config().issuer_clock_bounds;
    if bounds.sample.is_some() || bounds.sync_error_ms.is_some() {
        lease.issuer_clock = Some(
            IssuerClock::observe(
                bounds,
                evaluated_at,
                lease.started_at,
                INTROSPECTION_CACHE_TTL,
                grant.expires_at,
            )
            .unwrap_or_default(),
        );
    }
    if !publish_introspection_locked(
        &mut cache_shard(&key).lock().entries,
        &key,
        &lease,
        grant.clone(),
        Instant::now(),
    ) {
        return Err(retired_introspection_read());
    }
    Ok((grant, lease))
}

fn retired_introspection_read() -> AuthError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "session grant introspection result was retired while in flight",
    )
}

// ── One authoritative result per request ─────────────────────────────────────

/// The single authoritative introspection result of one inbound HTTP request.
///
/// `api-conventions.md` §3.3: a request MUST determine the strictest freshness
/// any of its consumers needs, take **one** authoritative result at that
/// freshness, and hand that same result to every later gate. It MUST NOT
/// introspect a second, independent time — in particular the high-security
/// RFC 9421 `session_public_key` MUST come from this result rather than from
/// its own lookup.
///
/// The memo is request-scoped by construction: it lives in the request's own
/// extension map and dies with the request, so nothing here can turn into a
/// cross-request "already verified" flag.
#[derive(Clone)]
struct RequestAuthoritativeGrant {
    /// Bind the exact credential, audience and issuer without retaining
    /// another copy of the presented secret in the request extensions.
    credential_key: String,
    /// Whether the result was taken with the cache bypassed. A memo taken
    /// fresh also satisfies a later consumer that only needs the cached
    /// freshness; the reverse is not true and re-introspects.
    taken_fresh: bool,
    lease: IntrospectionReadLease,
    grant: SessionGrantValidationMetadata,
}

/// Record this request's single authoritative result. Called from the one place
/// that holds `&mut Request` before any handler runs (the RFC 9421 PoP hoop).
pub(crate) async fn take_request_authoritative_grant(
    state: &AppState,
    req: &mut Request,
    grant_secret: &str,
    force_fresh: bool,
) -> Result<SessionGrantValidationMetadata, AuthError> {
    if let Some((grant, lease)) = memoized_grant(state, req, grant_secret, force_fresh) {
        require_introspection_metadata_context(state, &grant).await?;
        require_current_read(state, grant_secret, &lease)?;
        return Ok(grant);
    }
    let (grant, lease) =
        introspect_with_lease(state, grant_secret, force_fresh, Presentation::Signed(req)).await?;
    req.extensions_mut().insert(RequestAuthoritativeGrant {
        credential_key: introspection_cache_key_for(state, grant_secret),
        taken_fresh: force_fresh,
        lease,
        grant: grant.clone(),
    });
    Ok(grant)
}

/// Reuse this request's authoritative result when one was already taken at a
/// freshness at least as strict as the caller needs; otherwise introspect.
async fn request_authoritative_grant(
    state: &AppState,
    req: &Request,
    grant_secret: &str,
    force_fresh: bool,
) -> Result<(SessionGrantValidationMetadata, IntrospectionReadLease), AuthError> {
    if let Some((grant, lease)) = memoized_grant(state, req, grant_secret, force_fresh) {
        require_introspection_metadata_context(state, &grant).await?;
        require_current_read(state, grant_secret, &lease)?;
        return Ok((grant, lease));
    }
    introspect_with_lease(state, grant_secret, force_fresh, Presentation::Dpop(req)).await
}

fn memoized_grant(
    state: &AppState,
    req: &Request,
    grant_secret: &str,
    force_fresh: bool,
) -> Option<(SessionGrantValidationMetadata, IntrospectionReadLease)> {
    let memo = req.extensions().get::<RequestAuthoritativeGrant>()?;
    // The memo belongs to the exact token it was taken for. A request that
    // somehow presents a different credential gets its own authoritative read.
    if memo.credential_key != introspection_cache_key_for(state, grant_secret)
        || (force_fresh && !memo.taken_fresh)
    {
        return None;
    }
    Some((memo.grant.clone(), memo.lease.clone()))
}

/// Raw coauth introspection (no cache). Reads `cnf_jkt`, `session_public_key`,
/// scopes, subject, device_id and expiry off the introspection response.
async fn introspect_session_grant_remote(
    state: &AppState,
    grant_secret: &str,
) -> Result<IssuerObservation, AuthError> {
    let presented = canonical_session_grant(grant_secret)?;
    let audience = configured_service_audience(state)?;
    let expected_issuer = crate::routing::events::peer::trusted_account_authority_id(state)
        .await
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "trusted Account Authority binding is unavailable",
            )
        })?;
    let request = SessionGrantValidationInput::BySecret(SessionGrantValidationBySecret {
        session_grant: presented.clone(),
        audience_id: audience.clone(),
        // The Account Authority returns non-secret grant metadata over this
        // authenticated S2S channel; holder possession is verified below by the
        // request's DPoP proof against the returned `cnf_jkt`.
        proof: None,
    });
    let started = Instant::now();
    let outcome = authenticated_introspection(state, &request).await;
    crate::metrics::record_introspection(started.elapsed(), outcome.is_ok());
    let outcome = outcome?;
    let binding = SessionGrantValidationBinding::from_authenticated_response(
        &request,
        &expected_issuer,
        outcome,
    )
    .map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "issuer returned inconsistent exact credential metadata",
        )
    })?;
    let outcome = binding.response();
    if !outcome.active || outcome.status != SessionGrantAdminIntrospectionStatus::Active {
        // Coauth can report a still-unexpired, unrevoked issuer record as
        // inactive solely because the referenced Agent instance has ended.
        let rejected = outcome.grant.as_ref().filter(|grant| {
            outcome.status == SessionGrantAdminIntrospectionStatus::Revoked
                && grant.revoked_at.is_none()
                && matches!(
                    grant.holder_binding,
                    SessionGrantHolderBinding::AgentRuntime { .. }
                )
        });
        return Ok(IssuerObservation::Inactive(rejected.cloned()));
    }
    let grant = outcome.grant.clone().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "session grant introspection omitted grant metadata",
    ))?;
    require_introspection_metadata_context(state, &grant).await?;
    binding
        .validate_request_binding(
            &presented,
            &expected_issuer,
            &grant.account_id,
            &audience,
            crate::wire::now(),
        )
        .map_err(|_| unauthenticated("exact credential result does not bind this request"))?;
    Ok(IssuerObservation::Active(
        grant,
        outcome
            .evaluated_at
            .ok_or_else(retired_introspection_read)?,
    ))
}

/// Shared by ordinary admission and logout. Verify exact response bytes and
/// the unique delivery signature before a result may reach either consumer.
pub(super) async fn authenticated_introspection(
    state: &AppState,
    request: &SessionGrantValidationInput,
) -> Result<SessionGrantValidationResponseBody, AuthError> {
    use arkret_signatures::internal_introspection::{Fields, sign_request, verify_response};
    let Some(introspection_url) = state.config().session_grant_introspection_url.as_deref() else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "session grant introspection URL is not configured",
        ));
    };
    let Some(channel) = state.config().internal_authority_channel.as_ref() else {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "session grant introspection internal channel is not configured",
        ));
    };
    let unavailable = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Account Authority introspection could not be authenticated",
        )
    };
    let authority_key = state
        .config()
        .account_authority_public_key_multibase
        .as_deref()
        .and_then(|pin| arkret_canonical::decode_ed25519_multibase(pin).ok())
        .and_then(|raw| ed25519_dalek::VerifyingKey::from_bytes(&raw).ok())
        .ok_or_else(unavailable)?;
    let authorization = format!("Bearer {}", channel.credential());
    let body = serde_json::to_vec(request).map_err(|_| unavailable())?;
    // SOL-03-002: pin validated IPs into the client to close the DNS-rebinding
    // TOCTOU window between the egress check and the connection.
    // Introspection is read-only. A pooled keep-alive connection can be closed
    // by the Account Authority process between requests, especially during long conformance
    // runs that force fresh introspection on every sensitive operation. Retry
    // one transport failure after discarding the pinned client; URL validation
    // and address pinning are repeated before the replacement connection is
    // used. Authentication/protocol failures below remain single-shot.
    let mut response = None;
    for attempt in 0..2 {
        let (validated_url, client) =
            introspection_http_client(introspection_url, state.config().development_mode).map_err(
                |_| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        "session grant introspection service unavailable",
                    )
                },
            )?;
        if validated_url.query().is_some() || validated_url.fragment().is_some() {
            return Err(unavailable());
        }
        let signed = sign_request(
            validated_url.path(),
            &authorization,
            &body,
            arkret_canonical::Timestamp::now().as_second(),
            state.station_signing_key().as_ref(),
        )
        .map_err(|_| unavailable())?;
        let mut delivery = client
            .post(validated_url)
            .bearer_auth(channel.credential())
            .header("content-type", "application/json")
            .header("accept-encoding", "identity")
            .body(body.clone());
        for (name, value) in signed.headers() {
            delivery = delivery.header(name, value);
        }
        match delivery.send().await {
            Ok(value) => {
                response = Some((value, signed.signature));
                break;
            }
            Err(_) if attempt == 0 => {
                invalidate_introspection_http_client(
                    introspection_url,
                    state.config().development_mode,
                );
            }
            Err(_) => {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "session grant introspection request failed",
                ));
            }
        }
    }
    let (mut response, request_signature) = response.ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "session grant introspection request failed",
    ))?;
    require_successful_introspection(response.status().as_u16())?;
    if response.headers().contains_key("content-encoding") {
        return Err(unavailable());
    }
    let header = |name: &'static str| {
        let mut values = response.headers().get_all(name).iter();
        let v = values
            .next()
            .and_then(|s| s.to_str().ok())
            .ok_or_else(unavailable)?;
        if v.contains(',') || values.next().is_some() {
            return Err(unavailable());
        }
        Ok(v.to_owned())
    };
    let fields = Fields {
        signature_input: header("signature-input")?,
        signature: header("signature")?,
        content_digest: header("content-digest")?,
    };
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if bytes.len().saturating_add(chunk.len()) > 1024 * 1024 {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    verify_response(
        &fields,
        &request_signature,
        &bytes,
        arkret_canonical::Timestamp::now().as_second(),
        &authority_key,
    )
    .map_err(|_| unavailable())?;
    let outcome: SessionGrantValidationResponseBody =
        serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    outcome.validate_for(request).map_err(|_| unavailable())?;
    Ok(outcome)
}

fn require_successful_introspection(
    status: u16,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if status == 200 {
        Ok(())
    } else {
        tracing::warn!(
            upstream_status = status,
            "session grant introspection returned no authoritative outcome"
        );
        Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "session grant introspection service did not return an authoritative outcome",
        ))
    }
}

// ── DPoP replay defense ──────────────────────────────────────────────────────

/// Single-use `jti` ledger for DPoP replay defense scoped to `(cnf_jkt, jti)`.
/// Reusing the same `jti` within the retention window MUST fail closed even
/// across different HTTP methods or `htu` values.
fn dpop_replay_key(cnf_jkt: &str, jti: &str) -> Result<String, AuthError> {
    let bytes = arkret_canonical::canonical_json_bytes(&(cnf_jkt, jti))
        .map_err(|_| unauthenticated("DPoP proof replay binding cannot be serialized"))?;
    Ok(arkret_canonical::sha256_digest(&bytes))
}

// ── DPoP proof verification ──────────────────────────────────────────────────

// ── Orchestration ────────────────────────────────────────────────────────────

/// Whether an `ak.session.grant` is presented through the RFC 9449 token
/// scheme. Proof presence is validated separately so `Authorization: DPoP`
/// without a `DPoP` header fails as an incomplete grant presentation.
pub(crate) fn is_grant_dpop_presentation(req: &Request) -> bool {
    coland_http::util::dpop_token(req).is_some()
}

fn session_binding_from_introspection(
    grant: &SessionGrantValidationMetadata,
) -> Result<SessionEndpointState, AuthError> {
    grant.validate().map_err(|_| {
        unauthenticated("session grant introspection authorization metadata is incomplete")
    })?;
    let authority = grant.account_id();
    if authority.station_id != grant.audience_id {
        return Err(unauthenticated(
            "session grant authority context does not match its subject/audience",
        ));
    }
    if let SessionGrantHolderBinding::AgentRuntime { agent_id, .. } = &grant.holder_binding {
        // The wire DTO closes agent grants to the self-contained typed holder
        // binding: top-level `device_id`/`device_binding` are the human-device
        // shape and MUST be absent. Agent authority is the exact principal,
        // method and accepted key-authorization Event triple.
        if agent_id != &grant.account_id.principal_id {
            return Err(unauthenticated(
                "agent holder binding does not match the introspected subject",
            ));
        }
        return Ok(SessionEndpointState::AgentRuntime {
            state: Box::new(AgentSessionRecord {
                metadata: grant.metadata.clone(),
                freshness_state: FreshnessState::Fresh,
            }),
        });
    }

    if let SessionGrantHolderBinding::RecoveryCandidateDevice { device_id } = &grant.holder_binding
    {
        if grant.credential_class
            != arkret_models_identity::SessionGrantCredentialClass::RecoverySession
            || grant.device_binding.is_some()
            || grant.device_id.as_ref() != Some(device_id)
        {
            return Err(unauthenticated(
                "recovery session grant has an invalid candidate-device binding",
            ));
        }
        return Ok(SessionEndpointState::HumanDevice {
            device_id: device_id.to_string(),
        });
    }

    let binding = grant.human_device_authorization_selector().map_err(|_| {
        unauthenticated("human session grant omitted its device authority selector")
    })?;
    let SessionGrantHolderBinding::HumanDevice { device_binding } = &grant.holder_binding else {
        return Err(unauthenticated("unsupported session grant holder binding"));
    };
    let holder_device_id = DeviceId::new(device_binding.clone())
        .map_err(|_| unauthenticated("session grant holder binding has an invalid device id"))?;
    // `api-conventions.md` §3.3 states two separate MUSTs, both fail-closed as
    // `unauthenticated`. First: the device authorization selector MUST name the
    // same device as the signed typed `holder_binding`.
    if binding.device_id != holder_device_id {
        return Err(unauthenticated(
            "session grant device selector does not match its holder binding",
        ));
    }
    // Second: when introspection also returns top-level device metadata, that
    // metadata MUST equal the signed holder binding verbatim. It is compared
    // against the signed binding itself, never against the selector, so the
    // clause never depends on the selector check having passed.
    if grant.device_id.as_ref() != Some(&holder_device_id) {
        return Err(unauthenticated(
            "session grant device metadata does not match its holder binding",
        ));
    }
    Ok(SessionEndpointState::HumanDevice {
        device_id: binding.device_id.to_string(),
    })
}

pub(crate) fn session_record_from_introspected_grant_for_logout(
    state: &AppState,
    grant_secret: &str,
    grant: &SessionGrantValidationMetadata,
) -> Result<SessionRecord, AuthError> {
    if grant.audience_id.as_str() != state.service_id() {
        return Err(unauthenticated(
            "session grant audience does not match this Station",
        ));
    }
    let endpoint = session_binding_from_introspection(grant)?;
    let token_hash =
        crate::routing::identity::auth::session_credential_hash(grant_secret, state.service_id());
    Ok(SessionRecord {
        token_hash,
        account_pk: None,
        actor: grant.account_id.principal_id.to_string(),
        endpoint,
        audience: state.service_id().clone(),
        session_public_key: Some(grant.session_public_key.as_str().to_owned()),
        issuer_clock: None,
        session_grant: Some(grant.clone()),
        expires_at: grant.expires_at,
        created_at: crate::wire::now(),
        revoked_at: None,
    })
}

pub(crate) async fn verify_grant_dpop_request(
    state: &AppState,
    req: &Request,
    grant_secret: &str,
    cnf_jkt: Option<&str>,
) -> Result<(), AuthError> {
    verify_grant_dpop_request_at_base(
        state,
        req,
        grant_secret,
        cnf_jkt,
        &state.config().public_base_url,
    )
    .await
}

pub(crate) fn verify_grant_dpop_proof_at_base(
    req: &Request,
    grant_secret: &str,
    cnf_jkt: Option<&str>,
    public_base_url: &str,
) -> Result<(String, Timestamp, Timestamp), AuthError> {
    let dpop = crate::util::single_auth_header(req, "dpop")
        .ok_or_else(|| unauthenticated("missing DPoP proof"))?;
    let cnf_jkt = cnf_jkt.filter(|jkt| !jkt.is_empty()).ok_or_else(|| {
        unauthenticated("session grant introspection omitted cnf_jkt; cannot bind DPoP")
    })?;
    let expected_htu = format!(
        "{}{}",
        public_base_url.trim_end_matches('/'),
        req.uri().path()
    );
    let now = crate::wire::now();
    let verified = arkret_signatures::dpop::verify_dpop_proof(
        &arkret_signatures::dpop::DpopVerificationRequest {
            proof_jwt: dpop,
            method: req.method().as_str(),
            htu: &expected_htu,
            access_token: Some(grant_secret),
            now,
            max_age: SignedDuration::from_secs(DPOP_MAX_AGE_SECONDS),
            max_future_skew: SignedDuration::from_secs(DPOP_MAX_FUTURE_SKEW_SECONDS),
            expected_nonce: None,
        },
    )
    .map_err(|_| unauthenticated("DPoP proof validation failed"))?;
    if verified.jkt != cnf_jkt {
        return Err(unauthenticated(
            "DPoP proof key thumbprint does not match the grant's cnf.jkt",
        ));
    }

    let jti_expiry = verified
        .claims
        .replay_until(now)
        .ok_or_else(|| unauthenticated("DPoP replay window overflow"))?
        .max(now + SignedDuration::from_secs(DPOP_REPLAY_RETENTION_SECONDS));
    let replay_key = dpop_replay_key(cnf_jkt, &verified.claims.jti)?;
    let proof_iat = Timestamp::from_parts(verified.claims.iat, 0)
        .ok_or_else(|| unauthenticated("DPoP proof timestamp out of range"))?;
    Ok((replay_key, proof_iat, jti_expiry))
}

pub(crate) async fn verify_grant_dpop_request_at_base(
    state: &AppState,
    req: &Request,
    grant_secret: &str,
    cnf_jkt: Option<&str>,
    public_base_url: &str,
) -> Result<(), AuthError> {
    let (replay_key, proof_iat, jti_expiry) =
        verify_grant_dpop_proof_at_base(req, grant_secret, cnf_jkt, public_base_url)?;
    match state
        .persistence()
        .record_dpop_jti_replay(&replay_key, proof_iat, jti_expiry)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(unauthenticated(
            "DPoP proof jti has already been used (replay)",
        )),
        Err(_) => Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "DPoP replay ledger unavailable",
        )),
    }
}

/// Validate a presented `ak.session.grant` + DPoP and synthesize a
/// request-scoped `SessionRecord`. Not persisted as a local bearer.
///
/// `force_fresh` forces a non-cached introspection (sensitive operations,
/// §3.3 D2).
pub(crate) async fn grant_dpop_session(
    state: &AppState,
    req: &Request,
    grant_secret: &str,
    force_fresh: bool,
) -> Result<SessionRecord, AuthError> {
    // 1. grant active (cached ≤120s; sensitive ops force fresh). Reads cnf_jkt, session_public_key,
    //    scopes, subject, device_id, expiry.
    //
    //    This is the request's single authoritative result: when the RFC 9421
    //    PoP hoop already took one for this request at this freshness or
    //    stricter, that exact result is reused instead of introspecting again.
    let (grant, lease) = request_authoritative_grant(state, req, grant_secret, force_fresh).await?;

    // 5. audience == this service's service_id.
    if grant.audience_id.as_str() != state.service_id() {
        return Err(unauthenticated(
            "session grant audience does not match this Station",
        ));
    }

    // 6a/6b. Human/device and agent grants carry closed typed holder bindings.
    let endpoint = session_binding_from_introspection(&grant)?;

    // 6c. grant not expired.
    if grant.expires_at <= crate::wire::now() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session grant has expired",
        ));
    }

    // 2. DPoP signature valid against the grant's cnf.jkt.
    verify_grant_dpop_request(state, req, grant_secret, Some(&grant.cnf_jkt)).await?;

    // DPoP verification can yield after the original issuer observation.
    require_current_read(state, grant_secret, &lease)?;
    if grant.expires_at <= crate::wire::now() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "auth_expired",
            "session grant has expired",
        ));
    }
    let mut session = session_from_verified_grant(state, grant_secret, grant, endpoint);
    session.issuer_clock = lease.issuer_clock.map(|clock| clock.detached());
    Ok(session)
}

/// Native, non-transferable authentication material constructed only by the
/// original exact-token/DPoP request boundary. Not a serializable allow ticket.
/// Issuer observation precedes acquisition of every local held reply cut.
pub(crate) struct NativeReplyAuthenticatedSession {
    session: SessionRecord,
}
impl NativeReplyAuthenticatedSession {
    pub(crate) fn session(&self) -> &SessionRecord {
        &self.session
    }
}

pub(crate) async fn authenticate_native_reply_session(
    state: &AppState,
    req: &mut Request,
    grant_secret: &str,
) -> Result<NativeReplyAuthenticatedSession, AuthError> {
    // The standard RFC 9421 request hoop must already have verified the request.
    // This takes (or reuses) the same strict request memo for DPoP and downstream
    // actor/ceiling checks, rather than independently parsing a JWT locally.
    take_request_authoritative_grant(state, req, grant_secret, true).await?;
    let session = grant_dpop_session(state, req, grant_secret, true).await?;
    if session.agent_session().is_none()
        || session.revoked_at.is_some()
        || !matches!(
            session.session_grant.as_ref().map(|g| &g.holder_binding),
            Some(SessionGrantHolderBinding::AgentRuntime { .. })
        )
    {
        return Err(unauthenticated(
            "native reply requires an authenticated Agent runtime",
        ));
    }
    Ok(NativeReplyAuthenticatedSession { session })
}

/// Synthesize the request- or connection-scoped `SessionRecord` from an
/// already-verified grant. Not persisted as a local bearer.
///
/// `token_hash` carries a stable, grant-derived value so downstream code that
/// keys on it (e.g. self-path session-revoke of the calling session) resolves
/// to this grant.
pub(crate) fn session_from_verified_grant(
    state: &AppState,
    grant_secret: &str,
    grant: SessionGrantValidationMetadata,
    endpoint: SessionEndpointState,
) -> SessionRecord {
    let grant_context = grant.clone();
    SessionRecord {
        token_hash: crate::routing::identity::auth::session_credential_hash(
            grant_secret,
            state.service_id(),
        ),
        account_pk: None,
        actor: grant.account_id.principal_id.to_string(),
        endpoint,
        audience: state.service_id().clone(),
        session_public_key: Some(grant.session_public_key.as_str().to_owned()),
        issuer_clock: None,
        session_grant: Some(grant_context),
        expires_at: grant.expires_at,
        created_at: crate::wire::now(),
        revoked_at: None,
    }
}

/// Resolve the exact account authority retained from the authenticated credential.
/// A principal string is never sufficient to reconstruct a missing Station.
pub(crate) async fn authenticated_session_account_id(
    state: &AppState,
    session: &SessionRecord,
) -> Result<arkret_wire::AccountId, coland_http::error::AppError> {
    use coland_http::error::AppError;
    let unauthenticated = || {
        crate::app_error!(
            Unauthenticated,
            "authenticated session has no exact account authority",
        )
    };
    let signed_account = session
        .session_grant
        .as_ref()
        .map(|grant| &grant.account_id);
    let persisted_account = match session.account_pk {
        Some(account_pk) => Some(
            state
                .identities()
                .account_by_id(account_pk)
                .await
                .map_err(|error| AppError::internal(error.to_string()))?
                .ok_or_else(unauthenticated)?
                .account_id,
        ),
        None => None,
    };
    if let (Some(signed), Some(persisted)) = (signed_account, persisted_account.as_ref())
        && signed != persisted
    {
        return Err(unauthenticated());
    }
    let account_id = signed_account
        .cloned()
        .or(persisted_account)
        .ok_or_else(unauthenticated)?;
    account_id.validate().map_err(|_| unauthenticated())?;
    if account_id.principal_id.as_str() != session.actor {
        return Err(unauthenticated());
    }
    Ok(account_id)
}

/// The §6a/§6b session binding of an introspected grant, exposed for the
/// WebSocket binding which validates its holder proof out of band.
pub(crate) fn grant_session_binding(
    grant: &SessionGrantValidationMetadata,
) -> Result<SessionEndpointState, AuthError> {
    session_binding_from_introspection(grant)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use arkret_identifiers::SessionGrantId;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    pub(in crate::routing::identity) async fn read_mock_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut request = Vec::new();
        let mut content_length = None;
        let mut header_end = None;
        loop {
            let mut chunk = [0_u8; 2048];
            let read = stream.read(&mut chunk).await.expect("read mock request");
            assert!(read > 0, "mock request ended before its body");
            request.extend_from_slice(&chunk[..read]);
            if header_end.is_none()
                && let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n")
            {
                let end = index + 4;
                let headers = String::from_utf8_lossy(&request[..end]);
                content_length = Some(
                    headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|value| value.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0),
                );
                header_end = Some(end);
            }
            if header_end
                .zip(content_length)
                .is_some_and(|(end, length)| request.len() >= end + length)
            {
                let (end, length) = header_end.zip(content_length).unwrap();
                return (request[..end].to_vec(), request[end..end + length].to_vec());
            }
        }
    }

    async fn spawn_counting_introspection_mock(
        outcome: SessionGrantValidationResponseBody,
        expected_secret: SessionGrantSecret,
    ) -> (
        String,
        Arc<AtomicUsize>,
        Arc<Mutex<SessionGrantValidationResponseBody>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind introspection mock");
        let address = listener.local_addr().expect("mock address");
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        let expected_audience = outcome.grant.as_ref().unwrap().audience_id.clone();
        let slot = Arc::new(Mutex::new(outcome));
        let answers = slot.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let (raw, request) = read_mock_http_request(&mut stream).await;
                let SessionGrantValidationInput::BySecret(input) =
                    serde_json::from_slice(&request).unwrap()
                else {
                    panic!("request must introspect the exact opaque secret");
                };
                assert_eq!(input.session_grant, expected_secret);
                assert_eq!(input.audience_id, expected_audience);
                assert!(
                    input.proof.is_none(),
                    "holder proof is verified at the request gate"
                );
                let body = serde_json::to_vec(&*answers.lock()).unwrap();
                observed.fetch_add(1, Ordering::SeqCst);
                let response =
                    coland_test_support::introspection::signed_response_headers(&raw, &body);
                stream
                    .write_all(response.as_bytes())
                    .await
                    .expect("write headers");
                stream.write_all(&body).await.expect("write body");
            }
        });
        (format!("http://{address}/introspect"), count, slot, task)
    }

    enum GatedIntrospectionReply {
        Outcome(Box<SessionGrantValidationResponseBody>),
        Failure(u16),
        Close,
    }

    async fn spawn_gated_introspection_mock(
        expected_secret: SessionGrantSecret,
        expected_audience: DidCoreId,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<tokio::sync::oneshot::Sender<GatedIntrospectionReply>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (observed, requests) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            let mut handlers = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    connection = listener.accept() => {
                        let (mut stream, _) = connection.unwrap();
                        let observed = observed.clone();
                        let expected_secret = expected_secret.clone();
                        let expected_audience = expected_audience.clone();
                        handlers.spawn(async move {
                            let (raw,request) = tokio::time::timeout(
                                StdDuration::from_secs(5),
                                read_mock_http_request(&mut stream),
                            ).await.unwrap();
                            let SessionGrantValidationInput::BySecret(input) =
                                serde_json::from_slice(&request).unwrap()
                            else {
                                panic!("the real reader must send the exact opaque secret");
                            };
                            assert_eq!(input.session_grant, expected_secret);
                            assert_eq!(input.audience_id, expected_audience);
                            assert!(input.proof.is_none());
                            let (reply, response) = tokio::sync::oneshot::channel();
                            observed.send(reply).unwrap();
                            let reply = tokio::time::timeout(StdDuration::from_secs(10), response)
                                .await.unwrap().unwrap();
                            let (status, body) = match reply {
                                GatedIntrospectionReply::Outcome(outcome) =>
                                    (200, serde_json::to_vec(&outcome).unwrap()),
                                GatedIntrospectionReply::Failure(status) => (status, Vec::new()),
                                GatedIntrospectionReply::Close => return,
                            };
                            let headers = if status==200 { coland_test_support::introspection::signed_response_headers(&raw,&body) } else { format!("HTTP/1.1 {status} mock\r\ncontent-length: 0\r\nconnection: close\r\n\r\n") };
                            stream.write_all(headers.as_bytes()).await.unwrap();
                            stream.write_all(&body).await.unwrap();
                        });
                    }
                    completed = handlers.join_next(), if !handlers.is_empty() => {
                        completed.unwrap().unwrap();
                    }
                }
            }
        });
        (format!("http://{address}/introspect"), requests, task)
    }

    async fn next_gated_introspection_reply(
        requests: &mut tokio::sync::mpsc::UnboundedReceiver<
            tokio::sync::oneshot::Sender<GatedIntrospectionReply>,
        >,
    ) -> tokio::sync::oneshot::Sender<GatedIntrospectionReply> {
        tokio::time::timeout(StdDuration::from_secs(5), requests.recv())
            .await
            .unwrap()
            .expect("the real HTTP reader must reach the issuer")
    }

    fn start_gated_introspection(
        state: &Arc<AppState>,
        secret: &SessionGrantSecret,
    ) -> tokio::task::JoinHandle<Result<SessionGrantValidationMetadata, AuthError>> {
        let state = Arc::clone(state);
        let secret = secret.clone();
        tokio::spawn(
            async move { introspect_session_grant_cached(&state, secret.as_str(), true).await },
        )
    }

    #[tokio::test]
    async fn jti_replay_is_rejected_within_window_and_expires_after_ttl() {
        use coland_storage::SessionStore as _;
        let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let sessions = coland_storage_postgres::PgSessionStore {
            pool: database.pool(),
        };
        let now = crate::wire::now();
        let replay_key = dpop_replay_key("test-jkt", "test-jti-unique-001").unwrap();
        let expiry = now + SignedDuration::from_secs(DPOP_REPLAY_RETENTION_SECONDS);
        assert!(
            sessions
                .record_dpop_jti_replay(&replay_key, now, expiry)
                .await
                .unwrap()
        );
        // Reusing the same `(cnf_jkt, jti)` across different methods or URLs
        // must hit the exact same replay key and fail closed.
        let cross_route_replay_key = dpop_replay_key("test-jkt", "test-jti-unique-001").unwrap();
        assert_eq!(replay_key, cross_route_replay_key);
        assert!(
            !sessions
                .record_dpop_jti_replay(&cross_route_replay_key, now, expiry)
                .await
                .unwrap()
        );

        let expired_key = dpop_replay_key("test-jkt", "test-jti-expired-002").unwrap();
        assert!(
            !sessions
                .record_dpop_jti_replay(&expired_key, now, now - SignedDuration::from_secs(1))
                .await
                .unwrap()
        );
        // Retention remains valid even though the proof itself expired while queued.
        assert!(
            !sessions
                .record_dpop_jti_replay(&expired_key, now - SignedDuration::from_secs(31), expiry)
                .await
                .unwrap()
        );
        assert!(
            sessions
                .record_dpop_jti_replay(&expired_key, now, expiry)
                .await
                .unwrap()
        );

        let state = AppState::new(
            crate::config::AppConfig::test_default(),
            coland_storage_postgres::Db {
                pool: database.pool(),
            },
        );
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x72; 32]);
        let secret = SessionGrantSecret::from_bytes([0xf3; 32]);
        let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&key.verifying_key());
        let thumbprint = arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk).unwrap();
        let shared_jti = "cross-method-url-jti-001";

        let get_proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new(
                "GET",
                "https://station.example/_arkret/self/account/viewer",
            )
            .access_token(secret.as_str())
            .jti(shared_jti),
            &key,
        )
        .unwrap();
        let mut get_request = Request::default();
        *get_request.method_mut() = salvo::http::Method::GET;
        get_request
            .uri_mut()
            .clone_from(&"/_arkret/self/account/viewer".parse().unwrap());
        get_request
            .headers_mut()
            .insert("dpop", get_proof.header_value.parse().unwrap());
        get_request
            .headers_mut()
            .append("dpop", get_proof.header_value.parse().unwrap());
        assert!(
            verify_grant_dpop_request_at_base(
                &state,
                &get_request,
                secret.as_str(),
                Some(&thumbprint),
                "https://station.example",
            )
            .await
            .is_err()
        );
        // The rejected ambiguous request must not consume the proof.
        get_request
            .headers_mut()
            .insert("dpop", get_proof.header_value.parse().unwrap());
        // A late SQL failure must roll the claim back. The client sees an
        // unavailable ledger and the exact valid proof can be submitted again.
        use diesel_async::RunQueryDsl as _;
        let mut conn = sessions.pool.get().await.unwrap();
        diesel::sql_query("CREATE FUNCTION fail_jti_claim() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected ledger error'; END; $$")
            .execute(&mut *conn).await.unwrap();
        diesel::sql_query("CREATE TRIGGER fail_jti_claim AFTER INSERT ON dpop_jti_replays FOR EACH ROW EXECUTE FUNCTION fail_jti_claim()")
            .execute(&mut *conn).await.unwrap();
        drop(conn);
        let failed = verify_grant_dpop_request_at_base(
            &state,
            &get_request,
            secret.as_str(),
            Some(&thumbprint),
            "https://station.example",
        )
        .await;
        let mut conn = sessions.pool.get().await.unwrap();
        diesel::sql_query("DROP FUNCTION fail_jti_claim() CASCADE")
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);
        assert_eq!(
            failed.unwrap_err(),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "DPoP replay ledger unavailable"
            )
        );
        verify_grant_dpop_request_at_base(
            &state,
            &get_request,
            secret.as_str(),
            Some(&thumbprint),
            "https://station.example",
        )
        .await
        .unwrap();

        let post_proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new(
                "POST",
                "https://station.example/_arkret/self/events",
            )
            .access_token(secret.as_str())
            .jti(shared_jti),
            &key,
        )
        .unwrap();
        let mut post_request = Request::default();
        *post_request.method_mut() = salvo::http::Method::POST;
        post_request
            .uri_mut()
            .clone_from(&"/_arkret/self/events".parse().unwrap());
        post_request
            .headers_mut()
            .insert("dpop", post_proof.header_value.parse().unwrap());
        let err = verify_grant_dpop_request_at_base(
            &state,
            &post_request,
            secret.as_str(),
            Some(&thumbprint),
            "https://station.example",
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1, "unauthenticated");
        assert_eq!(err.2, "DPoP proof jti has already been used (replay)");
    }

    #[tokio::test]
    async fn jti_claim_has_one_winner_across_pools_including_after_expiry() {
        use coland_storage::SessionStore as _;
        use diesel_async::RunQueryDsl as _;
        let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let first = coland_storage_postgres::PgSessionStore {
            pool: database.pool(),
        };
        let second = coland_storage_postgres::PgSessionStore {
            pool: coland_storage_postgres::Db::for_existing_database(
                database.url(),
                Default::default(),
            )
            .unwrap()
            .pool,
        };
        let key = dpop_replay_key("holder", "same-id").unwrap();
        let now = crate::wire::now();
        let expiry = now + SignedDuration::from_secs(DPOP_REPLAY_RETENTION_SECONDS);
        for expired in [false, true] {
            if expired {
                let mut conn = first.pool.get().await.unwrap();
                assert_eq!(
                    diesel::sql_query(
                        "UPDATE dpop_jti_replays SET expires_at=$2 WHERE replay_key=$1"
                    )
                    .bind::<diesel::sql_types::Text, _>(&key)
                    .bind::<diesel::sql_types::Timestamptz, _>(crate::wire::now())
                    .execute(&mut *conn)
                    .await
                    .unwrap(),
                    1
                );
            }
            let (a, b) = tokio::join!(
                first.record_dpop_jti_replay(&key, now, expiry),
                second.record_dpop_jti_replay(&key, now, expiry),
            );
            assert_ne!(a.unwrap(), b.unwrap());
            assert!(
                !second
                    .record_dpop_jti_replay(&key, now, expiry)
                    .await
                    .unwrap()
            );
        }
        let independent = dpop_replay_key("another-holder", "same-id").unwrap();
        assert!(
            first
                .record_dpop_jti_replay(&independent, now, expiry)
                .await
                .unwrap()
        );
    }

    const MOUNT: &str = "https://station.example/edge";
    const VIEWER: &str = "/_arkret/self/account/viewer";

    async fn present_in_new_station(url: &str, proof: &str) -> Result<(), AuthError> {
        let db =
            coland_storage_postgres::Db::for_existing_database(url, Default::default()).unwrap();
        let state = AppState::new(crate::config::AppConfig::test_default(), db);
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x68; 32]);
        let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&key.verifying_key());
        let holder = arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk).unwrap();
        let secret = SessionGrantSecret::from_bytes([0x51; 32]);
        let mut request = Request::default();
        *request.uri_mut() = VIEWER.parse().unwrap();
        request.headers_mut().insert("dpop", proof.parse().unwrap());
        verify_grant_dpop_request_at_base(&state, &request, secret.as_str(), Some(&holder), MOUNT)
            .await
    }

    // The parent keeps the database lease across process exit. Pass the URL
    // via a private pipe, never through argv, test output or a fixture file.
    #[tokio::test]
    #[ignore = "subprocess of jti_replay_survives_station_process_restart"]
    async fn accept_proof_in_child_station() {
        let (url, proof): (String, String) = serde_json::from_reader(std::io::stdin()).unwrap();
        present_in_new_station(&url, &proof).await.unwrap();
    }

    #[tokio::test]
    async fn jti_replay_survives_station_process_restart() {
        use std::process::{Command, Stdio};
        let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x68; 32]);
        let secret = SessionGrantSecret::from_bytes([0x51; 32]);
        let htu = format!("{MOUNT}{VIEWER}");
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("GET", &htu)
                .access_token(secret.as_str())
                .jti("station-restart-single-use"),
            &key,
        )
        .unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            command.creation_flags(0x0800_0000);
        }
        let mut child = command
            .args([
                "--ignored",
                "--exact",
                "routing::identity::auth_grant_dpop::tests::accept_proof_in_child_station",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        serde_json::to_writer(
            child.stdin.take().unwrap(),
            &(database.url(), &proof.header_value),
        )
        .unwrap();
        assert!(child.wait().unwrap().success());
        let error = present_in_new_station(database.url(), &proof.header_value)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            unauthenticated("DPoP proof jti has already been used (replay)")
        );
    }

    #[test]
    fn introspection_failure_never_claims_the_user_grant_is_invalid() {
        for status in [400, 401, 403, 404, 429, 500, 502, 503, 504] {
            let error = require_successful_introspection(status).unwrap_err();
            assert_eq!(error.0, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(error.1, "temporarily_unavailable");
        }
        assert!(require_successful_introspection(200).is_ok());
    }

    #[test]
    fn introspection_cache_key_isolates_token_audience_and_authority_context() {
        let base = introspection_cache_key("grant", "did:web:a", "url=https://aa.example");
        // Expected audience.
        assert_ne!(
            base,
            introspection_cache_key("grant", "did:web:b", "url=https://aa.example")
        );
        // Exact token bytes: a grant that shares a `jti` or a grant id but not
        // the exact credential must never reuse this entry.
        assert_ne!(
            base,
            introspection_cache_key("grant2", "did:web:a", "url=https://aa.example")
        );
        // Authority configuration context.
        assert_ne!(
            base,
            introspection_cache_key("grant", "did:web:a", "url=https://other.example")
        );
    }

    /// `api-conventions.md` §3.3: one request takes one authoritative result at
    /// the strictest freshness it needs and passes that result on. The memo
    /// must therefore be reusable only for the exact token it was taken for,
    /// and only when it is at least as fresh as the later consumer requires —
    /// a cached result never satisfies a force-fresh consumer.
    #[test]
    fn request_memo_reuses_only_the_same_token_at_sufficient_freshness() {
        let state = AppState::new(crate::config::AppConfig::test_default(), None);
        let grant = test_introspection_grant();
        let mut cached = Request::default();
        cached.extensions_mut().insert(RequestAuthoritativeGrant {
            credential_key: introspection_cache_key_for(&state, "token-a"),
            taken_fresh: false,
            lease: IntrospectionReadLease {
                issuer_clock: None,
                identity: Arc::new(()),
                started_at: Instant::now(),
            },
            grant: grant.clone(),
        });
        assert!(memoized_grant(&state, &cached, "token-a", false).is_some());
        assert!(
            memoized_grant(&state, &cached, "token-a", true).is_none(),
            "a cached result must not be reused for a force-fresh consumer",
        );
        assert!(memoized_grant(&state, &cached, "token-b", false).is_none());

        let mut fresh = Request::default();
        fresh.extensions_mut().insert(RequestAuthoritativeGrant {
            credential_key: introspection_cache_key_for(&state, "token-a"),
            taken_fresh: true,
            lease: IntrospectionReadLease {
                issuer_clock: None,
                identity: Arc::new(()),
                started_at: Instant::now(),
            },
            grant,
        });
        assert!(memoized_grant(&state, &fresh, "token-a", true).is_some());
        assert!(memoized_grant(&state, &fresh, "token-a", false).is_some());
        assert!(memoized_grant(&state, &fresh, "token-b", true).is_none());
        assert!(memoized_grant(&state, &Request::default(), "token-a", false).is_none());
    }

    #[tokio::test]
    async fn request_memo_cache_and_force_fresh_count_real_http_round_trips() {
        let grant = test_introspection_grant();
        let outcome = SessionGrantValidationResponseBody {
            active: true,
            evaluated_at: Some(grant.not_before),
            status: SessionGrantAdminIntrospectionStatus::Active,
            proof_required: false,
            one_time_use_consumed: false,
            grant: Some(grant),
        };
        let secret = SessionGrantSecret::from_bytes(
            sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
        );
        let (url, count, _, mock) =
            spawn_counting_introspection_mock(outcome, secret.clone()).await;
        let mut config = crate::config::AppConfig::test_default();
        config.development_mode = true;
        config.seed_demo_data = false;
        config.account_authority_public_key_multibase =
            Some(coland_test_support::introspection::issuer_key_multibase());
        config.session_grant_introspection_url = Some(url.clone());
        config.account_authority_url = Some(url.trim_end_matches("/introspect").to_owned());
        config.register_test_internal_authority_channel("counting-mock-secret");
        let state = AppState::new(config, None);
        let token = secret.into_string();
        let key = introspection_cache_key_for(&state, &token);
        cache_shard(&key).lock().remove(&key);
        invalidate_introspection_http_client(&url, true);

        let reads = (0..16).map(|_| introspect_session_grant_cached(&state, &token, false));
        futures_util::future::try_join_all(reads)
            .await
            .expect("concurrent cache fill");
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "one remote call per cold grant"
        );

        let mut request = Request::default();
        take_request_authoritative_grant(&state, &mut request, &token, false)
            .await
            .expect("first consumer introspects");
        request_authoritative_grant(&state, &request, &token, false)
            .await
            .expect("second consumer reuses request memo");
        assert_eq!(count.load(Ordering::SeqCst), 1, "two consumers use one RTT");

        let mut warm_request = Request::default();
        take_request_authoritative_grant(&state, &mut warm_request, &token, false)
            .await
            .expect("warm cache serves low-sensitivity request");
        assert_eq!(count.load(Ordering::SeqCst), 1, "warm cache adds no RTT");

        take_request_authoritative_grant(&state, &mut warm_request, &token, true)
            .await
            .expect("force-fresh consumer bypasses cached memo");
        request_authoritative_grant(&state, &warm_request, &token, true)
            .await
            .expect("later force-fresh consumer reuses fresh memo");
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "force-fresh adds exactly one RTT"
        );

        invalidate_cached_grant(&state, &token);
        assert!(
            request_authoritative_grant(&state, &warm_request, &token, true)
                .await
                .is_err()
        );
        assert!(
            take_request_authoritative_grant(&state, &mut request, &token, false)
                .await
                .is_err()
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "retired request cannot silently switch proofs"
        );

        cache_shard(&key).lock().remove(&key);
        invalidate_introspection_http_client(&url, true);
        mock.abort();
    }

    fn state_for_introspection(url: &str) -> AppState {
        let mut config = crate::config::AppConfig::test_default();
        config.development_mode = true;
        config.seed_demo_data = false;
        config.account_authority_public_key_multibase =
            Some(coland_test_support::introspection::issuer_key_multibase());
        config.session_grant_introspection_url = Some(url.to_owned());
        config.account_authority_url = Some(url.trim_end_matches("/introspect").to_owned());
        config.register_test_internal_authority_channel("opaque-consumer-test");
        AppState::new(config, None)
    }

    fn active_outcome(grant: SessionGrantValidationMetadata) -> SessionGrantValidationResponseBody {
        SessionGrantValidationResponseBody {
            active: true,
            evaluated_at: Some(grant.not_before),
            status: SessionGrantAdminIntrospectionStatus::Active,
            proof_required: false,
            one_time_use_consumed: false,
            grant: Some(grant),
        }
    }

    #[tokio::test]
    async fn immediate_grant_admits_ahead_issuer_but_missing_sample_never_enters_the_cache() {
        let mut grant = test_introspection_grant();
        grant.metadata.not_before = crate::wire::now() + SignedDuration::from_millis(525);
        let secret = SessionGrantSecret::from_bytes(
            sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
        );
        let (url, _, slot, task) =
            spawn_counting_introspection_mock(active_outcome(grant), secret.clone()).await;
        let state = state_for_introspection(&url);
        let (_, clock) = introspect_with_clock(&state, secret.as_str(), true)
            .await
            .unwrap();
        assert!(
            clock.is_none(),
            "the admission window cannot certify a relative clock bound"
        );
        slot.lock().evaluated_at = None;
        assert!(
            introspect_with_clock(&state, secret.as_str(), true)
                .await
                .is_err()
        );
        assert!(cache_lookup(&introspection_cache_key_for(&state, secret.as_str())).is_none());
        invalidate_introspection_http_client(&url, true);
        task.abort();
    }

    #[tokio::test]
    async fn fresh_revocation_removes_the_previous_positive_cache_entry() {
        let grant = test_introspection_grant();
        let secret = SessionGrantSecret::from_bytes(
            sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
        );
        let (url, count, slot, task) =
            spawn_counting_introspection_mock(active_outcome(grant.clone()), secret.clone()).await;
        let state = state_for_introspection(&url);
        introspect_session_grant_cached(&state, secret.as_str(), false)
            .await
            .unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let mut revoked = grant;
        revoked.revoked_at = Some(crate::wire::now());
        *slot.lock() = SessionGrantValidationResponseBody {
            active: false,
            evaluated_at: None,
            status: SessionGrantAdminIntrospectionStatus::Revoked,
            proof_required: false,
            one_time_use_consumed: false,
            grant: Some(revoked),
        };
        assert_eq!(
            introspect_session_grant_cached(&state, secret.as_str(), true)
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert!(
            !cache_shard(&introspection_cache_key_for(&state, secret.as_str()))
                .lock()
                .entries
                .contains_key(&introspection_cache_key_for(&state, secret.as_str()))
        );
        assert_eq!(
            introspect_session_grant_cached(&state, secret.as_str(), false)
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            3,
            "an ordinary read cannot resurrect the old positive result"
        );
        invalidate_introspection_http_client(&url, true);
        task.abort();
    }

    #[tokio::test]
    async fn issuer_response_cannot_establish_its_own_trust_or_bypass_validity() {
        for (case, expected_status) in [
            ("issuer", StatusCode::SERVICE_UNAVAILABLE),
            ("future", StatusCode::UNAUTHORIZED),
            ("expired", StatusCode::UNAUTHORIZED),
            ("anchor-after-issuance", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let mut grant = test_introspection_grant();
            match case {
                "issuer" => {
                    grant.metadata.issuer_id =
                        DidCoreId::new("ak:did_core:web:untrusted.example").unwrap()
                }
                "future" => {
                    grant.metadata.not_before = crate::wire::now() + SignedDuration::from_mins(1)
                }
                "anchor-after-issuance" => {
                    grant.metadata.session_anchor_at =
                        grant.metadata.not_before + SignedDuration::from_secs(1);
                }
                "expired" => {
                    grant.metadata.not_before = crate::wire::now() - SignedDuration::from_mins(2);
                    grant.metadata.session_anchor_at = grant.metadata.not_before;
                    grant.metadata.expires_at = crate::wire::now() - SignedDuration::from_mins(1);
                }
                _ => unreachable!(),
            }
            let secret = SessionGrantSecret::from_bytes(
                sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
            );
            let (url, count, _, task) =
                spawn_counting_introspection_mock(active_outcome(grant), secret.clone()).await;
            let state = state_for_introspection(&url);
            let error = introspect_session_grant_cached(&state, secret.as_str(), false)
                .await
                .unwrap_err();
            assert_eq!(error.0, expected_status, "{case}");
            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert!(cache_lookup(&introspection_cache_key_for(&state, secret.as_str())).is_none());
            invalidate_introspection_http_client(&url, true);
            task.abort();
        }
    }

    #[test]
    fn dpop_ath_binds_the_canonical_ascii_secret() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
        let secret = SessionGrantSecret::from_bytes([0xf1; 32]);
        let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&key.verifying_key());
        let thumbprint = arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk).unwrap();
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new(
                "GET",
                "https://station.example/_arkret/self/account/viewer",
            )
            .access_token(secret.as_str()),
            &key,
        )
        .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(proof.header_value.split('.').nth(1).unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            claims["ath"],
            URL_SAFE_NO_PAD.encode(Sha256::digest(secret.as_str().as_bytes()))
        );
        assert_ne!(
            claims["ath"],
            URL_SAFE_NO_PAD.encode(Sha256::digest([0xf1; 32])),
            "ath hashes the ASCII representation rather than decoded secret bytes"
        );
        let mut request = Request::default();
        request
            .uri_mut()
            .clone_from(&"/_arkret/self/account/viewer".parse().unwrap());
        request
            .headers_mut()
            .insert("dpop", proof.header_value.parse().unwrap());
        verify_grant_dpop_proof_at_base(
            &request,
            secret.as_str(),
            Some(&thumbprint),
            "https://station.example",
        )
        .unwrap();
        assert!(
            verify_grant_dpop_proof_at_base(
                &request,
                SessionGrantSecret::from_bytes([0xf2; 32]).as_str(),
                Some(&thumbprint),
                "https://station.example"
            )
            .is_err(),
            "the proof cannot bind another opaque secret"
        );
    }

    #[test]
    fn self_introspection_cache_expires_at_exact_120_second_boundary() {
        let key = "controlled-self-ttl";
        let inserted_at = Instant::now();
        let mut cache = HashMap::new();
        let lease = begin_introspection_read_locked(&mut cache, key, inserted_at, 2);
        assert!(publish_introspection_locked(
            &mut cache,
            key,
            &lease,
            test_introspection_grant(),
            inserted_at,
        ));
        assert!(
            cache_lookup_locked(
                &mut cache,
                key,
                inserted_at + INTROSPECTION_CACHE_TTL - StdDuration::from_nanos(1)
            )
            .is_some()
        );
        assert!(
            cache_lookup_locked(&mut cache, key, inserted_at + INTROSPECTION_CACHE_TTL,).is_none()
        );
    }

    #[tokio::test]
    async fn a_terminal_observation_retires_every_older_inflight_active_result() {
        for status in [
            SessionGrantAdminIntrospectionStatus::Revoked,
            SessionGrantAdminIntrospectionStatus::Superseded,
        ] {
            let grant = test_introspection_grant();
            let secret = SessionGrantSecret::from_bytes(
                sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
            );
            let (url, mut requests, mock) =
                spawn_gated_introspection_mock(secret.clone(), grant.audience_id.clone()).await;
            let state = Arc::new(state_for_introspection(&url));
            let first = start_gated_introspection(&state, &secret);
            let first_reply = next_gated_introspection_reply(&mut requests).await;
            let terminal = start_gated_introspection(&state, &secret);
            let terminal_reply = next_gated_introspection_reply(&mut requests).await;
            // This third read starts later but also sampled active before the
            // terminal observation. A request-start counter alone is insufficient.
            let later = start_gated_introspection(&state, &secret);
            let later_reply = next_gated_introspection_reply(&mut requests).await;
            let mut inactive = grant.clone();
            if status == SessionGrantAdminIntrospectionStatus::Revoked {
                inactive.revoked_at = Some(crate::wire::now());
            }
            terminal_reply
                .send(GatedIntrospectionReply::Outcome(Box::new(
                    SessionGrantValidationResponseBody {
                        active: false,
                        evaluated_at: None,
                        status,
                        proof_required: false,
                        one_time_use_consumed: false,
                        grant: Some(inactive),
                    },
                )))
                .unwrap_or_else(|_| panic!("terminal reader closed early"));
            assert_eq!(
                terminal.await.unwrap().unwrap_err().0,
                StatusCode::UNAUTHORIZED
            );
            first_reply
                .send(GatedIntrospectionReply::Outcome(Box::new(active_outcome(
                    grant.clone(),
                ))))
                .unwrap_or_else(|_| panic!("first reader closed early"));
            later_reply
                .send(GatedIntrospectionReply::Outcome(Box::new(active_outcome(
                    grant,
                ))))
                .unwrap_or_else(|_| panic!("later reader closed early"));
            for read in [first, later] {
                assert_eq!(
                    read.await.unwrap().unwrap_err().1,
                    "temporarily_unavailable",
                    "retired active bytes cannot be returned or cached",
                );
            }
            assert!(cache_lookup(&introspection_cache_key_for(&state, secret.as_str())).is_none());
            invalidate_introspection_http_client(&url, true);
            mock.abort();
        }
    }

    #[tokio::test]
    async fn explicit_invalidation_cannot_be_undone_after_a_new_slot_is_created() {
        let grant = test_introspection_grant();
        let secret = SessionGrantSecret::from_bytes(
            sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
        );
        let (url, mut requests, mock) =
            spawn_gated_introspection_mock(secret.clone(), grant.audience_id.clone()).await;
        let state = Arc::new(state_for_introspection(&url));
        let old = start_gated_introspection(&state, &secret);
        let old_reply = next_gated_introspection_reply(&mut requests).await;
        invalidate_cached_grant(&state, secret.as_str());
        let current = start_gated_introspection(&state, &secret);
        let current_reply = next_gated_introspection_reply(&mut requests).await;
        current_reply
            .send(GatedIntrospectionReply::Outcome(Box::new(active_outcome(
                grant.clone(),
            ))))
            .unwrap_or_else(|_| panic!("current reader closed early"));
        current.await.unwrap().unwrap();
        old_reply
            .send(GatedIntrospectionReply::Outcome(Box::new(active_outcome(
                grant,
            ))))
            .unwrap_or_else(|_| panic!("old reader closed early"));
        assert_eq!(old.await.unwrap().unwrap_err().1, "temporarily_unavailable");
        assert!(cache_lookup(&introspection_cache_key_for(&state, secret.as_str())).is_some());
        invalidate_cached_grant(&state, secret.as_str());
        invalidate_introspection_http_client(&url, true);
        mock.abort();
    }

    #[tokio::test]
    async fn transport_and_protocol_failures_do_not_invent_a_terminal_observation() {
        for close_transport in [false, true] {
            let grant = test_introspection_grant();
            let secret = SessionGrantSecret::from_bytes(
                sha2::Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
            );
            let (url, mut requests, mock) =
                spawn_gated_introspection_mock(secret.clone(), grant.audience_id.clone()).await;
            let state = Arc::new(state_for_introspection(&url));
            let active = start_gated_introspection(&state, &secret);
            let active_reply = next_gated_introspection_reply(&mut requests).await;
            let failed = start_gated_introspection(&state, &secret);
            for _ in 0..if close_transport { 2 } else { 1 } {
                let reply = next_gated_introspection_reply(&mut requests).await;
                reply
                    .send(if close_transport {
                        GatedIntrospectionReply::Close
                    } else {
                        GatedIntrospectionReply::Failure(503)
                    })
                    .unwrap_or_else(|_| panic!("failing reader closed early"));
            }
            assert_eq!(
                failed.await.unwrap().unwrap_err().1,
                "temporarily_unavailable"
            );
            active_reply
                .send(GatedIntrospectionReply::Outcome(Box::new(active_outcome(
                    grant,
                ))))
                .unwrap_or_else(|_| panic!("active reader closed early"));
            active.await.unwrap().unwrap();
            assert!(cache_lookup(&introspection_cache_key_for(&state, secret.as_str())).is_some());
            invalidate_cached_grant(&state, secret.as_str());
            invalidate_introspection_http_client(&url, true);
            mock.abort();
        }
    }

    #[test]
    fn skewed_shards_share_only_spare_capacity_and_return_it_on_invalidation() {
        let spare = Arc::new(tokio::sync::Semaphore::new(2));
        let mut hot = Shard::default();
        let mut other = Shard::default();
        let now = Instant::now();
        for n in 0..RESERVED + 1 {
            hot.begin(&n.to_string(), now, &spare);
            other.begin(&n.to_string(), now, &spare);
        }
        assert_eq!(hot.entries.len() + other.entries.len(), RESERVED * 2 + 2);
        hot.begin("exhausted", now, &spare);
        assert_eq!(hot.entries.len(), RESERVED + 1);
        hot.remove("exhausted");
        assert_eq!(spare.available_permits(), 1);
        other.begin("extra", now, &spare);
        assert_eq!(other.entries.len(), RESERVED + 2);
        assert_eq!(spare.available_permits(), 0);
        drop((hot, other));
        assert_eq!(spare.available_permits(), 2);
    }

    #[test]
    fn cache_eviction_and_expiry_never_allow_an_old_lease_to_recreate_a_slot() {
        let mut cache = HashMap::new();
        let now = Instant::now();
        let old = begin_introspection_read_locked(&mut cache, "a", now, 1);
        let _other =
            begin_introspection_read_locked(&mut cache, "b", now + StdDuration::from_millis(1), 1);
        let current =
            begin_introspection_read_locked(&mut cache, "a", now + StdDuration::from_millis(2), 1);
        assert_eq!(cache.len(), 1);
        assert!(!publish_introspection_locked(
            &mut cache,
            "a",
            &old,
            test_introspection_grant(),
            now + StdDuration::from_millis(3),
        ));
        assert!(publish_introspection_locked(
            &mut cache,
            "a",
            &current,
            test_introspection_grant(),
            now + StdDuration::from_millis(4),
        ));
        assert!(!publish_introspection_locked(
            &mut cache,
            "a",
            &current,
            test_introspection_grant(),
            now + StdDuration::from_millis(2) + INTROSPECTION_CACHE_TTL,
        ));
        assert!(
            cache_lookup_locked(
                &mut cache,
                "a",
                now + StdDuration::from_millis(2) + INTROSPECTION_CACHE_TTL,
            )
            .is_none()
        );
    }

    #[test]
    fn a_late_active_result_preserves_the_newer_observation_and_original_ttl() {
        let mut cache = HashMap::new();
        let now = Instant::now();
        let old = begin_introspection_read_locked(&mut cache, "a", now, 2);
        let current =
            begin_introspection_read_locked(&mut cache, "a", now + StdDuration::from_secs(1), 2);
        assert!(publish_introspection_locked(
            &mut cache,
            "a",
            &current,
            test_introspection_grant(),
            now + StdDuration::from_secs(2),
        ));
        assert!(publish_introspection_locked(
            &mut cache,
            "a",
            &old,
            test_introspection_grant(),
            now + StdDuration::from_secs(3),
        ));
        assert_eq!(
            cache["a"].cached.as_ref().unwrap().inserted_at,
            current.started_at
        );
        assert!(
            cache_lookup_locked(
                &mut cache,
                "a",
                current.started_at + INTROSPECTION_CACHE_TTL,
            )
            .is_none()
        );
    }

    #[test]
    fn introspection_http_client_reuses_the_pinned_connection_pool() {
        let raw_url = "http://127.0.0.1:65530/_arkret/admin/session-grants/introspect";
        let cache_key = introspection_http_client_cache_key(raw_url, true);
        INTROSPECTION_HTTP_CLIENTS.lock().remove(&cache_key);

        introspection_http_client(raw_url, true).unwrap();
        let first_inserted_at = INTROSPECTION_HTTP_CLIENTS
            .lock()
            .get(&cache_key)
            .expect("client cached after first construction")
            .inserted_at;

        introspection_http_client(raw_url, true).unwrap();
        let second_inserted_at = INTROSPECTION_HTTP_CLIENTS
            .lock()
            .get(&cache_key)
            .expect("client remains cached")
            .inserted_at;

        assert_eq!(first_inserted_at, second_inserted_at);
        INTROSPECTION_HTTP_CLIENTS.lock().remove(&cache_key);
    }

    #[test]
    fn introspection_http_client_rebuilds_an_expired_pinned_client() {
        let raw_url = "http://127.0.0.1:65529/_arkret/admin/session-grants/introspect";
        let cache_key = introspection_http_client_cache_key(raw_url, true);
        INTROSPECTION_HTTP_CLIENTS.lock().remove(&cache_key);

        introspection_http_client(raw_url, true).unwrap();
        {
            let mut clients = INTROSPECTION_HTTP_CLIENTS.lock();
            clients
                .get_mut(&cache_key)
                .expect("client cached after first construction")
                .inserted_at = Instant::now() - INTROSPECTION_HTTP_CLIENT_TTL;
        }
        let expired_inserted_at = INTROSPECTION_HTTP_CLIENTS
            .lock()
            .get(&cache_key)
            .expect("expired client remains present until next lookup")
            .inserted_at;

        introspection_http_client(raw_url, true).unwrap();
        let rebuilt_inserted_at = INTROSPECTION_HTTP_CLIENTS
            .lock()
            .get(&cache_key)
            .expect("expired client was rebuilt")
            .inserted_at;

        assert!(rebuilt_inserted_at > expired_inserted_at);
        INTROSPECTION_HTTP_CLIENTS.lock().remove(&cache_key);
    }

    pub(crate) fn founding_device_grant(
        account: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
        authorization_event_id: &arkret_wire::EventId,
    ) -> SessionGrantValidationMetadata {
        use arkret_models_identity::session_credential::{
            SessionGrantDeviceBinding, SessionGrantHolderBinding,
        };
        let device = device.clone();
        let mut grant = test_introspection_grant();
        grant.metadata.account_id = account.clone();
        grant.metadata.issuer_id = account.station_id.clone();
        grant.metadata.audience_id = account.station_id.clone();
        grant.metadata.device_id = Some(device.clone());
        grant.metadata.holder_binding = SessionGrantHolderBinding::HumanDevice {
            device_binding: device.to_string(),
        };
        grant.metadata.device_binding = Some(SessionGrantDeviceBinding {
            device_id: device,
            authorization_event_id: authorization_event_id.clone(),
            device_generation: 1,
        });
        grant
    }

    pub(crate) fn test_introspection_grant() -> SessionGrantValidationMetadata {
        let session_public_key = arkret_models_identity::session_credential::CanonicalSessionPublicJwk::new(
            r#"{"crv":"Ed25519","kty":"OKP","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
        ).unwrap();
        let station = crate::test_event::station_id();
        let device_id = DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000001").unwrap();
        SessionGrantValidationMetadata {
            metadata: arkret_models_identity::SessionGrantMetadata {
                principal_control_realm_id: None,
                id: SessionGrantId::new("ak:session_grant:0196419b-0000-7000-8000-000000000001")
                    .unwrap(),
                issuer_id: station.clone(),
                account_id: arkret_wire::AccountId::new(
                    DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
                    station.clone(),
                ),
                device_id: Some(device_id.clone()),
                audience_id: station,
                scopes: vec!["ak.self.committed_event.read.scan.v1".to_owned()],
                session_anchor_at: crate::wire::now() - SignedDuration::from_secs(1),
                not_before: crate::wire::now() - SignedDuration::from_secs(1),
                expires_at: crate::wire::now() + SignedDuration::from_mins(5),
                session_chain_handle: "fixture-session-1".to_owned(),
                cnf_jkt: session_public_key.thumbprint_sha256().unwrap(),
                session_public_key,
                credential_class: arkret_models_identity::SessionGrantCredentialClass::Standard,
                holder_binding: SessionGrantHolderBinding::HumanDevice {
                    device_binding: device_id.to_string(),
                },
                device_binding: Some(arkret_models_identity::SessionGrantDeviceBinding {
                    device_id,
                    authorization_event_id: arkret_identifiers::EventId::from_digest(
                        arkret_canonical::DigestSuite::Sha256,
                        [0x42; 32],
                    ),
                    device_generation: 1,
                }),
                proof_kind: None,
                scope_details: None,
            },
            revoked_at: None,
            revocation_ref: "fixture-revocation-1".to_owned(),
        }
    }

    pub(crate) fn test_agent_metadata(
        scopes: &[&str],
    ) -> arkret_models_identity::SessionGrantMetadata {
        let mut metadata = test_introspection_grant().metadata;
        metadata.device_id = None;
        metadata.device_binding = None;
        metadata.account_id.principal_id = DidCoreId::new("ak:did_core:web:agent.example").unwrap();
        metadata.scopes = scopes.iter().map(|value| (*value).to_owned()).collect();
        metadata.scopes.sort();
        metadata.scopes.dedup();
        metadata.holder_binding = SessionGrantHolderBinding::AgentRuntime {
            agent_id: metadata.account_id.principal_id.clone(),
            agent_key_authorization_ref: arkret_identifiers::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [0x43; 32],
            ),
            verification_method: arkret_wire::DidUrl::new(
                "did:web:agent.example#runtime-1".to_owned(),
            )
            .unwrap(),
        };
        metadata.scope_details = Some(serde_json::from_value(serde_json::json!({
            "controller_principal_id":"ak:did_core:web:alice.example",
            "agent_key_authorization_event_id": arkret_identifiers::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[0x43;32]),
            "realm_ids":[],"strand_ids":[],"resources":{"realm_ids":[],"strand_ids":[]},
            "constraints":{"allowed_tracks":["discussion"],"allowed_data_labels":[],"allowed_endpoints":[]},
            "capability_grant_ids":[],"policy_refs":[]
        })).unwrap());
        metadata
    }

    #[test]
    fn device_session_binding_rejects_metadata_mismatch() {
        let mut grant = test_introspection_grant();
        grant.metadata.device_id =
            Some(DeviceId::new("ak:device:0196419b-0000-7000-8000-000000000002").unwrap());

        let err = session_binding_from_introspection(&grant).unwrap_err();

        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        assert_eq!(err.1, "unauthenticated");
        assert_eq!(
            err.2,
            "session grant introspection authorization metadata is incomplete"
        );
    }

    #[tokio::test]
    async fn session_retains_signed_account_and_never_fills_a_missing_station() {
        let mut config = crate::config::AppConfig::test_default();
        config.seed_demo_data = false;
        let state = AppState::new(config, None);
        let mut grant = test_introspection_grant();
        grant.metadata.account_id.station_id =
            DidCoreId::new("ak:did_core:web:origin.example").unwrap();
        assert!(session_binding_from_introspection(&grant).is_err());
        grant.metadata.audience_id = grant.account_id.station_id.clone();
        let expected = grant.account_id.clone();
        let endpoint = session_binding_from_introspection(&grant).unwrap();
        let mut session = session_from_verified_grant(&state, "test-grant", grant, endpoint);
        // This is a foreign credential snapshot, not authentication at this
        // ambient Station; its audience remains bound to its signed authority.
        session.audience = expected.station_id.to_string();
        assert_eq!(
            authenticated_session_account_id(&state, &session)
                .await
                .unwrap(),
            expected
        );
        session.actor = "ak:did_core:web:other.example".to_owned();
        assert!(
            authenticated_session_account_id(&state, &session)
                .await
                .is_err()
        );
        session.actor = expected.principal_id.to_string();
        session.session_grant = None;
        assert!(
            authenticated_session_account_id(&state, &session)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn inactive_agent_observation_never_discloses_current_state_without_holder_proof() {
        let mut grant = test_introspection_grant();
        grant.metadata = test_agent_metadata(&["ak.self.committed_event.read.scan.v1"]);
        grant.validate().unwrap();
        let state = state_for_introspection("https://issuer.example/introspect");
        let missing = Request::new();
        let mut unsigned = Request::new();
        for presentation in [
            Presentation::Lookup,
            Presentation::Dpop(&missing),
            Presentation::Signed(&mut unsigned),
        ] {
            let rejection =
                inactive_rejection(&state, "invalid", presentation, Some(grant.clone())).await;
            assert_eq!(rejection.0, StatusCode::UNAUTHORIZED);
            assert_eq!(rejection.1, "unauthenticated");
        }
    }

    #[test]
    fn agent_holder_binding_materializes_closed_authorization_context() {
        let mut grant = test_introspection_grant();
        grant.metadata = test_agent_metadata(&["ak.self.committed_event.read.scan.v1"]);
        grant.validate().unwrap();
        let SessionEndpointState::AgentRuntime {
            state: agent_session,
        } = session_binding_from_introspection(&grant).unwrap()
        else {
            panic!("Agent grant must produce an Agent endpoint");
        };
        assert_eq!(agent_session.metadata, grant.metadata);
        assert_eq!(agent_session.freshness_state, FreshnessState::Fresh);
        let mut incomplete = serde_json::to_value(&grant).unwrap();
        incomplete["scope_details"]
            .as_object_mut()
            .unwrap()
            .remove("resources");
        assert!(
            serde_json::from_value::<SessionGrantValidationMetadata>(incomplete).is_err(),
            "missing resources cannot become an unrestricted Agent session"
        );
    }
}
