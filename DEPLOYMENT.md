# Deploying coland

Production guidance for running coland as a single-process Arkret v1 reference
server. coland is pre-1.0 — the push outbound bridge, the MIMI provider
directory and most of the directory surface are still scaffold endpoints that
return placeholder shapes. Review them before serving real users.

## Prerequisites

| Component | Recommended | Notes |
| --- | --- | --- |
| OS | Linux (Debian/Ubuntu LTS) | Other targets are CI-tested but less battle-hardened |
| PostgreSQL | 16+ | `pq-src` builds libpq inline; the runtime image only needs the network reachability |
| Reverse proxy | nginx, Caddy, or Traefik | TLS termination is **expected** to live in the reverse proxy, not coland itself |
| Object storage | local volume or S3-compatible bucket | Local disk is fine for one node; production should prefer S3/MinIO/R2-style object storage |
| Key custody | encrypted file + external 32-byte master key | Ciphertext and master key must have separate backup and access-control boundaries |
| Container runtime | Docker / containerd / Podman | Build or load the image locally; this readiness workflow does not push registry images or tags |

## 1. Provision PostgreSQL

```sql
CREATE ROLE coland WITH LOGIN PASSWORD '<strong-random-password>';
CREATE DATABASE coland OWNER coland;
GRANT ALL PRIVILEGES ON DATABASE coland TO coland;
```

coland runs Diesel migrations on startup; no manual DDL is required.

## 2. Configure environment

### Provision the KeyStore master key

Generate the encrypted-file KeyStore master key exactly once, outside the
server startup path. `coland-keystore-keygen` obtains 32 bytes from the
operating-system CSPRNG, writes the Base64 value with create-new semantics,
validates the result, and refuses to overwrite an existing file. The
`--if-missing` option is reserved for idempotent automation such as
`just init-dev`; it still rejects malformed existing files.

Installed-binary usage:

```text
coland-keystore-keygen --output <path>
```

From a source checkout, the command is cross-platform:

```text
cargo run --locked --release -p coland-keystore-keygen -- --output <path>
```

For a Linux Docker host, the release image contains the helper. Create a
host directory writable by the image's UID `10001`, run the helper as an
explicit one-shot operation, and then make the result read-only:

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /secure/coland
docker run --rm \
  --entrypoint /usr/local/bin/coland-keystore-keygen \
  --mount type=bind,source=/secure/coland,target=/secrets \
  ghcr.io/arkret-org/coland:<tag> \
  --output /secrets/coland-keystore-master-key
sudo chmod 0400 /secure/coland/coland-keystore-master-key
```

On Windows or Windows Docker Desktop, use the same image and protect the host
file with an ACL. Run these commands from PowerShell:

```powershell
$keyDir = 'D:\coland\secrets'
New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
$keyDir = (Resolve-Path -LiteralPath $keyDir).Path

docker run --rm `
  --entrypoint /usr/local/bin/coland-keystore-keygen `
  --mount "type=bind,source=$keyDir,target=/secrets" `
  ghcr.io/arkret-org/coland:<tag> `
  --output /secrets/coland-keystore-master-key

$keyFile = Join-Path $keyDir 'coland-keystore-master-key'
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls $keyFile /inheritance:r /grant:r "${account}:(R)"
```

If Docker runs under a dedicated Windows service account, grant that account
read access instead of the interactive user. Do not place the key in the image,
the source tree, an environment file committed to Git, or the same backup as
`COLAND_KEYSTORE_PATH`. Preserve the original key for every restart and
restore; losing or replacing it makes the encrypted KeyStore unreadable.

### Configure runtime values

Create a deploy-time `.env` (or a Kubernetes Secret / systemd EnvironmentFile):

```dotenv
COLAND_BIND=0.0.0.0:8698
COLAND_PUBLIC_BASE_URL=https://coland.example
COLAND_TLS_CERT_PATH=/etc/coland/tls/fullchain.pem
COLAND_TLS_KEY_PATH=/etc/coland/tls/privkey.pem
# Leave ARKRET_PQ_TLS_DEPLOYMENT_PROBE unset unless externally verified.
# One-time only on the first production boot; remove after identity creation.
COLAND_FIRST_PROVISIONING=true
COLAND_KEYSTORE_BACKEND=encrypted_file
COLAND_KEYSTORE_PATH=/var/lib/coland/keystore/coland.v1
COLAND_KEYSTORE_MASTER_KEY_FILE=/run/secrets/coland-keystore-master-key
COLAND_SERVICE_IDENTITY_BUNDLE_DIR=/var/lib/coland/identity-bundle
COLAND_EMBEDDED_WEBVH_PROVIDER_ENABLED=true
COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER=<shared-secret-configured-in-coauth>
# Optional: use a standalone webvh provider instead of, or alongside, the embedded provider.
# COLAND_EXTERNAL_WEBVH_PROVIDER_URL=https://webvh.example
# COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER=<provider-registration-secret>
# With both values set, Coland's own identity is Provider-backed (class A), so
# COLAND_FIRST_PROVISIONING is not required.
# COLAND_DEFAULT_WEBVH_PROVIDER_ID=coland.embedded
COLAND_ACCOUNT_AUTHORITY_URL=https://coauth.example
COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN=ak:trust_domain:coauth.example
COLAND_INTERNAL_AUTHORITY_SHARED_SECRET=<shared-secret-configured-in-coauth>
COLAND_OBJECT_STORAGE_BACKEND=s3
COLAND_OBJECT_STORAGE_S3_BUCKET=coland
COLAND_OBJECT_STORAGE_S3_REGION=us-east-1
COLAND_OBJECT_STORAGE_S3_ENDPOINT=https://s3.example.com
COLAND_OBJECT_STORAGE_S3_ACCESS_KEY_ID=<access-key>
COLAND_OBJECT_STORAGE_S3_SECRET_ACCESS_KEY=<secret-key>
COLAND_OBJECT_STORAGE_S3_FORCE_PATH_STYLE=true
COLAND_OBJECT_STORAGE_PREFIX=prod
COLAND_CORS_ALLOW_ORIGIN=https://app.example
COLAND_MAX_REQUEST_SIZE=16777216
DATABASE_URL=postgres://coland:<password>@db.internal:5432/coland?sslmode=verify-full

# `COLAND_DEVELOPMENT_MODE` is unset (defaults to false). Enabling it in
# production permits local network egress and development diagnostics; it never
# relaxes formal signature/DID validation. Synthetic login/admin credentials
# exist only in explicitly compiled conformance-harness builds, not default binaries.

RUST_LOG=coland=info,salvo=info,warn
```

`COLAND_MAX_REQUEST_SIZE` is parsed as bytes. Leave it unset for the default
16 MiB body cap; requests above the cap return `413 Payload Too Large` before
the route handler reads JSON or form data.

### Embedded webvh provider: deployment-profile gate

The embedded webvh provider (`COLAND_EMBEDDED_WEBVH_PROVIDER_ENABLED=true`)
is only suitable for `ak.profile.personal_node.v1` and
`ak.profile.small_team.v1` deployments. Those profiles accept a single
witness proof with no distinct-controlling-organization requirement, so a
self-hosted provider is a conformant — though explicitly degraded —
identity bootstrap for them.

`ak.profile.organization.v1` and every higher profile MUST NOT bootstrap the
service identity from the embedded (local) provider. The spec witness
baseline (arkret `spec/v1/zh/identity/identity-did.md` §3.4.2) requires
at least 2 valid witness proofs from at least 2 distinct controlling
organizations for those profiles, and forbids host self-witnessing as the
sole basis for high-risk control decisions. coland's local/embedded provider
path performs no witness verification at all (see the trust-root layering
note below), so it can never satisfy that baseline. For `organization` and
above, provision the service identity through an external webvh provider
(`COLAND_EXTERNAL_WEBVH_PROVIDER_URL` +
`COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER`) whose DID log carries the
required independent witness proofs.

### Witness verification is layered by trust root

The describe payload advertises `"webvh_witness_quorum": "unsupported"` only
under the `coland.local_identity_store` trust root
(`crates/http/src/routing/identity/did/webvh.rs`). The flag is scoped, not
global — coland has two distinct did:webvh paths:

- **Local / embedded provider path — always rejects (fail-closed).** DID
  logs handled through the local identity store are validated by
  `webvh_validation::validate_witness_policy_for_log`
  (`crates/http/src/routing/identity/webvh_validation.rs`), which rejects
  any log entry that declares a witness policy with `WitnessQuorumNotMet`.
  No witness proof is ever evaluated on this path. The rejection is
  intentional fail-closed behavior matching the advertised `"unsupported"`;
  it must not be relaxed into unconditional acceptance.
- **External resolution path — real witness verification.**
  Pinned/historical did:webvh resolution
  (`crates/http/src/state/did_resolver_chain.rs`, `fetch_verified_webvh_history`)
  fetches `did-witness.json` whenever the log declares a witness policy and
  calls the SDK `verify_did_webvh_v1_chain_and_witness_bytes`, performing
  full chain + witness verification. The spec §3.4 requirement that every
  v1 core station MUST support did:webvh witness verification is
  satisfied by this external resolution path, not by the local store.

### Advanced environment reference

Most deployments only need the variables in the sample above. The table below
lists the remaining runtime variables coland reads, including security-sensitive
and rollout-only switches that should be managed deliberately.

| Variable | Default | Purpose |
| --- | --- | --- |
| `COLAND_HIGH_SECURITY_ORGANIZATION` | `false` | Set to `true` for a high-security organization; disables MLS Last-Resort even if explicitly requested. Do not use `false` to override a high-security deployment requirement. |
| `COLAND_MLS_LAST_RESORT_ENABLED` | `false` | Optional standard-deployment opt-in. Effective only outside a sovereign enclave and a high-security organization; both flags accept literal `true` or `false`. Keep disabled in those profiles. |
| `COLAND_ADMIN_PRINCIPAL_IDS` | empty | Comma-separated typed principal ID allowlist (`ak:did_core:…`) for production admin APIs. An empty value closes the admin API outside development mode; browser sessions additionally require the internal Account Authority channel. |
| `COLAND_ADMIN_PAGE_LIMIT` | `100` | Default admin API page size. |
| `COLAND_ADMIN_MAX_PAGE_LIMIT` | `1000` | Maximum admin API page size; must be at least the default. |
| `COLAND_AGENT_PARTICIPATION_CEILING` | all five bits `true` | Closed JSON object with required boolean fields `message_creation_allowed`, `reaction_addition_allowed`, `reaction_removal_allowed`, `third_party_mention_delivery_allowed`, and `acting_on_behalf_allowed`. This deployment ceiling only narrows participation; it does not grant permissions or override management restrictions. Invalid JSON or unknown fields fail startup. |
| `COLAND_APPLET_TRANSACTION_INFLIGHT_CAPACITY` | `64` | Maximum concurrent applet transactions retained in memory. |
| `COLAND_CONFORMANCE_CURSOR_EMISSION_PAUSE_FILE` | unset | Development-only Account WebSocket cursor delivery probe path for builds with `conformance-harness`. The file selects input cursor digests; a sibling `.pause` file pauses delivery for at most 15 seconds and `.reached.json` records the pending frame. Unset disables the probe; production mode ignores it. |
| `COLAND_CONFORMANCE_SIGNAL_EMISSION_PAUSE_FILE` | unset | Development-only Signal frame scheduling probe path for builds with `conformance-harness`. Unset disables the probe; production mode ignores it. |
| `COLAND_CONFORMANCE_INVITE_DELIVERY_PAUSE_FILE` | unset | Development-only final invite delivery probe. A JSON file selects the holder Account and Invite; `.reached` marks arrival. Removing the file resumes delivery; a 15-second deadline fails the probe. Production mode ignores it. |
| `COLAND_CONFORMANCE_MEDIA_TOKEN_RELEASE_PAUSE_FILE` | unset | Development-only media token final-cut probe. A JSON request digest selects the exchange; `.reached` marks arrival. Removing the file resumes release; a 15-second deadline fails the probe. Production mode ignores it. |
| `COLAND_CONFORMANCE_PRIVATE_EFFECTS_PAUSE_FILE` | unset | Development-only Consent private-effects scheduler pause. An existing file pauses publication without changing admission or durable state. Remove it to resume; production mode ignores it. |
| `COLAND_DB_POOL_ACQUIRE_TIMEOUT_SECS` | deadpool default | Positive database-pool acquisition timeout; unset means no explicit wait timeout. |
| `COLAND_DB_POOL_MAX_SIZE` | CPU count × 4 | Positive database-pool size override. |
| `COLAND_DID_RESOLVER_ALLOW_METHODS` | `webvh,key,uuid` | Comma-separated DID methods accepted by outbound DID resolution. |
| `COLAND_DEACTIVATION_PROPAGATION_WINDOW_MS` | `86400000` | Positive acknowledgement window for exact account-deactivation propagation; expiry with pending destinations sets the durable admin projection to incomplete while retries continue. |
| `COLAND_EGRESS_ALLOW_PRIVATE_NETWORKS` | development mode | Authoritative override for private/link-local outbound destinations. Keep `false` in production unless the network path has been explicitly reviewed. |
| `COLAND_EGRESS_ALLOWED_HOSTS` | empty | Optional comma-separated exact/wildcard outbound host allowlist. |
| `COLAND_EGRESS_DENYLIST` | empty | Comma-separated outbound host denylist; evaluated in addition to the private-network guard. |
| `COLAND_EXTERNAL_WEBVH_PROVIDER_TRUST_DOMAIN` | derived trust domain | Expected trust domain for the external webvh provider probe. |
| `COLAND_FEDERATION_DENYLIST` | empty | Comma-separated federation host/service denylist. |
| `COLAND_FEDERATION_FANOUT_TOPOLOGY` | `mesh` | Federation fanout topology (`mesh` or `hub`). |
| `COLAND_HEALTHCHECK_URL` | derived from `COLAND_BIND` | URL used by the built-in healthcheck command. |
| `COLAND_ICE_STUN_URLS` | `unset` | Comma-separated STUN URLs advertised in ICE configs. |
| `COLAND_ICE_TTL_SECONDS` | `300` | Lifetime of an issued ICE config / TURN credential before refresh (60–86400 seconds). |
| `COLAND_ICE_RELAY_ONLY` | `false` | Require connected devices to use this Station’s TURN relays for both peer and SFU connections. |
| `COLAND_ICE_REFRESH_LEAD_SECONDS` | TTL / 4, capped at 1800 | Lead time (10–1800 seconds, strictly below TTL) before TTL at which clients should refresh the ICE config. |
| `COLAND_ISSUER_RATE_ERROR_PPM` | unset | Guaranteed upper bound on relative clock rate error, in parts per million (0 to 999999). Set together with the sample error to use authenticated session introspection as a time source. |
| `COLAND_ISSUER_SAMPLE_ERROR_MS` | unset | Positive millisecond bound on issuer timestamp uncertainty, including precision. Coland measures request duration separately. |
| `COLAND_ISSUER_SYNC_ERROR_MS` | unset | Independently guaranteed maximum absolute difference between Coland and issuer clocks in milliseconds. Use zero only for a shared clock. With both sources configured their intervals must overlap. A conflict or no trusted source leaves issuer-time-dependent session authorization indeterminate. |
| `COLAND_INTERNAL_AUTHORITY_SHARED_SECRET_FILE` | unset | Path to a non-empty UTF-8 file containing the per-edge internal authority secret; surrounding whitespace is trimmed. It replaces the direct secret value, not the channel's URL or trust-domain bindings. Setting both forms, even to the same secret, fails startup. |
| `COLAND_KEY_BACKUP_DAILY_DOWNLOAD_LIMIT` | spec default | Per-principal daily key-backup download limit. |
| `COLAND_STATION_SIGNING_KEY` | unset | Base64 (standard or url-safe-no-pad) 32-byte Station signing seed. Required outside development mode unless a durable `COLAND_KEYSTORE_BACKEND` is configured; an ephemeral signing key breaks the authority signature chain across restarts. |
| `COLAND_OBJECT_STORAGE_S3_SESSION_TOKEN` | unset | Optional S3 session token for temporary credentials. |
| `COLAND_OBJECT_STORAGE_S3_SKIP_SIGNATURE` | `false` | Skip S3 request signing for test-only object stores; do not enable for production S3. |
| `COLAND_TRUSTED_PUSH_GATEWAYS` | empty registry | Closed JSON array of entries containing `canonical_origin`, `service_did`, `receipt_verification_method`, and `receipt_public_key_multibase`. Each explicitly onboarded HTTPS origin binds its Gateway DID and canonical Ed25519 receipt key; malformed or duplicate bindings fail startup. Federation peers and user-supplied Gateway URLs do not establish this trust. |
| `COLAND_WEBSOCKET_MAX_LIFETIME_SECS` | `600` | Physical WebSocket lifetime before bounded drain. Must parse as an unsigned integer and is restricted to `1..=600` seconds; malformed values fail startup. |
| `COLAND_RECEIVE_POLICY_*` | unset | Optional ServiceDescribe receive-policy constraints. See `.env.example` for exact names and accepted values. |
| `COLAND_RATE_LIMIT_TRUST_X_FORWARDED_FOR` | `false` | Trust `X-Forwarded-For` for rate limiting when behind a trusted proxy. |
| `COLAND_SEED_DEMO_DATA` | `false` | Seed deterministic demo data. Test/development only; never enable in production. |
| `COLAND_SERVICE_IDENTITY_BUNDLE` | unset | Identity-bundle input used only by `coland-keystore-snapshot`; the server uses `COLAND_SERVICE_IDENTITY_BUNDLE_DIR`. |
| `COLAND_SHUTDOWN_GRACE_SECS` | `0` | Graceful-drain bound in seconds; `0` waits indefinitely. |
| `COLAND_READINESS_DRAIN_DELAY_SECS` | `0` | Delay in seconds (`0..=300`) after a shutdown signal before stopping listener accept, keeping `/readyz` probeable at `503 shutting_down` during orchestrator endpoint removal. |
| `COLAND_WORKER_DRAIN_SECS` | `15` | Global bounded deadline in seconds (`1..=300`) for background workers to exit after serving stops before remaining tasks are aborted and awaited. |
| `COLAND_TO_DEVICE_QUEUE_CAPACITY` | `10000` | Per-device in-memory to-device queue capacity. Overflow advances the lost watermark. |
| `COLAND_TURN_URLS` | `unset` | Comma-separated TURN URLs advertised in ICE configs. |
| `COLAND_TURN_SECRET_ROTATION_WINDOW_SECS` | `86400` | Rotation window for the TURN shared secret used in credential derivation. |
| `COLAND_TURN_SHARED_SECRET` | unset | Optional shared secret folded into derived TURN credentials (`*_FILE` form supported); when unset, credential material is unchanged. |
| `COLAND_CAPTURE_BLOB_UPLOAD` | false | Advertise and accept independent capture uploads only on HTTPS with PostgreSQL. Requires the capture schema and live Service DID resolution. Keep disabled until producer authorization, revocation, Ready forwarding and playback have been verified. The flag grants no recording authority. |
| `COLAND_CAPTURE_HOST_POLICY` | unset | Absolute operator-controlled policy file outside the host inbox. Governors deny hosted forwarding without a matching policy. |
| `COLAND_CAPTURE_HOST_INBOX` | unset | Private absolute directory on the HTTPS host. Both host settings are required for forwarding. Atomically rename the signed input to ready.json and consume result.json before starting another job. Check for a result with a controlled test job. |
| `COLAND_CAPTURE_LEASE_INBOX` | unset | Private absolute directory for the HTTPS issuer and supervisor. Use an existing directory distinct from the host inbox, without symlinks. Requires capture uploads enabled. Publish lease.json atomically and verify the challenge response on the supervisor channel. |
| COLAND_LIVEKIT_API_KEY | unset | API key for a shared LiveKit deployment. The JWT issuer identifies LiveKit. The protocol issuer_kid identifies the Station signing method. |
| COLAND_LIVEKIT_FOCI / COLAND_LIVEKIT_FOCI_FILE | unset | Supply the JSON array directly or mount it as a secret file for distinct LiveKit deployments. Choose one source. Each entry requires focus_id, execution_connect_url (wss), api_key, api_secret and admission_token. Supply unique URLs and credentials. Use this setting alone, without shared cluster settings. Missing focus bindings fail closed. |
| `COLAND_LIVEKIT_API_SECRET` | unset | LiveKit API Secret (`*_FILE` form supported). HMAC-SHA256 signing key for the LiveKit JWT; never exposed in any cell, `/health`, or describe payload. Required together with `COLAND_LIVEKIT_API_KEY` to mint LiveKit backend tokens. |
| `COLAND_RESUMABLE_UPLOAD_DIR` | `./coland-resumable-uploads` | Directory for resumable-upload staging files. |
| `COLAND_RESUMABLE_UPLOAD_TTL_SECS` | `86400` | Incomplete resumable-upload TTL; minimum 60 seconds. |
| `COLAND_PUBLIC_BLOB_REFS` | `[]` | JSON array of canonical native Blob references explicitly published by this deployment as public/global. Exact references only; empty is closed. Applies to realm-less public Blob bearer issuance and every presigned GET/HEAD/Range. Missing Realm metadata never supplies this permission. It cannot authorize Realm-bound, encrypted, actor-private, device-bound, held or redacted content. |
| `COLAND_SOVEREIGN_ENCLAVE` | `false` | Enables the sovereign-enclave startup and egress security posture; it does not advertise a conformance profile. |
| `COLAND_SOVEREIGN_ENCLAVE_ALLOWED_OUTBOUND_HOSTS` | empty | Comma-separated outbound host allow-list for sovereign-enclave deployments. |
| `COLAND_VERIFIED_PROFILES_ARTIFACT` | unset | Path to a cotest `verified-profiles.json` artifact to advertise verified profiles. |

Validate the env block on the target host once:

```bash
coland --bind "${COLAND_BIND}" --help    # cheap startup sanity check
```

### Mount shared Tus staging storage

Mount the same persistent read/write filesystem at `COLAND_RESUMABLE_UPLOAD_DIR`
for every HTTP replica sharing a database, including deployments using S3 for
completed blobs. It must support coherent cross-host file locks and durable
writes. Provision the mount before the first server starts. The first server
creates and syncs a random binary identifier in `.coland-tus-volume` and
registers it in PostgreSQL (`public.tus_staging_volume`). Concurrent starts
on a shared volume converge on that identifier. A replica with a different
volume refuses to serve. Maintenance commands do not claim a volume.

A mismatch usually means a missing or incorrect mount. Stop the affected
replica, correct the mount and restart. To replace the disk, stop **all**
replicas, copy or restore the entire staging tree including its hidden marker
from a consistent backup, then mount that single replacement everywhere.
Never copy just the marker or run independent writable clones. The identifier
cannot distinguish clones or detect mount changes after startup. If the
volume is permanently lost, keep all servers stopped, confirm the loss of
all incomplete uploads, fence off the original volume, and have the database
operator clear the singleton with `DELETE FROM public.tus_staging_volume;`.
Start one server against a fresh shared directory before bringing up peers.
Clients must restart incomplete uploads after this recovery.

## 3. Run the binary

### systemd unit

```ini
[Unit]
Description=coland — Arkret v1 Station
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=coland
Group=coland
EnvironmentFile=/etc/coland/coland.env
ExecStart=/usr/local/bin/coland
WorkingDirectory=/var/lib/coland
StateDirectory=coland
Restart=on-failure
RestartSec=2s
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/coland
ProtectHome=yes

[Install]
WantedBy=multi-user.target
```

coland traps `SIGINT` / `SIGTERM` and runs Salvo's graceful shutdown, so
`systemctl stop` (or `docker stop` / Kubernetes pod termination) drains
in-flight requests before exiting.

### Docker

```bash
docker run --name coland --restart=always -d \
  -p 127.0.0.1:8698:8698 \
  -e COLAND_BIND=0.0.0.0:8698 \
  -e COLAND_PUBLIC_BASE_URL=https://coland.example \
  -e COLAND_FIRST_PROVISIONING=true \
  -e COLAND_KEYSTORE_BACKEND=encrypted_file \
  -e COLAND_KEYSTORE_PATH=/var/lib/coland/keystore/coland.v1 \
  -e COLAND_KEYSTORE_MASTER_KEY_FILE=/run/secrets/coland-keystore-master-key \
  -e COLAND_SERVICE_IDENTITY_BUNDLE_DIR=/var/lib/coland/identity-bundle \
  -e COLAND_ACCOUNT_AUTHORITY_URL=https://coauth.example \
  -e COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN=ak:trust_domain:coauth.example \
  -e COLAND_INTERNAL_AUTHORITY_SHARED_SECRET=<shared-secret-configured-in-coauth> \
  -e DATABASE_URL=postgres://coland:<password>@db:5432/coland?sslmode=verify-full \
  -e COLAND_OBJECT_STORAGE_BACKEND=filesystem \
  -e COLAND_OBJECT_STORAGE_LOCAL_ROOT=/var/lib/coland/objects \
  -e RUST_LOG=coland=info \
  --mount type=volume,source=coland-data,target=/var/lib/coland \
  --mount type=bind,source=/secure/coland/coland-keystore-master-key,target=/run/secrets/coland-keystore-master-key,readonly \
  ghcr.io/arkret-org/coland:<tag>
```

The image runs as UID `10001`. Mounted volumes for
`COLAND_OBJECT_STORAGE_LOCAL_ROOT` must be chowned to that UID (or use a named
Docker volume so Docker handles it). The mounted KeyStore master-key file must
be readable by UID `10001`; generate and back it up separately from the named
ciphertext volume. After the first successful identity creation, recreate the
container without `COLAND_FIRST_PROVISIONING`; it is a one-time authorization,
not a permanent runtime setting. S3-compatible backends do not need a media
volume.

### Station configuration and outbound trust

Use `--config <path> --no-env-overrides` to read only the named deployment
file. Dollar signs in its values are literal in this mode. Without the flag,
ambient settings take precedence. The five scheduling probes require both the
`conformance-harness` feature and development mode. Configure the loopback
history observer with `COTEST_AGENT_HISTORY_HANDOFF` only in that harness.

For file-backed secrets, set either the direct value or the corresponding
file path. Startup rejects conflicting sources and empty secret files.
The signing, registration, media and storage inputs also support these paths.

- `COLAND_STATION_SIGNING_KEY_FILE`
- `COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER_FILE`
- `COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER_FILE`
- `COLAND_LIVEKIT_API_SECRET_FILE`
- `COLAND_OBJECT_STORAGE_S3_SECRET_ACCESS_KEY_FILE`
- `COLAND_OBJECT_STORAGE_S3_SESSION_TOKEN_FILE`

The pinned HTTP client and the public TLS deployment probe share the same
explicit CA roots. Set `SSL_CERT_FILE` to a PEM bundle, `SSL_CERT_DIR` to
one or more directories separated by the platform path separator, or both.
These settings replace the default roots. Coland reads them at startup.
Restart the process to rotate this trust store. In file-only mode with no
explicit roots these two clients use bundled WebPKI roots. Configure
PostgreSQL trust separately using `sslrootcert` in its connection URL.

### ARM64 build and Kubernetes inputs

Build from a parent folder containing five sibling checkouts. Gitea checks
out `arkret-spec` at `arkret` and supplies all four named BuildKit contexts.
Grant `CI_REPO_TOKEN` read access to those repositories.

```bash
docker buildx build --platform linux/arm64 --load -t local/coland:test \
  --build-context arkret-rust-sdk=arkret-rust-sdk \
  --build-context arkret-spec=arkret \
  --build-context floria=floria \
  --build-context garth=garth \
  -f coland/Dockerfile coland
```

The [native examples](deploy/k8s/) use `ghcr.io/arkret-org/coland`. Select
a verified release and set the public URL, Station trust domain, Account
Authority URL and its trust domain for the deployment. Create a dedicated
`coland-runtime` Secret with the Station's `DATABASE_URL`, KeyStore wrapping
key, and credentials for enabled features, including the internal authority
channel and embedded registration when used. The native image defaults to
filesystem object storage. Size the PVC for objects as well as identity data.
Do not mount Coauth's configuration, KeyStore, keys or database credentials.

Both examples run as UID/GID 10001. Ensure the PVC supports fsGroup or
pre-provision its ownership. Reserve one writer for the persistent volume.
After replacing the pod verify `/health`, `/readyz`, the same Station identity,
the original data and rejection of replayed proofs. Keep provisioning disabled
on every restart of an existing deployment.

### Helm

The production chart lives at `deploy/helm/coland`. Render it before applying
so secrets and network ranges are explicit in the release artifact:

```bash
helm template coland ./deploy/helm/coland \
  --namespace arkret \
  --set-string image.tag=0.3.0 \
  --set existingSecret=coland-runtime \
  --set env.COLAND_PUBLIC_BASE_URL=https://coland.example \
  --set env.COLAND_TRUST_DOMAIN=ak:trust_domain:coland.example \
  --set-string env.COLAND_FIRST_PROVISIONING=false \
  --set env.COLAND_KEYSTORE_BACKEND=encrypted_file \
  --set env.COLAND_KEYSTORE_PATH=/var/lib/coland/keystore/coland.v1 \
  --set env.COLAND_ACCOUNT_AUTHORITY_URL=https://coauth.example
```

Create `coland-runtime` through the cluster's secret-management path before
rendering or installing the chart. It must provide every key listed under
`secretEnv` in `values.yaml`, including `COLAND_KEYSTORE_MASTER_KEY`. Prefer an
external secret controller or encrypted GitOps secret; do not pass secret
values through Helm `--set`, where they can leak into shell history and release
metadata.

Install the same values with:

```bash
helm upgrade --install coland ./deploy/helm/coland \
  --namespace arkret --create-namespace \
  -f production-values.yaml
```

For production, set `networkPolicy.enabled=true` and provide
`networkPolicy.egress.databaseCidrs`, `objectStorageCidrs`, and `oauthCidrs`
for the actual PostgreSQL, S3-compatible object storage, and coauth
introspection endpoints. The chart permits PostgreSQL only on TCP 5432 and
HTTPS only on TCP 443 for their respective CIDRs. DNS defaults to TCP and UDP
53 for `k8s-app=kube-dns` pods in `kube-system`. Adjust
`networkPolicy.egress.dns` for the cluster resolver. Disabling DNS with no
listed CIDRs denies all egress. Include destinations needed for the startup
TLS probe. Leave `COLAND_DEVELOPMENT_MODE` unset; the chart
does not set it by default.

## 4. Front with TLS

coland speaks plaintext HTTP — terminate TLS in the reverse proxy.
The Arkret v1 transport baseline requires TLS 1.3 connections to negotiate
`X25519MLKEM768` and fail closed when the peer cannot offer it. Run that
handshake probe against the externally reachable client-service and
service-to-service listener, then set `ARKRET_PQ_TLS_DEPLOYMENT_PROBE=verified`
only for a passing deployment. When that variable is unset, Coland probes its
configured public HTTPS endpoint at startup, validates the certificate, requires
TLS 1.3 with X25519MLKEM768, and verifies that classical-only TLS 1.3 and TLS 1.2
clients are rejected. The probe retries for up to 60 seconds while the gateway starts. A
failed or inconclusive probe leaves production `/readyz` at 503. Coland uses a
PQ-capable crypto provider for its outbound TLS connections as well.

Caddy example:

```caddyfile
coland.example {
    encode zstd gzip

    @api {
        path /api/* /.well-known/* /health
    }
    handle @api {
        reverse_proxy 127.0.0.1:8698 {
            header_up X-Forwarded-Proto {scheme}
            header_up X-Forwarded-For {remote_host}
        }
    }
}
```

Make sure the proxy passes the `Authorization`, `X-Arkret-Wait-For`,
`X-Arkret-SHA256`, and `Range` request headers; coland sends back
`Retry-After`, `X-Arkret-Wait-For-Satisfied`, `Content-Range`, and
`Accept-Ranges`.

## 5. Health checks

The `/health` endpoint returns a small JSON envelope plus
`200 OK` (or `503 Service Unavailable` when the database / persistence probe
fails).

Docker:

```dockerfile
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://localhost:8698/health || exit 1
```

Kubernetes:

```yaml
terminationGracePeriodSeconds: 45
livenessProbe:
  httpGet:
    path: /health
    port: 8698
  initialDelaySeconds: 10
  periodSeconds: 30
readinessProbe:
  httpGet:
    path: /readyz
    port: 8698
  initialDelaySeconds: 5
  periodSeconds: 10
```

`/readyz` returns `503` until the database probe succeeds, boot migrations have
completed, configured introspection bearers are present, and any configured
external webvh provider has passed the startup `/describe` probe. Once a
shutdown signal arrives, `/readyz` immediately flips to `503` (`reason:
"shutting_down"`, `checks.draining.draining: true`), while `/health` remains
`200` for liveness until the process exits. Size Kubernetes
`terminationGracePeriodSeconds` above `COLAND_READINESS_DRAIN_DELAY_SECS +
COLAND_SHUTDOWN_GRACE_SECS + COLAND_WORKER_DRAIN_SECS` so background workers
and durable outbox lease handoffs finish before `SIGKILL`.

## 6. Backups

| Object | What to back up | How |
| --- | --- | --- |
| PostgreSQL | All tables | `pg_dump` daily, plus continuous WAL archiving for point-in-time recovery |
| Object storage bucket/volume | Uploaded media | enable bucket versioning or snapshot the local volume on the same cadence as the database; align so blob references in the DB stay resolvable |
| Service identity database rows + identity bundle | Stable DID, WebVH history, and public recovery evidence | Back up the database and `COLAND_SERVICE_IDENTITY_BUNDLE_DIR`; keep private keys in the configured secret store |
| Encrypted KeyStore | Service signing and WebVH control seeds | Back up `COLAND_KEYSTORE_PATH` and its master key through separate systems; neither artifact is recoverable from the other |

Restore order: stop coland → restore DB, identity bundle, and encrypted KeyStore → restore the master key through its secret-management path → restore object storage bucket/volume → start coland.
The startup migrations are idempotent.

## 7. Observability

coland emits structured `tracing` events with stable `event` and `worker`
fields for process lifecycle and background tasks. It also exposes
Prometheus text metrics on a separate listener:

```dotenv
COLAND_METRICS_BIND=127.0.0.1:9090
```

Scrape `http://127.0.0.1:9090/metrics` for:

- `coland_request_total{op,status}`
- `coland_request_duration_seconds` histogram buckets
- `coland_db_pool_in_use`
- `coland_federation_outbox_depth` (rows still owed to a peer: `pending` +
  `leased`)
- `coland_federation_outbox_state_depth{state,peer}` — per-peer breakdown
  across the full lifecycle, including `policy_suppressed`
- `coland_federation_outbox_oldest_pending_age_seconds`
- `coland_federation_retry_delay_seconds` histogram
- `coland_federation_outbox_lease_takeover_total`
- `coland_federation_outbox_dead_letter_total{reason}` (P5 — counter; alert on
  any non-zero rate over 5m via `examples/prometheus-alerts.yml`)
- `coland_audit_append_failures_total` (alert on any non-zero rate over
  5m — see `examples/prometheus-alerts.yml`)

A copy-pasteable `prometheus-alerts.yml` lives under `examples/`; load
it via Prometheus' `rule_files:` directive.

### Structured JSON logging

Production deployments default to **JSON logs** when
`COLAND_DEVELOPMENT_MODE=false` (the default). One log line per event,
keyed by the standard `tracing` span / field set, ready for ingestion
by Loki / OpenSearch / Cloud Logging without a bespoke parser. Force
the format explicitly with `COLAND_LOG_FORMAT=json|plain`. The
runbook log-search recipes in `docs/runbook.md` assume the JSON shape.

OpenTelemetry tracing is build-time opt-in so ordinary local runs do not pull
an exporter:

```powershell
cargo run --features otel -- --bind 127.0.0.1:8698
```

Enable OTLP export at runtime:

```dotenv
COLAND_OTEL_EXPORTER=otlp
COLAND_OTEL_ENDPOINT=http://otel-collector:4317
COLAND_OTEL_SERVICE_NAME=coland
COLAND_OTEL_SAMPLE_RATIO=1.0
COLAND_OTEL_TIMEOUT_SECS=3
```

Remaining roadmap before 1.0:

- per-handler `instrument` spans carrying `actor / space / event_kind`

Set `RUST_LOG=coland=debug,salvo=info,warn` in production-like environments
while closing 1.0 readiness. Keep `COLAND_LOG_FILE` pointed at a durable path
when running under a supervisor that buffers stdout.

Alert on:

- `200 /health` request rate dropping below the configured threshold
- 5xx error rate over rolling 5-minute windows
- `auth.dev_login` audit events outside the development environment (this
  should be impossible with `COLAND_DEVELOPMENT_MODE=false`, but alert
  belt-and-braces)

### Local observability and rate-limit examples

Minimal local metrics-only run:

```dotenv
COLAND_BIND=127.0.0.1:8698
COLAND_METRICS_BIND=127.0.0.1:9090
RUST_LOG=coland=info,salvo=warn
```

OTLP trace export run:

```powershell
$env:COLAND_OTEL_EXPORTER="otlp"
$env:COLAND_OTEL_ENDPOINT="http://127.0.0.1:4317"
$env:COLAND_OTEL_SAMPLE_RATIO="0.25"
cargo run --features otel -- --bind 127.0.0.1:8698
```

Single-process local reverse-proxy rate-limit sketch:

```nginx
limit_req_zone $binary_remote_addr zone=coland_api:10m rate=600r/m;

server {
  listen 443 ssl;
  server_name coland.example;

  location / {
    limit_req zone=coland_api burst=120 nodelay;
    proxy_pass http://127.0.0.1:8698;
  }
}
```

For multi-replica deployments, enforce the quota at the shared gateway or
load balancer. coland's in-process limiter remains useful as a last-resort
guard, but it is not a distributed budget.

## 8. Local supply-chain artifacts

The CI, release and local image builds use the same dependency layout:
`arkret-org/{coland,arkret-rust-sdk,arkret,floria,garth,bridges}`.
Cargo paths are checked out in that layout; image builds provide the five
dependency repositories as named BuildKit contexts.

The supply-chain gate rejects reported vulnerabilities. `deny.toml` records
one reviewed INFO Unmaintained notice retained by an upstream dependency:

| Advisory | Dependency | Review scope |
| --- | --- | --- |
| [RUSTSEC-2026-0173](https://rustsec.org/advisories/RUSTSEC-2026-0173.html) | `proc-macro-error2` via `hax-lib-macros` | Reviewed informational macro dependency notice. |

These dependencies remain in the reviewed graph. Other advisories, including
future vulnerability reports for these crates, remain subject to the gate.
Revisit the exception when the owning upstream dependencies change.

Generate local image metadata and an SPDX JSON SBOM without pushing an image or
creating a release tag:

```powershell
pwsh ./scripts/local-supply-chain.ps1 -ImageTag coland:local
```

The script writes:

- `target/supply-chain/coland-build-metadata.json` from `docker buildx`
- `target/supply-chain/coland.spdx.json` from `syft`

For local provenance evidence, sign or attest the generated metadata with an
operator-owned key:

```bash
cosign attest-blob \
  --key cosign.key \
  --type slsaprovenance \
  --predicate target/supply-chain/coland-build-metadata.json \
  target/supply-chain/coland-build-metadata.json
```

## 9. Upgrade procedure

1. Read the changelog / release notes for the target tag.
2. `pg_dump` the database.
3. Pull / install the new binary or container image.
4. Restart coland; embedded migrations run on boot.
5. Tail logs for at least one request cycle (`/health`, `/_arkret/describe`).

Downgrades are **not** supported once a migration has run; restore from the
pre-upgrade backup if you need to roll back.

### Registered audit units and planned handoff

A database recovery must restore the complete frozen private state, including
canonical Event/Commit originals and signer facts, `registered_audit_units`,
`watch_audit_read_results`, `event_approval_private_audit`,
`registered_audit_forward_units`, `registered_audit_replica_units`, current
projections, nonce fences and outbox. A member Snapshot or a readable scan suffix
is not a private backup. Restore into an isolated database before serving it;
keep Station identity and key custody under the destination deployment's own
configuration rather than deriving identity from imported Realm rows.

A planned handoff requires an online outgoing governor (G0). Only ordinary
Collaboration Realms and Organization PCRs with verified independent origins
are eligible. Keep Human and Agent PCRs, Direct conversations and personal
Sidecars at their original homes. Moving a host under the same Station identity
is a deployment change.

1. Before accepting a change, verify controller authority, tenure, every stream
   head, the receiving Station's identity and role, confidentiality and capacity.
   Rehearse export, validation and import of every applicable domain using
   synthetic data only. Cancel on any failed prerequisite. G0 remains the sole
   writer until commit. Keep all originals, private ledgers and keys at G0.
2. Recheck these prerequisites under the authority locks. The controller's
   signed governance change and the freeze of all outgoing streams and private
   writes must commit together. After an interruption check that transaction
   before proceeding. Once committed, retain G0's signed handoff, its unique
   ID, both Stations, consecutive tenures, change and Commit, final heads,
   Snapshot and private commitments. Resume this exact transfer only. Never
   reopen G0 on timeout, switch targets or promote a backup.
3. Import the frozen cut over the private operations channel into isolation at
   G1. Verify durable results for every domain, including originals, signer
   inventory, request and outcome fences, Watch clears, observations and private
   approval digests, membership dispositions, revocations and recovery ledgers.
   Repeat after restart. Missing or uncertain evidence keeps both sides read-only.
   Sign and durably retain the unique acceptance only after verification.
4. Activate through the registered handoff HTTP operation using both signatures.
   It accepts a pre-imported cut. Missing or changed audit material returns
   `revision_unavailable`. G1 may write only after durable activation and must
   continue each frozen head. Replay the identical handoff after response loss.
   G0 remains frozen. If the outcome is uncertain, expose only the last proven
   positions permitted by the reader's disclosure rights.

Transfer the project's own call evidence, roster, revisions and original segment
timers. G0 cannot renew leases or declare timeouts after the freeze. Exclude
personal Sidecar heads and call identifiers, private captures, local Agent
admission data, media leases and members' MLS private state. At the Sidecar
home, suspend project-dependent collaboration while preserving authorized
history. Resume after verifying G1 activation, catching up the complete project
prefix and rechecking source membership and the encryption floor. An old-tenure
proof cannot renew the dependency.

An origin retains the complete signed pair before forwarding and its verified
original acknowledgement afterwards. After response loss, retry the same unit;
refresh only transport producer evidence. Never recreate either Event or accept
a surviving fragment separately. Historical pair acknowledgements remain
original acceptance facts after a verified handoff; an old frozen audited Watch
read cannot establish the new generation's current state and needs a new audit
Event for a new observation.

### Session budgets and issuer trust

Deploy matching Station and Account Authority versions together. Before admitting
requests the Station checks that its current DID document authorizes the Account
Authority assertion key. Both services authenticate the internal introspection
exchange. The Station submits the complete credential and its audience once per
required freshness check. Keep internal credentials off public routes.

Coauth fixes `session_anchor_at` at initial issuance. The value in authenticated
grant metadata stays unchanged across refresh, reconnect and restart. A recovery
session starts at its own `not_before`. The Station checks the applicable duration
at admission and delivery. A missing start cannot authorize a time-limited grant.
For a session-backed authority forward, the originating Station includes the start
in the signed request body. The governing Station applies its own admission clock.
Neither a cached result nor a retry extends the deadline.

## 10. Hardening checklist

- `COLAND_DEVELOPMENT_MODE` is unset (or explicitly `false`).
- `COLAND_ACCOUNT_AUTHORITY_URL` points at coauth's public account authority,
  and `COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN` is its explicit source trust
  domain. It is never inferred from the URL.
- The Account Authority signs as this Station with a delegated assertion method, even when it runs at a separate origin.
- Coland derives the fixed introspection, logout and controller-gate endpoints
  from the canonical Account Authority origin. Set `COLAND_INTERNAL_AUTHORITY_SHARED_SECRET`
  to the credential configured in Coauth's `stations[].internal_authority_shared_secret`.
- Setting that bearer together with the Authority URL/trust domain registers a
  deployment-internal authenticated channel between this Station and that
  Account Authority. Current-device admission enters Coland only through the
  product-private `POST /_coland/account-authority/current-device/check`
  adapter. It is not an Arkret Operation and is never advertised through
  Service Describe. Nothing on `/_arkret/peer/*` accepts this bearer; every
  peer operation keeps its RFC 9421 service signature.
  Every plaintext proxy on this internal link is a trusted member of the same
  deployment TCB; Coland does not model or inspect the proxy chain.
- Account Authority calls to `GET /_arkret/self/agents/{id}` and
  `POST /_arkret/gate/account/agent-key-pair` are outside that private
  bearer channel. They require an RFC 9421 signature whose source and
  destination service ids both equal this Station, whose trust-domain headers
  match the explicitly configured Authority and Station domains, and whose
  `keyid` is exactly this Station DID's delegated `#account-authority`
  assertion method. The shared bearer does not authorize these routes.
- `DATABASE_URL` uses `sslmode=verify-full` and a password kept out of source
  control (Vault / Kubernetes Secret / systemd `LoadCredential`).
- `COLAND_CORS_ALLOW_ORIGIN` is the **single** browser origin you trust;
  never `*` while coland sets `Access-Control-Allow-Credentials: true`.
- Object storage uses a dedicated bucket/prefix or a dedicated local volume
  with quota enforcement.
- Reverse proxy enforces TLS 1.2+ and the security headers you require.
- Reverse proxy / gateway TLS 1.3 probe verifies `X25519MLKEM768` negotiation
  and sets `ARKRET_PQ_TLS_DEPLOYMENT_PROBE=verified`; classical fallback is not
  accepted.
- Reverse proxy, API gateway, or load balancer enforces a shared rate-limit
  budget when more than one coland replica is running. coland's built-in
  limiter is per-process and must not be treated as a distributed quota.
- `cargo deny check` runs in CI on every dependabot bump.
- coland process runs as a non-root user (UID 10001 in the local container image).
- Rate-limit configuration matches your anticipated traffic and is enforced
  at the shared gateway when more than one coland replica is running.

## 11. Service-identity signing-key custody

The active signing key is bound to the WebVH DID document and persisted
service-identity bundle. Coland does not expose an online key-only rotation
endpoint: changing only the runtime or KeyStore seed would split those
authorities. A future rotation workflow must commit the KeyStore write,
WebVH update, DID document, identity bundle and recovery material as one
recoverable transition before an admin route is added.

Use `coland-keystore-snapshot --export-only` and `--import-only` only for
backup/restore of the already-bound key. They do not rotate identity material.

## 12. Known limits

- **Rate limiting**: the built-in limiter is per-process. Multi-replica
  deployments **MUST** enforce a shared rate-limit budget at the reverse
  proxy or API gateway (see SECURITY.md and `docs/architecture.md` §4).
  Until an external Redis (or equivalent) backend is wired in, treat the
  per-process quota as a single-instance soft floor; production fleets MUST
  front coland with nginx/Caddy/Traefik `limit_req` or an API gateway that
  shares state across replicas.

- **Metrics**: Prometheus text metrics are exposed on the separate
  `COLAND_METRICS_BIND` listener (default `127.0.0.1:9090`) at `/metrics`.
- **OpenTelemetry**: OTLP trace export is disabled unless the binary is built
  with `--features otel` and `COLAND_OTEL_EXPORTER=otlp` is set.
- **Scaffold endpoints**: push outbound bridge, the MIMI provider directory,
  and most of the directory surface return placeholder shapes.
- **Pre-1.0 schema drift**: protocol field renames may require client updates
  between releases.

## Pre-1.0 schema initialization

Coland keeps the current pre-1.0 schema in
`crates/storage-postgres/migrations/00000000000000_initial`. New deployments
run that migration as a unit; the historical per-feature R3 migration list is
no longer part of this repository.

For the Message redaction projection, an existing installation must first
apply the nullable value, redacted_message column and mutually exclusive
checks from message_revision_current_states in the baseline. Pause writers,
back up and replay existing redactions in commit order using verified
creation facts before serving reads. Verify that every redacted Message
has a terminal projection and no revision payload. Never reconstruct a
missing original or fill absent attribution from the redacting actor.

An existing database with the initial migration recorded will **not** replay
edits to that migration at startup. Before enabling Sidecar delivery on such
a database, verify that the installed `invalidate_member_welcomes()` function
covers the source Realm through `sidecar_current_states`. For an otherwise
matching baseline, pause writers and delivery, take a backup, and replace
the function in a transaction using the exact definition from the current
initial migration with `CREATE OR REPLACE FUNCTION`. Preserve the existing
`end_member_welcomes` trigger. Reconcile pending Sidecar Welcomes against
accepted source membership history before resuming delivery. Invalidate
only proven ended bindings, retaining their identity and claim records.
Do not treat a policy pause as termination or compare positions across
the two Realms. If the baseline differs elsewhere, validate the upgrade
on a restored copy first.

### `settings.media_service.foci[]` shape

R3 uses a `foci[]` array so that a realm can advertise multiple
media foci (e.g. one LiveKit pool and one Mediasoup pool, or
geo-distributed pools):

```json
{
  "media_service": {
    "foci": [
      {
        "focus_id": "livekit_eu-west-1",
        "backend": "livekit",
        "connect_url": "https://sfu.eu-west-1.example.org",
        "issuer_kid": "ak.media-issuer/example/2026-05"
      }
    ]
  }
}
```

A `media_service` cell without a non-empty `foci[]` array is outside the
canonical shape — capture the row and escalate; do not delete.

### ICE / TURN vs. media-service foci — two distinct config layers

Media connectivity is configured in two independent layers:

- **Home Station ICE/STUN/TURN** — set via the
  `COLAND_ICE_*` / `COLAND_TURN_*` env vars above. The authenticated POST /_arkret/self/calls/ice-configurations/resolve endpoint only advertises explicitly configured servers. Configure each Station with its own TURN pool and a matching HMAC-SHA256 REST credential secret. Each device requests and refreshes ICE credentials at its own Station.
- **Per-realm SFU foci (LiveKit / Mediasoup conferencing)** — declared in the
  realm `ak.component.realm.media_service.v1` cell as the `foci[]` array shown
  above, consumed by the AKP-0010 token exchange at
  `POST /_arkret/self/calls/media-tokens/issue` on the device’s home Station. For a remote assignment, the home Station calls the issuer’s signed `POST /_arkret/peer/calls/media-tokens/issue`. This is where a LiveKit pool's
  `connect_url` / `issuer_kid` / `audience` are bound; it is realm-scoped
  config, not a deployment env var.
  - **LiveKit API Key/Secret** are the one piece of the LiveKit binding that
    *is* a deployment env var: set `COLAND_LIVEKIT_API_KEY` +
    `COLAND_LIVEKIT_API_SECRET` so the `livekit` focus mints a standard
    LiveKit JWT (`HS256` over `header.payload`, signed with the API Secret —
    `bindings/livekit.md` §2). The realm focus `issuer_kid` MUST equal
    `COLAND_LIVEKIT_API_KEY`; a mismatch (or unset credentials) fails the
    token exchange closed instead of issuing a token LiveKit would reject.
    v1 supports a single API Key/Secret pair; mapping multiple LiveKit
    deployments (one pair per cluster, keyed by focus `issuer_kid`) is
    follow-up work.

### Recovery persistence

The initial schema contains `recovery_policies`, `recovery_sessions`,
`security_transactions`, their step outcomes/attempts, and durable terminal
artifacts. There is deliberately no standalone `recovery_receipts` table or
write path: a terminal recovery receipt is accepted only as the signed final
artifact of its `RecoveryTransaction`, and exact replay is served from that
transaction's durable first outcome.

### Agent FSM cell

The agent FSM is owned by a cell (`ak.component.agent_state.v1`) with
`lattice = fsm, bottom = reject`. Agent operations `pause`, `resume` and
`deactivate` (`POST /agents/{id}/deactivate`) transition it.

Public/global Blob publication is a deliberate deployment decision. Removing
a reference from `COLAND_PUBLIC_BLOB_REFS` and applying the deployment config
closes subsequent bearer issuance and presigned reads for that reference,
including URLs still within their original lifetime. The setting is an exact
typed allowlist, not a URL allowlist, storage prefix, Realm permission or
fallback for assets without a known classification.

The MIMI native public-asset consumer also requires a current accepted Room
binding, its active accepted Strand, the authenticated current hub/follower
provider, a retained accepted Message referencing the exact asset, and a
current independent asset-privacy result explicitly allowing direct download.
It issues the existing short-lived read-only local Blob URL and never borrows
an Account session or grants. A public/global URL is transferable by design;
Room/provider removal refuses new MIMI requests, while already public bytes
remain governed by the deployment-public allowlist. Non-public assets and
provider-proxy/OHTTP/mirror modes are not converted to direct bearer URLs.

Before enabling stub-based replica bootstrap, replace the former assertions-only
CHECK on object_redaction_current_states with the baseline target-specific
checks. Backfill Message stubs from the verified redacted_message projection
and Event stubs from verified history at the final assertion intersection
and current revision. Validate each row before resuming reads. If the source
is unavailable, reinstall a verified snapshot instead of inventing metadata.
