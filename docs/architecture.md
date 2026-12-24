# Coland architecture

Coland is the Arkret v1 station implementation. The workspace uses a
one-way dependency graph so transport, use-case orchestration, deterministic
state, and persistence adapters can be verified independently.

## Crate map

| Crate | Responsibility |
| --- | --- |
| `coland-domain` | Deterministic reducers, projection state, HLC, and domain invariants. |
| `coland-storage` | Persistence records, narrow storage ports, and shared adapter contracts. |
| `coland-storage-postgres` | Diesel/PostgreSQL schema, migrations, row mapping, and production adapters. |
| `coland-services` | Identity, event, projection, sync, federation, governance, delivery, and job use cases. |
| `coland-http` | Salvo routing, authentication, signatures, OpenAPI, wire validation, and response mapping. |
| `coland` | Composition root, process configuration, adapter selection, runtime loops, OTel, and binaries. |
| `coland-contracts` | Deployment-specific administrative contracts. |
| `coland-keystore-keygen` | Provisioning key generation. |
| `xtask` | Workspace layering checks. |
| `coland-test-support` | Development-only state builders and integration-test fixtures. |

The hard dependency policy lives in `xtask/src/layering.rs` and runs
with `cargo xtask check-layering` locally and in CI. `coland-http` may depend on deterministic domain logic and storage port
contracts, but not on concrete storage adapters. Only
`coland-storage-postgres` may depend on Diesel.

Storage ports reuse backend-neutral local DTOs from `coland-contracts`.
The PostgreSQL adapter may invoke deterministic `coland-domain` reducers while
holding its transaction; this does not permit domain code to depend on the
adapter. The layering gate continues to reject cycles and backend libraries
in the domain, port, service, and HTTP layers.

## Event pipeline

A successful `POST /_arkret/self/events` follows this path:

1. `crates/http/src/routing/events/event_log` parses the envelope, establishes
   the authenticated context, validates the wire shape, and verifies proofs.
2. Application services in `crates/services/src/events.rs` and
   `crates/services/src/projection` coordinate admission, deterministic
   reduction, persistence, and post-commit effects.
3. Reducers in `crates/domain/src/reducer` calculate projection changes without
   HTTP, SQL, or runtime dependencies.
4. Ports in `coland-storage` preserve the event/projection/idempotency/outbox
   transaction boundary. PostgreSQL provides the production persistence
   adapter; the test-support crate provides a fault-injection wrapper.
5. The [federation dispatcher](../crates/http/src/routing/federation/outbox.rs)
   delivers durable outbox entries. The separate [operator CLI](../crates/server/src/bin/coland-federation-outbox.rs)
   inspects or requeues entries without starting the serving runtime.

The signed event log and durable projection tables are the truth. In-process
projection and directory views are rebuilt during startup; correctness must not
depend on an unhydrated cache.

## Request and runtime state

`coland_http::state::AppState` contains private application services and bounded
runtime resources required by handlers. It does not expose a persistence
registry or public state fields. `AppStateRuntime` is the composition input used
by the final server and test-support builders; concrete PostgreSQL and
object-storage adapters are selected before HTTP service construction.

Persistence still has an internal composition registry because adapter
construction must supply all stores, but application services receive only the
ports needed by their use cases. HTTP handlers do not execute SQL or obtain the
registry.

## Federation outbox

Outbound federation is at-least-once. Every accepted-Event path — ordinary
Events, Realm genesis units, identity anchors, applet ghosts — records the
stable idempotency key and the outbox intent inside the *same* transaction as
the Event; there is no post-commit best-effort enqueue anywhere. A construction
failure rejects the admission rather than accepting an Event this service could
never route.

The dispatcher claims due entries under a database lease
(`FOR UPDATE SKIP LOCKED`), signs the peer request, and applies one of two
retry classes:

- **transport retry** — no response arrived; same body, same `Idempotency-Key`,
  exponential backoff with jitter, never earlier than the peer's `Retry-After`;
- **semantic resubmission** — a response arrived that needs re-evaluation; the
  attempt is terminated as `superseded` and a fresh intent with a **new** key
  carries the still-unconfirmed Events (`sync/federation.md` §8.5).

Each row ends in exactly one terminal state: `delivered`, `policy_suppressed`,
`dead_lettered` or `superseded`. Terminal state and its dead-letter ledger row
commit together. Receiver idempotency makes duplicate delivery safe.

Operators should alert on sustained `coland_federation_outbox_depth` growth,
on `coland_federation_outbox_oldest_pending_age_seconds`, and on any non-zero
rate of `coland_federation_outbox_dead_letter_total`. See `docs/runbook.md` for
the `coland-federation-outbox` list/inspect/requeue commands.

## MLS and projection state

MLS lifecycle changes are accepted as signed Arkret events. Application
projection services own the reducer state and resource transitions;
HTTP code performs protocol validation and delegates state changes through
those services. Epoch changes publish typed event notifications after the
durable operation is accepted.

The server publishes durable notification references through PostgreSQL. Each replica loads the notification and forwards it to local subscribers. Clients resume from their synchronization cursors after a disconnect.

## Multi-replica operation

- All replicas must use the same logical PostgreSQL database.
- The current single-replica deployment uses process-local fixed-window
  rate limits. Restarting Coland resets those counters. Before adding replicas,
  enforce a shared budget at the gateway or reverse proxy. Replicas cannot
  enforce a combined quota with independent counters.
- Durable caches and projections are hydrated on startup and updated from
  persisted operations. Ephemeral caches are bounded and have explicit expiry.
- Federation outbox workers use durable claims and idempotency so delivery
  does not depend on a single process.

## Session grants and DPoP replay protection

Coland checks the presented grant against the Account Authority and verifies
the holder key, method, externally visible URI (including the mount prefix),
access-token hash and proof time. Allow 30 seconds of clock skew in either
direction. The proxy must reject duplicate authorization and DPoP headers
before forwarding. Coland also rejects repeated or comma-joined values.

Once verification succeeds, all Station workers use the same PostgreSQL
table, `dpop_jti_replays`. Each row contains only a SHA-256 digest of the
canonical `[cnf_jkt, jti]` pair and an expiry. The unique key is independent of
the method, URL and grant. An atomic registration keeps the key until 90
seconds after the later of verification and `iat`. A live duplicate fails
with HTTP 401 even after a process restart. A ledger failure returns HTTP
503 and prevents admission. Keep the database and Station clocks synchronized.
Quota resets and introspection cache expiry do not release replay keys.

The Account Authority owns initial issuance, refresh, predecessor checks,
reservations and replay of the original grant outcome. Coland returns a
device authorization decision. Its durable gate receipt stores the device
selector, expected authorization, action, intent digest, decision and timing.
It excludes the original grant, refresh credential, possession proof and
request body from the issuer. The request memo and introspection cache use
a digest bound to the credential, audience and authority context. Retrying
a business operation requires a fresh transport proof even when recovering
the original outcome.

## Source pointers

- HTTP transport: `crates/http/src/routing`
- Application use cases: `crates/services/src`
- Reducers: `crates/domain/src/reducer`
- Storage ports: `crates/storage/src`
- PostgreSQL adapter: `crates/storage-postgres/src`
- Composition/runtime: `crates/server/src`
- Deployment and operations: `DEPLOYMENT.md`, `SECURITY.md`, `docs/runbook.md`
