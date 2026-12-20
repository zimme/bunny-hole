# Control plane work orders

Use [RFC 0001](../rfcs/0001-rust-tunnels.md) and the [delivery rules](README.md). Each
numbered item is a work package. Implement its steps in order, as separate reviewable
changes when they cross an ownership boundary. Use fake clocks, deterministic ID sources
and temporary databases in tests. No real identities or deployments.

## A01 — Discovery policy

**Needs** none. **Owner** `src/discovery.rs`, `tests/discovery.rs`.

1. Parse a bare ASCII DNS name or explicit HTTPS origin. Accept ASCII case and normalize
   to lowercase. Require at least two valid labels, 1–63 bytes each, 253 bytes total.
   Reject IP literals, numeric final labels, wildcard, whitespace, user info, path
   except explicit root, query, fragment and malformed port. Permit a nonzero explicit
   port on explicit HTTPS only. Validate the final prefixed name too.
2. Return an exact descriptor URL and a typed fallback decision, with no I/O. Bare names
   try `bunny-hole.<domain>` then the apex only on authoritative NXDOMAIN. Explicit
   origin and pinned reconnect have exactly one candidate. Never fall back on no
   address, timeout, TLS error, redirect, HTTP status, invalid descriptor or identity
   mismatch.
3. Table-test all cases, exact path, label lengths, port boundaries and upper case.
   Mutating the fallback condition must fail a test. Hand off to C01 and A02.

## A02 — Bootstrap, discovery exchange and pending enrollment

**Needs** A01. **Owner** `src/identity/`, `src/store/`, `tests/enrollment.rs`.

1. Add the locked Rust dependencies in one owner change. Choose maintained SQLite,
   Ed25519, random, TLS, DNS and serialization libraries. Record licenses and features.
   Initialize the SQLite schema in a transaction, enforce foreign keys, one writer and
   bounded busy waits. Write the signing identity with exclusive creation and
   restrictive permissions. Missing identity beside an existing database stops startup.
   Never regenerate silently.
2. Serve a bounded signed descriptor over verified HTTPS. Specify the canonical
   encoding, protocol version, management origin, host public key and allowed connector
   endpoints. Give C02 success and tampering fixtures. C02 exclusively owns fetching,
   trust confirmation and client key storage.
3. Create pending enrollments with random opaque IDs, a public key fingerprint phrase, a
   15 minute deadline and bounded admission. Derive and compare the phrase independently
   on both sides. A duplicate request cannot update an existing key or reactivate a
   revoked device. Expose status only to the requesting key or authenticated owner.
4. Test restart, concurrent initial creation, interrupted writes, replay, malformed
   keys, expired pending records, bounded denial under saturation, swapped descriptors
   and log redaction. Hand the store transaction interface and signed fixtures to A03.
   No bearer route authority is issued here.

## A03 — Owner access

**Needs** A02. **Owner** `src/owner/`, `tests/owner.rs`.

1. Bootstrap the owner public key from deployment settings. Keep the offline private key
   in a human-operated client. Define purpose-separated, length delimited proofs over
   host ID, action, immutable object digest, revision, nonce and expiry. Store and
   consume one-use challenges atomically.
2. Implement registration, sign-in, recovery and credential removal with an audited
   WebAuthn library. Require exact management origin, RP ID, user verification and one
   challenge per flow. Never accept a device proof here.
3. Issue short, rotating, server-side owner sessions with host-only Secure, HttpOnly,
   SameSite cookies. Require CSRF token, exact Origin and fresh proof for writes.
   Invalidate sessions after revocation. Test simultaneous approvals, wrong purpose,
   stale revision, failed ceremony consumption, counter policy, revoked credential and
   recovery after loss of every passkey.
4. Hand A04 a verified owner command containing subject, action and expected revision.
   Never expose a raw signature, cookie or challenge in audit records.

## A04 — Durable grants and route approvals

**Needs** A03. **Owner** `src/policy/`, grant migrations, `tests/grants.rs`.

1. Extend the route type with distinct HTTP and HTTPS target schemes, verified origin
   name and port. Retain the plain HTTP default for the C01 grammar. Require explicit
   trust roots for private TLS and reject target changes on replay. Extend the
   [local model](../../src/lib.rs) with stable enrollment IDs, revisions and durable
   grant limits. Device approval activates the enrollment with the exact signed initial grants or no grants. Permit
   exact web names or protocol-specific mapped port ranges, bounded lifetimes and
   quotas. Reserve management names and ports. Reject ambiguous overlapping policies.
   Random allocation draws only from an explicitly authorized namespace or pool.
2. Give every request a unique ID and immutable canonical digest including enrollment,
   public binding, origin scheme, exact destination, private-network consent, lifetime
   and revision. Reject missing or stale grants. An exact automatic grant can proceed. A
   confirmation grant waits for one matching, unexpired owner command. Bind confirmation
   to that request only.
3. Check current authorization again inside each mutation transaction. In the same
   transaction update state, advance revision, record audit event and enqueue disconnect
   or cleanup work. A terminal revocation wins against delayed confirmations, session
   issuance and provisioning callbacks.
4. Race revocation against each asynchronous boundary. Test target substitution, role
   confusion, overlapping grants, quota contention, private network opt-in, retries,
   restart and audit bounds. Mutate the transactional status check. Return a versioned
   authorization decision to A05 and A06.

**A04 evidence.** Schema v3 (`src/store/v3.sql`) and `src/policy/` store grants and
route requests with an enrollment revision, terminal-state and immutability triggers,
revocation cascades and a durable disconnect/cleanup queue. Owner mutations accept only
a `VerifiedOwnerCommand` and recheck action, active signer, recomputed subject digest
and current revision in the mutating transaction. Behavior tests:
[`tests/grants.rs`](../../tests/grants.rs). Mutation witnesses: the A04 block of
[`scripts/check-rust.sh`](../../scripts/check-rust.sh). Handoff: `Authorization` is
read-only; A05 and A06 read `Store::authorization`, then call
`policy::check_authorization` inside the transaction of each effect and act only on the
decision it returns (it refuses any decision whose terms differ from the stored ones).
A05 calls `policy::check_enrollment_active` in its session-issuance transaction, passes
the authenticated device key to `Store::request_route` and `Store::release_route`, and
drains `Disconnect` work. A06 calls `Store::sweep_policy` at startup and periodically
(seconds), drains `Cleanup` work, and takes over reservation and leases from approved
requests; more than `MAX_PENDING_CLEANUP` pending cleanups refuse that enrollment's new
requests with `QuotaExceeded`. `Reserved` carries the DNS zone and management name: web
grants lie strictly inside the zone and never at the apex or under the management name.
Clock rule for A07: every policy write records a durable high-water mark of the trusted
clock and refuses a reading more than `MAX_CLOCK_JUMP` (30 days) ahead with `ClockJump`;
a larger genuine step needs `Store::advance_policy_clock` by the owner. Retention purges
run from the previous mark, so the transaction that first observes a forward step never
purges audit or requests; a clock that moves back revives nothing. Ended requests are
kept (newest `MAX_RETAINED_REQUESTS` per enrollment, and at most `AUDIT_RETENTION` after
they end); an operation ID whose request has been purged makes a new request. IPv6 scope
IDs and flow labels are refused, and AWS IPv6 instance metadata is never routable.
Residual: the in-memory model in `src/lib.rs` is not extended; port reservation is only
held by open requests until A06; device audit is capped per enrollment, owner audit only
by age.

## A05 — Authenticated session ownership

**Needs** A04 and R01. **Owner** `src/session/`, `tests/sessions.rs`.

1. Specify the wire transcript with R01 before implementing either end. Challenge
   possession of the enrolled key with a fresh random nonce valid for at most 60
   seconds. Bind both identities, connection nonce, protocol version, transport and
   expiry. Verify a host-signed, single-use admission on the same connection. Never
   reuse admission for route administration.
2. One serialized owner installs a new session only after authentication and the final
   active-device check. Increment a generation, invalidate old dispatch, cancel old work
   and await bounded cleanup. No stale close callback can remove a newer session.
   Restart starts offline. Use jittered bounded reconnects and fresh proofs.
   Authentication failure terminates fallback.
3. Test out-of-order success, concurrent replacement, expired admission, duplicate
   nonce, transport substitution, heartbeat loss, blocked shutdown and revocation during
   handshake. Mutate the generation comparison. Hand runtime workers a session handle
   with cancellation, never a global token.

**A05 evidence.** `src/session/` drives the transcript (Hello, Challenge, Authenticate,
HelloAck, Admission, then the connector's confirming Ping) on the pending control stream
through the transport-neutral `ChannelBinder` and stream traits; R01 gained the three
frames additively, `HelloAck` now means the negotiated result
(`Capabilities::bind_ack`), and four typed close reasons (`AuthenticationFailed`,
`NotEnrolled`, `PendingApproval`, and the terminal `ApprovalExpired`). One transport
code (QUIC 1, WSS 2) is shared by the R01 `Hello`, the transcript and the C02
descriptor. The device signs a purpose-tagged transcript of host key, device key,
enrollment, session ID, fresh 32-byte host nonce (at most 60 seconds), TLS-exporter
channel binding, wire version, transport, datagram offer and limits; the host signs the
same transcript plus generation and negotiated terms. Explicit phase machines with
per-phase deadlines reject every out-of-order frame. `SessionOwner` runs
`check_enrollment_active` and takes the next durable generation (schema v4,
`src/store/v4.sql`) in one transaction while holding the store lock, but only registers
a pending session: the predecessor is superseded (`Superseded`, bounded awaited release)
when the connector has confirmed the admission and the host-side bind succeeds
(`bind_quic`), so an abandoned or failed handshake leaves the live session in place.
`shutdown` fences issuance and activation under the slots lock; `Disconnect` work
cancels live and pending sessions (`Revoked`, then retire). A late release never removes
a newer session; restart starts offline with generations still increasing. The listener
answers first packets with a stateless Retry and counts each peer (IPv4 address or IPv6
/64) before taking a global pending slot. Behavior tests:
[`tests/sessions.rs`](../../tests/sessions.rs) over real loopback QUIC, plus the R01
frame tests in [`tests/transport.rs`](../../tests/transport.rs). Mutation witnesses: the
A05 blocks of [`scripts/check-rust.sh`](../../scripts/check-rust.sh). Handoff: R03 runs
`HostAuthenticator::accept` or `ConnectorAuthenticator::connect` on its WSS control
stream, reports `Transport::Wss`, refuses with `close_reason()`, falls back only when
`permits_fallback()`, and on the host calls `SessionHandle::activate` as the last step
of its bind, as `bind_quic` does. WSS channel binding: the connector runs an inner TLS
1.3 session inside the WebSocket, authenticated with the same pinned host
certificate/TrustRoot as QUIC; the A05 transcript binds to the inner TLS exporter. The
CDN terminates only the outer TLS. Implemented as a follow-up to R03. A06 supplies
leases (still a static list in the session context; a lease-update frame is A06's),
passes `SessionHandle::device()` to `request_route`/`release_route`, and checks
`SessionHandle::is_current()` before dispatch. A07 owns `Arc<Mutex<Store>>` and the
policy `Clock`, calls `SessionOwner::process_disconnects` at startup and after every
revocation, and `shutdown` on drain. C02 supplies the pinned host key, enrollment ID and
a `DeviceSigner`, and loops with `ReconnectPolicy`. Issuance uses one blocking job per
session owner with a phase deadline. The [shutdown race test](../../tests/sessions.rs)
covers a blocked store and the post-transaction shutdown check. Disconnect processing
uses the same single-permit blocking worker for SQLite reads and acknowledgements. The
[`disconnect_store_work_does_not_block_the_async_runtime` test](../../tests/sessions.rs)
holds the store lock under contention while a session replacement queues, and verifies
the Tokio runtime continues advancing. The
[`cancelling_disconnect_query_does_not_remove_session_ownership` test](../../tests/sessions.rs)
checks that cancelling a blocked query leaves the durable work and live owner intact.
Concurrent drains serialize through release and acknowledgement. An empty drain skips
the acknowledgement worker. The A05 session-owner block in
[`scripts/check-rust.sh`](../../scripts/check-rust.sh) removes the drain lock and
requires the overlapping-drain behavior test to fail. A connector that confirms the
admission and then fails to bind still supersedes its predecessor (it holds the device
key and retries); session issuance is not audited; the connector's admission expiry is
measured from receipt; `tests/sessions.rs` needs the whole 127.0.0.0/8 on loopback
(Linux, as in CI).

## A06 — Reservations, leases and dispatch

**Needs** A04 and A05. **Owner** `src/routes/`, route migrations, `tests/leases.rs`.

1. Allocate a unique normalized hostname or a unique pair of protocol and public port
   inside a transaction. Keep local port separate. Check capacity, ownership,
   authorization revision and provisioning status. Store pending, provisioning, ready,
   offline, retiring and failed states independently of temporary or persistent
   lifetime. Record operation IDs and idempotent results.
2. Use short renewable host-enforced leases for temporary routes. Record absolute expiry
   for recovery and use monotonic deadlines while running. Persistent reservations
   survive offline periods. No route forwards without a current session, valid grant,
   confirmed local binding and verified ingress. Limit a delta to its own route. Release
   a name only after verified cleanup and a quarantine interval.
3. Dispatch by immutable route ID, revision and session generation. Never trust a
   viewer-supplied destination. On revocation fence dispatch before cleanup. Replay
   durable cleanup intent after crashes. Ignore stale acknowledgements.
4. Test simultaneous allocators, overlapping TCP and UDP port numbers, ambiguous
   commits, clock jumps, lease renewal at expiry, parent crash, delayed deletion after
   reassignment, offline restore and independent active streams. Provide read-only
   snapshots and durable operation status to A07.

**A06 partial evidence.** Schema v5 and [`src/routes.rs`](../../src/routes.rs) persist
route reservations, session-generation-fenced readiness, 60-second temporary leases,
offline recovery, a dispatch authorization gate, and cleanup acknowledgements that hold
bindings for a ten-minute quarantine. Policy sweeps fence an expired temporary lease and
queue cleanup; the store refuses to acknowledge cleanup until the runtime confirms
resource removal. The focused lease-expiry/quarantine case is in
[`tests/grants.rs`](../../tests/grants.rs). It also covers delayed cleanup after the
request retention window. The [live session test](../../tests/sessions.rs) checks
enrollment isolation, replacement, readiness and offline expiry. Route effects still
need the host's future provisioning/runtime worker to supply independently verified
ingress and local-binding results, drain cleanup, and check
`SessionHandle::is_current()` immediately before every stream. The dispatch gate is not
wired to public listeners yet.

## A07 — Management API and host process

**Needs** A02–A06. **Owner** `src/bin/bunny-hole-host.rs`, `src/api/`,
`docs/rfcs/control.openapi.yaml`, `tests/control.rs`.

1. Freeze a new OpenAPI contract and fixtures before wiring clients. Separate public
   discovery, pending enrollment, device-signed commands and owner-only approval, grant,
   revocation and audit endpoints. Include typed errors, expected revision, operation ID
   and paginated snapshots. Require request size, time and concurrency ceilings. Do not
   copy the Deno wire contract. Rate-limit unauthenticated owner ceremony starts and
   finishes per client: A03 answers a full per-purpose challenge pool with `Busy`
   instead of evicting, so without rate limits one client can still delay sign-in or
   recovery until its challenges expire.
2. Wire listeners, SQLite owner, runtime adapter and shutdown. Keep health separate from
   readiness. Mark ready only after identity, migrations, listener binding and session
   owner initialization. Drain on shutdown, reject new work, close every child and
   report failure if cleanup times out.
3. Exercise the real client serializer against the host with temporary SQLite and local
   TLS. Cover unknown fields, wrong authority, replay, revoked credentials,
   cancellation, overload, redaction and restart. Deliver signed synthetic fixtures, CLI
   errors and a stable dashboard view model.

### A07 proposal and admission controls

The [OpenAPI proposal](../rfcs/control.openapi.yaml) covers browser owner actions and
device enrollment. The [contract tests](../../tests/dashboard/control-contract.test.js)
resolve references, check browser authentication requirements, verify a synthetic signed
request and derive the phrase independently. The
[offline setup protocol](../rfcs/0002-owner-bootstrap.md) is documented separately. The
device command transport, passkey recovery, snapshot cursors and rotation behavior still
need review before client integration. The [host process](../../src/api/server.rs) now
serves signed discovery and `/healthz` on the management socket for the exact management
hostname. Both sockets speak HTTP/1 behind TLS termination. Each limits concurrency to
128 connections and allows five seconds for one request. The application socket rejects
all requests until route dispatch lands. The descriptor identifies the planned WSS
authority. The [owner adapter](../../src/api/server/owner.rs) supports first
registration, passkey sign-in and logout. The
[device adapter](../../src/api/server/devices/mod.rs) authenticates owner reads, approval,
active grant listing, grant creation, individual grant revocation and device revocation.
A fresh passkey assertion binds the device, the current enrollment revision and every
grant term. The host excludes TCP 80, 443 and both bound HTTP listener ports, plus UDP
443 and both bound and advertised QUIC ports. The [owner tests](../../tests/owner.rs)
check scope substitution, CSRF, replay, stale revisions and the same grant digest as the
[dashboard](../../tests/dashboard/digest.test.js). Management jobs run one at a time on the
blocking pool and return busy on session store contention.
[Cancellation tests](../../src/api/server.rs) check that a dropped request cannot
release worker capacity early. No connector upgrade handler is available yet. Health
means the host initialized its identity and store, without checking tunnel readiness.
The [process test](../../tests/control.rs) checks listener isolation, spoofed headers,
descriptor verification and identity continuity across restart.

The [enrollment handler](../../src/api/server/enrollment.rs) accepts signed JSON at
`POST /api/v1/enrollments` with a fixed content length and a 2048-byte ceiling. The
[process test](../../tests/control.rs) also checks rejection of malformed and tampered
requests, a pending registration, idempotent retry across restart, and rate limiting.
Signed `POST /api/v1/enrollments/{id}/status` requests share this budget. The device
signs the enrollment ID and time. A different signing device and an unknown ID both
receive 404. The view and policy revision come from one SQLite row. Requests behind one
proxy share its budget until a trusted client address is available. A busy database
owner returns 503. Approval remains a separate operation.

The [admission limiter](../../src/api/mod.rs) uses separate one-minute windows for
enrollment (10), ceremony starts (6), finishes (10) and failed device proofs (20). These
initial budgets are local defaults. Check device capacity before verification and charge
only failed proofs. Use the trusted peer address and a process-monotonic clock. A proxy
integration must establish client identity before enabling this policy behind the CDN.
Never take a viewer-supplied forwarding header as identity. Table saturation refuses new
identities for that purpose until the next window.

### Owner route decisions

The [HTTP API](../rfcs/control.openapi.yaml) lists requests per enrollment. Pages retain
a bounded snapshot. A continuation token works once for the same enrollment and page
size. Each confirm or deny command requires a fresh proof over the action, immutable
request digest and current enrollment revision. A denial advances the revision and
records a terminal decision without creating a dispatch authorization.
[Schema 6](../../src/store/v6.sql) distinguishes denial from device release while
retaining the existing open binding constraints. See the
[policy tests](../../tests/grants.rs) and [HTTP tests](../../tests/owner.rs). The
[dashboard](../../dashboard/app.js) reviews pending requests for the selected device and
checks the exact public binding, origin, TLS settings and lifetime against the signed
subject before asking for a passkey. The [connector](../../src/client/commands.rs)
submits requests over the admitted session.
