# Client, controller, and dashboard implementation plan

This plan splits the RFC client and owner interface work into independently reviewable
Rust tickets. The runtime and A01–A07 contracts are assumed to be implemented
separately. Ticket dependencies name only Axx and Cxx work; Rxx runtime work is an
external prerequisite where needed. Keep capabilities aligned with the RFC: no client or
controller may infer permission from a local port or delete state when discovery is
unavailable.

## C01 — Pure CLI intent parser

**Dependencies:** A01. **Files:** `src/cli.rs` with inline tests; `src/lib.rs` module
export is owned by the integrator.

Implement `parse(&[&str]) -> Result<Intent, ParseError>` as a pure parser from tokens
(excluding the executable name) to typed intents. It performs no filesystem, network,
environment, clock, credential, or process access. Use typed protocol and nonzero port
values, with optional name/public port fields. Validate syntax, numeric ranges, mutually
exclusive flags, and duplicate options here. Keep policy, discovery, grant checks, and
port allocation out of the parser. Login immediately validates its input using
`crate::discovery::Discovery::parse(&str) -> Result<Discovery, _>` and stores only the
typed discovery value in the intent.

Example grammar:

```text
bunny-hole login <domain-or-https-url>
bunny-hole http <local-port> [--name <label>] [--persistent]
bunny-hole tcp <local-port> [--public-port <port>] [--persistent]
bunny-hole udp <local-port> [--public-port <port>] [--persistent]
bunny-hole status
bunny-hole stop <lease-id>
```

Represent omitted HTTP names and TCP/UDP public ports as `None`; an omitted public port
requests allocation from mapped, available, explicitly granted slots in a later policy
layer. Parse local ports as destinations only. Reject unknown options, zero/out-of-range
ports, missing values, malformed labels, conflicting flags, and trailing tokens with
stable, non-secret-bearing errors.

**Failure behavior:** invalid input returns a structured usage error; it never partially
constructs an intent or attempts side effects. Preserve enough error detail to print
command-specific help without echoing arbitrary secrets.

**Test handoff:** inline table-driven tests for every grammar production, optional-field
absence, boundary ports, duplicate/missing/unknown options, and proof the parser has no
IO dependency. Downstream C02/C03 consume only typed intents.

**Executable evidence.** The [process tests](../../tests/cli_process.rs) verify help,
usage errors, redaction and missing login state. Publication and stop still exit with 69
pending daemon integration. Status reports enrollment only.

## C02 — Login discovery, first pairing, and pinned origin

**Dependencies:** C01, A01, A02. **Files:** `src/client/discovery.rs`,
`src/client/pairing.rs`, `src/client/pins.rs`, CLI dispatch wiring.

Implement `login` from parsed input. Domain discovery tries the management hostname
descriptor first and falls back to the apex only for authoritative name absence.
Explicit HTTPS input selects one origin. Validate descriptor shape, TLS, redirects and
origin; display origin and host-key fingerprint and require explicit first-pair
confirmation. Persist both pins using restrictive permissions. Reconnect uses the pin
and never silently rediscovers or accepts a changed key.

**Failure behavior:** timeout, certificate failure, redirect, missing path, malformed
descriptor, changed pin, and ambiguous absence stop without credential transmission or
pin replacement. Make pairing retryable without erasing an established pin.

**Test handoff:** fake resolver and HTTPS server cases for authoritative absence versus
timeout, redirect, apex fallback, malformed descriptor, fingerprint display, changed
pin, corrupt pin store, and no secret in discovery requests or diagnostics.

**Partial implementation.** On Linux, set `BUNNY_HOLE_STATE_DIR` to an absolute private
directory and run `bunny-hole login example.com`. Verify the displayed fingerprint
independently before accepting. A pending ID and verification phrase do not grant
access. One state directory pins one origin and host key. The
[TLS fixture](../../src/client/tests.rs) checks confirmation, signed registration,
retry, untrusted certificates, changed identities and missing or corrupt pins. The
system resolver cannot prove authoritative absence, so the CLI currently fails closed on
DNS errors. Use an explicit HTTPS origin for apex deployments. The CLI now queries the
status endpoint using the saved enrollment ID and a fresh device signature. First
pairing installs the pin via a hard link after syncing its contents. Registration
updates use atomic replacement. See the
[foreground connector](../development.md#connector-check).

## C03 — Local daemon and restricted control socket

**Dependencies:** C01, C02, A02, A05, A06. **Files:** `src/daemon.rs`,
`src/client/control.rs`, `src/client/lease.rs`, OS-specific socket modules.

Run one per-user connector daemon that owns the authenticated host session and
multiplexes CLI callers over a user-restricted local Unix socket (and a
platform-appropriate named pipe where required). Define versioned, bounded control
messages for create/renew/release/status. Caller processes retain their lease ID and
renew temporary leases while alive. Bind lease ownership to the local peer identity
where the OS supports it; reject other users and malformed or oversized frames. Do not
put private keys or session tokens in control messages.

**Failure behavior:** daemon restart or socket loss returns an explicit unavailable
result; callers reconnect without replaying an uncertain create. Shutdown cancels
streams, releases local resources, and awaits bounded cleanup. The host lease expiry
remains authoritative if renewal stops.

**Test handoff:** same-user and different-user access, malformed/oversized frames,
daemon death during each request phase, duplicate renewal, uncertain create without
replay, caller exit, lease expiry, and bounded shutdown.

The [Unix socket](../../src/client/ipc.rs) and
[host handler](../../src/api/server/commands.rs) now support request, query and release.
A private directory lock covers stale socket cleanup. Local messages have a four-byte
length prefix. Each connector-initiated QUIC command stream carries one versioned JSON
request and response, each limited to 4096 bytes and terminated by a write half-close.
The host checks the session generation and takes the device and enrollment from
admission. The [paired client test](../../src/client/tests.rs) submits two requests
concurrently, checks rejection outside the grant and releases one. Renewal, active
dispatch and caller exit handling remain open.

## C04 — CLI command execution and lease UX

**Dependencies:** C01, C02, C03, A03, A04, A05, A06, A07. **Files:**
`src/client/commands.rs`, `src/bin/bunny-hole.rs`, CLI help and examples.

Wire parsed intents to the local daemon and management API. Before requesting exposure,
obtain and show the allocated or configured exact public endpoint/name, protocol, local
destination, chosen lifetime, private-network setting, and whether owner approval is
required. Accept a server-issued lease ID and expose status, renewal, and explicit
release. Never treat a successful local request as publication readiness; report
pending, active, denied, expired, and revoked states distinctly.

**Failure behavior:** default deny if no matching grant; surface approval pending
without retry storms; distinguish unavailable host/API from policy denial. Do not
automatically retry operations with uncertain delivery. Mask credentials and avoid
secret-bearing debug output.

**Test handoff:** grant match/no-match, approval pending, rejection, expiry, revocation,
duplicate request, host unavailable, uncertain response, and output redaction. Assert
user-visible endpoints match server-authorized values.

## C05 — Owner dashboard shell

**Current implementation.** The host embeds an [HTML shell](../../dashboard/index.html)
with same-origin JavaScript and CSS. The
[owner setup RFC](../rfcs/0002-owner-bootstrap.md) describes the implemented flows.
Device review, persistent reservations and recent owner activity have authenticated
reads. The [grant controls](../../dashboard/grants.js) create explicit grants, list
active grants for a selected device and revoke one grant at a time. The
[dashboard tests](../../tests/dashboard/digest.test.js) cover command digests, stale list
responses and an owner flow with simulated browser credentials. Active forwarding, route
confirmation and a hosted browser walkthrough remain open. The earlier file layout below
is a target for any future server-side rendering work.

**Dependencies:** A03, A05, A07. **Files:** `src/dashboard/routes.rs`,
`src/dashboard/render.rs`, `src/dashboard/templates/`, static CSS and minimal
same-origin scripts as needed.

Build Rust-rendered pages for Active, Persistent, Approvals, Devices, and audit history.
Use small same-origin forms and semantic HTML. Active lists only live, authorized
routes; Persistent includes offline reservations, device and last activity. Keep pending
device registrations separate from route requests. Escape all untrusted names, endpoints
and phrases. Do not render private keys, tokens, or raw request bodies. Apply no-store,
restrictive CSP, secure host-only cookies, and framing/content-type protections
consistently.

**Failure behavior:** unauthenticated requests redirect to passkey login without leaking
records; missing or stale resources render safe empty/error states; malformed stored
text is escaped rather than breaking markup. Sensitive actions must not be reachable by
GET.

**Test handoff:** render escaping, empty states, unauthorized access, cache and security
headers, GET side-effect absence, semantic landmarks, keyboard-only navigation, focus
visibility, and screen-reader labels.

## C06 — Owner approval and device administration UX

**Dependencies:** C05, A03, A04, A05, A07. **Files:** `src/dashboard/approvals.rs`,
`src/dashboard/devices.rs`, templates and dashboard behavior tests.

Implement passkey-authenticated owner actions with CSRF and origin checks. Present the
immutable request and bind approval proof to host, device key, policy revision, request
ID and expiry. Show verification phrase; protocol; public endpoint; local destination;
private-network consent; lifetime; quotas; and consequences. Require a deliberate
confirmation for each device and for a route only when an existing matching grant
explicitly allows confirmation. No matching grant means deny; confirmation cannot create
or broaden a grant. Changed bindings require new approval. Device pages show grants,
expiration, connection, revocation and auditable events without credentials or request
contents.

**Failure behavior:** reject stale, replayed, expired, wrong-origin, wrong-CSRF,
changed-policy, and changed-binding confirmations. Never reinterpret a stale
confirmation against the latest request. Revocation invalidates pending work, streams
and datagram associations through Axx actions.

**Test handoff:** approval binding dimensions, stale confirmation after refresh, double
submit, CSRF/origin failures, passkey freshness, changed route, deny and revoke
behavior, keyboard confirmation flow, and audit record redaction.

## C07 — Compose persistent-route controller

**Dependencies:** C03, C04, A04, A06, A07. **Files:** `src/controllers/compose.rs`,
Compose label contract documentation and fixtures.

Define a shared controller command with adapter, project or cluster ID, resource UID,
revision and canonical route. Serialize only the route fields the API accepts. Run a
real client-to-host contract test for creation and replacement before using a mock
reconciler. Require a private restricted discovery proxy and recheck project scope
locally. Reject conflicting replicas. Use these proposed labels as a fixture.

```yaml
labels:
  dev.bunny-hole.routes.api.protocol: http
  dev.bunny-hole.routes.api.name: api
  dev.bunny-hole.routes.api.target-port: "3000"
  dev.bunny-hole.routes.api.allow-private-network: "true"
  dev.bunny-hole.routes.game.protocol: udp
  dev.bunny-hole.routes.game.public-port: "30000"
  dev.bunny-hole.routes.game.target-port: "27015"
  dev.bunny-hole.routes.game.allow-private-network: "true"
```

Watch configured Compose services and translate supported labels into desired persistent
route declarations. Reconcile only the affected route delta through the daemon; do not
restart unrelated streams. Keep local destination loopback only unless an explicit
private-network grant and consent apply. Treat removal as a desired-state change subject
to current grant and host confirmation policy.

**Failure behavior:** discovery/API/daemon unavailability is not authorization to delete
routes. Retain last observed state, report degraded reconciliation, and retry with
bounded backoff. Conflicts and denied grants remain visible and do not partially
publish.

**Test handoff:** label parsing, one-service delta while another streams, concurrent
edits, service removal, duplicate labels, unauthorized name/protocol, daemon loss,
discovery failure without deletion, and eventual convergence.

## C08 — Kubernetes Gateway API controller

**Dependencies:** C03, C04, C07, A04, A06, A07. **Files:**
`src/controllers/kubernetes.rs`, CRD/Gateway examples and manifests.

Reuse the shared controller command from C07. Keep Secrets in the designated controller
namespace. Require explicit ReferenceGrant coverage for cross-namespace host and Service
references. Check listener name, port, allowed route kinds and namespaces before
attachment. Reject unsupported matches, filters and multi-backend rules. Test a
malformed partial list independently of an authoritative empty list.

Implement a least-privilege controller for the documented Gateway API subset. Map only
supported HTTP route declarations and explicitly granted TCP/UDP protocol/port bindings
into persistent intents. Use Kubernetes object identity and generation as idempotency
inputs. Report status conditions for accepted, pending approval, denied, degraded and
programmed states. Reconcile deltas without resetting independent streams.

**Failure behavior:** failed list/watch or missing discovery cannot authorize deletion.
Stale generations cannot overwrite newer policy or service changes; denied objects
remain reported and unprogrammed. Namespace scope and watched resource kinds must be
explicit.

**Test handoff:** watch reconnect, duplicate events, generation race, deletion
semantics, grant denial, explicit port requirement, multi-object delta, least-privilege
RBAC review, and discovery outage without route deletion.

## C09 — Optional npm package wrapper

**Dependencies:** C04. **Files:** npm package metadata/build scripts, platform artifact
manifest, install and usage documentation.

Package the Rust CLI binaries for supported platforms as an optional convenience
wrapper. Also expose an optional library `tunnel(port)` helper that owns a lease and
returns a handle with explicit `close()` and `abort()` operations; ensure failed setup
and either termination path release or expire the lease without leaking it. The npm
package invokes the pinned Bunny Hole executable and does not implement auth, discovery,
route policy, or a second daemon. Publish stable artifacts by default; require an
explicit opt-in for documented RC versions. Keep checksums and provenance tied to
release artifacts.

**Failure behavior:** fail clearly for unsupported platform/architecture, failed
download or checksum mismatch; never run an unverified binary or silently substitute
another version. Avoid embedding credentials in npm configuration or install logs.

**Test handoff:** platform selection, checksum rejection, offline installation behavior,
stable versus explicit RC selection, executable handoff, and package contents free of
secrets and unrelated generated files.
