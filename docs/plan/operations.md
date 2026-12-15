# Rust delivery and operations plan

This plan turns the Rust target in [RFC 0001](../rfcs/0001-rust-tunnels.md) and
[ADR 0002](../decisions/rust-runtime.md) into independently assignable work. Rust is a
greenfield public contract: do not import Deno state or preserve FRP wire compatibility.
Keep one region, one host instance, and one live socket owner. The routing evidence
records substantial misses even with peer retries, so it does not support replica
failover or a broker claim. Revisit placement only with the failure and owner-selection
evidence required by [the routing decision](../decisions/bunny-hole-edge-routing.md).

`A06` is the lease/state work, `A07` is the authenticated management API, `G1` is the
final local integrated gate, and `G2` is the protected release gate. IDs below are
dependencies, not a calendar. An implementer should link the PR, behavior evidence, and
any changed contract when closing each ticket. Open Bunny platform behavior remains
unverified until an authorized experiment records evidence.

## Tickets

### O01 — Lock the Rust delivery contract

**Depends on:** none. **Files:** `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`,
`src/`, `docs/development.md`.

Establish the workspace, supported targets, locked dependency policy, binary names,
configuration surface, and local commands for host and connector. Keep product behavior
out of CI environment switches. Document the clean Rust wire contract and explicitly
exclude FRP negotiation/state import. Reuse existing behavioral specifications only
where they match the RFC.

**Failure cases and evidence:** reject unlocked builds, unsupported target claims,
missing configuration, and accidental Deno runtime dependencies. Add a clean checkout
build and lockfile consistency check. **Handoff:** deliver executable names, config
schema, and a dependency/license inventory to O02 and O03.

### O02 — Establish Rust CI and supply-chain gates

**Depends on:** O01. **Files:** `.github/workflows/ci.yml`, `scripts/check-rust.sh`,
`scripts/`, dependency metadata.

Run formatting, lint, unit/behavior tests, dependency and license review, secret scan,
artifact checks, and the device identity mutation witness on pull requests. Pin actions
to immutable references. CI must use locked dependencies and must not receive
deployment, state, or Bunny credentials. Publish no release artifacts from untrusted
pull requests.

**Failure cases and evidence:** malformed lockfile, vulnerable/unreviewed dependency,
secret-bearing output, skipped mutation witness, and build artifact drift fail closed.
Exercise workflow policy with static workflow checks and a deliberately failing local
fixture. **Handoff:** O02 supplies the reusable required check names to O08 and G1.

### O03 — Build local runtime and production image

**Depends on:** O01, C04, A07, R07. **Files:** `Dockerfile*`, `compose.yaml`,
`.devcontainer/`, `scripts/check-rust.sh`, `docs/development.md`.

Build the actual host, connector, CLI and management binaries from their owning tickets
into a production image; do not make placeholder binaries or duplicate packaging here.
Run services in the Compose-native environment, with separate host, connector, origin
fixture, and test roles. Keep host networking and state isolated per project; do not
publish the nested Docker API or mount the host socket. Add a production-image
integration path that exercises those packaged binaries rather than a development build.

**Failure cases and evidence:** clean initialization, assigned loopback ports, startup
ordering, shutdown cleanup, health/readiness, missing volume, and two concurrent
worktrees. Run the production-image Compose integration path. **Handoff:** O03 publishes
stable service names and fixture endpoints for O05 and G1.

### O04 — Define operator provisioning and secret boundary

**Depends on:** O01. **Files:** `templates/bunny-deployment/`, its `AGENTS.md`,
`docs/deployment.md`, `docs/agent-assisted-deployment.md`.

Implement the infrastructure contract in reviewed Terraform: one region and one fixed
host instance, required persistent volume, separate management/application endpoints,
and private health/operational settings. Validate names, ownership and endpoint intent;
keep state and plans private. Define a separately deployed provisioning worker with an
explicit queue/API boundary and a credential source isolated from the host, connector,
CI pull-request jobs, and agent commands. Verify the actual provider permission model,
including hostname/TLS operations, before selecting narrowly scoped permissions. If
platform scopes cannot isolate the dedicated zone/resources, document residual authority
and require reviewed provisioning rather than broadening runtime access. A human
performs private credential setup and approves live apply/deploy actions.

**Failure cases and evidence:** overly broad key scope, wrong zone, accidental record
deletion, leaked plan/state/logs, wrong region/replica count, or missing persistent
volume block deployment. Validate the self-contained template offline, inspect planned
resource ownership, and test workflow restrictions. **Handoff:** provide reviewed
inputs, worker deployment boundary, verified permission inventory, and resource
ownership inventory to the human operator and O06; no live infrastructure mutation is
implied.

### O05 — Integrate the local daemon and connector lifecycle

**Depends on:** C03, C04, A06, A07. **Files:** daemon integration in `src/`,
`compose.yaml`, `docs/configuration.md`.

Integrate the C03 user-restricted local daemon/control socket with C04 CLI commands and
the A06/A07 host contracts. C03 owns daemon packaging and socket implementation; this
ticket owns end-to-end supervision, startup/reconnect behavior and Compose wiring. Keep
one authenticated connector process per enrollment. Lease requests have bounded
lifetimes and renew while callers remain live. Apply route deltas without disrupting
unrelated streams; unavailable discovery must not imply deletion.

**Failure cases and evidence:** concurrent create/update/revoke, caller death, connector
restart, stale local clients, unsupported policy, expiry, partial create, and discovery
outage. Verify lease renewal and abandoned-lease expiry with clock-controlled behavior
tests. **Handoff:** publish the local socket protocol and lease lifecycle to O06.

### O06 — Reconcile route publication through provisioning worker

**Depends on:** O04, O05, A06, A07. **Files:** `src/` provisioning worker,
`templates/bunny-deployment/`, `docs/deployment.md`.

Implement the isolated worker adapter and reconciliation state machine for dedicated
application DNS, hostname, and TLS work. The host submits a versioned, authenticated
intent through a narrow queue/API; it cannot provide arbitrary provider operations or
credentials. The worker obtains its scoped credential from its private runtime secret
store and never returns it to host, connector, CI, or logs. Persist idempotency key,
intent, resource ownership and each owned resource ID before advancing; verify ownership
before every update/delete. Read back ambiguous outcomes, retry transient failures with
bounded backoff, and publish readiness only after public verification. Recheck grant,
revision, and session generation before every side effect and completion. Reserve the
management hostname and quarantine released names.

**Failure cases and evidence:** foreign hostname/DNS ownership, timeout after successful
create, duplicate delivery, insufficient scoped permission, certificate delay,
revocation between read/check/write, worker crash after each side effect, and deletion
of an unowned record. Add fake-provider contract tests for read-before-write,
idempotency, ambiguous outcomes and cleanup compensation; live checks require explicit
operator authorization. A permanently ambiguous resource is quarantined for human
reconciliation, never guessed/deleted. **Handoff:** deliver a sanitized resource ledger,
worker credential/permission boundary, and recovery procedure to O09.

### O07 — Add observable lifecycle and recovery controls

**Depends on:** A06, A07, O03. **Files:** `src/`, `docs/operations.md`,
`docs/threat-model.md`, `scripts/`.

Emit secret-free structured events for admission, route transitions, disconnect,
revocation, and reconciliation. Provide health/readiness/liveness semantics, bounded
shutdown, SQLite integrity/backup guidance, and tested restore of host identity plus
policy. Alerts should distinguish an unavailable host from an offline connector; never
report an offline reservation as forwarding.

**Failure cases and evidence:** disk full, corrupt/unavailable state, expired identity,
slow shutdown, stream cancellation, log redaction, backup mismatch, and restore on a
replacement volume. Add fault-injection tests and a restore runbook. Do not promise
zero-downtime updates or automatic volume recovery.

### O08 — Consolidate delivery

The product owner advanced retirement of the previous implementation ahead of G1.
[Product checks](../../scripts/check-product.sh), [release guards](../../tests/check_release_test.sh)
and the [image smoke test](../../scripts/check-image.sh) cover the replacement.
G1 and G2 remain open for full integration and published artifact verification.
The original work order follows.

**Depends on:** O01, O02, O03, O05, O06, O07, G1. **Files:** `.github/workflows/`,
`scripts/`, `compose.yaml`, `.devcontainer/`, Deno app/package paths, deployment
template, `docs/`.

Replace Deno validation, image builds, and release inputs with Rust equivalents. This is
a greenfield runtime with no installed-base parity or Deno state-import requirement;
retire old Deno/FRP runtime paths and pins from active delivery when their Rust owners
are ready, retaining Git history and clearly labeled reference material. Update
developer setup, security policy, artifact checks, and supported-product claims
together.

**Failure cases and evidence:** a remaining workflow builds or ships Deno/FRP, docs
advertise retired behavior, Rust is absent from required CI, or a release artifact omits
the Rust binary. Search active configuration and inspect the complete release artifact
manifest. **Handoff:** O08 leaves one documented Rust validation and release path for
G2.

### O09 — Authorized hosted acceptance and operational handoff

**Depends on:** O04, O06, O07, G1, G2. **Human gate:** explicit authorization for each
live resource change and private credential operation. **Files:** `docs/operations.md`,
`docs/deployment.md`, acceptance evidence linked from the relevant PR.

Use the immutable RC image produced by G2. With an operator, deploy one instance in one
region with autoscaling fixed to one, persistent identity/state, separate management and
application ingress, and no public management key in the runtime. Exercise enrollment,
approval, exact-host HTTP routing, streaming/backpressure, revoke, restart/reconnect,
and resource reconciliation against the public endpoint. Exercise authorized Anycast TCP
and UDP mappings from independent clients. Verify exact public and local ports, TCP
half-close, UDP reply isolation, idle expiry, loss, concurrent reassignment, revocation
and no delivery after disconnect. Measure effect on active sessions when adding
mappings. Check SSE heartbeat delivery and WebSocket close propagation via the public
application CDN. Record instance count, region, release digest, resource IDs
(non-secret), limits, measured costs, and operational gaps. Do not enable TCP, UDP,
public WebSocket, multi-replica, or end-to-end HTTP/2 claims without their independent
protocol and hosted evidence.

**Failure cases and evidence:** wrong owner/session, unknown host, stale route, offline
reservation, restart, forced revoke, ambiguous DNS/TLS operation, and failed restore.
Stop and roll back on identity/state loss, cross-route delivery, secret exposure, or
unbounded resource use. **Handoff:** operator receives dashboard-free runbook, alert
meaning, backup/restore steps, rollback decision, and unresolved platform questions.

### G1 — Final local integrated gate

**Depends on:** A07, C04–C08, R08, O02–O07. Run from a clean checkout. Require locked
Rust build, format/lint, all behavior/security witnesses, production-image Compose
integration, template/workflow checks, artifact/secret scans, and documentation
consistency. Include discovery failure, enrollment replacement,
authorization/revocation, route lifecycle races, bounded cancellation/backpressure, and
partial provisioning effects. Capture the exact commands and results; no check is green
by omission.

### G2 — Protected RC release gate

**Depends on:** O08, G1. Produce a clean production build and documented evaluation RC
through the protected release workflow before O09. Verify
[version policy](../versioning.md), reviewed and validated `main`, immutable new
`MAJOR.MINOR.0-rc.N` tag, and a protected `Release` environment requiring a human
reviewer. CI builds the reviewed commit and publishes only after that human approval.
Agents may prepare the tag after verifying protection but never approve/bypass the
environment, publish directly, or move an existing tag. If protection cannot be
verified, stop at release preparation and record the human step. Hosted acceptance must
use this immutable image; do not create an ad-hoc or mutable image tag to break the
release/acceptance dependency.

### G3 — Stable release after acceptance

**Depends on:** G2, O09. Require positive hosted HTTP, TCP and UDP evidence, including
denial and cleanup. An unverified required protocol blocks stable release. Verify
acceptance findings are resolved or documented, versioning is correct, and protected
environment requirements still hold. Prepare a new immutable stable `MAJOR.MINOR.0` tag;
stable consumer deployment remains the default. Human approval in GitHub Actions remains
required. Agents do not approve, bypass, publish directly, or move tags.

Before each rollout, retain the previous immutable image and a private
application-consistent backup of identity and SQLite state. Rollback restores the prior
image with the matching state snapshot; a schema change without a tested reverse path
requires forward repair or restore, never an assumed downgrade. Confirm connector
reconnect, health checks, route ownership, and public hostname behavior after rollback.
Never log or attach credentials, state, private plans, or raw backups to CI artifacts or
chat.
