# Bunny Hole implementation queue

[Decision](../decisions/rust-runtime.md) · [Product RFC](../rfcs/0001-rust-tunnels.md) ·
[Single-host evidence](../decisions/bunny-hole-edge-routing.md)

Bunny Hole ships one host and connector pair. The first useful result is a developer
pairing a laptop, approving a device and exposing a loopback HTTP service through one
CLI command. The first stable release also requires direct TCP and UDP, persistent
routes, a working owner dashboard, and both declarative controllers. The npm wrapper is
optional. No migration, FRP compatibility or multi-region work.

## Work orders

Start from the [coordinator handoff](handoff.md).

- [A01–A07 · Discovery, control and authorization](control.md)
- [R01–R08 · Transport, forwarding and load](runtime.md)
- [C01–C09 · CLI, dashboard, controllers and SDK](clients.md)
- [O01–O09 · Infrastructure, delivery, recovery and release gates](operations.md)

The queue below tracks completion. The individual work orders define inputs, outputs and
tests. A group can start as soon as its dependencies are satisfied. Parallelize
independent work within a row. A checked group requires all its tests. A partial group
lists the exact finished portion. Treat the examples as design targets.

| Done | Order                                | Hand off when                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ---- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [x]  | Foundation                           | [Policy tests](../../tests/route_policy.rs), [Rust CI](../../scripts/check-rust.sh) and [dashboard](../../dashboard/index.html) exist.                                                                                                                                                                                                                                                                 |
| [x]  | A01 → C01                            | [Discovery tests](../../tests/discovery.rs) and [typed CLI intents](../../src/cli.rs) cover input and denial. See [live CLI publication](handoff.md#rc-19-hosted-publication).                                                                                                                                                                                                                                                                                                   |
| [x]  | O01 → O02, O04                       | Clean reproducible build, dependency gates and offline ownership inventory. [Delivery check](../../scripts/check-delivery.sh), [supply chain](../../scripts/check-supply-chain.sh), [workflow policy](../../scripts/check-workflows.sh), [provisioning inventory](../../templates/bunny-deployment/PROVISIONING.md); permission rows marked UNVERIFIED await a human dashboard check.                                                        |
| [x]  | A02 → A03 → A04                      | A new device can be verified and granted exact rights. Approval races fail closed. A02 [enrollment](../../tests/enrollment.rs), A03 [owner](../../tests/owner.rs) and A04 [grant](../../tests/grants.rs) tests pass with review fixes; descriptor HTTPS serving moved to A07. Open: see [handoff](handoff.md).                                                                                                                               |
| [ ]  | R01 → A05 → A06                      | Versioned frames, one authenticated session owner, conditional route leases. Partial: R01 done ([transport tests](../../tests/transport.rs)); A05 done ([session tests](../../tests/sessions.rs)) over QUIC and WSS. A06 durable reservations and lease/quarantine sweep implemented ([lease test](../../tests/grants.rs)), runtime provisioning and dispatch integration remain.                                                            |
| [ ]  | A07, C02                             | [Proposed API](../rfcs/control.openapi.yaml), [contract tests](../../tests/dashboard/control-contract.test.js) and [admission limits](../../src/api/mod.rs) exist. [Local pairing](../../src/client/tests.rs) and [host process](../../tests/control.rs) tests cover pending registration. Signed status reads are available. [Dashboard device commands](../rfcs/0002-owner-bootstrap.md) are wired. Grants and session integration remain open. |
| [ ]  | R02, R03 → R04, R05, R06 → R07 → R08 | [QUIC](../../tests/quic.rs) and [inner TLS over WSS](../../tests/wss.rs) have local transport tests. The [client test](../../src/client/tests.rs) forwards temporary TCP and HTTP routes over QUIC on loopback, including SSE and release. [UDP](../../tests/udp.rs) has isolated bridge tests. Lease renewal, UDP dispatch, load and hosted validation remain open.                                                                         |
| [ ]  | C03 → C04, C05 → C06                 | [Connector restart](../../src/client/tests.rs) and [private journal checks](../../src/client/commands/journal.rs) are local. [RC 20 hosted HTTP recovery](handoff.md#rc-20-hosted-recovery) passed.                                                                                                                                                                                                                                                                                                                                                                 |
| [ ]  | C07 → C08                            | [Controller tests](../../tests/controllers.rs) cover discovery and journal failures. [Private backends](../controllers.md#private-route-allowlist) have process tests. [Status patches](../../src/controllers/status.rs) have local tests. Atomic replacement and live cluster acceptance remain open.                                                                                                                                                                                                                                                                                                                                                              |
| [ ]  | O03 → O05, O06, O07 → G1             | [Restore](../../tests/restore.rs) and [fake provider](../../tests/provision.rs) tests are local. [Live publication](handoff.md#rc-19-hosted-publication) passed. Full packaged acceptance remains open.                                                                                                                                                                                                                                                                                                                                                                      |
| [ ]  | O08 → G2 → O09 → G3                  | [Single delivery path](handoff.md#single-release-path) implemented. [RC 15 hosted checks](handoff.md#rc-15-trusted-device-tests) passed for web traffic and Anycast TCP/UDP. Full hosted acceptance and stable release remain open.                                                                                                                                                                                                                                                                                                                                                                 |
| [ ]  | Optional C09                         | [Linux x64 wrapper](../../npm/README.md) installed offline with verified RC 16 and passed a version check. [Hosted renewal and release](handoff.md#rc-11-hosted-evaluation) passed. Publication remains open.                                                                                                                                                                                                                                                                                                                                                       |

**Next assignments.** Verify persistent TCP and UDP recovery on a deployed matching pair.
Complete atomic controller replacement and Kubernetes status reporting.
Exercise Compose and Kubernetes against live workloads and record the
[release gates](operations.md). See the [coordination handoff](handoff.md).

**First demonstration.** After A07, C02–C06, R02 and the HTTP portion of R05, use local
certificates, a fake provisioner and SQLite. Pair with a test owner, grant a single
name, run `bunny-hole http 3000 --name api` and observe an exact request at the origin.
Change a second route while the first streams. Revoke the device, verify cancellation,
then restart and prove no stale route forwards. This demonstration does not satisfy G1.

## Shared contracts to freeze before integration

- The control owner maintains IDs, errors, database migrations, the OpenAPI schema and
  synthetic fixtures. A device, enrollment, session generation, request, grant revision
  and route revision are distinct. Commands carry expected revisions and operation IDs.
  A duplicate with different contents fails. After uncertain delivery query the result
  before attempting further work.
- One session actor owns live dispatch. One store writer owns durable policy. The
  connector resolves only locally approved destinations. The provisioning worker owns
  only ledger-backed resources. The dashboard, CLI and adapters use the same commands.
  Client metadata cannot select a destination for a viewer.
- An omitted name or port requests allocation, never implicit permission. Hold a
  reservation before displaying its exact approval. Only activate when authorization,
  ingress, current session and local binding all agree. Disable dispatch before any slow
  cleanup. A delayed callback must recheck both revision and ownership.
- Default to one region, one host and one active connector per enrollment. Keep the apex
  free. Use exact web names via CDN and mapped TCP/UDP via Anycast. Public support
  claims require hosted evidence. No live operations, secrets, release tags or
  infrastructure changes are authorized by an implementation task.

## Delegation protocol

1. Read the ticket, confirmed prerequisite evidence and nearest agent rules. Take one
   independently testable step. Give one writer each file set. Serialize edits to Cargo
   manifests, module exports, schema, CI and this queue. Use Git history and test paths
   as evidence. Avoid repeating repo-wide research per agent.
2. Default to the least expensive available coding model for fixtures, parsers,
   documentation, mechanical implementation and focused checks. Use low effort for
   mechanical changes and medium for bounded behavior. Prefer one small coordinator edit
   over another agent when the handoff costs more than the edit.
3. For identity, cryptography, concurrency, secret handling and provider mutations,
   require an independent review of the diff and negative tests. Escalate a concrete
   ambiguity or a failed second attempt to a stronger reasoning model. Do not pay for
   multiple independent implementations of the same ticket.
4. Implementer runs focused tests and supplies a short handoff. A different agent
   reproduces failures, tests the negative cases and runs the integrated checks once per
   batch. Only one validator owns the shared Compose environment. The coordinator
   resolves conflicting contracts and reviews sensitive changes.
5. Update the queue with evidence, residual limits and the next ready assignment. Use
   Conventional Commits. Push only a verified fast-forward to the authorized target.
   Never bypass repository rules. A main push is not deployment approval.

### Copyable assignment

```text
Implement <ticket.step> from docs/plan/<file>.md at <base commit>.
Prerequisites and fixtures: <links>. Write only <paths>. Shared interfaces: <types>.
Test <success, denial, boundary, cancellation, partial failure>. Use synthetic input.
Run <focused command>. No shared Compose, publishing, live operations or secrets.
Return changed paths, tests actually run, unresolved risks and integration needs.
Stop on a conflicting contract and identify the conflicting clauses.
```

### Validation handoff

Run the [development checks](../development.md) on the integrated tree including new files.
Record actual commands, test outcomes, any skipped gates and the affected security or
compatibility guarantees. Keep hosted observations separate from local evidence.
