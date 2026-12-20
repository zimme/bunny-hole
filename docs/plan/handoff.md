# Coordinator handoff

Updated 2026-12-20. Read this with the
[queue](README.md). The queue rows carry the evidence links; this page carries what the
rows do not: decisions, open risks, human steps and working practice.

## RC 25 compact owner-passkey challenge and live PQ acceptance

Fixed an interactive terminal UX bug caught during live `1.0.0-rc.24` E2E on
`test.fridlund.dev`: the first-passkey challenge JSON carried the full 3,968-hex hybrid
`hostKey` (~4,190 B), exceeding POSIX canonical PTY input limits (macOS 1,024 B, Linux
4,096 B) and `owner-passkey`'s 2,048 B read cap.

- **Compact challenge & proof v2:** `src/api/server/owner.rs` now emits the 64-hex
  SHA-256 host fingerprint digest (`host_fingerprint_digest`), shrinking the challenge
  JSON to ~324 B. `src/owner/proof.rs` bumped the tag to `bunny-hole/owner-proof/v2`
  and delegates `owner_proof_message` to `owner_proof_message_for_host_digest`.
- **Verification & live E2E:** `7b04046` passed CI (`50572309378`), released as
  `1.0.0-rc.25` (`50575008506`) with verified SLSA provenance, deployed cleanly from
  scratch with zero Terraform drift (`terraform plan -detailed-exitcode == 0`,
  `tls_support = []` accepted by Bunny provider `0.18.2`, `EnableTLS1=False` and
  `EnableTLS1_1=False` confirmed on both Pull Zones), negotiated `TLSv1.3` with
  `X25519MLKEM768` while rejecting TLS 1.0/1.1, passed all 10 HTTPS edge probes
  (5,491 B v2 descriptor `no-store`/`MISS`, 9,302 B v2 QUIC bundle), completed hybrid
  `owner-passkey` (324 B challenge, 7,143-char proof) + WebAuthn registration + `409`
  duplicate refusal, hybrid CLI pairing (3,968-hex key) + approval + WSS connector
  session, persistent HTTP route + crash/restart recovery, and integrated Bunny
  auto-provisioning (`pq-live.test.fridlund.dev`, `ForceSSL=true`, `301`, `stop` →
  `404`). All disposable Bunny resources were torn down cleanly.

## RC 24 post-quantum and cleanup

Upgraded cryptography to hybrid post-quantum security using pure-Rust FIPS crates
(`ml-kem 0.3.8`, `ml-dsa 0.1.3`) with no C/CMake additions:

- **Hybrid TLS 1.3 key exchange (`X25519MLKEM768`):** Implemented in
  [src/tls_config/pq_kx.rs](../../src/tls_config/pq_kx.rs) and enabled by default
  across QUIC, inner WSS TLS, and outbound HTTPS clients (`https_client_config`),
  with clean classical `X25519` fallback. Hardened Bunny Pull Zones with
  `tls_support = []` to disable legacy TLS 1.0/1.1.
- **Hybrid `Ed25519 + ML-DSA-65` signatures:** Unified in
  [src/identity/mod.rs](../../src/identity/mod.rs) with `BHK2` keyfiles, v2 domain
  separation tags, compact 64-hex SHA-256 `OwnerKeyCommitment` values for env/Terraform/SQLite,
  and 7143-char base64url `OfflineOwnerProof` responses. Both strict Ed25519 and
  ML-DSA-65 must verify on every signature. Browser WebAuthn passkeys remain
  classical (`ES256`/`EdDSA`) via a scoped `Ed25519PublicKey` helper.
- **Clean-code and modularity refactors:** Extracted shared private-filesystem
  helpers into [src/fs_private.rs](../../src/fs_private.rs), added typed
  `IntentState` in [src/provision/mod.rs](../../src/provision/mod.rs), split
  `src/policy/store.rs` into `src/policy/store/{mod,grants,requests,queries}.rs`
  and `src/api/server/devices.rs` into `src/api/server/devices/{mod,commands,serialize}.rs`,
  remapped all mutation witnesses in [scripts/check-rust.sh](../../scripts/check-rust.sh),
  and added 3 new post-quantum mutation witnesses (256 verified sed mutations).

## RC 20 hosted recovery

[Release](https://github.com/zimme/bunny-hole/actions/runs/50245281536) from
[validated main](https://github.com/zimme/bunny-hole/actions/runs/50241883103)
ran on one DE instance. Verified both image digests, provenance, SPDX
attestations, Linux binaries, deployment archive and the existing discovery
identity. The approved connector used the released Linux amd64 executable
and a private Docker volume. A macOS bind mount failed to create a usable
control socket in this test. Use a Linux volume for writable connector state.

The host refused persistence on `api.test.fridlund.dev`. A temporary route
returned the expected marker with 200 and 404 after release. For the existing
`lol.test.fridlund.dev` grant, an approved persistent request returned 404
before start and served the marker after start. Stopping the connector gave
404. Recreating it from the same volume restored the original request and
marker without a new start. A Bunny app restart interrupted access while
the instance changed. The new instance retained the discovery identity and
served the same request automatically. After explicit stop and another
connector recreation the request remained Released and HTTPS returned 404.
The local containers and volume were removed. The host was healthy with
automatic provisioning still disabled. This exercise covered a single HTTP
route within its original grant lifetime. It did not establish zero downtime
or test persistent TCP and UDP recovery.

## RC 20 acceptance work

[Connector recovery](https://github.com/zimme/bunny-hole/commit/b1e3b2c)
persists only local loopback intent across process restarts. Busy renewals
keep the current deadline. One dormant persistent route per tick can attempt
fresh authorization. The [private backend path](https://github.com/zimme/bunny-hole/commit/4df72df)
requires independent discovery opt-in, an exact controller allowlist and a host
grant. It excludes private routes from connector process recovery until the
controller reconciles again. The [controller process test](../development.md#private-controller-process-test)
used the development container's private bridge address and synthetic discovery.
Both Compose and Kubernetes controller executions reached the HTTP origin and
withdrew the hostname on removal. This did not exercise a live Kubernetes API.
[Conditional status writes](https://github.com/zimme/bunny-hole/commit/5454ff3)
require live mode, explicit opt-in and a matching GatewayClass.

Open acceptance work includes a real cluster with scoped RBAC, independent Terraform provisioning and atomic
replacement. The current reconciler rejects a binding change instead of
releasing a working route before confirming the replacement. Honor the
immutable request and reservation constraints in the [policy store](../../src/policy/store/mod.rs)
and [route store](../../src/routes.rs). A replacement must preserve the previous
worker on denial, stale generation or failed commit. TCP and UDP require
retaining the bound socket across a change of authorization. Never transfer
a previous UDP peer association to a different backend.

## RC 19 hosted publication

[RC 19](https://github.com/zimme/bunny-hole/actions/runs/50164410590) retained
the DE host identity and accepted the previously approved connector. A fresh
`bh19-oiqz0gyy.test.fridlund.dev` request created a marked CNAME and attached
the hostname. The API reported a certificate while the edge still presented
the CDN wildcard. The CLI stayed pending. After the exact Let's Encrypt
certificate propagated, the original request reached serving without manual
retry. HTTPS returned the origin marker with 200 and returned 404 after stop.
The tester removed the record and hostname, removed the provisioning settings
and revoked the temporary scoped key. The single DE instance returned ready.
Automatic publication is disabled on that deployment until reconfigured.

## After RC 19

The [local session test](../../src/client/tests.rs) now restarts the host and
then the connector, checking that an explicitly started WSS route resumes.
The [private journal](../../src/client/commands/journal.rs) excludes temporary
routes. Older connectors have no journal, so their in-memory requests cannot
be recovered. [Controller tests](../../tests/controllers.rs) cover partial
discovery and operation identity after restart. Previously deleted Compose
entries have no historical revision in old journals. Verify hosted restart,
private Service forwarding in a real cluster and controller replacement before stable release.

## Local integration after RC 10

The [client matrix](../../src/client/tests.rs) covers exact-host streaming and
viewer upgrades, TCP on loopback, two isolated UDP peers on QUIC, UDP refusal
on WSS, release and WSS reconnect with a new transport certificate. The
[dashboard](../../dashboard/app.js) distinguishes a worker from a reservation.
A persistent route can resume within the current connector process. Full
process recovery and hosted reconnection remain open.

The [controller tests](../../tests/controllers.rs) cover discovery failures,
duplicate identities, revision conflicts, private-network denial and journal
failures. The packaged runner reads snapshots and delegates to private IPC.
Private Service backends, atomic replacement and live cluster validation
remain open. The [worker tests](../../tests/provision.rs) use a fake provider.
No live automatic DNS worker is deployed. The [restore tests](../../tests/restore.rs)
cover identity matching on a replacement volume. See [operations](../operations.md).

Local validation reached 393 passing Rust tests and 28 dashboard tests.
Recheck the mutation gate and production images on the exact candidate before
tagging. These local results do not alter the hosted results below.

## Current integration checkpoint

The [production image check](../../scripts/check-image.sh) runs discovery and health on
separate management and application sockets with a non-root host. The
[client TLS test](../../src/client/tests.rs) covers pinning and pending enrollment, and
the [process test](../../tests/control.rs) exercises signed enrollment status.
[TCP](../../tests/tcp.rs), [HTTP](../../tests/http_bridge.rs) and
[UDP](../../tests/udp.rs) forwarding include library components. The
[local TCP check](../development.md#local-tcp-check) also exercises the host and
connector. The [local HTTP check](../development.md#local-http-check) exercises the same
session with an exact grant and streaming events. Non-loopback HTTP routing requires
[explicit opt-in](../development.md#http-through-a-separate-application-cdn).

The [owner dashboard](../rfcs/0002-owner-bootstrap.md) now uses the same SQLite owner
for first registration, sign-in, device review, approval, grant creation, revocation and
logout. Grant creation defaults to temporary loopback routes and confirmation per
request. A grant alone exposes no service. The host drains durable disconnect work at
startup, after device revocation and every two seconds to recover abandoned requests.
The dashboard lists active grants and supports individual grant revocation. It also
[reviews pending requests](control.md#owner-route-decisions) with a fresh passkey proof
per decision. The [foreground QUIC connector](../development.md#connector-check)
authenticates and monitors a session. It carries device requests, queries and releases
from the [local socket](../../src/client/ipc.rs). The release workflow targets the tested host and connector images. The Release environment has one required reviewer and
permits stable and evaluation tags. Recheck those protections before tagging.

### Hosted evaluation on 2026-12-14

[Release 1.0.0-rc.8](https://github.com/zimme/bunny-hole/actions/runs/49382493758)
published the Rust host from `e2ba360`. Its verified image digest was
`sha256:260e79cfaa71f52c816e9b2732571a0dcb3ac7e5ab26bb3ddc35927a3c2acd0a`. The test app
ran one DE instance. Management used CDN port 8080 and the application CDN used
port 8081. The original paired device authenticated through the management CDN with
`connector --wss` before and after a listener restart. Anycast was absent. The
application CDN returned 502 with a loopback-only origin. After binding the application
listener to the container network, HTTPS returned 404 for unbound requests, including
management paths. Device approval alone did not authorize the HTTP request. On
2026-12-15 a matching grant allowed the disposable HTTP service to return 200 through
WSS. Two SSE events arrived at 0.12 and 3.13 seconds. HTTPS validated after release and
returned 404. The released binding remained reserved on rc.8.

Keep the original region pinned. A volume with the same name in another region presented
a different host identity. Returning to the original DE volume restored the original
pairing without changing the client pin. Check actual deployment state after any partial
save error, including whether requested endpoints exist.

### Hosted HTTP recovery on 2026-12-15

The [protected rc.9 run](https://github.com/zimme/bunny-hole/actions/runs/49446637746)
published and attested the Rust image from `bf91cc4` before the legacy Deno host build
failed under QEMU with an illegal instruction. The overall release is incomplete. The
test app ran the verified Rust digest
`sha256:a8b0f3b578f8f59b4ab4c0b3056c51c6169e4021df91818c0d50880d558cc9e8` on one DE
instance. Management and application pull zones remained separate.

The original WSS device and exact grant survived the update. During quarantine the host
refused reuse. After ten minutes the same device reopened the hostname. The HTTPS probe
returned 200 with the expected fixture body, a CDN miss and `Cache-Control: no-store`.
SSE events sent three seconds apart arrived at 0.08 and 3.09 seconds. A second hostname
returned 404 during the test. The original hostname returned 404 before opening and
immediately after release. The connector and disposable origin were stopped. This test
covered a manually provisioned CDN hostname and connector WSS. Viewer WebSocket upgrades
remain unverified.

### Single release path

Cargo.toml sets one version for the CLI and host. The [image check](../../scripts/check-image.sh)
builds both production targets. The [release workflow](../../.github/workflows/release.yml)
is responsible for publishing the tested IDs and attesting both images. Verify the
resulting digests and SBOMs after human approval. The previous rc.9 tag is immutable.
See [development](../development.md) for all current commands.

The sections below record earlier checkpoints and their original assignments.

## Follow-up after the first handoff

The [authenticated session test](../../tests/sessions.rs) connects through independent
outer and inner TLS certificates and replaces a live QUIC session with WSS. The session
owner runs issuance in a bounded blocking job, checks shutdown again after SQLite
returns and activates the replacement only at bind. Disconnect processing still has
synchronous database calls. A06 [reservations](../../src/routes.rs) and the
[TCP pump](../../src/tcp.rs) are library components. The host and connector executables
do not yet serve tunnels. See the [queue](README.md) for current assignments. The
remaining sections record the original handoff.

## Landed on main

| Item          | Evidence                                                                                                                                                         | Residual limits                                                                                                                                                                                                         |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| O01, O02, O04 | [check-rust](../../scripts/check-rust.sh), [supply chain](../../scripts/check-supply-chain.sh), [provisioning](../../templates/bunny-deployment/PROVISIONING.md) | O04 permission rows updated from a live probe; template bootstrap and Pull Zone import with scoped keys still unverified.                                                                                               |
| A01, C01      | [discovery tests](../../tests/discovery.rs)                                                                                                                      | No DNS or CLI execution.                                                                                                                                                                                                |
| A02           | [enrollment tests](../../tests/enrollment.rs)                                                                                                                    | Descriptor HTTPS serving moved to A07; pending-enrollment cap needs A07 rate limits.                                                                                                                                    |
| A03           | [owner tests](../../tests/owner.rs)                                                                                                                              | Hand-written WebAuthn verifier (owner decision, see [development](../development.md)); needs an independent security review before the dashboard is exposed. A07 must rate-limit unauthenticated ceremonies per client. |
| A04           | [grant tests](../../tests/grants.rs)                                                                                                                             | A revoked grant's port can be re-granted before A06 drains cleanup; A06 must quarantine. Owner audit bounded only by age.                                                                                               |
| R01           | [transport tests](../../tests/transport.rs)                                                                                                                      |                                                                                                                                                                                                                         |
| R02           | [QUIC tests](../../tests/quic.rs)                                                                                                                                | Hybrid `X25519MLKEM768` TLS 1.3 key exchange added in RC 24 (`src/tls_config/pq_kx.rs`).                                                                                                                                |
| R03           | [WSS tests](../../tests/wss.rs)                                                                                                                                  | Channel binding must move to the inner TLS session ([decision](../decisions/wss-inner-tls.md)).                                                                                                                         |
| A05           | [session tests](../../tests/sessions.rs)                                                                                                                         | See A05 evidence in [control](control.md). Issuance runs SQLite under a std mutex on the async runtime (A07 moves it to `spawn_blocking`). Session issuance is not audited.                                             |

The mutation witness count in `scripts/check-rust.sh` is the source of truth for covered
security guards; the O02 block fails if any witness is skipped.

## Decisions taken

- Keep the narrow hand-written WebAuthn verifier (attestation "none", ES256 and EdDSA
  only, frozen scope); no webauthn-rs, no OpenSSL, no MPL-2.0 exception.
- WSS fallback runs an inner TLS 1.3 session with the pinned host certificate
  ([decision](../decisions/wss-inner-tls.md)).
- Supersession is signalled by closing with `Superseded`; no separate frame.
- A04 enforces a durable clock high-water mark; writes more than 30 days ahead are
  refused and need `advance_policy_clock` by the owner.

## Next ready assignments

1. **WSS inner TLS** (follow-up to R03 and A05): run TLS 1.3 over the WebSocket stream
   with the QUIC `TrustRoot`, implement A05's `ChannelBinder` for the WSS pending
   connection from the inner exporter, run the A05 handshake over WSS, and select WSS
   only when `HandshakeError::permits_fallback` is true. Unify the duplicated TLS setup
   in `src/wss/tls.rs` and `src/quic/tls.rs`. Security review required.
2. **A06** route leases and provisioning: lease-update frame, reservations, cleanup
   drain, `sweep_policy` on a timer, port quarantine after revocation.
3. **R04** TCP forwarding, then R05 HTTP (three changes: bridge, SSE, WebSocket
   upgrade).
4. **A07** host process: owns `Store` and `SessionOwner`, descriptor serving, owner API,
   per-client rate limits for unauthenticated owner ceremonies and failed device
   authentications, `spawn_blocking` for SQLite.
5. **C02** connector CLI pairing against a temporary host (after A07).

The first live end-to-end test on the owner's Bunny account waits for A07, C02–C04 and
O03 so that only new code is tested.

## Human steps outstanding

- Require the CI checks `rust`, `supply-chain`, `workflow-policy`, `secret-scan` and
  `review` in branch protection. None has been confirmed to run on GitHub yet.
- Decide the Pull Zone topology (O06): the worker key can detach the management hostname
  while it shares a Pull Zone with application hostnames.
- ~~Decide ring versus a post-quantum key exchange provider before public endpoints.~~ Resolved in RC 24 via pure-Rust `X25519MLKEM768` (`src/tls_config/pq_kx.rs`).
- Approve the hosted report (G2) and the stable release (G3) in GitHub Actions.

## Working practice that paid off

- No local Rust toolchain is required: `sh scripts/rust-docker.sh '<cmd>'` runs any
  command in the pinned CI container.
- Every security ticket got an independent adversarial review with probes and extra
  mutants; each review found real defects. Keep doing this for A06, A07, R04–R06 and the
  inner TLS change.
- Serialize edits to `Cargo.toml`, `Cargo.lock`, `scripts/check-rust.sh`, schema
  migrations and this queue. Witness-count conflicts are resolved by keeping all
  witnesses and setting the minimum to the declared count.
- A witness whose test awaits a peer must bound the wait with a timeout, or a broken
  guard hangs the whole check instead of failing it.
- When stopping an agent, also stop any Docker container it started; the container keeps
  running otherwise.

## Unified evaluation release on 2026-12-15

[rc.10](https://github.com/zimme/bunny-hole/releases/tag/1.0.0-rc.10) from
`76fa8d3` passed the protected release job. Both image provenance and SPDX SBOM
attestations verified for the tag and commit, as did the checksums and deployment
archive. The single DE test instance moved to `bunny-hole-host` digest
`sha256:1124f3534b19f33bac46e31203d8cb35216e76d451bf4c14be36055136569fcc`.
The matching published connector reused the existing approved pairing via WSS.
With a private Linux tmpfs for the control socket and a read-only pairing mount,
HTTPS returned 200, no-store, CDN MISS. The two SSE events arrived at 0.06 and
3.07 seconds. A second hostname and the initial inactive route returned 404.
The first request immediately after release returned 502, then three checks and
the post-disconnect check returned 404. Both disposable containers were stopped.
The release did not include the subsequent viewer upgrade work.

## RC 11 evaluation scope

The [main validation run](https://github.com/zimme/bunny-hole/actions/runs/49550326722)
for `b71f752` passed all seven jobs including 181 mutation checks. A clean offline
archive ran 399 Rust tests and [concurrent forwarding](../../scripts/check-load.sh).
[CodeQL](https://github.com/zimme/bunny-hole/actions/runs/49550326822) also passed.
The release preparation changes only Cargo version metadata and this handoff.

## RC 11 hosted evaluation

[Release 1.0.0-rc.11](https://github.com/zimme/bunny-hole/actions/runs/49557932693)
followed [validation](https://github.com/zimme/bunny-hole/actions/runs/49553755183)
of `8ee190c`. Checksums, executable and deployment bundle provenance, both OCI
image attestations and their SPDX attestations verified. The single DE test
instance upgraded in place with its existing volume, enrollment and grant.
Readiness returned 503 during replacement and 200 once active.

On 2026-12-15 the application CDN already allowed WebSocket upgrades. Only
`lol.test.fridlund.dev` was opted in on the host. A browser-compatible Node
client echoed text and completed an explicit 1000 close. A second connection
echoed eight messages while HTTPS returned 200 with no-store and a cache miss,
a different hostname returned 404 and SSE events arrived at 0.14 and 3.14 seconds.
Stopping the request interrupted that socket (1006) and three subsequent probes
returned 404. Immediate reuse was refused during the ten-minute quarantine.
This is one hosted test, with no general guarantee for long-lived connections,
binary traffic or subprotocols.

The Linux x64 npm tarball installed offline with the verified RC 11 CLI and
reported the matching version. A fresh connector using that package restored
the existing enrollment. After quarantine, the [hosted Node test](../../scripts/check-hosted-npm.cjs)
observed 404, opened the same hostname with the library, fetched the random
origin response immediately and after 70 seconds, then confirmed 404 after
explicit close. This exercises connector renewal while the caller remains alive.
The package has not been published.

Keep public TCP and UDP disabled without separately verified Anycast mappings.
The worker has no live provider adapter. Private Service publication, atomic
route replacement, caller-owned temporary lease expiry, passkey session
restoration testing and full packaged acceptance remain open. This candidate
does not satisfy the stable release gate.

## RC 11 Anycast retry on 2026-12-15

The earlier HTTP 500 did not recur. Bunny accepted a third endpoint on the
existing single DE host, mapping Anycast IPv4 UDP 7443 to container UDP 7443.
Both CDN endpoints remained in place. The application became active and
management readiness returned 200. The test zone now has an A record for
`quic.test.fridlund.dev`. Both authoritative servers answered correctly.
The local resolver cached NXDOMAIN, so the final connector used a public
resolver without a hostname override.

The paired RC 11 connector authenticated with `bunny-hole connector` over
direct QUIC. After the hostname quarantine ended, `lol.test.fridlund.dev`
served the expected HTTPS response (200, no-store, cache miss), SSE events
at 0.10 and 3.10 seconds and a WebSocket echo with close code 1000.
The unrelated hostname returned 404. After release and removal of both
disposable containers the test hostname returned 404. The Anycast endpoint
and DNS record remain active. Only the connector used Anycast. Public TCP
and UDP application ports still require their own mappings, grants and tests.

## RC 12 public port evaluation

[Configuration](../configuration.md) allows exact public TCP and UDP ports.
[Tests](../../tests/config.rs) reject missing transport settings, ambiguous
or conflicting ports and cross-protocol exposure. [Linux connector tests](../../src/client/tests.rs)
use the second loopback address to exercise wildcard binds, separate UDP
peers, excess reply rejection, TCP exchange and release through authenticated
QUIC. Existing owner checks, session fencing, leases and origin restrictions
still apply. [UDP credit](../protocol.md#udp-listeners) expires with the peer.

Hosted acceptance requires matching signed binaries, new Anycast mappings
alongside QUIC, and owner grants. Test TCP 31001 and UDP 31002 against
distinct disposable loopback services. Check delivery and cleanup before
claiming public support. The npm wrapper still pins RC 11.

## RC 12 hosted result and RC 13 approval flow

RC 12 release inputs and image attestations verified. The test host became
ready with UDP 7443, TCP 31001 and UDP 31002 mapped on one Anycast endpoint.
The connector authenticated. Both application requests were refused without
a request ID. No end-to-end TCP or UDP result was obtained. Disposable echo
services and connector were removed.

RC 13 combines pending device approval and up to 16 selected single scopes
in one passkey operation. It preserves prior device permissions and independent
grant revocation. [Tests](../../tests/grants.rs) exercise tampering, replay,
conflicting scope rollback, exact protocol matching and private-origin rejection.
The [dashboard tests](../../tests/dashboard/app.test.js) exercise the approval
review and cancellation. The [CLI](../../src/bin/bunny-hole.rs) embeds an offline
instructions command. The new [release procedure](../versioning.md) retrieves
the tested main artifact before approval and rechecks it before publication.
## RC 13 hosted result on 2026-12-16

The [protected release](https://github.com/zimme/bunny-hole/actions/runs/49729719295)
published the [tested main build](https://github.com/zimme/bunny-hole/actions/runs/49727072925).
Binary, bundle and image attestations verified. The Linux x64 npm tarball
installed offline with the verified CLI and reported 1.0.0-rc.13.

The existing host upgraded in place with all three Anycast mappings intact.
Readiness returned 200. The served dashboard scripts and stylesheet matched
the checkout. The RC 13 connector authenticated over QUIC with the existing
device. HTTP for `lol.test.fridlund.dev`, TCP 31001 and UDP 31002 were refused
without request IDs. The hostname returned 404 and neither port echoed data.
The refusal does not establish why. Have the owner check current grants before
retesting. Live combined approval of a pending device also remains unverified.

## Device access after RC 13

The [dashboard](../../dashboard/app.js) filters devices and reservations by
overview card. Expand a device to inspect its grants and requests in place.
Choose **Add access → Trusted** to review suggested
endpoints that have no matching grant on that device. The owner signs one
ordered batch. Restricted permits selecting a subset. See the [access
contract](../protocol.md), [dashboard coverage](../../tests/dashboard/app.test.js),
[passkey integration](../../tests/owner.rs) and [rollback cases](../../tests/grants.rs).

Trusted grants last one year by default and remain revocable. Approval binds
the displayed names and ports, including manually added exact HTTP names.
A later configuration change cannot increase access. The suggestion source
covers WebSocket names and explicitly public TCP/UDP ports. DNS configuration
and actual availability remain separate. Existing grants are skipped and
keep their original terms. The existing device needs owner confirmation to expand access.

## RC 14 hosted evaluation

The [protected release](https://github.com/zimme/bunny-hole/actions/runs/49735841495)
published the [tested commit](https://github.com/zimme/bunny-hole/actions/runs/49732717291).
All 186 mutation witnesses passed in CI. The release files, image attestations
and SBOMs verified. The Linux x64 npm tarball installed offline and reported
1.0.0-rc.14. The existing DE host upgraded in place with the original endpoints
and volume. Readiness returned 200 and the live dashboard HTML, scripts and
stylesheet matched the release. The paired connector authenticated over QUIC.
All three disposable loopback origins responded locally. Before the owner
access review, all three routes were refused without request IDs and the
public HTTP hostname returned 404. This does not identify the refusal cause.

## RC 15 hosted evaluation

The [release](https://github.com/zimme/bunny-hole/actions/runs/49740689668)
used the [verified CI build](https://github.com/zimme/bunny-hole/actions/runs/49738060527).
The host upgraded in place and readiness returned 200. Dashboard HTML, scripts
and CSS matched the release. The enrollment list returned 401 without an owner
session. The paired CLI device remained active but its HTTP, TCP and UDP
requests were refused without IDs. The public test hostname returned 404.
The disposable connector and test services were removed. Check the device's
active grants in the owner dashboard before retrying. The offline npm tarball
installed and reported 1.0.0-rc.15.

## RC 15 Trusted device tests

After the owner selected Trusted for the existing CLI device, the paired RC 15
connector authenticated over QUIC. The host accepted three simultaneous routes
without separate confirmation. HTTPS on `lol.test.fridlund.dev` returned the
expected marker, 200, no-store and a cache miss. An unrelated host returned 404.
The two SSE events arrived at 0.11 and 3.11 seconds. The WebSocket echo matched
and closed with code 1000.

Anycast TCP 31001 and UDP 31002 forwarded to loopback 21001 and 21002.
Two concurrent TCP connections and two UDP peers echoed distinct 32-byte
nonces. Each UDP peer completed three exchanges. After explicit release of all
three routes the hostname returned 404 and both ports refused connections.
The disposable origins and connector were removed. This single-host smoke
test does not cover restart, failover, sustained load or production availability.

## RC 16 hosted dashboard

The [protected release](https://github.com/zimme/bunny-hole/actions/runs/49834026921)
used the [tested main build](https://github.com/zimme/bunny-hole/actions/runs/49749932624).
Release files, image provenance and SBOMs verified. The test host upgraded in
place. Readiness returned 200, the owner enrollment list rejected an anonymous
request with 401, and HTML, scripts and CSS matched the release. Slow refresh
and draft preservation were tested with synthetic Chrome data at 320, 390
and 1240 pixels. The authenticated live UI was not exercised during this
upgrade. The offline Linux x64 npm tarball reported 1.0.0-rc.16.

## Trusted HTTP publication

The optional [worker](../provision-worker.md) and schema 7 require a staged upgrade.
Back up the stopped host and retain its matching binary. Test a new grant on a
disposable device, a new label in the delegated zone, revoke during publication
and confirm dispatch stops. Check retained records and ledger before reuse.
[Grant behavior](../../tests/grants.rs), [adapter fixtures](../../tests/bunny_provider.rs)
and [signed feed eligibility](../../src/api/server/provision.rs) cover the component
boundaries. Hosted publication and recovery still require a dedicated zone and
scoped worker profile. Do not assign the management zone to this worker.

## RC 18 integrated Bunny publication

See the [decision](../decisions/integrated-bunny-publication.md) and
[setup](../provisioning.md). RC 17 remains the previously tested deployment.
After protected release approval, verify the RC 18 image digest and preserve
the DE volume. Install only the scoped DNS and application Pull Zone key
privately. Verify a new temporary name from the enrolled connector, then
stop it, confirm 404 and check retained resources. A public HTTPS probe
against an existing name and simulated creation tests do not establish live
certificate issuance. No database schema change from RC 17 is required.

## RC 18 hosted test and RC 19 recovery

RC 18 preserved the DE host identity. An existing certified name forwarded
the expected response and returned 404 after release. For two fresh names
the host created exact marked records and Bunny hostnames. Bunny reported
certificates before the edge presented them. Both requests stayed blocked
after HTTPS propagated. The timeout is a reproducer, not a confirmed trace
of the individual remote calls. RC 19 adds bounded read-only recovery for
the same grant and recorded hostname. See the [provider tests](../../tests/bunny_provider.rs).
See the [completed repeat](#rc-19-hosted-publication).

## Pre-1.0.0 stabilization

- **Hosted persistent TCP/UDP recovery (RC 20):** Persistent Anycast TCP (`31001`)
  and UDP (`31002`) routes resumed after connector recreation and host container
  replacement on the test host, then stayed closed after explicit release and
  another restart.
- **Kubernetes controller withdrawal, status clearing, and macOS identity:**
  Verified against a real Kind Kubernetes 1.35 cluster with Gateway API 1.6.
  The controller forwarded HTTP through a `ClusterIP` Service, reported
  `Programmed=True`, stopped forwarding on Gateway listener withdrawal via
  `Snapshot::Restricted`, and cleared the route's published status to
  `Accepted=False` / `Programmed=False` (`PolicyDenied`). Fixed the RBAC status
  example in [controllers.md](../controllers.md) to include `get` alongside `patch`,
  and replaced Linux `/proc/self` UID lookup in [keyfile.rs](../../src/identity/keyfile.rs)
  with `rustix::process::geteuid()`.
- **Independent live Terraform deployment acceptance (RC 20 + fixes):**
  Verified GitHub artifact attestation on `bunny-hole-deployment.tar.gz`
  (`refs/tags/1.0.0-rc.20`), ran offline checks (`terraform test` 30/30,
  `check_contract.py`, `test_contract.py` 31/31, `test_workflows.py` 19/19),
  and ran a full independent live deployment on Bunny (`DE`, `test.fridlund.dev`):
  targeted bootstrap → Pull Zone import/adoption → policy & Bunny DNS convergence
  → Bunny-managed TLS convergence → zero-drift `terraform plan -detailed-exitcode`
  → 9 live HTTPS probes (management `/healthz`, `/readyz`, `/.well-known/bunny-hole`,
  `/.well-known/bunny-hole/quic`, `/`, `/api/v1/owner/overview` 401; application
  `/`, `/.well-known/bunny-hole`, `/api/v1/owner/overview` 404; `Cache-Control: no-store`,
  `cdn-cache: MISS`) → verified `prevent_destroy` → clean `terraform destroy`
  of all 8 resources. Live testing caught and fixed two bugs: (1) Bunny Magic
  Containers HTTP `/healthz` probes send a pod-IP `Host` header, fixed in
  [server.rs](../../src/api/server.rs) by allowing IP-literal/`localhost` `Host`
  on `/healthz` and `/livez` for local/private management peers only, and
  (2) `BunnyWay/bunnynet` `0.18.2` returns `"b-cdn.net"` for `cdn_domain`,
  normalized to `"<name>.b-cdn.net"` in [locals.tf](../../templates/bunny-deployment/terraform/locals.tf),
  [main.tf](../../templates/bunny-deployment/terraform/main.tf), and
  [outputs.tf](../../templates/bunny-deployment/terraform/outputs.tf).
- **Atomic persistent HTTP route replacement (schema v8):** Implemented 2-stage
  zero-downtime replacement for persistent HTTP routes keeping the same exact
  hostname under an active automatic exact-HTTP grant, with transactional
  `route_reservations` ownership transfer ([v8.sql](../../src/store/v8.sql)),
  live registry swap, controller integration, behavior tests
  ([sessions.rs](../../tests/sessions.rs), [grants.rs](../../tests/grants.rs),
  [controllers.rs](../../tests/controllers.rs), [client/tests.rs](../../src/client/tests.rs)),
  and mutation witnesses in [check-rust.sh](../../scripts/check-rust.sh).
