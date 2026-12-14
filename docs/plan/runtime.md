# Rust transport and data plane plan

This plan breaks the greenfield transport into small, independently reviewable Rust
changes. No ticket implements FRP or imports its wire format. Platform integrations,
DNS, CDN configuration and public Anycast listeners remain separate work. The host
supplies verified admission and session generation (A05), active route leases (A06), and
the route model in `src/lib.rs`; transport code must treat these as authoritative.

## Shared contracts and limits

Use a private `transport` module with typed `SessionId`, `Generation`, `RouteId`,
`StreamId` and `AssociationId`; constructors validate wire values. One session actor
owns admission binding, generation checks, route dispatch, stream/association registries
and shutdown. Each stream task owns its connector-side target socket and bounded copy
loops. Route changes affect only matching route tasks. Revocation, generation
replacement and shutdown cancel owned work and await its cleanup. Do not retry an open
or forwarded request after delivery becomes uncertain.

Use maintained Rust TLS, QUIC, WebSocket and HTTP crates, pinned in `Cargo.lock` and
reviewed with the selected versions in the implementation PR. Keep protocol framing and
limits crate-independent. Avoid unsafe code. Start with explicit configurable caps:
maximum control/frame size, concurrent streams, per-session streams, queued bytes,
datagram size/rate, idle time, and handshake/operation deadlines. Reject oversize input
before allocation; use bounded channels and propagate backpressure. Limits must have
conservative defaults and tests at limit, over limit, and under concurrent load. Do not
silently fragment or claim datagram reliability.

QUIC uses TLS-authenticated sessions with bidirectional streams for HTTP and TCP and
negotiated bounded datagrams for UDP. WSS is a reliable-stream fallback for HTTP and TCP
only; report UDP unavailable when datagrams are absent. Fallback is allowed only after
transport capability negotiation, never after identity, admission, or policy failure.
Management WSS and application HTTP origins remain separate. HTTP routing uses only
exact admitted hostnames; forwarding headers are sanitized at ingress. WebSocket upgrade
is an explicit HTTP route capability. SSE remains a streaming response with bounded
queues and an idle deadline.

All tests use loopback listeners and generated ephemeral certificates/keys. Offline
integration tests must not require Bunny credentials, DNS, a CDN, Anycast, Compose, or
network access. Public endpoints and platform performance remain unverified until a
separately authorized acceptance exercise.

## Tickets

### R01 — Transport contracts and resource limits

**Depends on:** route model. Define the transcript with A05 before either end is wired.
Use synthetic session handles and lease fixtures until A05 and A06 are ready. **Cost:**
small (one module and unit tests).

Define the typed control messages, stream-open metadata, close reasons, capability
negotiation and limit configuration. Keep authenticated identity and route authorization
out of caller-supplied frame fields: bind them from A05/A06 context. Use versioned,
length-delimited frames and reject unknown mandatory fields, duplicate identifiers and
invalid protocol/address combinations. Document the first wire revision as internal and
unpublished.

**Tests:** round-trip every message; malformed/truncated/oversize frames; duplicate and
unknown IDs; unsupported versions/capabilities; zero and maximum limits; reject one over
each cap before allocating payload storage; no secret values in debug/error output.

**Handoff:** R02 and R03 consume only these contracts. R01 does not open sockets.

### R02 — QUIC session establishment and stream framing

**Depends on:** R01, A05. **Cost:** small to medium (QUIC endpoint plus loopback tests).

Implement the QUIC listener/client adapter using maintained TLS/QUIC crates. Bind the
handshake to the A05-verified admission, negotiated transport and current session
generation. Expose a transport-neutral reliable stream interface; enforce handshake and
idle deadlines, stream-count limits, bounded writes, and graceful close. Do not add a
public bind configuration or imply Bunny endpoint readiness.

**Tests:** local generated-cert handshake success; wrong/untrusted certificate,
identity/admission mismatch, expired admission and stale generation rejected; stream
open/close and simultaneous streams; connection loss during open and write; stalled
handshake timeout; peer reset; maximum and excess streams; bounded queued bytes and
backpressure; cancellation completes within deadline; credentials absent from logs.

**Handoff:** R04/R05 use the stream interface. R06 shares lifecycle cancellation.

### R03 — WSS reliable transport fallback

**Depends on:** R01, A05. **Cost:** small to medium (local TLS/WebSocket peer).

For the first WSS implementation use a maintained Yamux implementation over one binary
WebSocket byte stream. R01 owns the versioned subprotocol identifier and stream-open
format. O01 records the library and license. R03 owns the adapter. Require independent
half-close, reset and backpressure, bounded receive windows and a total queue cap. Test
that one blocked stream cannot stall unrelated streams. Fail this ticket if the library
cannot enforce the caps. Check the management authority, negotiated upgrade, binary
frames, ping and idle deadlines. Negotiate capabilities before data dispatch. Permit WSS
selection only when QUIC is unavailable and identity/admission are valid; never
downgrade after an authentication, certificate, policy or protocol error. Exclude UDP
from WSS capabilities.

**Tests:** local WSS stream round-trip; invalid TLS, origin, upgrade and oversized
frames; capability negotiation selects fallback only on transport unavailability;
identity and policy failures never fall back; reconnect does not replay uncertain stream
opens; ping timeout, close, cancellation, concurrent streams and bounded backpressure.

**Handoff:** same stream consumer API as R02; R07 tests both without public network.

**Local evidence.** The [WSS suite](../../tests/wss.rs) uses separate trust roots,
rejects incorrect inner certificates and bounds both the HTTP upgrade and the subsequent
inner TLS handshake. The latter permits 64 KiB of framed input including control frames.
The [session suite](../../tests/sessions.rs) verifies a signed admission over that
channel and replaces a live QUIC session only at bind. The connector executable must
still call the selection rule and implement reconnects. A successful local upgrade does
not establish CDN compatibility.

### R04 — TCP byte-stream forwarding

**Depends on:** R01, R02, A06. **Cost:** small (loopback echo target and forwarding
task).

For an active A06 TCP lease, open a QUIC reliable stream and connect only to its
validated connector target. Copy bytes in both directions with bounded buffers,
half-close propagation, per-stream cancellation and deadline. Route dispatch never
accepts a viewer-selected target or public port. A target connection failure closes the
stream without affecting siblings.

**Tests:** exact byte integrity for empty, small and multi-buffer payloads; target
refusal; client half-close; reset in each direction; slow reader backpressure; limit and
timeout boundaries; concurrent routes and same-route streams isolated; lease expiry,
revocation and generation replacement cancel only owned streams; cleanup awaited.

**Handoff:** R07 adds transport matrix and failure stress; route owners supply lease
events and cancellation token.

**Partial evidence.** The [TCP suite](../../tests/tcp.rs) forwards an admitted QUIC
stream to a loopback TCP target, checks byte integrity and half-close behavior and
exercises cancellation, slow reads and target refusal. [The pump](../../src/tcp.rs)
takes a single-use target derived from the exact policy authorization. Before shipping,
the runtime must connect the lease dispatch gate to the public listener, recheck the
session at dispatch and cancel owned streams on lease expiry or revocation. A synthetic
cancellation token alone does not demonstrate those lifecycle transitions.

The [loopback listener](../../src/api/server/listener.rs) verifies a local probe, checks
authorization and session generation before dispatch, and rechecks every half second.
The [connector](../../src/client/relay.rs) resolves a fixed 22-byte stream header (BHT1,
raw request ID, network-order ingress port) against its own short-lived local
registrations. The header carries no destination address. The
[paired client test](../../src/client/tests.rs) checks a two-way exchange and release.
This mode does not verify Bunny ingress. Lease renewal, durable cleanup after crashes
and public provisioning remain open.

### R05 — HTTP, SSE and WebSocket upgrade forwarding

**Depends on:** R01, R02, A06. **Cost:** medium (HTTP bridge and protocol behavior).

Land the HTTP bridge, SSE handling and WebSocket upgrade as three changes, each with
separate behavior tests. Preserve application authorization, cookies, multiple
Set-Cookie fields and redirects without following them. Strip internal and hop-by-hop
fields including Connection nominees and replace spoofable forwarding headers. Reject
ambiguous framing, forbidden methods and oversized bodies. Enforce verified TLS for
HTTPS origins, independent of public Host. Route HTTP by exact configured hostname and
active lease. Preserve streaming request and response bodies with bounded backpressure;
apply the shared header sanitation contract. Support SSE as a streaming response with
explicit idle deadlines. Support WebSocket only as an explicit route capability and
perform a validated upgrade; never tunnel arbitrary management-origin requests to
application routes. Do not advertise end-to-end HTTP/2.

**Tests:** exact host match, unknown host and host suffix/prefix confusion; blocked
spoofed, internal and hop-by-hop headers; streaming large body in both directions; SSE
event sequence, idle timeout and cancellation; upgrade allowed/denied by capability,
invalid handshake, close and backpressure; concurrent request isolation; response
disconnect and lease revocation; no forwarding after stale generation.

**Handoff:** R07 adds QUIC/WSS matrix. Keep CDN and public listener deployment out of
scope.

### R06 — UDP datagram associations

**Depends on:** R01, R02, A06. **Cost:** medium (association table and datagram tests).

Implement UDP only on negotiated QUIC datagrams. Key each bounded association to the
authenticated session generation, active route lease and peer; validate association
ownership on every packet. Enforce datagram size/rate, association count, idle expiry
and return-path isolation. A missing datagram capability yields an explicit unavailable
result; never send UDP over WSS or silently convert it to a stream.

**Tests:** request/reply association, peer isolation and cross-session rejection;
oversized and malformed datagrams; queue/rate/count caps; idle expiry at boundary; late
return packet after expiry/revocation/replacement dropped; QUIC without datagrams
reports unavailable; WSS never selected for UDP; cancellation removes association and
awaits socket cleanup.

**Handoff:** R07 performs combined-protocol isolation and load checks. Dynamic public
port allocation and Anycast mapping are not part of this ticket.

### R07 — Session lifecycle, replacement and failure integration

**Depends on:** R02–R06, A05, A06. **Cost:** medium (offline end-to-end harness).

Join transport adapters to the single session actor. It validates generation and lease
before dispatch, owns child tasks, applies route deltas without restarting unrelated
streams, and closes all children on replacement, revoke, disconnect or shutdown. Keep
explicit state transitions and bounded cancellation; do not retry ambiguous delivery.

**Tests:** offline host and connector with real loopback QUIC and WSS; HTTP, SSE,
WebSocket, TCP and UDP where negotiated; overlapping route updates while sibling streams
remain live; connector replacement rejects late old-generation opens and packets; revoke
during connect, copy, SSE and UDP; disconnect/restart and shutdown during each awaited
step; partial target connect and transport loss; no duplicate delivery after reconnect;
all owned tasks and sockets closed within deadline; no data crosses sessions/routes.

**Handoff:** supply behavior evidence links to RFC tracker. This is not the production
image Compose test or proof of public endpoint behavior.

### R08 — Transport limits and operational evidence

**Depends on:** R07. **Cost:** small (stress harness, metrics and docs).

Measure representative concurrent HTTP/TCP streams and bounded UDP traffic on local
fixtures. Expose non-sensitive counters for active sessions/streams/associations,
rejections by limit, bytes and close reasons; never expose keys, tokens, payloads or
destination details in logs. Document chosen defaults, measured resource use, known
limits and unverified platform assumptions. Keep defaults configurable within hard
maximums.

**Tests:** deterministic limit exhaustion and recovery; concurrent load stays within
memory/queue caps; metric labels are bounded and omit secrets/peer-controlled values;
shutdown under load completes within bound; offline suite runs without external
credentials or network.

**Handoff:** operator review decides whether measured budgets are suitable before any
separately authorized platform acceptance. No throughput claim without recorded
environment and method.

## Dependency order

`R01 → R02 → (R04, R05, R06)` and `R01 → R03`; then `R07 → R08`. R03 can proceed
alongside R02 after R01. R04–R06 may proceed independently after R02 and A06; R05/R06
must keep their protocol-specific authorization and exposure tests with their behavior.

## Local bridge evidence

The [HTTP bridge tests](../../tests/http_bridge.rs) cover an event delivered before the
origin finishes, application headers, internal header removal, exact authority, method
restrictions, header saturation and oversized declared responses. The caller must supply
a verified origin connection and revalidate the lease. Public WebSocket upgrades, a
production HTTPS origin adapter and hosted dispatch remain open.

The [client integration test](../../src/client/tests.rs) forwards a request through the
loopback application socket over authenticated QUIC, rejects a different hostname,
strips spoofed forwarding headers and delivers an event before the origin closes. The
connector accepts the HTTP stream marker only for a locally registered HTTP request. The
22-byte header contains `BHH1`, the raw 16-byte request ID and the big-endian value 80.
The connector chooses the destination from the local command. Both hops validate the
Host header and preserve the origin-form request target.

The [UDP bridge tests](../../tests/udp.rs) include loopback QUIC datagrams and a
connected local UDP origin. Association admission still belongs to the session owner. It
must recheck the route and generation before opening a socket and cancel workers on
revocation. The public UDP listener, viewer tuple mapping and hosted packet delivery
remain open. These tests make no claim about Bunny network support.
