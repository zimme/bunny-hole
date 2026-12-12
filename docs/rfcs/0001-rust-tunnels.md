# RFC 0001 — Dynamic tunnels and device approval

Draft · 2026-12-12 · [Runtime ADR](../decisions/rust-runtime.md)

This is the target product. See the checklist below for implemented behavior. Examples
use reserved domains. No existing deployment, credential, port or wire format must
survive the reset.

## One login address

An owner chooses a domain such as `example.com`. Leave the apex available for their
website. Put the dashboard, HTTPS API and connector WSS upgrade on
`bunny-hole.example.com:443` behind a management CDN endpoint. Reserve that hostname
against all application grants. Use a separate public CDN endpoint for exact application
hostnames so untrusted applications never share the dashboard origin.

For `bunny-hole login example.com`, fetch a public descriptor at
`https://bunny-hole.example.com/.well-known/bunny-hole` first. Only authoritative name
absence permits trying the same path on the apex. A timeout, certificate error,
redirect, missing path or malformed response stops discovery. Explicit HTTPS URLs select
one origin. Never send credentials during discovery. Show the origin and key fingerprint
for first pairing, pin both, and never rediscover silently on reconnect. An apex website
may link to the dashboard. Avoid redirect-based identity selection and path sharing with
unrelated website code.

## Publication

| Request                         | Public binding               | Connector destination   |
| ------------------------------- | ---------------------------- | ----------------------- |
| `http 3000 --name api`          | CDN HTTPS on api.example.com | loopback HTTP port 3000 |
| `tcp 22 --public-port 2222`     | Anycast TCP port 2222        | loopback TCP port 22    |
| `udp 27015 --public-port 30000` | Anycast UDP port 30000       | loopback UDP port 27015 |

A local port never implies permission to open the same public port. Allocate omitted
public ports only from available, mapped and explicitly granted slots. Reserve protocol
and port together, exclude infrastructure ports, and reject conflicts atomically.
Advertise the actual Anycast address or a separate exact DNS name. DNS cannot split a
single hostname by destination port.

[Bunny's endpoints](https://bunny.net/docs/magic-containers/endpoints) separate CDN and
direct Anycast traffic. Direct traffic lacks Bunny CDN DDoS protection. Require explicit
opt-in, connection, byte and datagram budgets, idle expiry and abuse controls. Verify
quotas, address stability, mapping updates and restart effects before enabling dynamic
allocation. Start with provisioned mappings.

For web routes use one exact label under the selected zone by default. No wildcard or
nested domain is required. Reserve the name, check for foreign DNS or CDN ownership,
register the public hostname, publish DNS, request
[managed TLS](https://bunny.net/docs/cdn/ssl-setup), then verify the public endpoint.
Report progress and retry transient failures with bounded backoff. Never advertise
readiness early. Record each resource ID and intent before advancing. Reconcile
ambiguous outcomes by reading back state. Never delete unowned records or let stale work
publish a revoked route. Retain reserved names during disconnections and quarantine
released names against immediate reuse.

## Dashboard and policy

The [offline interaction preview](../previews/dashboard.html) uses synthetic data. Begin
with server-rendered Rust HTML and small same-origin forms. Authenticate owners with
user-verified passkeys. Use host-only secure cookies, short sessions, origin and CSRF
checks, no caching, a restrictive content security policy and fresh approval of
sensitive changes. Display the immutable approval request and bind the proof to the
host, device key, policy revision, request and expiry.

- **Active** shows live, authorized routes, including active persistent routes.
- **Persistent** includes offline reservations, their device and last activity.
- **Approvals** separates pending device registrations from route requests. Show
  verification phrase, protocol, public endpoint, local destination, private-network
  consent, lifetime and consequences before confirmation.
- **Devices** shows grants, expiration, connection, revocation and an audit history
  without tokens, private keys or request contents.

Require owner approval for every new device or cluster. Default deny. Each device has
explicit grants for allowed names or protocol and port ranges, lifetimes, target scope
and quotas. A matching grant can allow automatic publication or require confirmation for
each exact route. No match means deny. Require separate consent for private networks. A
device approval alone never publishes a service. Ask again for changed bindings.
Revocation invalidates pending work, live streams and datagram associations. An offline
reservation must never forward. Keep application viewer authentication independent.

Example policy for a laptop allows automatic temporary HTTP on one development name,
requires owner confirmation for persistent TCP on 2222 and denies UDP. A cluster may
automatically reconcile only service names approved in advance.

## Session and transport

Keep one authenticated connector per enrollment. Prove device key possession using a
fresh Ed25519 challenge and bind host admission to the negotiated transport, identity
and session. Fence every route change with a session generation. Reject stale work after
replacement. Never replay a request whose delivery is uncertain. Only a current grant
and an active local mapping permit dispatch. The connector independently validates each
destination.

Evaluate QUIC streams for HTTP and TCP and bounded QUIC datagrams for UDP. WSS on the
management CDN is the fallback for reliable streams. No fallback on identity failure.
Report UDP unavailable if datagrams cannot be negotiated. Reserve the native QUIC
listener separately on Anycast with verified TLS. Test packet size limits, return-path
association, idle expiry and peer isolation. HTTP includes streaming, SSE with idle
deadlines, and a distinct WebSocket upgrade policy. Test each before claiming support.

CLI and optional npm clients should share one local connector through a user-restricted
socket. Renew temporary leases while callers live. Expire abandoned leases on the host.
Compose labels and Kubernetes Gateway API objects declare persistent routes. Apply
deltas without restarting unrelated streams. An unavailable discovery source cannot
authorize deletion.

## Infrastructure and agent boundaries

Terraform owns the app, volume, endpoints, management DNS and zone policy. A separate
provisioning worker may manage dedicated application DNS records, hostnames and TLS
after explicit operator authorization. Never give the internet-facing host, connector or
agent a Bunny management key. Verify
[selected resource scopes](https://bunny.net/docs/account/scoped-api-keys) including
hostname-based certificate issuance. Zone permissions can affect unrelated records.
Prefer a dedicated zone. If isolation is insufficient, use reviewed provisioning instead
of broadening the key.

Agents prepare public configuration, offline checks and sanitized handoffs. A human
controls private credential setup and approves live operations. Piping a token through
an agent-controlled command still crosses that boundary. Use a private terminal or a
reviewed protected workflow. Keep credentials, state and plans out of logs, artifacts
and chat. See the existing [handoff guidance](../agent-assisted-deployment.md) for
safety principles.

## Implementation tracker

Use the [work queue](../plan/README.md) for individual assignments, dependencies and
verification. This checklist tracks product outcomes.

Link a test and change for each completed item. Record unknown platform behavior as
pending until a separately authorized experiment supplies evidence. Keep decisions in
ADRs, evolving contracts in RFCs and implementation evidence in the relevant PR.
Supersede changed decisions with a linked ADR.

- [x] Define and test
      [in-memory device approval, exact route consent and revocation](../../src/lib.rs).
      This model assumes an authenticated caller and trusted clock. It does not publish
      routes.
- [ ] Render active and persistent routes and pending approvals. Test escaping, empty
      states, keyboard navigation and stale confirmations.
- [ ] Establish Rust CI, locked dependencies, mutation tests and artifact checks.
- [ ] Implement discovery and enrollment. Test hostile redirects, changed pins, expired
      challenges and concurrent replacement.
- [ ] Persist policy and leases. Race allocation, revocation and restart.
- [ ] Exercise HTTP, TCP and UDP over real local transports with cancellation,
      backpressure, bounded queues, offline failures and concurrent isolation.
- [ ] Connect the dashboard to authenticated actions and audit records.
- [ ] Integrate CLI, Compose and Kubernetes. Test simultaneous changes and discovery
      failure against the real host. Evaluate optional npm packaging.
- [ ] Verify DNS, TLS, Anycast and recovery on authorized infrastructure. Record costs
      and limitations. Publish only verified capabilities.
