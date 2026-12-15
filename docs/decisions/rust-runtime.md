# ADR 0002 — Own the tunnel runtime in Rust

Accepted on 2026-12-12 for a new project with no deployed users.

## Context

One developer may run several CLI tunnels alongside an API server. Compose and
Kubernetes can change individual routes while other services are streaming. The
[Compose controller](https://github.com/zimme/bunny-hole/blob/dc85f84/apps/compose/controller.ts) replaces its FRP child when the
route set changes. The [library](https://github.com/zimme/bunny-hole/blob/dc85f84/apps/connector/library.ts) also requires a
separate executable. These boundaries complicate independent route lifetimes and
packaging.

## Decision

Build the new host and connector in Rust without FRP. Own admission, route changes,
stream cancellation, datagram associations and disconnect cleanup. Use maintained
libraries for TLS, QUIC, WebSocket and HTTP. Keep the
[single socket owner](bunny-hole-edge-routing.md) in one Magic Container instance and
one region with durable identity and SQLite policy.

Use Bunny CDN for management and web traffic. Design for HTTP, TCP and UDP from the
first protocol revision. Use separately authorized Anycast mappings for direct TCP and
UDP. Preserve the application's own authentication. The
[RFC](../rfcs/0001-rust-tunnels.md) proposes discovery, dashboard, transport and
deployment details. Those details remain open to testing.

## Alternatives and costs

FRP already implements multiplexing and multiple proxy types. Reloading its
configuration would be cheaper initially and still leave a plugin, two session owners
and a separate process to package and supervise. A custom HTTP-only transport would need
a separate design for unreliable datagrams.

The project takes responsibility for interoperability, resource bounds, upgrades,
cross-platform binaries, dependency review and operational recovery. Measure these with
representative traffic. No performance gain is assumed.

## Starting point

Start with a clean wire protocol, CLI, state schema and deployment contract. There is no
installed base to migrate. Exclude FRP negotiation, compatibility shims and old state
import. Reuse relevant behavior tests as specifications. The Deno implementation remains
available in Git history at `dc85f84`. Existing released artifacts stay immutable.
Define a new public contract before publishing anything.
