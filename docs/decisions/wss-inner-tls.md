# WSS fallback uses an inner TLS session

Accepted · 2026-12-13 · Owner decision

## Context

The connector reaches the host over QUIC on an Anycast port, directly. The WSS fallback
instead uses the management hostname behind the Bunny CDN
([RFC 0001](../rfcs/0001-rust-tunnels.md)). The CDN terminates the outer TLS connection
and opens a new one to the host. The session handshake binds the device proof to a TLS
exporter, so the connector and host would derive different values over WSS and every
proof would fail. The CDN can also read and relay everything inside the outer TLS.

## Decision

Inside the WebSocket byte stream, the connector opens a TLS 1.3 session to the host. It
authenticates the host with the same pinned certificate or `TrustRoot` that QUIC uses,
from first pairing. The session transcript binds to the inner session's exporter. Yamux runs
over the inner TLS stream.

- No new certificates or keys. Bunny keeps managing the public outer certificate for
  browsers and the dashboard.
- No public CA is involved: a public CA would let any mis-issued certificate for the
  domain impersonate the host.
- No new dependency: rustls is already in the tree.
- Cost: one extra round trip when a WSS session opens, and a second encryption layer on
  fallback traffic only.

## Rejected

- Binding to host-chosen per-connection values: the CDN could read all fallback traffic
  and relay a session to another party.
- Noise inside the WebSocket: similar protection, but a second cryptographic stack to
  review.

## Consequence

The CDN sees only ciphertext of the inner session and connection metadata. The WSS
listener in `src/wss` must not treat the outer TLS exporter as a channel binding.
