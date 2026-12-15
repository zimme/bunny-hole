# Architecture

One region has one host process and a durable private volume for host identity and
SQLite state. Live sessions belong to that process. Restarting it drops every session.
See the [routing evidence](decisions/bunny-hole-edge-routing.md) and
[runtime decision](decisions/rust-runtime.md).

| Connection | Destination | Role |
| --- | --- | --- |
| Browser or CLI over HTTPS | Management listener | Dashboard, discovery, signed operations |
| CLI connector over WSS | Management upgrade endpoint | Inner TLS session through the CDN |
| CLI connector over direct QUIC | Separate reachable UDP socket | Alternative transport for a private lab |
| Viewer over HTTPS | Application listener | Exact hostname lookup and streaming HTTP |

The host admits one active session per enrollment. An accepted request associates the
route with an authorized device. The connector selects the local origin. Viewers cannot
supply an upstream address. See [protocol](protocol.md) and [configuration](configuration.md).
