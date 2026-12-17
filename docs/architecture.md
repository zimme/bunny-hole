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

## Optional HTTP publication

The single host owns sessions and exact hostname bindings. An owner may grant a
device temporary loopback HTTP access within a configured zone. For preconfigured
DNS this needs no publisher. For new DNS names a [separate worker](provision-worker.md)
polls the host using a pinned key, checks signed live routes and manages a dedicated
child DNS zone and application Pull Zone. Its outage delays publication without
changing ingress authority. The host never receives the worker's Bunny credentials.
