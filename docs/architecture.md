# Architecture

One region has one host process and a durable private volume for host identity and
SQLite state. Live sessions belong to that process. Restarting it drops every session.
See the [routing evidence](decisions/carrothole-edge-routing.md) and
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
DNS this needs no publisher. For automatic publication the host runs one [Bunny API client](provisioning.md)
on a dedicated thread. It rechecks active grants and session generation before
each call, with no network operation under the host database lock. The private
publication ledger survives restarts. Only the matching live lease can go from
pending to serving. Existing static routes do not wait on this client.

For stronger isolation the [standalone publisher](provision-worker.md) instead
holds the credential outside the host and uses a separate child DNS zone.
