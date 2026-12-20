# Host configuration

Supply the following environment variables to `bunny-hole-host` for the CDN evaluation.
The [image smoke test](../compose.test.yaml) has disposable state and a public test key.
Never deploy that fixture.

| Variable | Example or requirement |
| --- | --- |
| `BUNNY_HOLE_DOMAIN` | `example.com` |
| `BUNNY_HOLE_OWNER_PUBLIC_KEY` | 64-hex SHA-256 commitment to the hybrid `Ed25519 + ML-DSA-65` owner key from [bootstrap](rfcs/0002-owner-bootstrap.md) |
| `BUNNY_HOLE_STATE_DIR` | `/data/state` on persistent private storage writable by UID 65532 |
| `BUNNY_HOLE_MANAGEMENT_LISTEN` | `0.0.0.0:8080` |
| `BUNNY_HOLE_APPLICATION_LISTEN` | `0.0.0.0:8081` |
| `BUNNY_HOLE_PUBLIC_HTTP` | `true` only after separating application traffic |
| `BUNNY_HOLE_QUIC_LISTEN` | `127.0.0.1:7443` for WSS only |
| `BUNNY_HOLE_QUIC_AUTHORITY` | `quic.example.com:7443` for certificate identity |
| `BUNNY_HOLE_QUIC_EPHEMERAL` | `true` to generate the session certificate at startup |

For local forwarding, opt in with `BUNNY_HOLE_TCP_LOOPBACK=true` or
`BUNNY_HOLE_UDP_LOOPBACK=true`. These listeners bind only to 127.0.0.1.
UDP requires negotiated QUIC datagrams. Each route needs an exact protocol
and authorized public port. Neither setting configures provider ingress.

For public IPv4 testing, set `BUNNY_HOLE_PUBLIC_TCP_PORTS=31001` and
`BUNNY_HOLE_PUBLIC_UDP_PORTS=31002` on the host. Each variable accepts exact
comma-separated decimal ports from 1024 through 65535. Omit unused variables.
Duplicates, ranges, management, application and QUIC listener ports, and
simultaneous loopback mode for the same protocol are rejected at startup.
Configure matching external and container ports on Anycast separately. A device
still needs a grant for the protocol and port. Starting an approved route binds
all IPv4 interfaces, including any network that can bypass the provider.
The CLI reports the host port. Test public reachability independently.

See the [transport options](development.md#connector-check) for direct QUIC.
Keep each device's state directory private and separate from the host and owner.

## Application WebSocket upgrades

Set `BUNNY_HOLE_WEBSOCKET_HOSTS` to an exact comma-separated list such as
`api.example.com,events.example.com` to allow WebSocket upgrades on those routes.
Omit it to deny upgrades. Wildcards, duplicates, the management hostname, blank values
and more than 128 names fail startup. Each name still requires an active HTTP lease.
The application CDN must independently pass upgrades. The deployment template keeps
that switch disabled pending hosted acceptance. Connector WSS works independently.

## Optional trusted HTTP names

Set `BUNNY_HOLE_TRUSTED_HTTP_ZONE` to the site domain for preconfigured
names or [integrated Bunny DNS and HTTPS](provisioning.md), or one delegated child for isolated publishing. Existing devices need
**Add access** and a fresh passkey approval. Set `BUNNY_HOLE_PROVISION_PUBLIC_KEY`
only for a [dedicated worker](provision-worker.md). Leave both unset for exact
grants only. A serving lease means forwarding is active. Public DNS and TLS
can take longer or fail independently. Back up the stopped host before the
schema 7 upgrade. Restore the matching backup and binary for rollback.
