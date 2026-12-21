# Host configuration

Supply these environment variables to `carrothole-host` (the
[deployment template](../templates/bunny-deployment/README.md) sets them for you).
The [image smoke test](../compose.test.yaml) uses disposable state and a public test key;
never deploy that fixture.

## Required host settings

| Variable | Example or requirement |
| --- | --- |
| `CARROTHOLE_DOMAIN` | `example.com` |
| `CARROTHOLE_OWNER_PUBLIC_KEY` | 64-hex SHA-256 commitment to the hybrid `Ed25519 + ML-DSA-65` owner key from [bootstrap](rfcs/0002-owner-bootstrap.md) |
| `CARROTHOLE_STATE_DIR` | `/data/state` on persistent private storage writable by UID 65532 |
| `CARROTHOLE_MANAGEMENT_LISTEN` | `0.0.0.0:8080` |
| `CARROTHOLE_APPLICATION_LISTEN` | `0.0.0.0:8081` |
| `CARROTHOLE_PUBLIC_HTTP` | `true` only after separating application traffic |
| `CARROTHOLE_QUIC_LISTEN` | `127.0.0.1:7443` for WSS only |
| `CARROTHOLE_QUIC_AUTHORITY` | `quic.example.com:7443` for certificate identity |
| `CARROTHOLE_QUIC_EPHEMERAL` | `true` to generate the session certificate at startup |

Keep each device's state directory private and separate from the host and owner.
Back up the stopped host before upgrading; restore the matching backup and binary
together for rollback (see [operations](operations.md#private-state-backup-and-restore)).

## Advanced options

Leave all of these unset unless you need the capability.

### Automatic HTTP subdomains (trusted HTTP zone)

Set `CARROTHOLE_TRUSTED_HTTP_ZONE` to the site domain for preconfigured names or
[integrated Bunny DNS and HTTPS](provisioning.md), or to one delegated child zone for
isolated publishing. Existing devices need **Add access** and a fresh passkey approval
to use a newly enabled zone.

Set `CARROTHOLE_PROVISION_PUBLIC_KEY` only when running a
[dedicated provisioning worker](provision-worker.md). Leave both unset for exact
grants only. A serving lease means forwarding is active; public DNS and TLS can take
longer or fail independently.

### Application WebSocket upgrades

Set `CARROTHOLE_WEBSOCKET_HOSTS` to an exact comma-separated list (for example
`api.example.com,events.example.com`) to allow WebSocket upgrades on those application
routes. Omit it to deny upgrades.

Wildcards, duplicates, the management hostname, blank values, and more than 128 names
fail startup. Each name still requires an active HTTP lease, and the application CDN
must independently pass upgrades (the deployment template keeps that switch disabled
pending hosted acceptance). Connector WSS works independently.

### TCP and UDP routes

- **Local loopback testing:** opt in with `CARROTHOLE_TCP_LOOPBACK=true` or
  `CARROTHOLE_UDP_LOOPBACK=true`. These listeners bind only to `127.0.0.1` and do not
  configure provider ingress.
- **Public IPv4 / Anycast:** set `CARROTHOLE_PUBLIC_TCP_PORTS=31001` and
  `CARROTHOLE_PUBLIC_UDP_PORTS=31002`. Each accepts exact comma-separated decimal ports
  from 1024 through 65535. Duplicates, ranges, management/application/QUIC listener
  ports, and simultaneous loopback mode for the same protocol are rejected at startup.
  Configure matching external and container ports on Anycast separately.

Every TCP or UDP route still requires a host grant for the exact protocol and public
port, and UDP requires negotiated QUIC datagrams. Starting an approved public route
binds all IPv4 interfaces, including any network that can bypass the provider; test
public reachability independently. The CLI reports the assigned host port.

### Direct QUIC transport

See [transport options](development.md#connector-check) to run direct QUIC instead of
`connector --wss`.
