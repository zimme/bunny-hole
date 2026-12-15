# Bunny Hole

Bunny Hole exposes a local service through a host you control. The `bunny-hole` CLI
runs the connector. `bunny-hole-host` serves the dashboard and forwards traffic.
Both ship together from one [Cargo package](Cargo.toml). Use matching versions.

**Evaluation status.** [Hosted tests](docs/plan/handoff.md#rc-11-hosted-evaluation)
verified temporary HTTPS and SSE through a WebSocket connector on one Bunny Magic
Container. An opt-in viewer WebSocket echo succeeded on one exact hostname.
Public TCP, UDP, general WebSocket support, persistent forwarding, automatic
DNS provisioning, Compose label discovery and Kubernetes reconciliation remain
outside the hosted support claim. See [local checks](docs/development.md),
[controllers](docs/controllers.md), [operations](docs/operations.md) and
[provisioning limits](docs/provisioning.md).
The Docker Compose files here are for development and testing.

## Try a temporary HTTP tunnel

Build with `cargo build --locked --release --bins` and add `target/release` to PATH.
You need a [configured host](docs/deployment.md), a local HTTP server on port 3000,
and an application hostname such as `api.example.com` provisioned separately from
`bunny-hole.example.com`. Replace the example domain with yours.

```sh
export BUNNY_HOLE_STATE_DIR="$HOME/.bunny-hole"
mkdir -p "$BUNNY_HOLE_STATE_DIR"
chmod 700 "$BUNNY_HOLE_STATE_DIR"
bunny-hole login example.com
```

Verify the host fingerprint independently. In the dashboard, compare the pairing
phrase, select `api.example.com` and approve the device with automatic access.
You can include TCP and UDP ports in that same passkey prompt. Destinations
stay on loopback. The owner can require confirmation or approve without access.
Run `bunny-hole instructions` for offline setup and operating guidance.

```sh
bunny-hole status
bunny-hole connector --wss
```

Keep the connector running. In another terminal with the same state directory, run
`bunny-hole http 3000 --name api`. Wait for forwarding to start before visiting
`https://api.example.com`. Run `bunny-hole stop <request-id>` to release it.
See the [local test guide](docs/development.md#local-http-check) for current limits.

## Node.js

The [optional npm client](npm/README.md) includes a CLI and a `tunnel(port, { name })`
helper. The evaluation package pins the Linux x64 RC 11 binary. It requires a paired
connector and explicit RC opt-in. It has not been published to a registry.

## Further reading

- [Configuration](docs/configuration.md) and [deployment](docs/deployment.md)
- [Architecture](docs/architecture.md), [protocol](docs/protocol.md) and [threat model](docs/threat-model.md)
- [Development](docs/development.md), [work queue](docs/plan/README.md) and [versioning](docs/versioning.md)
- [Security reporting](SECURITY.md) and [licenses](THIRD_PARTY_NOTICES.md)
