# Bunny Hole

Bunny Hole exposes a local service through a host you control. The `bunny-hole` CLI
runs the connector. `bunny-hole-host` serves the dashboard and forwards traffic.
Both ship together from one [Cargo package](Cargo.toml). Use matching versions.

**Evaluation status.** On one Bunny Magic Container, [hosted checks](docs/plan/handoff.md#rc-15-trusted-device-tests)
verified HTTPS, SSE, a WebSocket echo on an opted-in hostname, and TCP and UDP
echoes on specific Anycast mappings. [RC 19](docs/plan/handoff.md#rc-19-hosted-publication)
also published a fresh hostname through Bunny DNS and managed HTTPS.
Provisioning requires scoped credentials. These observations cover one deployment.
[RC 20](docs/plan/handoff.md#rc-20-hosted-recovery) restored a persistent HTTP
route after connector recreation and host restart. Declarative controllers
have local process tests with synthetic discovery data.
See [local checks](docs/development.md),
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
phrase and choose an access preset before confirming with a passkey.

- **Trusted** selects the displayed endpoints for one year of automatic access.
  These include configured WebSocket hostnames and public TCP and UDP ports.
  If the host offers a [trusted HTTP zone](docs/provisioning.md), review
  that checkbox carefully. It lets the device pick new names in that zone
  without another passkey prompt. Otherwise add provisioned names explicitly.
- **Restricted** lets you select exact names and ports, require confirmation,
  change limits or approve the identity alone.

Both presets start with temporary routes to loopback destinations. Trusted allows
each route to run for up to seven days. The owner can adjust the limits.
Existing exact permissions never expand automatically. To extend an
approved device, expand its row and choose **Add access**. The device row shows
its active grant count and any requests waiting for review. Expand a grant to
inspect its limits or revoke it. **Devices to review** filters the list to
pending enrollments and devices with outstanding requests.
Existing grants keep their original limits. Revoke a device to end its access.
Enable [automatic Bunny DNS and HTTPS](docs/provisioning.md) once on the host
to publish new names without creating records or certificates by hand.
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
helper. The evaluation package pins the Linux x64 RC 16 binary. It requires a paired
connector and explicit RC opt-in. It has not been published to a registry.

## Further reading

- [Configuration](docs/configuration.md) and [deployment](docs/deployment.md)
- [Architecture](docs/architecture.md), [protocol](docs/protocol.md) and [threat model](docs/threat-model.md)
- [Development](docs/development.md), [work queue](docs/plan/README.md) and [versioning](docs/versioning.md)
- [Security reporting](SECURITY.md) and [licenses](THIRD_PARTY_NOTICES.md)
