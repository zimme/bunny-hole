# Bunny Hole

Self-hosted, post-quantum encrypted tunnels over Bunny CDN. Expose local HTTP, TCP, and
UDP services for developer webhooks (such as 46elks or Stripe), homelab access, or
enterprise backends with zero public IP addresses.

## Start here by role

| Perspective | Goal | Entry point |
| --- | --- | --- |
| **Tunnel consumer** (AI agent, dev, homelab, app team) | Expose a local port, webhook, Compose stack, or Kubernetes route through an existing host | [`.agents/skills/bunny-hole/SKILL.md`](.agents/skills/bunny-hole/SKILL.md), [Install the CLI](#install-the-cli), [controllers](docs/controllers.md) |
| **Host operator / team admin** (human or deployment agent) | Deploy/upgrade a Bunny Hole host, configure DNS/TLS, manage team passkeys, or back up state | [`.agents/skills/bunny-hole-setup/SKILL.md`](.agents/skills/bunny-hole-setup/SKILL.md), [deployment](docs/deployment.md), [agent-assisted deployment](docs/agent-assisted-deployment.md), [operations](docs/operations.md) |
| **Contributor / maintainer** (coding agent or dev) | Modify Rust code, dashboard, CI, release workflow, or deployment template | [`AGENTS.md`](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [development](docs/development.md) |
| **Security reviewer / auditor** | Review trust boundaries, PQ cryptography, wire protocol, and supply chain | [architecture](docs/architecture.md), [protocol](docs/protocol.md), [threat model](docs/threat-model.md) |

**Security model.** Bunny Hole runs on a single Bunny Magic Container with hybrid
post-quantum security (`X25519MLKEM768` TLS 1.3 key exchange, legacy TLS 1.0/1.1
disabled, and hybrid `Ed25519 + ML-DSA-65` identities and signatures), exact-host HTTPS
with SSE, zero-downtime atomic persistent HTTP origin replacement, opted-in WebSocket,
TCP, and UDP routes, persistent HTTP recovery, declarative Compose and Kubernetes
Gateway API controllers, team multi-passkey management in the dashboard, and optional
scoped integrated Bunny DNS/HTTPS (`ForceSSL=true`).

## For AI agents

- **Use Bunny Hole to expose a service:** follow [`.agents/skills/bunny-hole/SKILL.md`](.agents/skills/bunny-hole/SKILL.md) and pass `--json` (plus `--wait` on route commands) for structured output.
- **Deploy or upgrade a Bunny Hole host:** follow [`.agents/skills/bunny-hole-setup/SKILL.md`](.agents/skills/bunny-hole-setup/SKILL.md).
- **Offline CLI instructions:** run `bunny-hole instructions --json` (or `bunny-hole instructions`).

## Install the CLI

All installers verify the release archive against `SHA256SUMS` before installing (set
`BUNNY_HOLE_VERIFY_ATTESTATION=1` to also verify GitHub SLSA provenance via `gh`).

**macOS (arm64) and Linux (amd64, arm64):**

```sh
curl -fsSL https://raw.githubusercontent.com/zimme/bunny-hole/main/scripts/install.sh | sh
```

**Windows (amd64, PowerShell):**

```powershell
irm https://raw.githubusercontent.com/zimme/bunny-hole/main/scripts/install.ps1 | iex
```

**Package managers (manifests attached to every release):**

- **Homebrew:** `bunny-hole.rb`
- **Scoop:** `bunny-hole.scoop.json`
- **Winget:** `winget-manifests.tar.gz` (`Zimme.BunnyHole`)
- **Chocolatey:** `chocolatey-package.tar.gz`

**Docker & Kubernetes (multi-arch `linux/amd64` + `linux/arm64`):**

- Connector image: `ghcr.io/zimme/bunny-hole-connector:<version>` (includes `bunny-hole` and `bunny-hole-controller`)
- Host image: `ghcr.io/zimme/bunny-hole-host:<version>` (`linux/amd64`)
- See [controllers](docs/controllers.md) for declarative Docker Compose and Kubernetes Gateway API setup.

## Expose a local service

You need a [configured host](docs/deployment.md), a local server (for example on port
3000), and an application hostname such as `api.example.com` (or a trusted HTTP zone
with automatic Bunny DNS/HTTPS). Replace `example.com` with your domain.

```sh
export BUNNY_HOLE_STATE_DIR="$HOME/.bunny-hole"
mkdir -p "$BUNNY_HOLE_STATE_DIR"
chmod 700 "$BUNNY_HOLE_STATE_DIR"
bunny-hole login example.com
```

Verify the host fingerprint independently. In the dashboard, compare the pairing phrase
and choose an access preset before confirming with a passkey:

- **Trusted** selects the displayed endpoints for one year of automatic access,
  including configured WebSocket hostnames and public TCP/UDP ports. If the host offers
  a [trusted HTTP zone](docs/provisioning.md), enabling it lets the device request new
  names in that zone without another passkey prompt.
- **Restricted** lets you pick exact names and ports, require per-route confirmation,
  adjust limits, or approve the identity alone.

Teams can register and manage multiple owner passkeys directly from the dashboard's
**Owner passkeys** section (removing the last remaining passkey is refused to prevent
lockout).

Start the connector and open a route:

```sh
bunny-hole status
bunny-hole connector --wss
```

In another terminal with the same state directory:

```sh
bunny-hole http 3000 --name api --wait --json
```

Run `bunny-hole stop <request-id>` to release the route.

## Further reading

- [Configuration](docs/configuration.md) and [deployment](docs/deployment.md)
- [Controllers](docs/controllers.md), [operations](docs/operations.md), and [provisioning](docs/provisioning.md)
- [Architecture](docs/architecture.md), [protocol](docs/protocol.md), and [threat model](docs/threat-model.md)
- [Development](docs/development.md) and [versioning](docs/versioning.md)
- [Security reporting](SECURITY.md) and [licenses](THIRD_PARTY_NOTICES.md)
