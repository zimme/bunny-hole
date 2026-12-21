# Carrothole

Self-hosted, post-quantum encrypted tunnels over Bunny CDN. Expose local HTTP, TCP, and
UDP services for developer webhooks, homelab access, or enterprise backends with zero
public IP addresses.

Most users start by deploying their own Carrothole host from a **separate private
deployment repository** (built from the released `carrothole-deployment.tar.gz`
template), then install the CLI on developer machines or sidecars to expose services.

## Quick start with AI

Open any coding agent that supports `AGENTS.md` and `.agents/skills/` (Claude Code, Codex,
Cursor, GitHub Copilot, Gemini CLI, etc.) and paste a prompt — no manual downloads
required. Keep secrets out of the agent context; complete private login, credential, and
approval steps yourself.

1. **Set up your host (start in an empty folder):**
   > "Set up a Carrothole host for `<domain>` in region `<REGION>` following `https://github.com/zimme/carrothole` (`.agents/skills/carrothole-setup/SKILL.md`). Download and attest-verify `carrothole-deployment.tar.gz`, scaffold a separate private deployment repository, check if Bunny CLI is installed (ask before installing it if missing, and let me handle login privately), use Bunny Storage S3 state (or HCP Terraform), and pause before every live step."
2. **Expose a local service (once your host is live):**
   > "Use Carrothole (`https://github.com/zimme/carrothole`, `.agents/skills/carrothole/SKILL.md`) to expose local port `3000` as `api.<domain>`. Install the CLI if missing (with attestation verification), use `--json` and `--wait`, and pause if pairing or passkey approval is needed."

For agents without the repo checked out, the CLI provides offline structured guidance via
`carrothole instructions --json`.

See [agent-assisted deployment](docs/agent-assisted-deployment.md) for the exact
human/agent safety boundary.

## Quick start without AI

If someone else already runs your Carrothole host, skip straight to
[Step 2](#2-install-the-cli).

### 1. Set up your host (separate private repo)

Download and verify the attested deployment template, extract it, and copy
`carrothole-deployment/` into a **new private Git repository**:

```sh
version=VERSION # Replace with a published release tag (e.g. 1.0.0; -rc.N needs opt-in).
archive=carrothole-deployment.tar.gz
gh release download "$version" --repo zimme/carrothole --pattern "$archive"
gh attestation verify "$archive" --repo zimme/carrothole
mkdir my-deployment
tar -xzf "$archive" -C my-deployment
cd my-deployment/carrothole-deployment
bash scripts/setup.sh
```

Follow [`templates/bunny-deployment/README.md`](templates/bunny-deployment/README.md)
(Terraform or OpenTofu via `TF_BIN=tofu`; private Bunny Storage S3 backend by default,
or HCP Terraform via `backend.hcp.tf.example`) to bootstrap the host, adopt the two
Pull Zones, configure DNS/TLS, and complete
[owner bootstrap](docs/rfcs/0002-owner-bootstrap.md).

> **DNS note:** Bunny nameservers (and an existing Bunny DNS zone) are only required if
> you want Terraform/OpenTofu to manage DNS records or want automatic dynamic hostname
> provisioning (`auto-*.<domain>`). External DNS works with `dns_zone_domain = null`
> and `dns_zone_id = null` by creating CNAME/ALIAS records pointing to the two Bunny
> Pull Zone hostnames (`*.b-cdn.net`).

### 2. Install the CLI

All installers verify the release archive against `SHA256SUMS` before installing (set
`CARROTHOLE_VERIFY_ATTESTATION=1` to also verify GitHub SLSA provenance via `gh`).

**macOS (arm64) and Linux (amd64, arm64):**

```sh
curl -fsSL https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.sh | sh
```

**Windows (amd64, PowerShell):**

```powershell
irm https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.ps1 | iex
```

**Package managers (manifests attached to every release):**

- **Homebrew:** `carrothole.rb`
- **Scoop:** `carrothole.scoop.json`
- **Winget:** `winget-manifests.tar.gz` (`Zimme.Carrothole`)
- **Chocolatey:** `chocolatey-package.tar.gz`

**Docker & Kubernetes (multi-arch `linux/amd64` + `linux/arm64`):**

- Connector image: `ghcr.io/zimme/carrothole-connector:<version>` (includes `carrothole` and `carrothole-controller`)
- Host image: `ghcr.io/zimme/carrothole-host:<version>` (`linux/amd64`)
- See [controllers](docs/controllers.md) for declarative Docker Compose and Kubernetes Gateway API setup.

### 3. Expose a local service

You need a live host, a local server (for example on port 3000), and an application
hostname such as `api.example.com` (or a [trusted HTTP zone](docs/provisioning.md) with
automatic Bunny DNS/HTTPS). Replace `example.com` with your domain.

```sh
export CARROTHOLE_STATE_DIR="$HOME/.carrothole"
mkdir -p "$CARROTHOLE_STATE_DIR"
chmod 700 "$CARROTHOLE_STATE_DIR"
carrothole login example.com
```

Verify the host fingerprint independently. In the dashboard, compare the pairing phrase
and choose an access preset before confirming with a passkey:

- **Trusted** selects the displayed endpoints for one year of automatic access,
  including configured WebSocket hostnames and public TCP/UDP ports. If the host offers
  a [trusted HTTP zone](docs/provisioning.md), enabling it lets the device request new
  names in that zone without another passkey prompt.
- **Restricted** lets you pick exact names and ports, require per-route confirmation,
  adjust limits, or approve the identity alone.

Teams can manage multiple owner passkeys from the dashboard's **Owner passkeys** section
(removing the last remaining passkey is refused to prevent lockout).

Start the connector and open a route:

```sh
carrothole status
carrothole connector --wss
```

In another terminal with the same state directory:

```sh
carrothole http 3000 --name api --wait --json
```

Run `carrothole stop <request-id>` to release the route.

## Start here by role

| Perspective | Goal | Entry point |
| --- | --- | --- |
| **Tunnel consumer** (AI agent, dev, homelab, app team) | Expose a local port, webhook, Compose stack, or Kubernetes route through an existing host | [`.agents/skills/carrothole/SKILL.md`](.agents/skills/carrothole/SKILL.md), [Install the CLI](#2-install-the-cli), [controllers](docs/controllers.md) |
| **Host operator / team admin** (human or deployment agent) | Deploy/upgrade a Carrothole host, configure DNS/TLS, manage team passkeys, or back up state | [`.agents/skills/carrothole-setup/SKILL.md`](.agents/skills/carrothole-setup/SKILL.md), [deployment](docs/deployment.md), [agent-assisted deployment](docs/agent-assisted-deployment.md), [operations](docs/operations.md) |
| **Contributor / maintainer** (coding agent or dev) | Modify Rust code, dashboard, CI, release workflow, or deployment template | [`AGENTS.md`](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [development](docs/development.md) |
| **Security reviewer / auditor** | Review trust boundaries, PQ cryptography, wire protocol, and supply chain | [architecture](docs/architecture.md), [protocol](docs/protocol.md), [threat model](docs/threat-model.md) |

**Security model.** Carrothole runs on a single Bunny Magic Container with hybrid
post-quantum security (`X25519MLKEM768` TLS 1.3 key exchange, legacy TLS 1.0/1.1
disabled, and hybrid `Ed25519 + ML-DSA-65` identities and signatures), exact-host HTTPS
with SSE, zero-downtime atomic persistent HTTP origin replacement, opted-in WebSocket,
TCP, and UDP routes, persistent HTTP recovery, declarative Compose and Kubernetes
Gateway API controllers, team multi-passkey management in the dashboard, and optional
scoped integrated Bunny DNS/HTTPS (`ForceSSL=true`).

## Further reading

- [Configuration](docs/configuration.md) and [deployment](docs/deployment.md)
- [Controllers](docs/controllers.md), [operations](docs/operations.md), and [provisioning](docs/provisioning.md)
- [Architecture](docs/architecture.md), [protocol](docs/protocol.md), and [threat model](docs/threat-model.md)
- [Development](docs/development.md) and [versioning](docs/versioning.md)
- [Security reporting](SECURITY.md) and [licenses](THIRD_PARTY_NOTICES.md)
