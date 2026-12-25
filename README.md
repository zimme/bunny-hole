# Carrothole

Self-hosted, post-quantum encrypted tunnels over Bunny CDN. Expose local HTTP, TCP, and
UDP services for developer webhooks, homelab access, or enterprise backends with zero
public IP addresses.

Most users start by deploying their own Carrothole host from a **separate private
deployment repository** (built from the released `carrothole-deployment.tar.gz`
template), then install the CLI on developer machines or sidecars to expose services.

## Quick start with AI

Open any coding agent that supports `AGENTS.md` and `.agents/skills/` (Claude Code, Codex,
Cursor, GitHub Copilot, Gemini CLI, etc.) and paste a prompt:

1. **Set up your host (start in an empty folder):**
   > "Set up a Carrothole host for `<domain>` in region `<REGION>` using `https://github.com/zimme/carrothole`."
2. **Expose a local service (once your host is live):**
   > "Expose local port `3000` as `api.<domain>` using Carrothole (`https://github.com/zimme/carrothole`)."

To install the skills directly into your coding agent ahead of time:

```sh
npx skills add zimme/carrothole
```

The agent picks up [`AGENTS.md`](AGENTS.md) and the matching skill
([`carrothole-setup`](.agents/skills/carrothole-setup/SKILL.md) or
[`carrothole`](.agents/skills/carrothole/SKILL.md)) from the repository, or offline CLI
guidance via `carrothole instructions --json`. If starting in an empty folder without a
local clone, fetch `AGENTS.md` and `.agents/skills/carrothole-setup/SKILL.md` directly
via `gh api` or `https://raw.githubusercontent.com/zimme/carrothole/main/...`. Keep
secrets out of the agent context and complete private login, credential, and approval
steps yourself (see [agent-assisted deployment](docs/agent-assisted-deployment.md)).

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

All installers verify the release archive against `SHA256SUMS` before installing. Set
`CARROTHOLE_VERSION=<tag>` to pin a version or install a `-rc.N` pre-release, and set
`CARROTHOLE_VERIFY_ATTESTATION=1` to also verify GitHub SLSA provenance via `gh`.

**macOS (arm64) and Linux (amd64, arm64):**

```sh
curl -fsSL https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.sh | sh
```

**Homebrew (macOS arm64, Linux amd64/arm64):**

```sh
brew tap zimme/carrothole https://github.com/zimme/carrothole
brew install zimme/carrothole/carrothole
```

**Windows (amd64, PowerShell):**

```powershell
irm https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.ps1 | iex
```

**Scoop (Windows):**

```powershell
scoop install https://github.com/zimme/carrothole/releases/download/<version>/carrothole.scoop.json
```

<details>
<summary>Docker and Kubernetes images</summary>

- **Connector image (multi-arch `linux/amd64` + `linux/arm64`):** `ghcr.io/zimme/carrothole-connector:<version>` (includes `carrothole` and `carrothole-controller`)
- **Host image (`linux/amd64`):** `ghcr.io/zimme/carrothole-host:<version>`
- See [controllers](docs/controllers.md) for declarative Docker Compose and Kubernetes Gateway API setup.

</details>

### 3. Expose a local service

You need a live host, a local server (for example on port 3000), and an application
hostname such as `api.example.com` (or a [trusted HTTP zone](docs/provisioning.md) with
automatic Bunny DNS/HTTPS). Replace `example.com` with your domain.

```sh
carrothole login example.com
```

State defaults to `~/.carrothole` (or `$XDG_STATE_HOME/carrothole` on Unix;
`%LOCALAPPDATA%\carrothole` on Windows). Pass `--label <name>` to customize the device
name shown in the dashboard, or set `CARROTHOLE_STATE_DIR` to use a different directory.

Verify the host fingerprint independently. In the dashboard, compare the pairing phrase
and choose an access preset before confirming with a passkey:

- **Trusted:** grants one year of automatic access for the displayed endpoints (and any
  [trusted HTTP zone](docs/provisioning.md) the host offers).
- **Restricted:** lets you pick exact names and ports, require per-route confirmation,
  adjust limits, or approve the identity alone.

Teams can manage multiple owner passkeys in the dashboard under **Owner passkeys** (see
[team passkey management](docs/operations.md#team-passkey-management)).

Start the connector (auto-selects QUIC when reachable, otherwise falls back to WSS; pass
`--wss` or `--quic` to force one):

```sh
carrothole status
carrothole connector
```

In another terminal:

```sh
carrothole http 3000 --name api --wait
# Output: #1 serving api.example.com (req_0123abcd...)
```

List active tunnels and their numbers with `carrothole list` (or `ls`). Numbers are
never reused after a tunnel stops, so closing `#1` never shifts `#2`. Check or close a
tunnel using either its number or its full `req_...` ID:

```sh
carrothole list
carrothole status 1
carrothole stop 1
# Or close all active tunnels at once:
carrothole stop --all
```

Add `--json` to any command for machine-readable output (used by scripts and AI agents).

## Security model

Carrothole runs on a single Bunny Magic Container with hybrid post-quantum security
(`X25519MLKEM768` TLS 1.3 key exchange, legacy TLS 1.0/1.1 disabled, and hybrid
`Ed25519 + ML-DSA-65` identities and signatures), exact-host HTTPS with SSE,
zero-downtime atomic persistent HTTP origin replacement, opted-in WebSocket, TCP, and UDP
routes, persistent HTTP recovery, declarative Compose and Kubernetes Gateway API
controllers, team multi-passkey management in the dashboard, and optional scoped
integrated Bunny DNS/HTTPS (`ForceSSL=true`).

## Documentation

- **Deploy & operate:** [deployment](docs/deployment.md), [configuration](docs/configuration.md), [operations](docs/operations.md), [provisioning](docs/provisioning.md), [agent-assisted deployment](docs/agent-assisted-deployment.md), [`carrothole-setup` skill](.agents/skills/carrothole-setup/SKILL.md)
- **Use & automate:** [controllers](docs/controllers.md) (Docker Compose & Kubernetes), [`carrothole` skill](.agents/skills/carrothole/SKILL.md)
- **Architecture & security:** [architecture](docs/architecture.md), [protocol](docs/protocol.md), [threat model](docs/threat-model.md), [security reporting](SECURITY.md)
- **Contribute:** [`AGENTS.md`](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), [development](docs/development.md), [versioning](docs/versioning.md), [licenses](THIRD_PARTY_NOTICES.md)
