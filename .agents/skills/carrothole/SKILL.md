---
name: carrothole
description: Expose local HTTP, TCP, or UDP services through Carrothole for webhooks, dev APIs, homelab services, or declarative Docker Compose / Kubernetes deployments.
---

# Using Carrothole (AI-agent guide)

Use this skill when a user asks to make a local port or service publicly reachable via Carrothole (webhook testing, temporary dev preview, homelab access, or declarative Compose/K8s publishing). To deploy or audit a Carrothole *host* itself, use `carrothole-setup`.

## 1. Check installation

```sh
command -v carrothole && carrothole --version --json
```

If missing, install the native binary for the platform (all installers verify `SHA256SUMS`; set `CARROTHOLE_VERIFY_ATTESTATION=1` to also verify GitHub SLSA provenance via `gh`):

- **macOS (arm64) / Linux (amd64, arm64):** `curl -fsSL https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.sh | sh`
- **Windows (amd64, PowerShell):** `irm https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.ps1 | iex`
- **Homebrew (in-repo tap):** `brew tap zimme/carrothole https://github.com/zimme/carrothole && brew install zimme/carrothole/carrothole`
- **Scoop (Windows):** `scoop install https://github.com/zimme/carrothole/releases/download/<version>/carrothole.scoop.json`
- **Docker / Compose / Kubernetes:** `ghcr.io/zimme/carrothole-connector:<version>` (multi-arch `linux/amd64` + `linux/arm64`, also includes `carrothole-controller`)

## 2. Check pairing & connector state

Always pass `--json` so output is structured and unambiguous. State defaults to `~/.config/carrothole` (or `$XDG_CONFIG_HOME/carrothole` on Unix; `%APPDATA%\carrothole` on Windows), and `CARROTHOLE_STATE_DIR` overrides it if needed.

```sh
carrothole status --json
```

- **If unpaired or pending:** pause and ask the human to run `carrothole login <domain>` (optionally with `--label <name>`) in their own interactive terminal, independently verify the host fingerprint, and approve the device in the owner dashboard with the exact grants needed (e.g., `trustedHttpZone` for automatic dev subdomains, or exact HTTP hostnames / TCP / UDP ports). **Never** request or handle passkeys, private keys, Bunny API keys, or offline owner proofs.
- **If active, check connector:** make sure one foreground `carrothole connector` (tries QUIC if advertised and falls back to WSS; or pass `--wss` / `--quic`) is running using the same state directory.

## 3. Expose a service (webhooks, dev APIs, homelab)

Use `--wait --json` so the CLI automatically waits for DNS/TLS provisioning (and starts approved persistent routes) before returning:

```sh
# Temporary HTTP webhook or API preview
carrothole http 3000 --name webhook-test --wait --json

# Persistent HTTP service
carrothole http 8080 --name media --persistent --wait --json

# Homelab TCP or UDP service (requires explicit host grant and Anycast mapping)
carrothole tcp 25565 --public-port 25565 --wait --json
carrothole udp 3784 --public-port 3784 --wait --json
```

Read `number`, `requestId`, `state`, and `binding` (e.g. `https://webhook-test.example.com`) from the JSON response. Only hand out the public URL after `state` is `"serving"` or `"listening"` and `ok` is `true`.

To list active tunnels on the running connector:

```sh
carrothole list --json
```

## 4. Tear down temporary tunnels

Always release temporary tunnels once testing finishes (prefer `requestId` in automation; monotonic tunnel numbers are also accepted):

```sh
carrothole stop <request-id-or-number> --json
# Or stop every active tunnel:
carrothole stop --all --json
```

## 5. Declarative production & homelab routes

For long-lived Compose or Kubernetes services (zero-downtime atomic HTTP origin replacement, automatic withdrawal), use `carrothole-controller` with Compose labels or Kubernetes Gateway API objects. See `docs/controllers.md`.

## Safety boundaries

- Origins default to loopback (`127.0.0.1`). Private-network origins require explicit opt-in and a matching owner grant.
- Never ask for or log Bunny API keys, owner keys, offline proofs, passkey responses, cookies, or Terraform state.
- Never bypass fingerprint verification or owner approval.
