---
name: bunny-hole
description: Expose local HTTP, TCP, or UDP services through Bunny Hole for webhooks (e.g. 46elks, Stripe), dev APIs, homelab services, or declarative Docker Compose / Kubernetes deployments.
---

# Using Bunny Hole (AI-agent guide)

Use this skill when a user asks to make a local port or service publicly reachable via Bunny Hole (webhook testing, temporary dev preview, homelab access, or declarative Compose/K8s publishing). To deploy or audit a Bunny Hole *host* itself, use `bunny-hole-setup`.

## 1. Check installation

```sh
command -v bunny-hole && bunny-hole --version --json
```

If missing, install the native binary for the platform (all installers verify `SHA256SUMS`; set `BUNNY_HOLE_VERIFY_ATTESTATION=1` to also verify GitHub SLSA provenance via `gh`):

- **macOS (arm64) / Linux (amd64, arm64):** `curl -fsSL https://raw.githubusercontent.com/zimme/bunny-hole/main/scripts/install.sh | sh`
- **Windows (amd64, PowerShell):** `irm https://raw.githubusercontent.com/zimme/bunny-hole/main/scripts/install.ps1 | iex`
- **Package manager manifests (attached to each GitHub Release):** `bunny-hole.rb` (Homebrew), `bunny-hole.scoop.json` (Scoop), `winget-manifests.tar.gz` (Winget), `chocolatey-package.tar.gz` (Chocolatey) — use these with a local install or tap; do not assume an external public tap/registry is already published.
- **Docker / Compose / Kubernetes:** `ghcr.io/zimme/bunny-hole-connector:<version>` (multi-arch `linux/amd64` + `linux/arm64`, also includes `bunny-hole-controller`)

## 2. Check pairing & connector state

Always pass `--json` so output is structured and unambiguous. Ensure `BUNNY_HOLE_STATE_DIR` points to the user's private absolute state directory (mode `0700` on Unix; owner-only ACL on Windows).

```sh
bunny-hole status --json
```

- **If unpaired or pending:** pause and ask the human to run `bunny-hole login <domain>` in their own interactive terminal, independently verify the host fingerprint, and approve the device in the owner dashboard with the exact grants needed (e.g., `trustedHttpZone` for automatic dev subdomains, or exact HTTP hostnames / TCP / UDP ports). **Never** request or handle passkeys, private keys, Bunny API keys, or offline owner proofs.
- **If active, check connector:** make sure one foreground `bunny-hole connector --wss` (or direct QUIC `bunny-hole connector`) is running using the same `BUNNY_HOLE_STATE_DIR`.

## 3. Expose a service (webhooks, dev APIs, homelab)

Use `--wait --json` so the CLI automatically waits for DNS/TLS provisioning (and starts approved persistent routes) before returning:

```sh
# Temporary HTTP webhook / API (e.g., 46elks, Stripe, mobile testing)
bunny-hole http 3000 --name webhook-test --wait --json

# Persistent HTTP service
bunny-hole http 8080 --name media --persistent --wait --json

# Homelab TCP or UDP service (requires explicit host grant and Anycast mapping)
bunny-hole tcp 25565 --public-port 25565 --wait --json
bunny-hole udp 3784 --public-port 3784 --wait --json
```

Read `requestId`, `state`, and `binding` (e.g. `https://webhook-test.example.com`) from the JSON response. Only hand out the public URL after `state` is `"serving"` or `"listening"` and `ok` is `true`.

## 4. Tear down temporary tunnels

Always release temporary tunnels once testing finishes:

```sh
bunny-hole stop <request-id> --json
```

## 5. Declarative production & homelab routes

For long-lived Compose or Kubernetes services (zero-downtime atomic HTTP origin replacement, automatic withdrawal), use `bunny-hole-controller` with Compose labels or Kubernetes Gateway API objects. See `docs/controllers.md`.

## Safety boundaries

- Origins default to loopback (`127.0.0.1`). Private-network origins require explicit opt-in and a matching owner grant.
- Never ask for or log Bunny API keys, owner keys, offline proofs, passkey responses, cookies, or Terraform state.
- Never bypass fingerprint verification or owner approval.
