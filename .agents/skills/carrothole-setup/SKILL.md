---
name: carrothole-setup
description: Scaffold, validate, deploy, and upgrade a declarative Carrothole host using carrothole.json, the hidden carrothole --initial-setup operator command, and the pull-based Bunny Edge Script GitOps reconciler.
---

# Carrothole consumer setup

Use this skill for deploying, adopting, reviewing, validating, or upgrading a
declarative Carrothole host on Bunny Magic Containers. If the task modifies application
code, protocol behavior, release artifacts, or repository CI, switch to
`tunnel-protocol`, `bunny-deployment`, or `github-actions` instead.

## Read first

Read `AGENTS.md`, `docs/architecture.md`, `docs/protocol.md`, `docs/threat-model.md`,
`docs/deployment.md`, and `templates/bunny-deployment/README.md`. Load references as
needed:

- [workflow.md](references/workflow.md): Day-0 setup, Day-1+ GitOps, upgrades, and
  rollback;
- [handoff-schema.md](references/handoff-schema.md): sanitized handoff format for
  pausing or resuming;
- [review-checklist.md](references/review-checklist.md): attacker, operator, and
  supply-chain audit checklist.

## Sparse-prompt intake

When the user gives a short prompt (for example, `"Set up Carrothole on example.com"`),
inspect local tools (`carrothole`, `bunny`, `gh`) and existing repo state first (never
printing secrets), then ask **once** in a single compact confirmation proposing sensible
defaults:

- `domain`: `<domain>` (management at `carrothole.<domain>`)
- `region`: Bunny Magic Containers region code (for example `SE` or `DE`)
- `channel`: `stable` (`MAJOR.MINOR.0`); ask about `rc` (`MAJOR.MINOR.0-rc.N`) only when
  evaluating a pre-release
- `bunny` CLI profile to authorize (for example `zimme`)
- GitHub deployment repository (`<owner/repo>`, private by default; pass `--public-repo`
  if public)

Once approved:

1. Install the verified `carrothole` CLI binary if missing
   (`install.sh` with `CARROTHOLE_VERIFY_ATTESTATION=1`; pass
   `CARROTHOLE_VERSION=<version>` when installing a pre-release `-rc.N` tag since
   `/releases/latest` only returns stable releases).
2. Run `carrothole --initial-setup` with the approved arguments. Do **not** ask to
   install OpenTofu or Terraform, do **not** create an S3 state Storage Zone, and do
   **not** add Bunny API keys to GitHub.
3. After `--initial-setup` finishes and the deployment repo is pushed, probe
   `https://carrothole.<domain>/healthz` and
   `https://carrothole.<domain>/.well-known/carrothole`. If `pending_tls` is non-empty,
   check `dig +short NS <domain>` before assuming DNS is not delegated; if Bunny's
   nameservers are already active, retry
   `carrothole --deploy carrothole.json --bunny-profile <profile>` once to finish TLS
   issuance and `ForceSSL`.

## Post-setup handoff to the user

Once live verification passes, give the user concise step-by-step instructions for:

1. **Backing up the offline owner key:** back up `~/.config/carrothole/offline-owner`
   privately offline, and keep `~/.config/carrothole` out of any dotfiles repo.
2. **Claiming ownership (registering the first owner passkey):**
   - Open `https://carrothole.<domain>`, expand **Register the first owner passkey**,
     and click **Create registration challenge**.
   - In a private terminal, run `carrothole owner-passkey` (no extra env var needed).
   - Paste the single-line challenge JSON, compare the displayed host fingerprint, type
     `yes`, and paste the returned one-time signature back into the browser form to
     register the passkey.
   - Click **Continue with passkey** to sign in.
3. **Pairing a device and exposing a local service:**
   - Run `carrothole login <domain>` in a private terminal, verify the host fingerprint
     and pairing phrase, and approve the device in the dashboard.
   - Start `carrothole connector` and expose a local service (for example
     `carrothole http 3000`).

For Day-1+ config changes and upgrades in the deployment repo, recommend CalVer tags
(`YYYY.MM.DD` or `YYYY.MM.DD.N` for same-day deploys; SemVer tags are also accepted)
while `carrothole.json` pins Carrothole's SemVer `version` and `image_digest`.

## Hidden operator commands

Everyday `carrothole --help` stays focused on tunneling. Operator commands are:

- **Full Day-0 setup (scaffold + Bunny host + pull-based Edge Script GitOps):**
  `carrothole --initial-setup --domain <domain> --region <REGION> --bunny-profile <profile> --repo <owner/repo> --json`
  (optional flags: `--channel rc --version <ver>`, `--digest <sha256:...>`,
  `--public-repo`, `--skip-github-token`, `--skip-webhook`, `--no-gitops`,
  `--scaffold-only`, `--no-browser`, `--owner-state-dir <path>`).
- **Offline manifest validation (secret-free):**
  `carrothole --validate carrothole.json --json`
- **Read-only live plan:**
  `carrothole --deploy carrothole.json --plan --bunny-profile <profile> --json`
- **Manual convergence:**
  `carrothole --deploy carrothole.json --plan-hash <sha256:...> --bunny-profile <profile> --json`
- **Rotate private-repo GitHub read token:**
  `carrothole --initial-setup --set-github-token --bunny-profile <profile> --repo <owner/repo>`

## Leak-free secret boundary

- All secret generation (`POST /apikey/scoped`, random `GITHUB_WEBHOOK_SECRET`),
  encrypted write-only Edge Script secret uploads, GitHub webhook registration (via
  `gh api --input -` stdin), and private-repo `GITHUB_READ_TOKEN` capture (one-shot
  loopback browser form or echo-off TTY prompt) happen inside the compiled
  `carrothole` binary.
- Never run secret-producing shell commands (`bunny config show`,
  `bunny storage zones credentials`, or raw `POST /apikey/scoped` in shell).
- Never query, inspect, or use any Bunny CLI profile other than the single profile
  explicitly authorized by the user.
- GitHub holds only public `carrothole.json` and the webhook URL/HMAC secret; zero
  Bunny API keys live in GitHub.
- The running Carrothole host container holds zero `MagicContainers.Update` permissions.
- Every release `version` must be paired with its SLSA-verified `image_digest`.
- Reject any handoff containing secrets or private keys; use only
  [handoff-schema.md](references/handoff-schema.md).
