---
name: carrothole-setup
description: Scaffold, review, and guide a consumer through a credential-safe Carrothole GitOps deployment using the repository template, Terraform, or the Bunny dashboard.
---

# Carrothole consumer setup

Use this skill for deploying, adopting, reviewing, or operating a released Carrothole
template on Bunny Magic Containers. If the task modifies application code, protocol
behavior, release artifacts, or repository CI, switch to `tunnel-protocol`,
`bunny-deployment`, or `github-actions` instead.

## Read first

Read `AGENTS.md`, `docs/architecture.md`, `docs/protocol.md`, `docs/threat-model.md`,
`docs/deployment.md`, and (when present) `docs/agent-assisted-deployment.md` and the
template `README.md`. Load only the reference needed for the task:

- [workflow.md](references/workflow.md) — staged Terraform/dashboard procedure,
  enrollment, Kubernetes secret handling, rollback, and stop conditions;
- [handoff-schema.md](references/handoff-schema.md) — sanitized handoff format for
  pausing or resuming;
- [review-checklist.md](references/review-checklist.md) — attacker, operator, and
  supply-chain audit checklist.

## Modes

1. **Scaffold:** when starting from an empty folder, fetch the selected release's `carrothole-deployment.tar.gz` from `zimme/carrothole`, verify it with `gh attestation verify` before extracting, initialize a separate private deployment repo (ask before creating any remote GitHub repo), fill non-secret variables only, run offline checks, and produce a reviewable plan; do not apply.
2. **Provision/review:** use Terraform/OpenTofu for modeled resources. Check whether `bunny` (Bunny CLI) is installed; if missing, ask whether to install it or use the Bunny dashboard instead. When Bunny CLI is used, pause for the human to log in privately and use only the explicitly authorized profile without reading or printing API keys. Human performs all private steps.
3. **Resume:** accept only a sanitized handoff matching [handoff-schema.md](references/handoff-schema.md); reject anything containing secrets or state.
4. **Audit:** run [review-checklist.md](references/review-checklist.md) without touching live resources.

## Non-negotiable boundaries

- **Releases:** default to stable `MAJOR.MINOR.0`. Lowercase `MAJOR.MINOR.0-rc.N` requires
  explicit evaluation opt-in (`allow_release_candidate=true`). Verify the GitHub
  attestation on `carrothole-deployment.tar.gz` before extraction and pin the host image
  by immutable `sha256:` digest. Never use `latest`, branches, or local builds.
- **Topology:** one region, one host instance, one persistent volume (`/data`, state in
  `/data/state`), one active connector per enrollment. Management/WSS on port `8080`,
  exact application routes on port `8081`. WebSockets enabled only on management; caching
  and retries disabled on both Pull Zones; legacy TLS 1.0/1.1 disabled (`tls_support = []`).
  No wildcards, no direct public transport port. Loopback origins unless explicitly opted
  into the documented private-network exception.
- **Identity:** `owner_public_key` is the 64-hex SHA-256 commitment printed by
  `carrothole owner-init`. Never request or accept Bunny API keys, backend/registry
  credentials, owner/device private keys, passkey responses, connector configs,
  Kubernetes Secrets, session tokens, raw Terraform state, or binary plans.
- **Two-stage Pull Zone adoption:** target only `bunnynet_compute_container_app.host` at
  bootstrap, import both generated Pull Zones, commit exact generated IDs/names from
  `bootstrap_handoff` (names are replacement-only), converge policy/DNS with
  `enable_hostname_tls=false`, verify DNS propagation, then enable hostname TLS in a
  separate reviewed apply. Bind GitHub applies to the reviewed commit SHA and canonical
  plan digest; never upload plans or state as artifacts.
- **IaC & state:** works with both Terraform and OpenTofu (`TF_BIN=tofu`) using the
  committed lockfile (`registry.terraform.io/bunnyway/bunnynet`). Default remote state
  uses a private Bunny Storage Zone S3 backend (`backend.tf.example`; never attach a Pull
  Zone; optional OpenTofu client-side state encryption). HCP Terraform remains supported
  via `backend.hcp.tf.example` (Execution mode: Local).
- **Approvals:** PR checks stay read-only and secret-free. Require fresh explicit approval
  before every `terraform plan` (real backend), `apply`, import, DNS/TLS/CDN change,
  image replacement, rollback, revocation, or destroy.
