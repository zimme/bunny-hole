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

- [workflow.md](references/workflow.md): staged Terraform/dashboard procedure,
  enrollment, Kubernetes secret handling, rollback, and stop conditions;
- [handoff-schema.md](references/handoff-schema.md): sanitized handoff format for
  pausing or resuming;
- [review-checklist.md](references/review-checklist.md): attacker, operator, and
  supply-chain audit checklist.

## Modes

1. **Scaffold:** when starting from an empty folder, fetch the selected release's `carrothole-deployment.tar.gz` from `zimme/carrothole`, verify it with `gh attestation verify` before extracting, initialize a separate private deployment repo (ask before creating any remote GitHub repo), fill non-secret variables only, run offline checks, and produce a reviewable plan; do not apply.
2. **Provision/review:** use Terraform or OpenTofu (`TF_BIN=tofu`) for modeled resources. Proactively offer the Bunny CLI (`bunny`) whenever it is installed; if missing, ask whether to install it or use the Bunny dashboard instead. For personal private repositories without GitHub Enterprise required deployment reviewers, default to the solo local private-terminal OpenTofu/Terraform path in the template `README.md`. Human performs all private credential steps.
3. **Resume:** accept only a sanitized handoff matching [handoff-schema.md](references/handoff-schema.md); reject anything containing secrets or state.
4. **Audit:** run [review-checklist.md](references/review-checklist.md) without touching live resources.

## Sparse-prompt intake

When the user gives a short prompt (for example, `"Set up Carrothole on example.com"`),
inspect local tools (`gh`, `bunny`, `tofu`/`terraform`, `carrothole`) and existing repo
state first, then ask **once** in a single compact confirmation proposing sensible
non-secret defaults (`carrothole.<domain>`, `application_name`,
`application_hostnames = []`, `dns_zone_domain = <domain>`, OpenTofu with a private
Bunny Storage S3 backend). Mention the execution tradeoff upfront in two lines: on a
personal private repo without GitHub Enterprise required deployment reviewers, the user
can choose either local private-terminal OpenTofu/Terraform (installs `tofu` or
`terraform` locally) or manual `workflow_dispatch` in GitHub Actions without a second
reviewer.

Bundle all safe non-secret actions under one clear confirmation (for example, "Reply
`go` with region and bunny profile to proceed"):

1. Download, SLSA-verify (`gh attestation verify`), and extract
   `carrothole-deployment.tar.gz`, then fill non-secret config.
2. Install the verified `carrothole` CLI binary (`install.sh` with
   `CARROTHOLE_VERIFY_ATTESTATION=1`, zero secrets) if missing.
3. Use the authorized `bunny` profile (with `jq`-filtered output only) to query
   `public_ghcr_registry_id` and create the missing DNS zone (`--no-import`) and
   private S3 state Storage Zone (`--tier hdd --s3 --no-link --force`, no Pull Zone).

Only block on true decisions:

- **Release channel:** only ask when opting into a lowercase `-rc.N` candidate (`allow_release_candidate=true`);
- **Region:** Bunny Magic Containers region code (for example `DE` or `SE`);
- **Bunny CLI profile and go-ahead:** which `--profile <name>` is authorized for the bundled non-secret lookups and zone creations above; and
- **`owner_public_key`:** the 64-hex public commitment from `carrothole owner-init` (or confirm scaffolding with a placeholder first).

Do not repeat the same multi-part questionnaire across turns.

## Bunny CLI workflow

When `bunny` is installed, pause for the human to run `bunny login` privately if needed,
then use only the explicitly authorized `--profile <name>`.

**Safe agent actions (always pipe JSON output through `jq` to non-secret fields only):**

- **DNS zone lookup and NS check:**
  `bunny dns zones list -p <profile> -o json | jq '[.[] | {Id, Domain}]'` and
  `bunny dns zones nameservers <domain> -p <profile>`
- **Create a missing DNS zone (with approval):**
  `bunny dns zones create <domain> --no-import -p <profile> -o json | jq '{Id, Domain, Nameserver1, Nameserver2}'`
- **Global `public_ghcr_registry_id` lookup:**
  `bunny api GET /mc/registries -p <profile> | jq '[(.items // .)[] | select(.displayName == "GitHub Public") | {id, displayName}]'`
- **Create a private S3 state Storage Zone without a Pull Zone (with approval):**
  `bunny storage zones create <name> --region <REGION> --tier hdd --s3 --no-link --force -p <profile> -o json | jq '{Id, Name, Region}'`
  (use uppercase `--region`, for example `SE` or `DE`; the S3 endpoint URL in
  `backend.tf` uses lowercase, for example `https://se-s3.storage.bunnycdn.com`; never
  pass `--pull-zone`, `--domain`, `--connection`, or `--save-env`)

**Forbidden agent actions:**

- Never run `bunny config show`, `bunny storage zones credentials`, or `bunny apps deploy`
  (modeled Carrothole resources stay in OpenTofu/Terraform).
- Never read or print any API key or storage zone password, and never run
  secret-producing pipes inside an agent shell (errors or debug output leak into
  transcripts).

**Private terminal commands to always give the human for human-only steps:**

- Offline owner identity (paste back only the 64-hex public commitment):
  `CARROTHOLE_STATE_DIR="$HOME/.carrothole-owner" carrothole owner-init`
- Load S3 state credentials into the private local OpenTofu/Terraform shell without
  clipboard or `.env` files:
  `eval "$(bunny storage zones credentials <name> --connection s3 --format env --show-secret -p <profile>)"`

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
