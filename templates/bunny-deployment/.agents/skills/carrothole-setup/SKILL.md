---
name: carrothole-setup
description: Configure, review, provision, verify, update, or retire this Carrothole GitOps deployment while keeping credentials outside the agent context.
---

# Carrothole deployment setup

Read `AGENTS.md`, `README.md`, tracked Terraform configuration and example files under
`terraform/` (including the provider lock file), and the
[sanitized handoff schema](references/handoff-schema.md) before acting. Do not read
Terraform state, plans, local `.tfvars` files, credentials, or other ignored artifacts.
This is a consumer infrastructure repository; do not modify Carrothole
application/protocol code or substitute an unpublished image.

## Modes

- **Scaffold or review:** inspect local tools (`gh`, `bunny`, `tofu`/`terraform`, `carrothole`) and existing repo state first. On a sparse prompt, ask once in one compact confirmation proposing non-secret defaults (`carrothole.<domain>`, `application_name`, `application_hostnames = []`, `dns_zone_domain = <domain>`, OpenTofu with a private Bunny Storage S3 backend) and note the execution tradeoff upfront in two lines (personal private repos lack GitHub Enterprise required deployment reviewers, so choose either local private-terminal OpenTofu/Terraform or manual `workflow_dispatch` without a second reviewer). Bundle safe non-secret steps in that single confirmation: scaffold and fill non-secret config, install the verified `carrothole` CLI binary (`install.sh` with `CARROTHOLE_VERIFY_ATTESTATION=1`) if missing, look up `public_ghcr_registry_id`, and create the missing DNS zone and private S3 state Storage Zone using `jq`-filtered output. Do not contact Bunny or a state backend without explicit authorization.
- **Bootstrap:** after explicit authorization, guide the human through the protected workflow (or the solo local private-terminal section in `README.md` for personal private repos) with `operation=bootstrap`, review it, and record its public commit and plan digest. A separately approved bootstrap creates the app, imports the automatically generated Pull Zones, prints `bootstrap_handoff`, and stops. Commit the handoff's actual generated Pull Zone IDs and names before a full plan: `name` is replacement-only in the pinned provider, so it is never routine cleanup. Never import a resource until its ID and ownership have been verified.
- **Plan or apply:** require a separate explicit approval for each operation. Use the protected default-branch workflows (or the solo local private-terminal OpenTofu/Terraform path when GitHub Enterprise required reviewers are unavailable). For workflows, enter the reviewed commit and canonical plan digest into apply; a mismatch requires a new plan and review. Never accept a PR-produced plan or upload a plan/state artifact.
- **Dashboard fallback:** give the exact fields from `README.md` when a provider or account feature cannot express them. Record the item as pending until the human returns non-sensitive evidence.
- **Operate:** update or roll back only to a released ComVer tag and matching digest. Enroll replacement keys before revocation. Destruction requires a separate private plan and explicit authorization; this repository intentionally has no destroy job.

## Bunny CLI workflow

Proactively offer `bunny` CLI whenever it is installed (ask to install it or use the
dashboard if missing). Pause for the human to run `bunny login` privately if needed,
then use only the explicitly authorized `--profile <name>`.

- **Safe agent actions (always pipe JSON through `jq` to non-secret fields only):**
  - DNS zone lookup and NS check: `bunny dns zones list -p <profile> -o json | jq '[.[] | {Id, Domain}]'`, `bunny dns zones nameservers <domain> -p <profile>`
  - Create a missing DNS zone (with approval): `bunny dns zones create <domain> --no-import -p <profile> -o json | jq '{Id, Domain, Nameserver1, Nameserver2}'`
  - Global `public_ghcr_registry_id` lookup: `bunny api GET /mc/registries -p <profile> | jq '[(.items // .)[] | select(.displayName == "GitHub Public") | {id, displayName}]'`
  - Create a private S3 state Storage Zone without a Pull Zone (with approval): `bunny storage zones create <name> --region <REGION> --tier hdd --s3 --no-link --force -p <profile> -o json | jq '{Id, Name, Region}'` (uppercase `--region` like `SE` or `DE`; lowercase S3 endpoint hostname in `backend.tf` like `https://se-s3.storage.bunnycdn.com`; never pass `--pull-zone`, `--domain`, `--connection`, or `--save-env`)
- **Forbidden agent actions:** never run `bunny config show`, `bunny storage zones credentials`, or `bunny apps deploy` (modeled resources stay in OpenTofu/Terraform), never print any API key or storage password, and never run secret-producing pipes in an agent shell.
- **Private terminal commands to always give the human for human-only steps:**
  - Offline owner identity (paste back only the 64-hex public commitment): `CARROTHOLE_STATE_DIR="$HOME/.carrothole-owner" carrothole owner-init`
  - Load S3 state credentials into the private local OpenTofu/Terraform shell: `eval "$(bunny storage zones credentials <name> --connection s3 --format env --show-secret -p <profile>)"`

## Credential boundary

Stable `MAJOR.MINOR.0` releases remain the default. An explicitly authorized RC
evaluation may use a published lowercase `MAJOR.MINOR.0-rc.N` release with matching
verified digest and `allow_release_candidate=true`. The release asset `carrothole-deployment.tar.gz` contains the `carrothole-deployment/`
template directory, `LICENSE`, and `release.json` with the exact `version`, `host_image`,
and `host_digest`. Verify its GitHub artifact attestation before extraction, then run
`bash scripts/setup.sh`. RC consent remains
false until deliberately configured. Never infer deployment readiness from a candidate
tag or from public configuration alone.

Never ask for, read, display, store, transform, or handle a Bunny API key, S3 state or
HCP/backend credential, registry token, owner private key, passkey response, connector
config, device key, Kubernetes Secret, session token, raw state, or binary plan. Do not
ask the human to type one into an agent-controlled terminal. Pause while they use a
separate private terminal, Bunny dashboard, HCP dashboard, or protected GitHub
Environment. Resume only from public hostnames/URLs, public keys, region, ComVer, image
digest, resource/Pull Zone/enrollment/route IDs, verification phrase, and health status.
Both Terraform and OpenTofu (`TF_BIN=tofu`) are supported with the committed lockfile;
default remote state uses a private Bunny Storage Zone S3 backend (`backend.tf.example`;
never attach a Pull Zone), with HCP Terraform supported via `backend.hcp.tf.example`.

## Required review

Confirm the final state has one region, one instance, one state volume (`/data`, state
in `/data/state`), immutable host digest, 64-hex `owner_public_key` commitment,
management/WSS on port 8080 and exact public application routes on port 8081, caching
disabled on both zones, legacy TLS 1.0/1.1 disabled (`tls_support = []`), WebSocket
upgrades enabled only on management, exact non-wildcard hostnames, managed TLS, and
successful `/healthz`. Use the management hostname `carrothole.example.com` with no
separate connector hostname. First converge policy and optional Bunny DNS with
`enable_hostname_tls=false`; publish and verify DNS propagation, then separately review
the TLS-stage apply. Check that actions and the provider are pinned, PR jobs receive no
secrets, live jobs check out only the protected default branch, and no state, plan,
credential, or private key is tracked.

When pausing, provide only a handoff matching
[references/handoff-schema.md](references/handoff-schema.md). It may include public
generated Pull Zone IDs/names and CDN domains, but never state or credentials. Reject a
handoff containing extra secret-bearing fields and ask the human to redact it.
