# Carrothole deployment repository

This template declares one released Carrothole host on Bunny Magic Containers and keeps
its configuration reviewable in Git. It is a GitHub repository template, not a Bunny
dashboard-catalog template. It references the upstream host OCI image by both an
immutable ComVer tag and matching digest; it does not rebuild Carrothole.

Start with two public configuration files, then use **Plan deployment** and **Apply
deployment**. Both workflows call the same `scripts/deployment.sh`; the copied
repository includes offline guard tests. No push triggers a live deployment. Private
backend and environment protections, release verification, and staged approvals remain
required.

The resulting topology is deliberately fixed:

```mermaid
flowchart LR
  Management["https://carrothole.example.com<br/>Management + connector WSS"] --> MCDN["Management CDN :443<br/>No cache; WSS enabled"]
  Connector["Outbound connector WSS"] <--> MCDN
  Public["Exact public HTTPS hostname"] --> ACDN["Application CDN :443<br/>No cache; no WebSocket upgrades"]
  subgraph App["One region, one Magic Container instance"]
    Host["Management HTTP :8080<br/>Application HTTP :8081"]
    Volume["Persistent volume mounted at /data<br/>Host state: /data/state"]
    Host --- Volume
  end
  MCDN --> Host
  ACDN --> Host
```

The connector initiates its outbound WSS connection. The diagram's bidirectional edges
represent transport over that established session; no inbound connector port is needed.

Terraform provisions one application, one persistent volume mounted at `/data`, the host
container, `/healthz` probes, and two CDN endpoints. The management endpoint on port 8080
serves the dashboard/API and connector WSS. The separate application endpoint on port
8081 serves exact public hostnames. Magic Containers creates a Pull Zone for each endpoint.
A protected bootstrap adopts those generated zones into Terraform; later plans enforce no
caching on either zone, legacy TLS 1.0/1.1 disabled (`tls_support = []`), WebSocket
upgrades only on the management zone, Bunny-managed TLS,
and optional linked records in an existing Bunny DNS zone.

## 1. Create the repository

The release asset `carrothole-deployment.tar.gz` contains the template under a top-level
`carrothole-deployment/` directory, plus `LICENSE` and `release.json`. The release manifest
records `version`, `host_image`, and `host_digest`. Download and verify the GitHub artifact
attestation against `zimme/carrothole`, then extract the archive and enter the template
directory:

```sh
version=VERSION # Replace with the selected published release.
archive=carrothole-deployment.tar.gz
gh release download "$version" --repo zimme/carrothole --pattern "$archive"
gh attestation verify "$archive" --repo zimme/carrothole
mkdir my-deployment
tar -xzf "$archive" -C my-deployment
cd my-deployment/carrothole-deployment
bash scripts/setup.sh
```

Review the public configuration and use the exact host image tag and digest recorded for
the selected release.

Copy the complete `carrothole-deployment/` directory into a new private repository. Keep
`AGENTS.md`, the setup skill, workflows, scripts, provider lockfile, and Terraform files
together. Protect the consumer's default branch, require the `Check deployment` workflow,
and require pull requests for changes.

An AI agent may customize public configuration and run offline checks, but it must read
`AGENTS.md` and `.agents/skills/carrothole-setup/SKILL.md` first. Never paste a Bunny
API key, state/backend credential, registry token, owner private key, passkey response,
connector configuration, Kubernetes Secret, Terraform state, or binary plan into an AI
conversation.

## 2. Choose and verify a release

Select an existing Carrothole `MAJOR.MINOR.0` release and verify its provenance. In a
separate private terminal, create the owner identity with `carrothole owner-init` using a
private absolute `CARROTHOLE_STATE_DIR` on the owner device. See the upstream
[owner bootstrap procedure](https://github.com/zimme/carrothole/blob/main/docs/rfcs/0002-owner-bootstrap.md).
The command prints only the 64-hex SHA-256 commitment to the hybrid
`Ed25519 + ML-DSA-65` offline owner key; put that commitment in the Terraform
configuration as `owner_public_key`. Keep the complete `offline-owner`
directory on the owner device and back it up privately. Never copy the private state to
the host, repository, or agent. Do not use a branch image, `latest`, or an unreviewed
local build.

Stable releases are the default. For an explicitly approved evaluation, use the exact
published lowercase `MAJOR.MINOR.0-rc.N` candidate and its verified digest, then set
`allow_release_candidate=true` in the public configuration. That consent defaults to
false for every release. A candidate is unstable and does not promise the intended
stable compatibility; promotion is a separately authorized release.

## 3. Configure public inputs

Copy and commit the two non-secret configuration files:

```sh
bash scripts/setup.sh
```

The helper creates only missing files and preserves existing configuration. By default,
`terraform/backend.tf` uses a private **Bunny Storage Zone** via its S3-compatible API
(keeping runtime, DNS, TLS, and remote state inside Bunny). Never attach a Pull Zone to
your state Storage Zone. Replace `REPLACE_WITH_BUNNY_STATE_STORAGE_ZONE` and
`REPLACE_WITH_BUNNY_STORAGE_REGION` (e.g. `se`, `de`, `uk`, `ny`, `la`, `sg`, `syd`,
`jh`), and pass the zone name as `AWS_ACCESS_KEY_ID` and its read/write password as
`AWS_SECRET_ACCESS_KEY` via environment variables only (never in `backend.tf`).
S3-native state locking (`use_lockfile = true`) is enabled by default; newly created
Bunny Storage Zones may take ~15 seconds to propagate before `init` succeeds. With
OpenTofu (`>= 1.9.0, < 2.0.0`), you can also enable the commented client-side `encryption {}` block in
`backend.tf`.

With Bunny CLI, create the private state Storage Zone without a Pull Zone (use
uppercase `--region` like `SE` or `DE`; the S3 endpoint URL in `backend.tf` uses
lowercase like `https://se-s3.storage.bunnycdn.com`):

```sh
bunny storage zones create <name> --region <REGION> --tier hdd --s3 --no-link --force -p <profile> -o json | jq '{Id, Name, Region}'
```

Then load `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` directly in a separate
private terminal (never paste them into chat or an agent-controlled terminal):

```sh
eval "$(bunny storage zones credentials <name> --connection s3 --format env --show-secret -p <profile>)"
```

To use **HCP Terraform** instead, copy `terraform/backend.hcp.tf.example` to
`terraform/backend.tf`, set the organization/workspace, and confirm in HCP workspace
Settings that **Execution mode is Local** (not Remote or Agent). The workflows run
Terraform/OpenTofu locally on the runner with saved plan files while HCP stores and
locks the state; the `cloud` backend cannot encode that setting.

Supply the application name, region, management hostname (default
`carrothole.example.com`), exact application hostnames, verified release version/digest,
and owner public key commitment. The management hostname must begin with `carrothole.`;
Terraform sets `CARROTHOLE_DOMAIN` to the remaining domain. No separate connector
hostname exists. The other deployment settings have conservative defaults. Replace
general `REPLACE_WITH` markers, but retain the four `REPLACE_WITH_BOOTSTRAP_*` Pull Zone
ID/name sentinels until the protected bootstrap workflow records the generated values.
Then commit `deployment.auto.tfvars.json`: it contains public configuration only and the
protected workflows require this file to be present in the repository. Keep local
overrides such as `terraform.tfvars` untracked. Never use local state in shared
automation or GitHub caches/artifacts for state.

The deployment variables contain only public configuration: region, the management and
exact application hostnames, owner public key, release version/digest, management WSS
capacity, and optional existing Bunny DNS zone information. External DNS remains outside
this stack. Do not put any credential in `tfvars`.

### Automatic HTTP hostname provisioning

Use integrated provisioning when the site's DNS zone and application Pull Zone are
both hosted on Bunny and you accept the scoped key's authority over those two full
resources. The host can then publish eligible exact names in its site domain after
owner approval. Install the key privately first and enable the mode after the
protected bootstrap and edge policy convergence. See the [credential setup and
Magic Containers limitation](PROVISIONING.md#integrated-host-setup). With a compatible
release, choose one of the following:

- Integrated host mode. Set `dns_zone_domain` to the site domain (for example
  `hole.example` for `carrothole.hole.example`), set `dns_zone_id` to its Bunny ID, and
  set `bunny_provision_dns_target` to the exact application CDN hostname from the
  bootstrap handoff. This configures the application's existing Pull Zone and the
  same site domain for trusted HTTP. Leave `provision_public_key` unset.
- Separate worker. Leave `bunny_provision_dns_target` unset. Set
  `worker_dns_zone_domain` and `worker_dns_zone_id` for the worker's dedicated direct
  child zone, and `provision_public_key` to its 64-hex hybrid key commitment. Configure and run
  the worker separately.
- Reviewed hostname setup. Leave both `bunny_provision_dns_target` and
  `provision_public_key` unset. Continue managing exact hostnames through
  `application_hostnames` and the protected workflows.

## 4. Protect the GitHub Environment

Check account eligibility before choosing the private-repository workflow. GitHub's
[environment protection availability](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)
limits required deployment reviewers in private repositories to GitHub Enterprise;
GitHub Pro or Team alone does not supply this approval gate. An independent human with
repository read access must be available to approve runs started by the operator.
Preventing self-review means a sole maintainer cannot approve their own deployment. The
template has no solo-maintainer GitHub Actions mode with equivalent independent
approval. If these prerequisites are unavailable, keep live workflows disabled and do
not add deployment secrets. A human-operated private-terminal or dashboard deployment is a separate operating
procedure (see [Solo local private-terminal deployment](#solo-local-private-terminal-deployment));
it does not provide this template's independent review guarantee. See the upstream
[deployment guidance](https://github.com/zimme/carrothole/blob/main/docs/agent-assisted-deployment.md)
for those private checkpoints.

Before adding secrets, create a GitHub Environment named `production`:

- require an independent reviewer and prevent self-review;
- allow deployments only from the protected default branch;
- disable administrator bypass where your GitHub plan supports it; and
- add the backend credentials for your chosen backend (`AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` for the default Bunny Storage S3 backend, or the
  workspace-limited `TF_TOKEN_APP_TERRAFORM_IO` for HCP Terraform) and the separate
  stage secrets below. Existing installations must configure the new names before use.

Enter keys privately in the protected environment. The workflow maps only its selected
secret to `BUNNYNET_API_KEY` for the provider. A missing key stops the operation.

- `BUNNYNET_PLAN_KEY` needs `MagicContainers.Read` on the existing app and
  `PullZone.Read` on the two adopted zones for refresh. The initial targeted plan has no
  app to refresh. Set the selected IDs after bootstrap.
- `BUNNYNET_BOOTSTRAP_KEY` needs product-wide `MagicContainers.Create` and
  `MagicContainers.Read` for POST /mc/apps and the follow-up GET by new ID. The same
  operation imports the two endpoint-generated zones by ID. They are unknown when
  issuing the key, so allow `PullZone.Read` across zones for bootstrap and remove this
  secret after adoption. Magic Containers creates the zones.
- `BUNNYNET_APPLY_KEY` uses `MagicContainers.Update` on the existing app for GET/PUT and
  `PullZone.Update` on both generated IDs for refresh, policy, hostnames and TLS. The
  managed certificate GET /pullzone/loadFreeCertificate uses a hostname; it succeeds
  only for a hostname attached to a selected Pull Zone (verified live, 2026-12-12).
  Bunny DNS records need `DnsZone.Update` on the selected zone (see below).
- For an independent app status check, use `MagicContainers.Read` on that app. Public
  health checks and the tunnel processes need no management key.

Set `public_ghcr_registry_id` to the verified numeric ID of the anonymous GitHub
registry in the public JSON. It is required with the scoped keys above: Bunny has no
registry permission, and a plan with an app-scoped key failed registry discovery ("Could
not find the Compute Image Registry"). The anonymous `GitHub Public` registry is a
global entry listed by GET /mc/registries for every account. For Bunny DNS, set both
`dns_zone_domain` and `dns_zone_id`. The workflow verifies the pair via GET
/dnszone/{id} before a full plan or apply. Select that zone with `DnsZone.Read` for plan
and `DnsZone.Update` for apply. Direct Terraform invocations bypass the workflow
identity check. Domain alone preserves GET /dnszone discovery and requires product-wide
DNS access for the corresponding action. External DNS needs no DNS grant.

See [scoped keys](https://bunny.net/docs/account/scoped-api-keys) and the
[pinned provider](https://github.com/BunnyWay/terraform-provider-bunnynet/tree/v0.18.2/internal/api).

The public GHCR Carrothole image uses Bunny's existing anonymous GitHub registry
connection. If the account lacks that connection, add the public GitHub registry in the
Bunny dashboard. Never model a registry PAT in Terraform: the provider would retain it
in state.

## 5. Validate without credentials

Pull requests and ordinary pushes run only backend-free checks (compatible with both
Terraform 1.9+ and OpenTofu 1.9+ using the committed `.terraform.lock.hcl`; CI defaults
to Terraform `1.16.2` from `.terraform-version`):

```sh
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=terraform validate -no-color
terraform -chdir=terraform test -no-color
for script in scripts/*.sh; do bash -n "$script"; done
python3 scripts/test_workflows.py
python3 scripts/check_contract.py && python3 scripts/test_contract.py
```

Replace `terraform` with `tofu` (and set `TF_BIN=tofu` when calling
`scripts/deployment.sh`) to run with OpenTofu.

Mock tests supply their own complete variable baselines, independent of the consumer's
public configuration. Both stable configurations and explicitly opted-in RC
configurations must pass these checks; the production RC consent validation remains
enforced.

They receive no Bunny or backend secrets. Every action and provider is pinned. Review
the plan for exact hostnames, one region/instance, the image digest, and replacement or
destruction before authorizing a live operation.

## 6. Bootstrap once, then plan and apply

Magic Containers owns initial creation of the CDN Pull Zones. The public configuration
starts with four `REPLACE_WITH_BOOTSTRAP_*` Pull Zone ID/name sentinels. First run
**Plan deployment** manually with `operation=bootstrap`. Review its target-only plan and
record the exact commit and canonical plan SHA-256 printed in the job summary. Then run
**Apply deployment** with `operation=bootstrap`, confirmation `BOOTSTRAP`, and those two
reviewed values. After the protected-environment approval, the workflow verifies that
the commit is still the default-branch tip, reproduces the reviewed plan digest, and
only then:

1. applies only `bunnynet_compute_container_app.host` when absent;
2. reads the two generated Pull Zone IDs from safe Terraform outputs;
3. imports them as `bunnynet_pullzone.management` and `bunnynet_pullzone.application`; and
4. prints the secret-free `bootstrap_handoff`, including the actual generated Pull Zone
   names and IDs; and
5. stops without applying their policy changes.

Commit the exact four generated ID/name values from `bootstrap_handoff` before planning
again. The full plan fails closed if they do not match the current resources, because a
Pull Zone rename is replacement-only. It also requires that each ID belongs to its exact
Magic Container endpoint and that the management and application Pull Zones are distinct. Keep
`enable_hostname_tls=false` for the first full policy/DNS plan and apply. This creates
no custom hostnames, so DNS can propagate without racing certificate/TLS creation. If
Bunny DNS is used, its optional records are created in that first stage; otherwise
publish the external CNAME/alias records to the safe CDN-domain outputs. After DNS
propagation is independently verified, set `enable_hostname_tls=true` in a separate
reviewed commit, then run **Plan deployment** and **Apply deployment** with
`operation=apply`, confirmation `APPLY`, and the new commit/plan digest. That final
stage creates managed-TLS custom hostnames and forces HTTPS. Each apply requires the
reviewed commit to remain the default-branch tip and applies only a reproduced plan with
the same canonical digest. The tip check is a best-effort guard rather than an atomic
branch lock, so do not push to the default branch between approval and completion. If
configuration or remote state changed, the digest differs and apply stops. Binary plans,
normalized plan JSON, and state remain on ephemeral runners and are never uploaded as
artifacts or posted to pull requests.

Bootstrap is idempotent after partial failure: rerun the protected bootstrap plan/apply
with the sentinels still present. It refreshes only the existing host and verifies any
already-imported Pull Zone against the endpoint output before importing only an absent
one. Never rename endpoint or container blocks casually: the Bunny provider models them
as ordered lists and an endpoint rename may replace its Pull Zone. Never use
`terraform destroy` as a routine rollback.

### Solo local private-terminal deployment

For personal private repositories without GitHub Enterprise required deployment
reviewers, keep live workflows disabled and run the same staged flow in a private
terminal (`scripts/deployment.sh` is for GitHub Actions workflows only). Set `TF=tofu`
(recommended, `>= 1.9.0, < 2.0.0`) or `TF=terraform`, load your credentials privately
(for example via `eval "$(bunny storage zones credentials <name> --connection s3 --format env --show-secret -p <profile>)"`
plus exporting `BUNNYNET_API_KEY`; never paste them into chat or commit them), and use
ephemeral plan files:

```sh
umask 077
plan_dir="$(mktemp -d)"
trap 'rm -rf "$plan_dir"' EXIT
TF="${TF:-tofu}"

"$TF" -chdir=terraform init -input=false -lockfile=readonly

# Stage 1: target-apply only the host app, import both generated Pull Zones, print handoff.
"$TF" -chdir=terraform plan -no-color -lock-timeout=5m \
  -target=bunnynet_compute_container_app.host -out="$plan_dir/bootstrap.tfplan"
"$TF" -chdir=terraform apply "$plan_dir/bootstrap.tfplan"
"$TF" -chdir=terraform import bunnynet_pullzone.management "$("$TF" -chdir=terraform output -raw bootstrap_management_pullzone_id)"
"$TF" -chdir=terraform import bunnynet_pullzone.application "$("$TF" -chdir=terraform output -raw bootstrap_application_pullzone_id)"
"$TF" -chdir=terraform output -json bootstrap_handoff
```

Commit the four exact Pull Zone IDs and names from `bootstrap_handoff` into
`terraform/deployment.auto.tfvars.json` while keeping `enable_hostname_tls = false`,
then run Stage 2 (edge policy and optional Bunny DNS):

```sh
"$TF" -chdir=terraform plan -no-color -lock-timeout=5m -out="$plan_dir/policy.tfplan"
"$TF" -chdir=terraform apply "$plan_dir/policy.tfplan"
```

After DNS propagation is independently verified, set `enable_hostname_tls = true` in a
separate commit and run Stage 3 (managed TLS and forced HTTPS):

```sh
"$TF" -chdir=terraform plan -no-color -lock-timeout=5m -out="$plan_dir/tls.tfplan"
"$TF" -chdir=terraform apply "$plan_dir/tls.tfplan"
```

The temporary plan directory is deleted when the shell exits. Share only public outputs
and the sanitized `bootstrap_handoff` with an AI agent.

## 7. Verify and enroll

After apply, verify the safe outputs and Bunny dashboard:

- exactly one healthy instance in the selected region;
- the released host digest and persistent volume mounted at `/data`, with state in
  `/data/state`;
- `/healthz` returns 200 through `carrothole.example.com`;
- management and WSS traffic reaches port 8080 with caching disabled;
- exact application hostnames reach port 8081 with caching disabled and WebSockets off;
- all configured hostnames have valid managed TLS; and
- no direct public container port or wildcard hostname exists.

In the browser, open `https://carrothole.example.com/` and create the first passkey. For
its one-time offline proof, run `carrothole owner-passkey` in the private owner terminal
and verify the host fingerprint independently before entering the returned signature.
Follow the linked owner bootstrap procedure for the complete challenge and passkey flow.
Keep that signature private. Sign in, approve the enrolled device's least-privilege
grant, create an exact route, and start the connector as documented. Keep application
authentication enabled.

An AI-visible handoff may include only the values defined in the copied
[`handoff schema`](.agents/skills/carrothole-setup/references/handoff-schema.md): public
URLs/hostnames, region, ComVer, digest, resource IDs, generated Pull Zone names/IDs, CDN
domains, and pending manual checks. It must never contain state or credentials.

## Operations

The application volume and encrypted Terraform backend protect different state.
[Bunny volumes](https://bunny.net/docs/magic-containers/persistent-volumes) are
node-bound and provide no automatic backup or replication; disk replacement can lose
their data. Before production, arrange private application-consistent backups and test
restoration of the host identity and SQLite state together. Keep backup contents, keys,
and data out of Git, agents, and workflow artifacts; record only a sanitized restoration
result.

[Volume-backed updates](https://bunny.net/docs/magic-containers/rolling-updates) stop
the old pod first. Schedule downtime and verify connector reconnection. Keep region and
volume identity stable. During a node outage, preserve the volume and wait for recovery
or use a separately reviewed private restore procedure.

- Update by changing both the ComVer tag and matching digest in a pull request,
  reviewing the plan, and using the protected apply workflow. Expect the single host and
  active connector sessions to restart.
- Roll back by restoring the previously recorded compatible digest and repeating the
  same review/apply flow.
- Rotate a connector by enrolling a new key, cutting over, then revoking the old
  enrollment. The Terraform stack never manages device or owner private keys.
- To retire the deployment, revoke enrollments and back up state first. Review a
  targeted destruction plan in a private terminal; this template intentionally provides
  no automated destroy workflow. Deleting the app deletes its persistent volume but not
  its generated Pull Zones; delete those (and their DNS records) explicitly.

See the upstream
[Carrothole deployment guide](https://github.com/zimme/carrothole/blob/main/docs/deployment.md)
for enrollment, connector, Kubernetes, diagnostics, cost, and application-level security
guidance.
