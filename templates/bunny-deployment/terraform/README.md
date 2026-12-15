# Bunny Hole Terraform deployment template

This directory provisions the documented Bunny Hole Magic Containers shape:

- one required and allowed region, one running instance, and no autoscaling;
- one non-root Bunny Hole host container from a public GHCR image pinned by both a
  released `MAJOR.MINOR.0` tag and a lower-case `sha256:` digest (a released lowercase
  `MAJOR.MINOR.0-rc.N` evaluation candidate requires `allow_release_candidate=true`);
- one encrypted persistent volume mounted at `/data`, with host state at `/data/state`;
- a management CDN endpoint on container TCP port `8080` for the dashboard, API, and
  connector WSS; and a separate application CDN endpoint on TCP port `8081`;
- `/healthz` liveness, readiness, and startup probes;
- adopted Pull Zones with standard routing, disabled caching/error caching/request
  coalescing/retries, application cookies preserved, and WebSocket upgrades enabled only
  on the management Pull Zone with an explicit bounded connection limit.

The Bunny provider does not create the two Pull Zones as ordinary Terraform resources:
Magic Containers creates them as a side effect of the CDN endpoints. The declarations
below are intentionally an adoption workflow. They must be imported after the target
bootstrap apply. Pull Zone names are replacement-only in the pinned provider, so
bootstrap records the actual generated IDs and names and normal convergence refuses any
mismatch. Custom hostname resources are deliberately off at first
(`enable_hostname_tls = false`). After DNS is published and propagation is verified, a
separate reviewed apply requests Bunny-managed TLS (`tls_enabled = true`, with no
certificate private key in this repository). Optional Bunny DNS records link an
already-existing zone to the adopted Pull Zones; this template never creates a DNS zone
or changes nameserver delegation.

## Before you start

Use the Terraform version in `../.terraform-version` and the exact `BunnyWay/bunnynet`
provider pinned in `versions.tf` and `.terraform.lock.hcl`. Verify that the selected
Bunny region and a published, tested host image are available. Keep the Bunny API key
out of files and agent conversations: the provider reads it only from `BUNNYNET_API_KEY`
in a private shell or a protected CI environment. Use the
[stage-specific key guidance](../README.md#4-protect-the-github-environment).

The HCP Terraform backend is the checked-in example. Copy it and replace its
organization placeholder before `terraform init`. Copy the public deployment
configuration to the filename required by the protected workflows:

```sh
cp backend.tf.example backend.tf
cp deployment.auto.tfvars.json.example deployment.auto.tfvars.json
```

Edit `deployment.auto.tfvars.json` with public configuration only and commit it after
replacing the documented markers. `owner_public_key` is the public Ed25519 key printed by
`bunny-hole owner-init` in the private owner terminal, using a private absolute
`BUNNY_HOLE_STATE_DIR`. Only the printed public key belongs in this configuration. Never put the owner private key, passkey
response, connector state, registry token, or Bunny API key in a tfvars file. The HCL
`tfvars.example` remains available for an optional local override:

```sh
cp tfvars.example terraform.tfvars
chmod 600 terraform.tfvars
```

Keep `terraform.tfvars` untracked; the protected workflows require the committed
`deployment.auto.tfvars.json` file.

Before initialization, create/select the HCP Terraform workspace and verify in its
Settings that **Execution mode is Local** (not Remote or Agent). This is a required
prerequisite: the protected workflows execute Terraform on the GitHub runner, write
local plan files, and provide Bunny/HCP credentials through the runner environment; HCP
still stores and locks the state. The `cloud` backend cannot encode that workspace
setting. Authenticate the private shell with `terraform login` or configure the
protected `TF_TOKEN_app_terraform_io` mechanism. State contains resource configuration
and must be encrypted, access-controlled, locked, backed up, and kept out of pull
requests. Other secure remote backends may be used only after adapting the backend
example and the repository's protected workflow.

## Bootstrap and adopt the auto-generated Pull Zones

Run these commands in a private terminal. Do not paste the API key, state, plan, or
command output containing sensitive provider data into an issue or AI conversation.

```sh
terraform fmt -check
terraform init -upgrade=false
terraform validate

# Creates only the Magic Containers application, host container, endpoints and volume.
# It deliberately does not try to create the side-effect Pull Zones as new resources.
terraform apply -target=bunnynet_compute_container_app.host

# These IDs are safe resource identifiers.
terraform output bootstrap_management_pullzone_id
terraform output bootstrap_application_pullzone_id
```

Import the two side-effect Pull Zones by ID, then read the secret-free bootstrap
handoff. It contains the actual generated names as well as IDs and CDN domains:

```sh
terraform import bunnynet_pullzone.management "MANAGEMENT_PULLZONE_ID"
terraform import bunnynet_pullzone.application "APPLICATION_PULLZONE_ID"
terraform output -json bootstrap_handoff
```

Copy `pullZoneIds.management`, `pullZoneNames.management`, `pullZoneIds.application`, and
`pullZoneNames.application` from that output into the four `*_pullzone_{id,name}`
variables, then commit the public configuration. Do not choose friendly replacement
names. A normal plan fails closed until all four values are present and the provider's
current names at those IDs exactly match. It also requires each ID to match its endpoint-generated ID on this Magic Containers
application and requires the management and application IDs/names to be distinct. This makes a stale, swapped, foreign,
or mistyped handoff stop before it can produce an applicable policy plan or
replacement-only Pull Zone rename.

If either import is interrupted, leave all four sentinels in place and retry the
bootstrap workflow; it validates an already-imported address against the endpoint output
and imports only an absent address. For a private-terminal bootstrap, do the equivalent per address rather than importing
blindly:

```sh
terraform state show bunnynet_pullzone.management >/dev/null 2>&1 || \
  terraform import bunnynet_pullzone.management "MANAGEMENT_PULLZONE_ID"
terraform state show bunnynet_pullzone.application >/dev/null 2>&1 || \
  terraform import bunnynet_pullzone.application "APPLICATION_PULLZONE_ID"
terraform output -json bootstrap_handoff
```

If an existing address does not identify its corresponding endpoint-generated ID, stop.
Do not repair that condition with a rename, a second address for the same Pull Zone, or
an import of a different account resource.

The import must be done before a normal full apply. A name mismatch, name collision, or
unexpected replacement is a stop condition. Review the plan carefully: the two Pull
Zones should resolve to their matching compute-container endpoints, `management` must
have `websockets_enabled = true`, `application` must have it disabled, and both must show
caching, error caching, request coalescing, and origin retries disabled. If Bunny
reports drift caused by a dashboard-only setting that the pinned provider cannot model,
stop and resolve it manually; do not add undocumented Terraform arguments.

## Apply and hostname/DNS setup

First run a reviewed full plan with `enable_hostname_tls = false`. It converges only
Pull Zone policy and, when `dns_zone_domain` is set, creates the optional Bunny DNS
records; it creates no custom hostname/TLS resources. After the plan has been reviewed,
apply from the protected default branch or an environment-gated private terminal:

```sh
terraform apply
```

To let Bunny DNS manage records, set `dns_zone_domain` to an **existing** Bunny DNS zone
that is authoritative for every configured hostname before this policy/DNS apply. The
module creates only `PullZone` records with the matching adopted Pull Zone IDs. It never
creates a zone, delegates nameservers, or overwrites an unrelated zone. Leave the
variable null when DNS is managed elsewhere and create CNAME/alias records to each Pull
Zone's `*_cdn_domain` output using that DNS provider's documented workflow.

Wait until public DNS resolution for every exact hostname reaches the intended CDN
domain and review the result. Then set `enable_hostname_tls = true` in a separate reviewed
commit and run a new protected plan/apply. Only that TLS stage attaches the management
hostname to the management Pull Zone and application hostnames to the application Pull Zone,
requests Bunny-managed TLS, and forces HTTPS. Complete any Bunny certificate validation,
then test `/healthz` and `/.well-known/bunny-hole` on the exact management hostname. Do not
combine DNS publication and first hostname/TLS creation in one apply: DNS visibility and
certificate validation are asynchronous.

Do not use a wildcard hostname. Bunny Hole's host routing is exact. The management
hostname is `bunny-hole.example.com`; no separate connector hostname exists. Public HTTP
cache and forwarding behavior still needs external verification after any dashboard
change: `Authorization`, cookies, and `Set-Cookie` are application data. Management
accepts connector WSS; the public application endpoint does not accept viewer WebSockets.

## Updating, rollback, and destroy safety

For an update, change only `image_tag` and its matching tested `image_digest` from an
immutable ComVer release, inspect the plan, and schedule a maintenance window. The single host instance and live WSS connection are stateful; a replacement can drop
active requests and connectors. Verify `/healthz`, connector reconnect, exact hostname
routing, and the pinned descriptor identity after the update. Roll back by restoring a previous
compatible tag/digest pair.

The application, Pull Zone, hostname, and managed DNS-record resources have
`prevent_destroy = true`. This is intentional: a typo or an unreviewed rename must not
erase the host identity, SQLite state, public ingress, or DNS delegation. Never remove a
guard or run `terraform destroy` as part of routine rotation. If retirement is
explicitly approved, take an encrypted state backup, revoke enrollments, stop
connectors, inspect the complete destroy plan, and remove the relevant lifecycle guard
in a separate reviewed maintenance change.

## Secret-safe handoff

Safe outputs include resource IDs, generated Pull Zone names, exact hostnames, Pull Zone
CDN domains, image tag and digest, region, URLs, and health status recorded separately
by the operator. Do not share Terraform state, plan files, provider logs, owner private
material, registry credentials, passkeys, connector configuration, session tokens, or
private backend credentials. `bootstrap_handoff` records the exact generated names/IDs
needed for adoption; `deployment_handoff` follows the copied
[`handoff schema`](../.agents/skills/bunny-hole-setup/references/handoff-schema.md) and
contains public release/topology values only.

This template provisions infrastructure only. Enrollment, passkey ceremonies, route
grants, connector state, and private DNS/provider credentials remain human-controlled
steps described in the upstream
[Bunny Hole deployment guide](https://github.com/zimme/bunny-hole/blob/main/docs/deployment.md).
