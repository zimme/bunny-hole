# Consumer GitOps deployment template

[`templates/bunny-deployment`](../templates/bunny-deployment) is a complete, copyable
starting repository for operating one released Bunny Hole host. It is a GitHub
repository template, not a Bunny dashboard-catalog entry: Bunny does not currently
publish a documented repository schema that creates a complete Magic Container
application, both CDN policies, custom hostnames, TLS, and DNS from a dashboard “deploy
from repository” flow.

The shortest consumer path uses the deployment archive from the exact published release,
rather than a source checkout:

```sh
version=VERSION # Replace VERSION with the selected published release.
archive="bunny-hole-deployment.tar.gz"
gh release download "$version" --repo zimme/bunny-hole --pattern "$archive"
gh attestation verify "$archive" --repo zimme/bunny-hole
mkdir my-bunny-deployment
tar -xzf "$archive" -C my-bunny-deployment --strip-components=1
cd my-bunny-deployment
bash scripts/setup.sh
```

The archive includes the tagged `templates/bunny-deployment/` tree, the license and
`release.json` with the host version and digest. The release workflow attests the archive. Verify the attestation before extraction, then review
the public configuration and set the immutable host image digest for that release. For an
approved RC evaluation only, explicitly set `allow_release_candidate=true`; stable
versions need no opt-in. Private release verification, account protections, backend
setup, credentials, DNS review, and restore readiness remain prerequisites.

Before creating a private consumer repository for these live workflows, check that the
account supports required deployment reviewers: GitHub requires Enterprise for this
protection on private repositories. An independent human reviewer is also required;
self-review prevention excludes a sole operator approving their own run. Pro or Team
alone is insufficient for the private-repository approval gate. Keep live workflows
disabled and credentials absent when those prerequisites cannot be met. A private
terminal or dashboard procedure remains available with human checkpoints, but does not
provide equivalent independent review. See
[GitHub environment availability](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).

Download and verify the attested `bunny-hole-deployment.tar.gz` asset from the selected
release to create a consumer repository. Extract it into an empty directory, then run
`bash scripts/setup.sh`; this creates the public configuration files without overwriting
edits. Configure those files, then follow the template's protected plan/review/apply
procedure. Setup performs no live operation.

The template supports both Terraform (`>= 1.9.0, < 2.0.0`, default `1.16.2` in
`.terraform-version`) and OpenTofu (`>= 1.9.0, < 2.0.0`, via `TF_BIN=tofu`) using
`registry.terraform.io/bunnyway/bunnynet` in `terraform/versions.tf` and its provider
lockfile because the official provider exposes the required application, Pull Zone,
hostname, managed-TLS, and Bunny DNS resources. It consumes the already published host
image; it does not rebuild this project or grant a consumer repository permission to
publish upstream artifacts.

## Declared topology

The configuration deliberately creates exactly:

- one Magic Container application in one allowed and required region;
- one running host instance with autoscaling disabled;
- one persistent volume mounted at `/data` with private state under `/data/state`;
- one port-8080 management CDN endpoint for the dashboard, API, and connector WSS;
- one port-8081 CDN endpoint for exact public application hostnames; and
- zero wildcard hostnames, public container ports, Edge Scripts, databases, or extra
  replicas.

Both Pull Zones have dynamic caching, error caching, request coalescing, redirects, and
origin retries disabled. Only the management zone enables WebSocket upgrades for the
connector; the public application zone does not enable viewer WebSockets. Custom hostname
resources are disabled until DNS propagation is reviewed; their later stage requests
Bunny-managed TLS. Optional `PullZone` records may be created only in an existing Bunny
DNS zone; the template never creates a zone or changes nameservers.

## Why bootstrap is a reviewed transaction

```mermaid
flowchart TD
  Prepare["Public inputs and offline validation"] --> Plan["Review bootstrap commit and plan digest"]
  Plan --> Bootstrap["Approve bootstrap apply<br/>Create app and import generated Pull Zones"]
  Bootstrap --> Record["Commit actual Pull Zone IDs and names"]
  Record --> Policy["Review and approve policy / DNS plan<br/>Hostname TLS disabled"]
  Policy --> DNS["Publish and verify DNS propagation"]
  DNS --> TLS["Review and approve separate hostname / TLS plan"]
  TLS --> Verify["Verify probes, WSS, exact routes, and no cache"]
  Plan -.->|Commit or plan digest changed| Halt["Stop and review a new plan"]
  Policy -.->|Commit or plan digest changed| Halt
  TLS -.->|Commit or plan digest changed| Halt
```

A CDN endpoint nested in `bunnynet_compute_container_app` causes Magic Containers to
create its Pull Zone. Terraform cannot declare the same zone independently before it
exists without proposing a duplicate. The protected workflow therefore:

1. produces a target-only bootstrap plan and reports the exact default-branch commit and
   canonical plan digest;
2. requires those reviewed values as explicit inputs to the separate bootstrap apply;
3. reproduces the plan, verifies both bindings, and target-applies only
   `bunnynet_compute_container_app.host`;
4. refreshes and reads the generated Pull Zone IDs from the two endpoint outputs;
5. imports them at `bunnynet_pullzone.management` and `bunnynet_pullzone.public`;
6. emits a secret-free bootstrap handoff containing each imported zone's actual
   generated ID, name, and CDN domain; and
7. stops without applying policy changes.

The operator commits the handoff's exact generated management and public IDs and names,
then runs full plan mode. The Terraform guard reads those IDs from Bunny, requires each
one to equal its corresponding Magic Container endpoint-generated Pull Zone, requires
management and
public identities to remain distinct, and fails if names do not match. That prevents
a replacement-only Pull Zone rename from becoming routine drift cleanup. First review
and apply only the imported edge policy and any optional Bunny DNS records while
`enable_hostname_tls=false`; no custom hostname/TLS resources exist in that stage. For
external DNS, publish the CNAME/alias records to the safe CDN-domain outputs. After DNS
propagation is independently verified, review a separate commit that sets
`enable_hostname_tls=true`, then authorize the final hostname/TLS plan and apply. Apply
fails if the default branch or normalized plan content changed. Bootstrap is idempotent
after partial failure: keep the sentinels, rerun bootstrap, and it verifies an existing
import against the generated endpoint before importing only a missing address. Endpoint
and container blocks are ordered provider lists, so renaming or reordering them is a
reviewed identity change, not routine cleanup.

## Trust and secret boundaries

Pull requests run only backend-free formatting, validation, and mock-provider regression
tests. Live plan/bootstrap/ apply jobs run only by manual dispatch from the exact
protected default branch and use a pre-created `production` GitHub Environment.
Configure required reviewers, prevent self-review, restrict deployment branches, and
disable bypass where the GitHub plan supports it before storing credentials there.

The environment holds separate plan, bootstrap and apply keys plus the backend
credentials (`BUNNY_STATE_ACCESS_KEY_ID` / `BUNNY_STATE_SECRET_ACCESS_KEY` for the
default Bunny Storage S3 backend, or `TF_TOKEN_APP_TERRAFORM_IO` for HCP Terraform).
Follow the
[template credential guidance](../templates/bunny-deployment/README.md#4-protect-the-github-environment).
A private Bunny Storage Zone via its S3-compatible API is the default remote-state
backend (`backend.tf.example`, keeping state inside Bunny; never attach a Pull Zone).
HCP Terraform remains supported via `backend.hcp.tf.example`.

No workflow uploads state or a saved plan, comments a plan on a pull request, or runs
untrusted code with secrets. Plan and apply both use the protected default branch. Apply
accepts only a full commit SHA that still equals that branch's tip, reproduces the
selected plan, verifies its canonical SHA-256, and applies that saved plan. A code or
state change therefore fails closed instead of silently applying a different plan. The
public GHCR image uses Bunny's anonymous GitHub registry connection, avoiding a registry
token in Terraform state.

## Use and validate

Download the attested template asset from the selected release to create a consumer
repository. An agent may fill public values and review changes after reading the copied
`AGENTS.md` and `bunny-hole-setup` skill. A human must enter credentials and handle private
identity, passkey, enrollment, state, plan, and connector material outside the agent
conversation.

Main CI archives the checked-in template directory. The protected release workflow adds
`release.json` with the published host digest and attests the resulting asset. Before use, verify the release attestation and inspect the
archive contents. A real Bunny apply remains an operator-controlled non-production
acceptance test because it requires a broad account credential, incurs cost, and mutates
external infrastructure.

See [agent-assisted deployment](agent-assisted-deployment.md) for safe delegation and
[deployment](deployment.md) for connector enrollment, verification, operation, and
manual-dashboard fallback.
