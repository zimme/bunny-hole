# Agent instructions

This repository declares one Carrothole host on Bunny Magic Containers. Read `README.md`
and `.agents/skills/carrothole-setup/SKILL.md` before changing or applying the
deployment.

## Safety boundaries

- Keep exactly one required/allowed region and one host instance. Do not enable Magic
  deployment, autoscaling, multiple regions, or multiple replicas.
- Deploy only an immutable released `MAJOR.MINOR.0` host image tag and matching
  `sha256:` digest. Never use `latest`, a branch, or a locally built image. A released
  `MAJOR.MINOR.0-rc.N` candidate may be used only for explicitly authorized evaluation
  with `allow_release_candidate=true`; it is not a stable release.
- `replica_count` is fixed at 1 by validation and the persistent `state` volume mounted
  at `/data` is required. The host state directory is `/data/state`. Never relax either,
  or the single `region`, to make a plan pass.
- Keep the management/WSS endpoint on container port 8080 and the public application
  endpoint on port 8081. Disable caching on both Pull Zones, disable legacy TLS 1.0/1.1
  (`tls_support = []`), and enable WebSocket upgrades only on the management endpoint.
- `owner_public_key` is the 64-hex SHA-256 commitment to the hybrid `Ed25519 + ML-DSA-65`
  offline owner key printed by `carrothole owner-init`.
- Never request, read, print, store, or handle a Bunny API key, backend credential,
  registry token, owner private key, passkey response, connector configuration,
  Kubernetes Secret, Terraform state, or binary plan. A human supplies secrets through
  protected GitHub Environments or a separate private terminal.
- The provisioning worker's key is a separate credential domain described in
  `PROVISIONING.md`. It is never a Terraform variable, workflow secret, host environment
  variable or agent-visible value. `worker_key_scopes` declares scopes for review only
  and must select numeric resource IDs, never all resources, Magic Containers or account
  permissions. Permission rows marked UNVERIFIED stay so until the operator confirms
  them in the dashboard. If isolation cannot be shown, use reviewed provisioning instead
  of broader access.
- Integrated provisioning uses a different, explicitly selected runtime key. Keep it
  scoped to only the site DNS zone and the application Pull Zone. Terraform may
  pass only the fixed private-file path and public provider settings; the key never
  enters Terraform state, code, workflows or agent-visible tooling. Do not copy it
  into the dashboard's environment list for a Terraform-managed app.
- Planning, applying, importing, destroying, rotating, revoking, and changing DNS or TLS
  are external mutations. Do none of them without explicit human authorization.
- AI-visible handoffs may contain only public hostnames and URLs, region, ComVer, image
  digest, resource IDs, Pull Zone IDs, enrollment IDs, verification phrases, route IDs,
  and health status.
- Do not upload Terraform state or plan files as workflow artifacts or post complete
  plans to pull-request comments.

## Validation

Use Terraform (version in `.terraform-version`) or OpenTofu (`>= 1.9.0, < 2.0.0`,
setting `TF_BIN=tofu` for `scripts/deployment.sh`) with the committed provider lockfile:

```sh
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=terraform validate -no-color
terraform -chdir=terraform test -no-color
for script in scripts/*.sh; do bash -n "$script"; done
python3 scripts/test_workflows.py
python3 scripts/check_contract.py && python3 scripts/test_contract.py
```

The default `backend.tf.example` uses a private Bunny Storage Zone (S3-compatible API;
never attach a Pull Zone; credentials via `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`
locally and in GitHub Environment secrets). `backend.hcp.tf.example` remains supported for HCP
Terraform (`TF_TOKEN_APP_TERRAFORM_IO`, Execution mode: Local).

Pull requests run only these secret-free checks. `plan` and `apply` are manual,
default-branch workflows. They must remain protected by GitHub Environments and must
never execute pull-request code with deployment credentials.

Review every change for least privilege, accidental replacement or destruction,
provider-list ordering, secret/state leakage, mutable references, unsupported Bunny
behavior, and drift from the Carrothole security model.
