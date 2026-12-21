# Deploying Carrothole

Use one Magic Container in one region. Pin a published `ghcr.io/zimme/carrothole-host`
image by digest and record the matching version. Evaluation releases (`-rc.N`) require
explicit opt-in (`allow_release_candidate=true`). Use the
[deployment template](../templates/bunny-deployment/README.md) (Terraform or OpenTofu
via `TF_BIN=tofu`; private Bunny Storage S3 backend with `use_lockfile = true` by default,
or HCP Terraform via `backend.hcp.tf.example`), [host configuration](configuration.md),
and [agent-assisted deployment guide](agent-assisted-deployment.md) when working with an
AI agent. Never mount an older product's database.

1. Complete [owner bootstrap](rfcs/0002-owner-bootstrap.md) in a private terminal.
   Place only the 64-hex `owner_public_key` commitment in the host configuration.
   Preserve the private state volume.
2. Route `carrothole.example.com` to management port 8080. Enable WebSocket upgrades,
   preserve Host, disable caching, disable legacy TLS 1.0/1.1 (`tls_support = []`), and
   verify `/healthz` and `/.well-known/carrothole`.
3. Route each exact application hostname to a separate CDN endpoint on 8081.
   Preserve Host, disable caching and retries, disable legacy TLS 1.0/1.1, and provision
   DNS and HTTPS for each name. Confirm that management paths are unavailable here.
4. Register owner passkeys (including additional team passkeys; see
   [team passkey management](operations.md#team-passkey-management)), pair a device,
   authorize its route, and [test forwarding](../README.md). Check a second hostname,
   streaming event timing, and the response after release.
5. Before upgrading, stop traffic and take a consistent offline snapshot of the private
   volume (see [operations](operations.md)). Record the previous image digest. If rollback
   is needed, stop the host and restore the matching snapshot and image together. Recheck
   identity and grants before reconnecting. Never run two instances during cutover.

Keep account credentials off the host. For [automatic HTTP names](provisioning.md) use a
scoped runtime key. Static and isolated deployments need no host token.
