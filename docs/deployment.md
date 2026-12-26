# Deploying Carrothole

Deploy one Magic Container instance in one region, pinning a published
`ghcr.io/zimme/carrothole-host` image by `sha256:` digest. Evaluation releases (`-rc.N`)
require explicit opt-in (`"channel": "rc"` in `carrothole.json`). Never mount an older
product's database.

Use the [deployment template](../templates/bunny-deployment/README.md)
(`carrothole.json`, the hidden `carrothole --initial-setup` operator command, and the
pull-based Bunny Edge Script GitOps reconciler). No Terraform, OpenTofu, remote state
bucket, or Bunny API keys in GitHub are required. With an AI agent, follow
[agent-assisted deployment](agent-assisted-deployment.md).

## Deployment steps

1. **Create the offline owner identity.** Complete
   [owner bootstrap](rfcs/0002-owner-bootstrap.md) in a private terminal. Put only the
   64-hex `owner_public_key` commitment into host configuration and back up the private
   owner directory offline.
2. **Configure management (port `8080`).** Route `carrothole.example.com` to port `8080`
   with WebSocket upgrades enabled, `Host` preserved, caching disabled, and legacy TLS
   1.0/1.1 disabled (`tls_support = []`). Verify `/healthz` and
   `/.well-known/carrothole`.
3. **Configure applications (port `8081`).** Route each exact application hostname to a
   separate CDN endpoint on port `8081` with `Host` preserved, caching and retries
   disabled, legacy TLS 1.0/1.1 disabled, and managed HTTPS enabled. Confirm management
   paths are unreachable here.
4. **Enroll and verify.** Register your first owner passkey (and any team passkeys; see
   [team passkey management](operations.md#team-passkey-management)), pair a device,
   approve its grant, and [expose a test route](../README.md#3-expose-a-local-service).
   Verify a second hostname, streaming event timing, and that the route returns `404`
   after stopping it.
5. **Back up before upgrades.** Stop traffic and snapshot the private `/data/state`
   volume alongside the previous image digest (see
   [backup and restore](operations.md#private-state-backup-and-restore)). Never run two
   instances during cutover.

## Advanced options

- **External DNS vs Bunny DNS:** set `"manage_dns": false` in `carrothole.json` to
  manage CNAME/ALIAS records outside Bunny (no Bunny nameservers required). Leave
  `"manage_dns": true` for Bunny-managed DNS records or automatic hostname provisioning.
- **Automatic HTTP subdomains:** keep account credentials off the host. For
  [automatic HTTP names](provisioning.md), use a scoped runtime key (or the
  [isolated worker](provision-worker.md)). Static deployments need no host token.
- **Host environment variables:** see [configuration](configuration.md) for optional
  WebSocket upgrades, TCP/UDP ports, and direct QUIC transport.
