# Deploying Bunny Hole

Use one Magic Container in one region. Pin a published `ghcr.io/zimme/bunny-hole-host`
image by digest and record the matching version. Evaluation releases require explicit
opt-in. Use the [deployment template](../templates/bunny-deployment/README.md) and
[host configuration](configuration.md). Never mount an older product's database.

1. Complete [owner bootstrap](rfcs/0002-owner-bootstrap.md) in a private terminal.
   Place only the public key in the host configuration. Preserve the private state volume.
2. Route `bunny-hole.example.com` to management port 8080. Enable WebSocket upgrades,
   preserve Host, disable caching and verify `/healthz` and `/.well-known/bunny-hole`.
3. Route each exact application hostname to a separate CDN endpoint on 8081.
   Preserve Host, disable caching and retries, and provision DNS and HTTPS for each name.
   Confirm that management paths are unavailable here.
4. Pair a device, authorize its route and [test forwarding](../README.md).
   Check a second hostname, streaming event timing and the response after release.
5. Before upgrading, stop traffic and take a consistent offline snapshot of the private
   volume. Record the previous image digest. If rollback is needed, stop the host and
   restore the matching snapshot and image together. Recheck identity and grants before
   reconnecting. Never run two instances during cutover.

Keep account credentials off the host. For [automatic HTTP names](provisioning.md) use a scoped runtime key. Static and isolated deployments need no host token.
