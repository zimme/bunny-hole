# Deploy to Bunny

This guide uses the Bunny web console and immutable published images. It does not
connect Bunny to GitHub and keeps every secret-bearing action in a human-controlled
terminal or dashboard session. For a reviewable consumer repository with protected
manual Terraform workflows, use the [consumer GitOps template](deployment-template.md).
Its two-stage bootstrap adopts the Magic-Container-generated Pull Zones before applying
CDN, hostname, TLS, and optional Bunny DNS policy.

## 1. Generate the owner identity

Download the Bunny Hole CLI for your platform from a release and verify it against
`SHA256SUMS` and the GitHub attestation. In a separate private terminal:

```sh
umask 077
bunny-hole owner generate --output ./bunny-hole-owner.json
```

The command writes the private key only to the protected file and prints the public key.
Back up the file in a password manager or hardware-encrypted store. Copy only the public
key for the next step. Do not paste the private file or its contents into an AI chat,
issue, log, environment variable, shell argument, or Git repository.

## 2. Select the host image

Choose an existing immutable `MAJOR.MINOR.0` release and record its digest:

```sh
docker pull ghcr.io/zimme/bunny-hole-host:REPLACE_WITH_COMVER
docker inspect --format '{{index .RepoDigests 0}}' \
  ghcr.io/zimme/bunny-hole-host:REPLACE_WITH_COMVER
```

Use the digest in production. Releases also provide SPDX SBOMs and GitHub provenance
attestations. Do not deploy `latest`, a branch tag, or an unreviewed locally built
image.

## 3. Create one Magic Container application

In **Magic Containers** in the Bunny dashboard:

1. Create an application with one region and exactly one running instance. Do not enable
   horizontal autoscaling. Select enough memory for FRP, SQLite, and the configured
   maximum concurrent HTTP bodies.
2. Add one container using the host image digest. If the GHCR package is private, enter
   registry credentials in the dashboard.
3. Expose TCP ports `8080` and `7000`. Port 8080 serves health, management, FRP plugin,
   and public HTTP ingress. Port 7000 receives connector WebSockets from its CDN
   endpoint.
4. Mount persistent storage at `/var/lib/bunny-hole`. The host identity, enrollments,
   passkeys, grants, audit events, and routes live there. This volume does not make live
   FRP connections portable between instances.
5. Enter these environment variables in the dashboard:

   ```text
   BUNNY_HOLE_PUBLIC_URL=https://manage.hole.example
   BUNNY_HOLE_CONNECTOR_HOST=connect.hole.example
   BUNNY_HOLE_CONNECTOR_PORT=443
   BUNNY_HOLE_CONNECTOR_TRANSPORTS=wss
   BUNNY_HOLE_OWNER_PUBLIC_KEY=PUBLIC_KEY_PRINTED_IN_STEP_1
   BUNNY_HOLE_REQUEST_TIMEOUT_MS=30000
   BUNNY_HOLE_LOG_FORMAT=json
   ```

6. Configure a startup check and readiness check on port 8080 at `/readyz`, and a
   liveness check at `/healthz`. Allow enough startup failures for image pull, SQLite
   initialization, and FRP startup. A two-second check interval and timeout are a useful
   starting point; use the current dashboard-supported values.

The production image runs as a non-root user. Keep the root filesystem read-only if the
dashboard supports it and make only `/var/lib/bunny-hole` writable. Do not add Linux
capabilities or privileged mode.

## 4. Create the two CDN endpoints

Create a Magic Container CDN endpoint for container port `8080`:

- Attach `manage.hole.example` and every public route hostname, then complete DNS and
  TLS certificate issuance.
- Disable caching for all paths and status codes. Preserve methods, bodies, query
  strings, `Authorization`, cookies, and `Set-Cookie`; Bunny Hole transports application
  HTTP and does not authenticate public viewers.
- Keep CDN body and request-time limits consistent with the host: the streaming host
  ceiling is 1 GiB and the timeout is 30 seconds by default. A stricter CDN setting is
  acceptable when intentional.
- Do not attach an untrusted wildcard hostname. Routes are exact and must also exist in
  the host database.

Create a second CDN endpoint for container TCP port `7000`:

- Attach only `connect.hole.example` and issue TLS.
- Enable WebSockets.
- Disable caching.
- Do not publish port 7000 directly to the Internet. Connectors use WSS on port 443.

This is a security requirement, not only a convenience setting: Bunny terminates WSS TLS
before forwarding the WebSocket stream to port 7000, and `frps` cannot authenticate the
network peer at that boundary. Keep the port reachable only through this connector CDN
endpoint; Bunny Hole does not support raw public TCP connectors.

The management and public HTTP traffic can share port 8080 because the host accepts
control routes only when the exact HTTP Host matches `BUNNY_HOLE_PUBLIC_URL`; a tunneled
application hostname cannot reach them. The connector endpoint is separate because it
forwards WebSockets to FRP's transport listener.

## 5. Create the first passkey

Wait for both CDN endpoints and `/readyz` to be healthy. In the private terminal:

```sh
bunny-hole host add --name production --url https://manage.hole.example
bunny-hole owner passkey --host production \
  --owner-key ./bunny-hole-owner.json --name primary
```

The second command prints a short-lived one-use URL on the configured management origin.
Open it, verify the hostname, and register a platform or roaming passkey. The owner
private key authorizes only this bootstrap and never enters the browser; normal
enrollment approval can then use the passkey. Keep the owner file offline for recovery
and passkey rotation.

`host add` also creates a pending enrollment for the current machine. Make a grant file
containing only the hostnames this device may publish:

```json
{
  "exactHostnames": ["home.example.com"],
  "hostnameSuffixes": [],
  "protocols": ["http", "https"],
  "maxRoutes": 8
}
```

Approve the displayed enrollment ID with the passkey:

```sh
bunny-hole enrollment approve ENROLLMENT_ID \
  --host production --grant ./home-grant.json --passkey
```

The browser shows the enrollment ID, device name, verification phrase, requested grant,
and host origin. Confirm that they match the separate connector terminal before touching
the passkey.

## 6. Publish a local HTTP service

Create and connect an exact route:

```sh
bunny-hole route add --host production --name home-assistant \
  --protocol http --hostname home.example.com --target 127.0.0.1:8123
bunny-hole check --host production
bunny-hole connect --host production
```

The connector opens only outbound WSS and proxies only the stored origin. Loopback is
the default. For an explicit Docker, Compose, or private-network service address, add
`--allow-private-network`; never use that option merely to bypass a typo or turn the
connector into a general proxy. Keep Home Assistant, Plex, and similar applications' own
authentication enabled. Bunny Hole does not add viewer accounts.

Test `https://home.example.com/` from a different network. A 404 can mean there is no
active exact route—including a configured route whose connector is temporarily absent—
but an origin is also free to return its own 404. A 502 means an origin or tunnel error
after the FRP virtual host accepted the request, and 503 means the host is draining or
at its concurrency bound. Public errors intentionally omit internal detail.

## Kubernetes enrollment before installation

A cluster needs no public URL. Before deploying the controller, create its key pair and
pending enrollment from the private terminal, redirecting stdout to a protected file:

```sh
umask 077
bunny-hole cluster prepare --url https://manage.hole.example \
  --name home-cluster --namespace bunny-hole-system \
  --secret-name bunny-hole-home-credentials \
  > ./home-cluster-enrollment.yaml
```

The namespace must match the controller deployment namespace. Its ClusterRole can
discover public routing resources, while a separate namespaced Role limits credential
Secret reads to that namespace.

The command refuses to print the Secret to a terminal. Its stderr contains only the
enrollment ID and human verification phrase. Approve that ID with an exact/suffix grant,
then deliver the generated Secret through SOPS, Sealed Secrets, External Secrets, or
another secret manager. Apply the public CRD/controller/Gateway resources with your
normal GitOps reconciler. One host can enroll many clusters; one cluster can declare
many `BunnyHoleHost` resources, each with a separate key pair and revocation boundary.
Pin the controller manifest to the published connector digest by replacing
`REPLACE_WITH_RELEASE_DIGEST`; do not deploy a mutable tag.

## Compose and container use

The connector OCI works with Docker, Compose, and Podman. Mount its protected state file
read-only, use a read-only root filesystem, drop all capabilities, set
`no-new-privileges`, and run as the file-owning non-root UID. The connector image
contains the Bunny Hole CLI, dedicated Compose controller, pinned `frpc`, and the pinned
public CA bundle used to verify the connector WSS endpoint; it does not contain the
host.

For a service managed by the application's own stack, select the image's dedicated
`/usr/local/bin/bunny-hole-compose` entrypoint, clear its default command, and set
`BUNNY_HOLE_COMPOSE_PROJECT` and `BUNNY_HOLE_CONFIG`. Use a private restricted Docker
API endpoint. It discovers labels and reconciles running services without invoking
Docker or requiring a host-side Bunny Hole process. See the
[complete example](../examples/compose/compose.yaml). Enrollment/approval still precede
runtime; the controller has no owner or Bunny account credential. The Bunny Hole CLI has
no Compose commands. Docker socket access grants daemon control; use a private proxy
restricted to the documented GET endpoint.

## Provisioning boundary and permissions

The consumer template's
[`PROVISIONING.md`](../templates/bunny-deployment/PROVISIONING.md) defines the
infrastructure contract: one region, `replica_count = 1`, a required persistent volume,
separate management (8080) and connector (7000) endpoints, and a ledger-backed
provisioning worker that is deployed separately and reached only through a narrow intent
queue/API. Terraform owns the app, volume, endpoints, adopted Pull Zones and the
management and connector hostnames. The worker may own only records inside one dedicated
DNS zone. Its key lives in a credential domain isolated from the host, connector,
pull-request CI and agent commands, and is never a Terraform or workflow input. The host
holds no Bunny credential.

A live probe on 2026-12-12 (throwaway app with the template's shape, scoped keys created
through `POST /apikey/scoped`, everything deleted afterwards) verified the permission
model recorded in `PROVISIONING.md`. Scoped keys select resources per product: an
unselected DNS zone, Pull Zone or app returns 403. There are no separate record,
hostname or certificate permissions. `DnsZone.Update` covers every record and setting in
the selected zone, and `PullZone.Update` covers every hostname, certificate and setting
of the selected Pull Zone. Hostname attachment and certificate issuance are confined to
the selected Pull Zone, but a worker key on the public Pull Zone can also detach the
management hostname there. Rows not exercised stay **UNVERIFIED**. Until the worker's
hostnames use a Pull Zone without Terraform-owned hostnames, or that residual authority
is accepted explicitly, use the reviewed, protected Terraform workflows instead of a
runtime worker key. The worker implementation and Bunny Hole host acceptance belong to
later, separately authorized work orders.

## Operations and cost

- **Logs:** use Magic Container logs for structured host events, connector stderr for
  FRP lifecycle events, and CDN logs for edge delivery. Logs omit secrets and request
  bodies.
- **Revoke:**
  `bunny-hole enrollment revoke ENROLLMENT_ID --host production
  --owner-key ./bunny-hole-owner.json`
  invalidates sessions and routes. Stop the connector and remove its local state after
  revocation.
- **Rotate:** enroll a new device/cluster key, approve the same least-privilege grant,
  cut over during a maintenance window, then revoke the old enrollment. Passkeys are
  management credentials, separate from connector device keys.
- **Update:** choose a newer immutable ComVer image digest. Expect active requests and
  connectors to drop when the single instance is replaced: Bunny schedules the new pod
  first, but its container started with the persistent volume only after the old pod
  stopped (observed 15-20 s gap). The volume and its data survive updates and restarts.
  Verify `/readyz` and reconnect.
- **Rollback:** select the recorded prior digest. The persistent state schema is treated
  as part of the host's ComVer compatibility promise.
- **Cost:** estimate continuously allocated Magic Container CPU and memory, CDN traffic
  in both directions, and one long-lived CDN WebSocket per connector enrollment. Bunny's
  current CDN WebSocket pricing is per connection-minute beyond the included allowance;
  verify the live dashboard and [official pricing](https://bunny.net/pricing/) before
  purchase.

One region and one instance are deliberate correctness constraints. A database can store
routes and credentials but cannot transfer an established socket or its live byte-stream
state. Adding instances requires proven session affinity or a stateful routing/messaging
layer and is future work, not an autoscaling toggle.

## Optional manual GitHub deployment workflow

`.github/workflows/deploy-bunny.yml` can update an existing app only when manually
dispatched with an existing release version and matching digest. Protect the `Bunny`
GitHub Environment with reviewers, default-branch-only access, and administrator bypass
disabled where available before storing deployment credentials. This environment is
separate from the upstream `Release` release environment; GitHub environment names are
case-insensitive. If migrating a configured deployment, recreate its protections,
variables, and secret in `Bunny` before dispatching this workflow. Remove the legacy
`BUNNYNET_API_KEY`, `BUNNY_APP_ID`, and `BUNNY_CONTAINER_NAME` values from the old
`production`/`Production` environment after migration. Perform credential migration and
cleanup privately; never give the API key to an agent. Set `BUNNY_APP_ID` and
`BUNNY_CONTAINER_NAME` as environment variables, then enter the API key interactively:

```sh
gh secret set --env Bunny BUNNYNET_API_KEY
```

Grant the dedicated image-update key `MagicContainers.Read` and `MagicContainers.Update`
on the configured app. The pinned action reads that app by ID and patches its named
container. These permissions also allow changing the app's generated Pull Zones, so
store this key as carefully as the Terraform apply key. The workflow never creates an
app or deploys on an ordinary branch push.

## Safe agent-assisted setup prompt

> Help me deploy Bunny Hole using `docs/deployment.md`. Never ask for, display, or
> handle my Bunny API key, owner private key, passkey response, connector config,
> Kubernetes Secret, registry token, or secret-bearing command output. Pause before each
> such step while I use the Bunny dashboard or a separate private terminal. Continue
> only from non-sensitive values such as resource IDs, public hostnames, public keys,
> image digests, verification phrases, and health status. Do not create, change, deploy,
> tag, release, or delete infrastructure without my explicit approval.

## Repository owner setup before the first release

Enable GitHub release immutability before the first release. Create `@zimme/bunny-hole`
on JSR and link it to `zimme/bunny-hole`. Create the protected GitHub `Release`
Environment with a required human reviewer and Selected branches and tags rules of type
Tag permitting `*.*.0` and `*.*.0-rc.*`. These patterns allow stable ComVer releases and
the supported RC channel; GitHub's patterns cannot enforce canonical numeric syntax or
release ordering. The workflow's tag, version, and release checks enforce those rules
before publication. Agents may prepare releases and trigger this workflow under
`AGENTS.md`; publication still requires the human approval described below. Disable
administrator bypass where available. For a solo maintainer who also triggers the
release, leave Prevent self-review disabled: GitHub otherwise blocks that maintainer
from approving the job. The maintainer must manually approve the waiting job in GitHub
Actions; an agent must not approve it. This provides a human approval gate, not
independent review. With a separate human approver, enable Prevent self-review.

These release settings are separate from the upstream `Bunny` deployment environment and
the deployment template's `production` environment in each consumer repository. The
template's environment requires independent review and prevents self-review before
receiving deployment credentials. The tag workflow uses GitHub OIDC for JSR publication
and needs no stored registry token. npm registry publication is deferred and requires no
npm account setup.
