# Bunny Hole

The Rust development build has a management host, a passkey dashboard and a CLI. You can
pair a device, approve it, create or revoke exact grants and check its enrollment
status. The opt-in QUIC connector shares one session across local CLI callers. You can
[request and release routes](docs/development.md#review-a-route-request) and review
their decisions in the dashboard. An
[opt-in TCP check](docs/development.md#local-tcp-check) forwards between two loopback
ports over QUIC for up to one minute. The
[local HTTP check](docs/development.md#local-http-check) streams HTTP and server-sent
events for an exact hostname. Public forwarding and deployment to Bunny remain
unfinished.

See the [runtime decision](docs/decisions/rust-runtime.md),
[implementation plan](docs/plan/README.md) and
[local test instructions](docs/development.md#rust-connector-check). Run
`sh scripts/check-rust.sh` with Rust 1.93.1, rustfmt and Clippy. The
[dashboard preview](docs/previews/dashboard.html) uses synthetic data. The live
dashboard is served at the management origin.

## Earlier Deno and FRP implementation

The following instructions apply to the reference implementation only. Its CLI,
deployment template and release workflows do not build or publish the Rust project.

[![ComVer compliant](https://img.shields.io/badge/ComVer-compliant-brightgreen.svg)](https://gitlab.com/staltz/comver)

Bunny Hole is a self-hosted reverse HTTP tunnel for services behind NAT or a firewall.
It combines Bunny CDN and one Bunny Magic Container with a local connector that makes
the only long-lived outbound connection. No inbound port forwarding, public IP, UPnP,
VPN, or Edge Script is required.

```mermaid
flowchart LR
  Viewer["HTTP viewer"] --> Public["Bunny CDN<br/>Public HTTPS endpoint"]
  subgraph Host["One Magic Container instance"]
    Ingress["Bunny Hole host<br/>Exact-host routing :8080"] --> Relay["frps"]
  end
  Public --> Ingress
  Relay <--> Edge["Bunny CDN<br/>Connector WSS endpoint"]
  Edge <--> Client["Local frpc connector"]
  Client --> Origin["Configured HTTP or HTTPS service"]
```

The connector initiates the outbound WSS connection; requests and responses use that
established tunnel. The two CDN endpoints separate viewer traffic from connector
transport.

The Deno host owns enrollment, exact-host routing, header policy, and the FRP
authorization plugin. Pinned, checksum-verified [FRP](https://github.com/fatedier/frp)
provides the mature multiplexed data plane. The supported deployment is deliberately one
region, one Magic Container instance, and one active connector per enrollment.

## Supported behavior

- Streaming HTTP requests and responses, binary bodies, SSE, redirects, cookies, and
  `Authorization` as application data.
- HTTP or HTTPS local origins. The default target is loopback; any other target requires
  explicit private-network consent.
- A first-use CLI wizard, named hosts, per-host Ed25519 device keys, passkey approval,
  an offline owner recovery key, bounded reconnect backoff, native bundles, and a
  non-root connector OCI image.
- Compose labels for services on an explicitly allowed private network, and a
  GitOps-ready Kubernetes Gateway API controller using `Gateway`, `HTTPRoute`, and
  `ReferenceGrant`.
- One cluster connected to several Bunny Hole hosts and one host enrolling many devices
  or clusters.
- A TypeScript control library distributed as `@zimme/bunny-hole` on JSR.

Bunny Hole does **not** promise public WebSocket proxying, arbitrary TCP or UDP,
end-to-end HTTP/2 semantics, multiple relay replicas, multi-region failover, a VPN, or
an open proxy. Those are distinct designs, not hidden experimental switches.

## Local development

Deno is pinned in `.tool-versions` and the development image. The complete development
image is Compose-native; Dev Container-aware editors are optional adapters and add no
Features.

```sh
sh .devcontainer/initialize.sh
docker compose up --build --detach development
docker compose exec --user vscode development deno task validate
docker compose down
```

The equivalent shorthands are `deno task devcontainer:up`,
`deno task devcontainer:exec -- deno task validate`, and `deno task devcontainer:down`.
Inside the development container, use:

```sh
deno task setup
deno task validate
deno task integration
```

## Connect a developer machine

Install a release bundle or use `ghcr.io/zimme/bunny-hole-connector`. Running
`bunny-hole` without arguments starts the first-use wizard. It asks for the host HTTPS
URL and a local alias, creates a per-host Ed25519 key, writes a mode-`0600`
configuration file, and prints the pending enrollment ID and a verification phrase.

On a trusted owner machine, compare that phrase and approve an explicit grant:

```json
{
  "exactHostnames": ["assistant.example.com"],
  "hostnameSuffixes": [],
  "protocols": ["http"],
  "maxRoutes": 4
}
```

```sh
bunny-hole enrollment approve ENROLLMENT_ID \
  --grant grants/home.json --passkey --host home

bunny-hole route add --host home --name assistant --protocol http \
  --hostname assistant.example.com --target 127.0.0.1:8123

bunny-hole connect --host home
```

The first passkey is bootstrapped with an offline owner key. Keep at least two passkeys
and store the owner key separately. Private keys and Bunny credentials must never be
pasted into an AI conversation, committed, or supplied as command-line values.

For agent testing and temporary tunnels, use `bunny-hole skill` or upsert project
guidance with `bunny-hole skill --output .agents/skills/bunny-hole/SKILL.md`. Read
[Agent use](docs/agent-use.md) for the full workflow. Connector approval does not
authenticate public viewers, and routes have no automatic expiry. The
[agent suitability review](docs/agent-suitability.md) compares alternatives and records
the remaining product gaps.

## Declarative local services

Add the connector as a service in your application's Compose stack and run ordinary
`docker compose up -d`. Its dedicated controller entrypoint discovers running services
from Docker labels and continuously reconciles their routes. No Bunny Hole CLI or Docker
CLI is required on the host to keep the tunnel running. See the complete
[Compose service example](examples/compose/compose.yaml) and
[configuration](docs/configuration.md#compose-discovery) for credential ownership and
Docker API access.

```yaml
name: home
services:
  assistant:
    image: ghcr.io/home-assistant/home-assistant:stable
    labels:
      dev.bunny-hole.host: home
      dev.bunny-hole.hostname: assistant.example.com
      dev.bunny-hole.target-port: "8123"
      dev.bunny-hole.allow-private-network: "true"
  bunny-hole:
    image: ${BUNNY_HOLE_CONNECTOR_IMAGE:?Set a release-tested connector image digest}
    entrypoint: ["/usr/local/bin/bunny-hole-compose"]
    command: []
    environment:
      BUNNY_HOLE_CONFIG: /config/config.json
      BUNNY_HOLE_COMPOSE_PROJECT: ${COMPOSE_PROJECT_NAME:-home}
      DOCKER_HOST: ${BUNNY_HOLE_DOCKER_API:?Set the private restricted Docker API URL}
    volumes: ["./.bunny-hole:/config:ro"]
    restart: unless-stopped
```

The service name becomes the origin target, so application ports need not be published.
Use a separate enrollment/configuration file for each independently managed project;
`compose-` routes are owned by that project for its enrollment. Enrollment and owner
approval happen once before starting the service. Run only one connector for that
identity. Never expose the Docker API publicly.

## Kubernetes

Register a cluster before deploying the controller:

```sh
umask 077
bunny-hole cluster prepare --url https://bunny-hole.example.com --name home \
  --namespace bunny-hole-system --secret-name bunny-hole-home-credentials \
  > cluster-enrollment.yaml
```

The command sends only a public key to the host and writes the private key into the
redirected Kubernetes `Secret` manifest. Approve the displayed enrollment, then apply
the secret through SOPS, Sealed Secrets, External Secrets, or another GitOps secret
workflow and install [`deploy/kubernetes/base`](deploy/kubernetes/base). A
`BunnyHoleHost` chooses the host; `Gateway` and `HTTPRoute` choose explicitly granted
hostnames and Kubernetes Services. Helm and imperative enrollment inside the cluster are
not required. Before committing the deployment overlay, replace
`REPLACE_WITH_RELEASE_DIGEST` with the connector digest recorded by the release.

## Distribution

Each immutable `MAJOR.MINOR.0` release publishes:

- `ghcr.io/zimme/bunny-hole-host` for Magic Containers;
- `ghcr.io/zimme/bunny-hole-connector` for devices and Kubernetes;
- native bundles containing matching `bunny-hole` and `frpc` executables;
- an attested standalone deployment-template archive with exact image digests; and
- `@zimme/bunny-hole` on JSR for Deno and compatible consumers.

The explicit `MAJOR.MINOR.0-rc.N` evaluation channel publishes the same versioned
artifacts as GitHub prereleases. npm registry publication is deferred. Stable selection
remains the default; candidate deployments require explicit consent. See
[versioning](docs/versioning.md) and the
[release-archive setup path](docs/deployment-template.md).

The FRP version pinned in `third_party/frp.json` is included in the OCI images and
native bundles; the library generates the validated profile but does not pretend FRP is
a TypeScript library. See [third-party notices](THIRD_PARTY_NOTICES.md).

Library consumers provide credentials and the matching `frpc` executable explicitly:

```ts
import { createConnector } from "@zimme/bunny-hole";

const connector = createConnector({ credentials, frpcPath: "/opt/bunny-hole/frpc" });
const stop = () => connector.stop();
process.once("SIGTERM", stop);
const exitCode = await connector.run();
```

`run()` authenticates one session, writes a mode-`0600` ephemeral FRP profile,
supervises the process, and removes the profile on exit. The library does not download
executables, persist credentials, reconnect indefinitely, or accept an insecure
transport. Use the CLI or connector OCI image when those lifecycle responsibilities
should be managed for you.

`stop()` or an aborted `run(signal)` cancels session acquisition as well as the FRP
process, and a cancelled run resolves with exit code `0`.

The matching `ca-certificates.crt` must be alongside `frpc` so the WSS endpoint
certificate is verified. Pass `trustedCaFile` when the executable is installed elsewhere
or a private CA is required; it must name a non-empty PEM bundle.

## Security and limits

The host pins identities, uses one-use Ed25519 challenges and short-lived admission
tokens, authorizes each FRP proxy against durable grants, and supports user-verified
WebAuthn passkeys. It reserves control paths, routes only exact configured hostnames,
removes internal/hop-by-hop/spoofable forwarding headers, replaces trusted forwarding
values, and returns generic public errors.

Requests and responses stream with backpressure. Defaults are 100 headers, 32 KiB of
headers, an 8 KiB path, 1 GiB per body, 64 concurrent public requests, 30 seconds per
request, 256 routes per enrollment, and 1,024 non-revoked enrollments. The production
images are distroless, non-root, capability-free, and compatible with a read-only root
filesystem plus a persistent state volume.

Read [SECURITY.md](SECURITY.md), the [threat model](docs/threat-model.md), and the
[protocol profile](docs/protocol.md) before exposing a sensitive service.

## Deploy a self-hosted instance

For a reviewable GitOps deployment, copy
[`templates/bunny-deployment`](templates/bunny-deployment) into a dedicated consumer
repository. Its pinned Terraform configuration provisions the fixed one-region,
one-instance Magic Container topology, adopts the generated CDN Pull Zones, and then
manages cache/WebSocket policy, exact hostnames, managed TLS, and optional existing
Bunny DNS records through protected manual workflows. The template includes standalone
agent instructions that keep credentials and private enrollment material human-only.

Read the [deployment-template design](docs/deployment-template.md),
[agent-assisted procedure](docs/agent-assisted-deployment.md), or the
[manual Bunny console guide](docs/deployment.md). A live apply is never required to
build or validate Bunny Hole itself.

## Repository map

- `apps/host` — control plane, exact-host HTTP ingress, passkeys, and FRP plugin.
- `apps/connector` — CLI, named-host state, connector supervisor, and library API.
- `apps/compose` and `apps/operator` — declarative Compose and Gateway API adapters.
- `packages/api` — bounded schemas, signing, authorization, and HTTP filtering.
- `deploy/kubernetes` — raw Kustomize-compatible controller manifests and examples.
- `fixtures/origin`, `tests`, and `compose.yaml` — production-image integration path.

See [deployment](docs/deployment.md),
[deployment template](docs/deployment-template.md),
[configuration](docs/configuration.md), [development](docs/development.md),
[architecture](docs/architecture.md), and [Compatible Versioning](docs/versioning.md).

## Security hardening and correctness

The security hardening update verifies HTTPS origin certificates, enforces Kubernetes
namespace delegation, supports owner passkey revocation, and bounds control-request
cleanup. Read [migration steps](docs/configuration.md#security-hardening-migration)
before upgrading. [Correctness engineering](docs/correctness.md) describes state
transitions, mutation witnesses, agent requirements, and the remaining operator
acceptance checks.

## License

[MIT](LICENSE)
