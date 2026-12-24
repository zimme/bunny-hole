# Declarative route controllers

`carrothole-controller` watches Docker Compose labels or a subset of Kubernetes Gateway
API resources and opens persistent routes through your running connector daemon. All
commands are scoped to your Compose project or cluster identity and require matching
host grants.

## Docker Compose

Add labels to any single-replica service. `dev.carrothole.routes.<key>.<field>` uses
lowercase letters, digits, and hyphens for `<key>`:

```yaml
services:
  api:
    image: example/api
    labels:
      dev.carrothole.routes.api.protocol: http
      dev.carrothole.routes.api.name: api
      dev.carrothole.routes.api.target-port: "3000"
  ssh:
    image: example/ssh
    labels:
      dev.carrothole.routes.ssh.protocol: tcp
      dev.carrothole.routes.ssh.public-port: "2222"
      dev.carrothole.routes.ssh.target-port: "22"
```

- HTTP `name` is one sub-label under the configured host zone.
- TCP public ports may be omitted to allocate from an existing grant; UDP requires an
  explicit public port.
- `target-port` selects the local service (loopback by default). Do not put secrets in
  labels.

Run the controller alongside the connector using the multi-arch image
`ghcr.io/zimme/carrothole-connector:<version>` (`linux/amd64` + `linux/arm64`). Because
the image omits `docker` and `kubectl`, pass a rendered JSON snapshot via `--snapshot`:

```yaml
services:
  connector:
    image: ghcr.io/zimme/carrothole-connector:<version>
    command: ["connector", "--wss"]
    environment:
      CARROTHOLE_STATE_DIR: /state
    volumes:
      - carrothole-state:/state
  controller:
    image: ghcr.io/zimme/carrothole-connector:<version>
    entrypoint: ["/usr/local/bin/carrothole-controller"]
    command: ["compose", "--project", "demo", "--zone", "example.test", "--snapshot", "/input/compose.json"]
    network_mode: "service:connector"
    environment:
      CARROTHOLE_STATE_DIR: /state
    volumes:
      - carrothole-state:/state
      - ./snapshots:/input:ro
volumes:
  carrothole-state:
```

Run it directly on a native install (polls `docker compose --project-name <id> config --format json` every 3 seconds when `--snapshot` is omitted):

```sh
carrothole-controller compose --project demo --zone example.test --snapshot /input/compose.json
```

## Kubernetes Gateway API

Inside a cluster, pass `--in-cluster` to `carrothole-controller kubernetes` to talk
directly to the Kubernetes HTTPS API using the Pod's mounted ServiceAccount token and CA
bundle (no `kubectl` binary or snapshot sidecar required; token rotation is picked up on
every request). Standard clusters without experimental `TCPRoute`, `UDPRoute`, or
`ReferenceGrant` CRDs are handled cleanly; `403` and all other errors fail closed.

```sh
carrothole-controller kubernetes \
  --in-cluster \
  --write-status \
  --scope prod-cluster \
  --gateway-class carrothole \
  --zone example.test \
  --namespace edge \
  --namespace app
```

Outside a cluster (or with `--snapshot`), omit `--in-cluster` and the controller reads
Gateways, HTTPRoutes, TCPRoutes, UDPRoutes, Services, Namespaces, and ReferenceGrants via
separate namespaced `kubectl get ... -o json` calls (up to 16 explicit namespaces).

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: carrothole
  namespace: edge
spec:
  gatewayClassName: carrothole
  listeners:
    - name: web
      hostname: api.example.test
      port: 443
      protocol: HTTPS
      allowedRoutes:
        namespaces:
          from: Selector
          selector:
            matchLabels:
              carrothole-routes: "enabled"
        kinds:
          - kind: HTTPRoute
```

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api
  namespace: app
  annotations:
    dev.carrothole/allow-private-network: "true"
spec:
  parentRefs:
    - name: carrothole
      namespace: edge
      sectionName: web
  hostnames:
    - api.example.test
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /
      backendRefs:
        - name: api
          port: 3000
```

Supported subset:

- One Gateway parent, one named listener, one rule, and one Service backend (no filters,
  no non-unit weights, no unsupported match shapes).
- HTTPRoute supports one exact hostname and an optional single `/` `PathPrefix` match.
- TCPRoute and UDPRoute require the listener port as the explicitly granted public port.
- Cross-namespace Gateway and Service references require matching `ReferenceGrant` entries
  and an allowed listener namespace. Only kinds listed in `allowedRoutes.kinds` can attach.
- Use only `matchLabels` selectors and exact listener hostnames. Set namespace scope and
  RBAC to the smallest required set.

## Advanced

### Private route allowlist

By default, destinations must be loopback (`127.0.0.1` / `::1`). To target a private
RFC 1918 IPv4 address (for example `10.2.0.10`), you need all four:

1. On the route: `allow-private-network: "true"` (Compose label + `target-address`) or
   the `dev.carrothole/allow-private-network: "true"` annotation (Kubernetes Service
   ClusterIP).
2. A host grant permitting private persistent routes for that enrollment.
3. A local allowlist file passed via `--private-routes /path/to/private-routes.json`
   (regular file owned by the controller user, mode `0600`, max 256 KiB):

```json
[
  {
    "key": {
      "adapter": "compose",
      "scope_id": "demo",
      "resource_uid": "demo/api",
      "route_name": "api"
    },
    "route": {
      "binding": {"protocol": "http", "hostname": "api.example.test"},
      "destination": "10.2.0.10:3000",
      "private_network": true,
      "persistent": true
    }
  }
]
```

Each resource identity may appear once and must match the exact public binding, private
IPv4 address, and target port.

- **Compose keys:** `resource_uid` is `<project>/<service>`, `route_name` is the route
  label key.
- **Kubernetes keys:** `adapter` is `"kubernetes"`, `scope_id` is the cluster scope ID,
  `resource_uid` is the Route UID, and `route_name` is
  `<route-namespace>/<gateway-namespace>/<gateway-uid>/<listener-name>`.

The controller reads this file at startup; restart it after changes. After a connector
restart, private routes need a fresh controller reconciliation (only loopback requests
resume from the connector journal). To retire a private route, remove its declaration
and let the controller reconcile a complete snapshot before removing its allowlist entry
(startup requires coverage for all private journal entries so cleanup can still run). Use
host grant revocation to stop exposure immediately.

### Optional Kubernetes Route status

Pass `--write-status` to a native Kubernetes controller with live `kubectl` discovery
(rejected in snapshot and Compose modes; default performs no cluster writes). Configure
the GatewayClass with `spec.controllerName: dev.carrothole/gateway-controller`. If the
class cannot be verified, reconciliation pauses while existing routes remain subject to
host policy and lease expiry.

In addition to discovery access, grant `get` on that GatewayClass by name and a Role in
each watched namespace:

```yaml
- apiGroups: ["gateway.networking.k8s.io"]
  resources: ["httproutes", "tcproutes", "udproutes"]
  verbs: ["get"]
- apiGroups: ["gateway.networking.k8s.io"]
  resources: ["httproutes/status", "tcproutes/status", "udproutes/status"]
  verbs: ["get", "patch"]
```

### Discovery, limits, and reconciliation rules

- **Snapshot format:** publish a complete file via atomic rename into a read-only mount
  (absolute regular file, max 8 MiB, no group or world write; keep secrets out).
  Kubernetes snapshots use a JSON object keyed by `gateways`, `httproutes`, `tcproutes`,
  `udproutes`, `services`, `namespaces`, and `referencegrants`, each holding a list
  object with an `items` array. A missing or invalid file never falls back to another
  discovery source.
- **Tri-state discovery:** only a complete authoritative snapshot may request cleanup. A
  failed `docker`/`kubectl` call, malformed JSON, foreign result, or failed apply defers
  deletion for that cycle.
- **Journal and revisions:** keep the private durable revision journal scoped to one
  controller process per scope. Compose has no generation field, so the runner persists
  the highest allocated revision across deletions and assigns a fresh operation ID if a
  service reappears. Kubernetes uses each object's generation; a newer generation for
  the same exact route keeps its original operation ID and advances the stale-generation
  fence. The daemon rechecks idempotent operations on every reconcile.
- **Route swaps:** persistent HTTP routes support zero-downtime atomic origin-target
  replacement via the host swap API. Changing a route's public hostname, protocol, or
  public TCP/UDP port requires releasing the old binding and granting the new one.
- **Outcomes:** the reconciler reports `accepted`, `pending-approval`, `denied`,
  `degraded`, and `programmed`. Approval does not mean forwarding is live.
- **Current verification scope:** discovery and reconciliation tests use synthetic
  documents; live cluster behavior remains unverified.
- **Safety boundaries:** run the controller as the connector user with access to the
  private control socket and a writable private journal directory. Share the connector
  state and network namespace only with trusted processes; loopback targets are relative
  to the connector. Adapters fail closed on unsupported input (Compose requires one
  replica; combined Kubernetes JSON budget is 8 MiB; incompatible Service protocols
  prevent publication).
