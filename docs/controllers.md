# Declarative route controllers

The Rust controller adapters read Docker Compose's rendered JSON model and a bounded
Gateway API subset from separate `kubectl` JSON lists. They issue persistent route
intents through the local connector daemon. All commands are scoped by the configured
Compose project or Kubernetes cluster identity, carry a resource UID and revision, and
use a stable host operation ID. The controller checks a local allowlist for private
destinations, and the host separately checks its grants. Labels, annotations and
Service ports express a desired route.

The adapters fail closed on unsupported input. Compose routes require one service
replica. Kubernetes routes require one Gateway parent, a named listener, one rule and
one Service backend. Filters, unsupported match shapes, multi-backend rules, unknown
listeners and cross-namespace references without a matching `ReferenceGrant` are
rejected. Only the kinds explicitly listed in `allowedRoutes.kinds` can attach. Set
namespace scope and RBAC to the smallest required set.

Discovery is tri-state. A successful empty list is authoritative; a malformed list or
failed `docker`/`kubectl` call is partial or unavailable. Neither state removes a route.
Only a complete snapshot may request cleanup. Ambiguous or out-of-scope Kubernetes
objects invalidate discovery. A failed apply also defers cleanup for that cycle.
The local revision journal must be private, durable and used by one controller process
per scope. Compose has no generation field, so the runner persists the highest
allocated revision across deletions. A service that reappears receives a fresh
operation ID. Kubernetes uses each object's generation. A newer generation with the
same exact route retains its original operation ID and advances the stale-generation
fence. The daemon rechecks idempotent operations on every reconcile so pending approvals
can advance without restarting the controller.

## Compose labels

Put labels on a Compose service. A route key can contain lowercase letters, digits and
hyphens. HTTP `name` is one sub-label under the configured host zone. TCP public ports
may be omitted to request allocation within an existing grant. UDP requires an explicit
public port. `target-port` always selects the local service. A private target additionally
needs an RFC 1918 IPv4 address such as `10.2.0.10` in `target-address` (an optional port must match `target-port`), the
`allow-private-network: "true"` label, an exact local allowlist entry and a host
grant that permits private persistent routes.

```yaml
services:
  api:
    image: example/api
    labels:
      dev.bunny-hole.routes.api.protocol: http
      dev.bunny-hole.routes.api.name: api
      dev.bunny-hole.routes.api.target-port: "3000"
  ssh:
    image: example/ssh
    labels:
      dev.bunny-hole.routes.ssh.protocol: tcp
      dev.bunny-hole.routes.ssh.public-port: "2222"
      dev.bunny-hole.routes.ssh.target-port: "22"
```

The adapter invokes `docker compose --project-name <id> config --format json` without a
shell, checks the returned project name locally and parses only the documented labels.
Use the Compose project ID assigned by your deployment. Do not copy deployment secrets
into labels.

## Gateway API subset

The controller reads Gateways, HTTPRoutes, TCPRoutes, UDPRoutes, Services, Namespaces
and ReferenceGrants with separate namespaced `kubectl get ... -o json` calls. HTTPRoute
supports one exact hostname, an optional single `/` `PathPrefix` match, no filters, and
one Service backend. TCPRoute and UDPRoute require the listener port as the explicitly
granted public port, with one Service backend. A private Service needs an RFC 1918 IPv4 ClusterIP, the opt-in annotation, an exact
local allowlist entry and a host grant that permits private persistent routes. Cross-namespace Gateway and Service references require
matching `ReferenceGrant` entries as well as an allowed listener namespace.
The runner accepts up to 16 explicit namespaces, reads each Namespace by name,
and requires list access only inside those namespaces. The combined JSON budget
is 8 MiB. A failed list or foreign result invalidates the discovery cycle. Use
only matchLabels selectors and exact listener hostnames. Unsupported selector
expressions, backend filters, non-unit weights, and incompatible Service
protocols prevent publication.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: bunny-hole
  namespace: edge
spec:
  gatewayClassName: bunny-hole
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
              bunny-hole-routes: "enabled"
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
    dev.bunny-hole/allow-private-network: "true"
spec:
  parentRefs:
    - name: bunny-hole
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

## Conditions and limits

The reconciler reports accepted, pending-approval, denied, degraded and programmed
outcomes. A pending owner approval is retained and polled by subsequent reconciles;
approval does not mean the service is forwarding yet. Discovery errors never authorize
deletion. Revocation and grant checks remain host policy decisions.

## Running the controller

The multi-arch connector image `ghcr.io/zimme/bunny-hole-connector:<version>`
(`linux/amd64` + `linux/arm64`) includes `/usr/local/bin/bunny-hole-controller`. Run it as
the connector user with access to the private control socket and a writable private
journal directory. In a separate container, share the connector state and network
namespace only with trusted processes. A loopback target is relative to the
connector. The packaged controller needs `--snapshot` because the image omits
Docker and kubectl. For example:

```yaml
services:
  connector:
    image: ghcr.io/zimme/bunny-hole-connector:<version>
    command: ["connector", "--wss"]
    environment:
      BUNNY_HOLE_STATE_DIR: /state
    volumes:
      - bunny-hole-state:/state
  controller:
    image: ghcr.io/zimme/bunny-hole-connector:<version>
    entrypoint: ["/usr/local/bin/bunny-hole-controller"]
    command: ["compose", "--project", "demo", "--zone", "example.test", "--snapshot", "/input/compose.json"]
    network_mode: "service:connector"
    environment:
      BUNNY_HOLE_STATE_DIR: /state
    volumes:
      - bunny-hole-state:/state
      - ./snapshots:/input:ro
volumes:
  bunny-hole-state:
```

Or run the controller command directly:

```sh
bunny-hole-controller compose --project demo --zone example.test --snapshot /input/compose.json
```

Publish a complete rendered Compose JSON model using an atomic rename into a
read-only mounted directory. Keep secrets out of the model. Kubernetes mode takes
a JSON object keyed by gateways, httproutes, tcproutes, udproutes, services,
namespaces and referencegrants, each holding a list object with an items array.
The producer must only publish a complete snapshot after successful discovery.
Use an absolute regular file up to 8 MiB without group or world write access.
A missing or invalid file never falls back to another discovery source.

With no snapshot option a native installation calls Docker Compose or kubectl
every three seconds. The runner requires explicit TCP and UDP public ports.
Persistent HTTP routes support zero-downtime atomic origin-target replacement via
the host swap API; changing a route's public hostname, protocol, or public TCP/UDP
port requires releasing the old binding and granting the new one.
Discovery and reconciliation tests use synthetic documents. Live cluster behavior
remains unverified.

## Private route allowlist

Pass `--private-routes /path/to/private-routes.json` in either mode. The controller
reads the file at startup. After a connector restart, private routes need a fresh
controller reconciliation. Only loopback requests resume from the connector journal. Use a regular file owned by the controller user with mode
`0600`, at most 256 KiB. Each resource identity may appear once. Match the exact
public hostname or protocol and port and the exact private IPv4 address and target
port. The declaration must independently opt in to private networking. Keep the
host grant scoped to the intended endpoint and allow private persistent routes
only for the intended enrollment.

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

For Compose, `resource_uid` is the project and service name joined by a slash,
and `route_name` is the route label key. For Kubernetes use adapter `kubernetes`,
the configured cluster scope ID, the Route object's UID as `resource_uid`, and
`<route-namespace>/<gateway-namespace>/<gateway-uid>/<listener-name>` as `route_name`.
A changed UID, Service address, port or hostname needs an updated allowlist entry
and is subject to host approval policy.

To retire a private route, remove its declaration and let the running controller
reconcile a complete snapshot before removing its allowlist entry. Restart the
controller to apply changes to the file. Startup requires coverage for all private
journal entries so an existing route can still be cleaned up. Use host grant
revocation to stop exposure immediately.

## Optional Kubernetes Route status

Pass `--write-status` to a native Kubernetes controller with live kubectl
discovery. By default the controller performs no cluster writes. Snapshot
and Compose modes reject this flag. Configure the selected GatewayClass
with `spec.controllerName: dev.bunny-hole/gateway-controller`. When the
class cannot be verified, reconciliation pauses and existing routes remain
subject to host policy and lease expiry.

In addition to discovery access, allow `get` on that GatewayClass by name.
Use a Role in each watched namespace for these Gateway API permissions.

```yaml
- apiGroups: ["gateway.networking.k8s.io"]
  resources: ["httproutes", "tcproutes", "udproutes"]
  verbs: ["get"]
- apiGroups: ["gateway.networking.k8s.io"]
  resources: ["httproutes/status", "tcproutes/status", "udproutes/status"]
  verbs: ["get", "patch"]
```

Only complete inventories can produce writes. Each JSON Patch checks the
observed UID, generation and resource version. A conflict requires another
discovery cycle. The controller adds or updates its own parent entry, leaves
other controllers' entries untouched and preserves transition times for
unchanged conditions. Look for Accepted, ResolvedRefs and Programmed. A
pending owner decision reports PendingApproval. Authoritative Gateway listener,
ReferenceGrant, or private-network consent withdrawals stop only the withdrawn
route and report `Accepted=False` and `Programmed=False` (`PolicyDenied`) once
removal completes. Invalid or unsupported objects that prevent complete discovery
receive no write. Programmed reflects host activation and does not guarantee
public network reachability.

When a persistent HTTP route changes destination on a newer revision while keeping
the exact same public hostname, the controller requests an atomic host swap so
live forwarding continues uninterrupted if the replacement is denied or unavailable.
Changing the public hostname or replacing a TCP/UDP route remains rejected until
explicit removal.
