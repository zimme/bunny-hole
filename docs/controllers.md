# Declarative route controllers

The Rust controller adapters read Docker Compose's rendered JSON model and a bounded
Gateway API subset from separate `kubectl` JSON lists. They issue persistent route
intents through the local connector daemon. All commands are scoped by the configured
Compose project or Kubernetes cluster identity, carry a resource UID and revision, and
use a stable host operation ID. A local grant lookup and the host remain authoritative;
labels, annotations, Service ports and local ports never grant access.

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
needs a numeric `target-address` and both the label opt-in and an explicit private-network
grant for the exact route.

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
granted public port, with one Service backend. The Service's ClusterIP is a private
destination; the route annotation records operator consent, and an independent exact
host grant is still required. Cross-namespace Gateway and Service references require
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

The connector image includes `/usr/local/bin/bunny-hole-controller`. Run it as the
connector user with access to the private control socket and a writable private
journal directory. In a separate container, share the connector state and network
namespace only with trusted processes. A loopback target is relative to the
connector. The packaged controller needs `--snapshot` because the image omits
Docker and kubectl. For example, use the following arguments with that entrypoint.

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
every three seconds. The runner currently forwards only 127.0.0.1 destinations
and requires explicit TCP and UDP ports. Private Service backends, automatic
binding replacement and writing Kubernetes status remain unavailable. Discovery
and reconciliation tests use synthetic documents. Live cluster behavior remains
unverified.
