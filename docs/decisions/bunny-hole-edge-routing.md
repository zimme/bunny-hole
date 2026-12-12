# ADR: Keep Bunny Hole tunnel routing on a single host

Accepted on 2026-12-12 for Bunny Hole and Bunny Edge Scripts.

## Decision

Retire the Edge Script rendezvous experiment. Keep one Bunny Magic Containers host in
one region with automatic scaling disabled. Send both public HTTP requests and connector
WebSocket connections to that host. Keep durable state on a persistent volume. A restart
still drops live connections and requires connectors to reconnect. This design has a
single point of failure.

## Why the socket owner matters

A connector opens an outbound connection. An independent viewer's request must reach the
process that owns that connection. The Edge Script hostname addresses a deployment. We
found no way to select the owning instance. Running before cache changes when code runs.
Sticky sessions can keep one client on an origin. Neither binds two independent clients
to one process. A shared registry could identify the owner but would still need a route
to it.

## Hosted evidence

The repository probe only exchanged fixed messages locally in one instance. Separate
temporary hosted tests used one deployment with execution before cache enabled. The
owner opened six authenticated reverse WebSocket links to its own hostname. Other
instances could relay messages over those links. We counted a success only when a unique
32-byte echo matched the expected owner and connector session.

With one connector and one client network, each strategy saw 130 sequential requests
including link rotation and 20 requests after a forced restart.

| Strategy                                   | Successful echoes |
| ------------------------------------------ | ----------------: |
| Local lookup only                          |            10/130 |
| One peer lookup                            |            62/130 |
| Local lookup and up to three peer attempts |            95/130 |

The last strategy returned 14 consecutive HTTP 503 responses over about 39 seconds. It
succeeded on 50 of 78 requests sent in groups of six.

A second test used two connector sessions and replaced two of six links every 15
seconds. Across 48 bursts of six requests per strategy, allowing one outstanding request
per link succeeded 192/288 times. Multiplexing improved that to 248/288 (86.1%). There
were 39 HTTP 503 responses and one client DNS error. Five consecutive bursts failed
completely.

The peers exchanged data, but misses clustered even with active connectors. More retries
add latency and traffic. Retrying after uncertain dispatch can duplicate a write. These
samples cover one network and small echoes. They establish neither a global success rate
nor HTTP forwarding, streaming performance, public WebSocket support or operating cost.

## When to reconsider

Revisit if the platform can route to a specific live owner or a broker can reliably
deliver to it. Demonstrate correct session selection across regions, concurrent traffic,
rotation, disconnects and restarts. Reject stale routes, fail closed when offline and
prevent duplicate dispatch. Require the same evidence before scaling the host to
multiple replicas.
