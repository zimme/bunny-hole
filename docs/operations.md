# Operations and recovery

## Health and forwarding

Probe the exact management hostname:

- `/livez` and `/healthz` report HTTP liveness.
- `/readyz` also verifies a readable schema and available management database capacity
  (retry transient busy responses before declaring an outage).

All three probes work with zero connected devices. Use the dashboard serving count to
distinguish an active route from an offline reservation, and probe each application
hostname separately to verify its origin.

The host emits structured JSON events with fixed names for session admission and
disconnect, route installation and stop, device and grant revocation, and disconnect
reconciliation. Save the separately printed public host fingerprint for comparison after
restore.

## Private state backup and restore

The host state volume contains both `host.key` (the signing identity) and `host.sqlite3`
(policy cryptographically bound to that key). Treat the volume and every backup as
secrets: keep access restricted and backups offline/private, never in logs, CI
artifacts, or support requests.

- **Backup:** stop the single host instance, copy the complete state directory as one
  snapshot, and record the exact image digest alongside it. Do not copy while running.
- **Restore:** stop traffic and the host, restore both files together onto the
  replacement volume with private permissions, start the matching image digest, and
  verify health, host fingerprint, grants, and connector reconnection before routing
  traffic.
- **Important rules:** never run two instances against copied state, never mix a key and
  database from different snapshots, and never regenerate `host.key` to force startup.
  The host rejects a mismatched key/database pair, though it cannot detect an older
  matching database from the same host (verify backup age and review grants/revocations
  first). For schema rollback, restore the matching earlier image and snapshot together;
  database downgrade is not supported.

`tests/restore.rs` verifies pair restoration and mismatch rejection locally; validate
provider snapshot atomicity and hosted recovery during authorized hosted acceptance.

## Team passkey management

Teams manage multiple owner passkeys in the dashboard under **Owner passkeys** without
touching the offline owner key after initial bootstrap:

- **Add a passkey:** sign in with an existing owner passkey, confirm with a fresh
  passkey command challenge, and register the new passkey.
- **Remove a passkey:** sign in with a remaining passkey and remove the departed
  teammate's credential. The host revokes that credential's active sessions immediately
  and refuses to remove the last remaining passkey (`409 last-passkey`) to prevent lockout.
- **Lost every passkey:** recover using the offline owner key following
  [owner bootstrap](rfcs/0002-owner-bootstrap.md).

## Advanced: transport metrics and limits

The host emits a JSON `TransportSample` every 60 seconds. Session counts, stream counts,
and UDP associations are current gauges; remaining fields accumulate since startup.
Close reasons use a fixed vocabulary (no viewer, origin, device, route ID, or raw error
becomes a label).

| Limit | Default |
| --- | --- |
| Concurrent transport streams (host) | 1,024 |
| Concurrent transport streams (session) | 128 |
| Routes per session | 16 |
| Concurrent TCP flows per listener | 16 |
| Local UDP peers per listener (30s idle expiry) | 64 |
| Connector UDP associations (total) | 64 |

- Stream rejections cover the shared host budget. UDP limit rejections cover oversize
  packets, rate limits, and association limits at local ingress.
- UDP byte counters track successful sends in both directions; TCP byte counters track
  completed copies only (cancelled transfers and HTTP payloads are excluded).
- See [UDP framing](protocol.md#udp-listeners) for packet limits.
- **Local load check:** run `sh scripts/rust-docker.sh 'sh scripts/check-load.sh'` after
  caching locked dependencies to exercise concurrent connector, TCP, and UDP regression
  scenarios offline (verifies local concurrency and memory behavior, not public sizing).
- **Contention and retries:** a route command in the single management job slot may wait
  up to 100 ms for the database mutex before starting and returns busy on sustained
  contention. Read-only status queries retry explicit busy responses up to twice within
  the original timeout; mutations and transport errors are never retried automatically.
  After a lost response, check `carrothole status <request-id>` before creating another
  request.
- **Bunny Magic Containers teardown:** deleting a Magic Containers app does not delete
  its two generated Pull Zones (and Bunny omits them from `GET /pullzone`). Before
  re-deploying the same hostnames, remove custom hostnames and explicitly call
  `DELETE /pullzone/<id>` for both recorded Pull Zone IDs.
