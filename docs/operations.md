# Operations and recovery

## Health and forwarding

Probe the exact management hostname. `/livez` and `/healthz` report HTTP
liveness. `/readyz` also requires a readable schema and available management
database capacity. Retry transient busy responses before declaring an outage.
These probes work with zero connected devices. Use the dashboard serving count
to distinguish a running route from an offline reservation. Probe each application
separately to check its origin.

The host emits JSON events for session admission and disconnect, route installation
and explicit stop, device and grant revocation, and disconnect reconciliation.
Only fixed event names are emitted. Keep the separately printed public host
fingerprint for comparison after restore.

## Private state backup and restore

The host state volume contains both `host.key` and `host.sqlite3`. Treat the volume and every backup as secrets: restrict access, keep backups offline/private, and never attach them to logs, CI artifacts, or support requests. The key is the host signing identity; SQLite policy is cryptographically bound to that identity.

For an application-consistent backup, stop the single host instance and copy the complete state directory as one snapshot. Do not copy the files while the host is running. Record the exact image digest alongside the snapshot. Before restoring, stop traffic and the host, then restore both files together onto the replacement volume with private directory/file permissions. Start the matching image and verify health, expected host fingerprint, grants, and connector reconnection before routing traffic. Never run two instances against copied state.

The host refuses a database bound to a different signing key. It cannot detect an older matching database from the same host. Verify backup age and review all grants and revocations before restoring traffic. Do not replace the key, regenerate identity, or combine either file with a different snapshot to force startup. Restore the matching pair; if unavailable, stop and investigate through the operator recovery process. A corrupt or missing key beside an existing database likewise requires restoring a known-good pair. For schema rollback, restore the matching earlier image and snapshot together; do not assume database downgrade support.

The behavior evidence in `tests/restore.rs` covers successful pair restoration on a replacement volume and rejection of a mismatched key/database pair without mutating the key. It does not establish provider snapshot atomicity or hosted recovery behavior; validate those during authorized hosted acceptance.

## Team passkey management

Teams manage multiple owner passkeys in the dashboard's **Owner passkeys** section
without touching the offline owner key after initial bootstrap:

- **Add a passkey:** sign in with an existing owner passkey, confirm with a fresh
  passkey command challenge, and register the new passkey.
- **Remove a passkey:** sign in with a remaining passkey and remove the departed
  teammate's credential. The host revokes that credential's active sessions immediately
  and refuses to remove the last remaining passkey (`409 last-passkey`) to prevent lockout.
- **Lose every passkey:** recover using the offline owner key following
  [owner bootstrap](rfcs/0002-owner-bootstrap.md).

## Transport observations

The host emits a JSON `TransportSample` every 60 seconds. Session and stream
counts and UDP associations are current gauges. The remaining fields accumulate
since process start. Stream rejections cover the shared host budget. UDP limit
rejections cover oversize viewer packets, rate and association limits at local
ingress. UDP payload bytes count successful sends in both directions. TCP bytes
count both directions of completed copies only. Cancelled transfers and HTTP
payloads are excluded. Session close reasons use a fixed vocabulary. No viewer,
origin, device, route ID or raw error becomes a label.

Default ceilings are 1,024 concurrent transport streams per host and 128 per
session. The route owner allows 16 routes per session and 16 concurrent TCP
flows per listener. Local UDP admits 64 peers per listener and expires them
after 30 seconds of inactivity. A connector admits 64 associations in total.
See [UDP framing](protocol.md#udp-on-loopback) for packet limits.

Run `sh scripts/rust-docker.sh 'sh scripts/check-load.sh'` after caching locked
dependencies to exercise concurrent connector, TCP, and UDP regression scenarios in a
resource-bounded offline container. This fixture verifies local concurrency and memory
behavior; it does not measure public throughput or production sizing.

Under concurrent load, a route command admitted to the single management job
slot may wait up to 100 ms for the database mutex before starting. The host
returns busy on sustained contention or an occupied job slot. An explicit busy response to a read-only status query permits up to two retries within the original timeout. Mutations and transport errors are never retried by this mechanism. After a lost response check status before creating another request.
