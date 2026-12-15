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
