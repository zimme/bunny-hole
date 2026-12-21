# Run the HTTP provisioning worker

The worker publishes exact HTTP names from the host's signed provisioning queue in a
dedicated application DNS zone. Run it as a separate Linux service account or service,
with its own durable state and a private Bunny CLI profile. The tunnel host keeps
ownership of connector sessions, authorization and request dispatch. The worker's Bunny
credential stays in the CLI profile under the worker's account.

## Set up the provider boundary

Use a delegated child zone such as `apps.example.com` and a separate application Pull Zone
that forwards to the host's application listener. Keep the parent DNS zone, management
Pull Zone and reserved infrastructure outside the worker credential's selected
resources. Give the profile only `DnsZone.Read` and `DnsZone.Update` on the child zone,
and `PullZone.Read` and `PullZone.Update` on the application Pull Zone. These permissions
still cover each selected resource in full. Review the
[provider permission boundary](../templates/bunny-deployment/PROVISIONING.md#residual-authority).

For the deployment template, manage the parent records and delegation outside the
Terraform root by leaving `dns_zone_domain` unset. Set `worker_dns_zone_domain` and
`worker_dns_zone_id` to record the separate delegated zone. The template's Bunny DNS
configuration rejects a worker zone nested inside a Terraform-managed DNS zone.

Install `bunny`, `curl` and `dig` on the worker's trusted PATH. Build the matching worker
from the repository with `cargo build --locked --release --bin carrothole-provision`.
Configure the named Bunny CLI profile from the worker account in a private terminal.
Place the state directory under a parent controlled by that account. Supervise one
worker process per configured zone and ledger.

## Pin both identities

Set `CARROTHOLE_PROVISION_STATE_DIR` on the worker and run `carrothole-provision --init`.
It creates `worker.seed` with mode 0600 and prints its 64-hex SHA-256 key commitment
(`OwnerKeyCommitment`). Running it again prints the same commitment. Configure it on the host as
`CARROTHOLE_PROVISION_PUBLIC_KEY`. Set `CARROTHOLE_TRUSTED_HTTP_ZONE` to the same delegated
zone on both processes. Copy the host's `provision_host_public_key` value from trusted host
startup logs into the worker's `CARROTHOLE_PROVISION_HOST_KEY` setting.

| Worker setting | Value |
| --- | --- |
| `CARROTHOLE_DOMAIN` | Site domain, such as `example.com` |
| `CARROTHOLE_TRUSTED_HTTP_ZONE` | Dedicated direct child, such as `apps.example.com` |
| `CARROTHOLE_PROVISION_STATE_DIR` | Absolute private state directory owned by the worker account |
| `CARROTHOLE_PROVISION_HOST_KEY` | Pinned host hybrid `Ed25519 + ML-DSA-65` public key, 3,968 lowercase hex characters (1,984 bytes) |
| `CARROTHOLE_PROVISION_DNS_ZONE_ID` | Numeric Bunny ID for the delegated DNS zone |
| `CARROTHOLE_PROVISION_DNS_TARGET` | Canonical public system or managed CDN hostname listed on the application Pull Zone |
| `CARROTHOLE_PROVISION_PULL_ZONE_ID` | Numeric ID of the application Pull Zone |
| `CARROTHOLE_PROVISION_PROFILE` | Name of the worker account's private Bunny CLI profile |

The designated site domain can still be used with host-only policy and manually
provisioned exact names. Automatic provider writes require the separately delegated
child zone.

## Run and recover

Run `carrothole-provision` under a supervisor, or use `carrothole-provision --once` for a
single pass. Blocked or quarantined work returns a failure. A successful pass can include work that is awaiting retry. The worker
submits only signed, time-bound reads to
`https://carrothole.<domain>/api/v1/provision/snapshot`. Allow direct HTTPS to that origin,
bypass CDN caching on the snapshot path and keep the worker and host clocks synchronized.
The worker verifies the host signature and fresh nonce on each response and requests
another snapshot immediately before each provider write. Revoking access cannot cancel a request already sent to Bunny. Host poll failures retry with delays up to
one minute. Provider backoff and resource receipts persist in the SQLite ledger.

Back up the worker's state privately, preserving the signing seed, SQLite ledger and
permissions. Stop the worker or use a consistent SQLite backup when copying the
ledger. Investigate blocked or quarantined publications against that ledger and the
provider's resource ownership evidence. Restore the original worker state after a
crash. Ambiguous Bunny hostname creation can require operator reconciliation before
the worker can continue, even when the expected hostname appears on the provider.

When a route ends, its forwarding stops on the host. DNS, CDN hostname and TLS
configuration remain available for reuse by a later route under the same grant.
The worker ties its receipts to the original grant and cannot adopt those
resources under a different grant. This ledger check governs provider writes only.
All devices approved for a shared zone can claim an available name after the old
route ends. A retained hostname can already receive traffic, including requests
from returning clients. Use exact grants for stable identities and keep mutually
untrusted devices out of the same dynamic zone. Before transferring provider
ownership, verify the existing resources and reconcile them manually.
The worker treats a completed intent as terminal. If a completed publication is
changed out of band, verify and repair its provider resources separately.

See [provisioning state and recovery](provisioning.md) for the ledger contract and
`cargo test --locked --bin carrothole-provision` for worker boundary tests.
