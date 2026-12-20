# Automatic HTTP names on Bunny

For a single-host installation, let the Rust host call Bunny's APIs for the
site DNS zone and the application Pull Zone. No wildcard, child zone, shell,
Bunny CLI or second deployment is needed for integrated publication.

## Configure once

1. Configure the application Pull Zone to preserve Host, bypass caching and
   forward to the application listener. Keep dashboard traffic on the management
   Pull Zone. Record the application zone ID and its managed CDN hostname.
2. In Bunny, create a scoped key with **DnsZone.Read** and **DnsZone.Update**
   for the selected DNS zone and **PullZone.Read** and **PullZone.Update** for
   the application Pull Zone only. Do not use an account key. Host compromise
   exposes write access to the whole selected DNS zone, including management
   records. Use the [isolated worker](provision-worker.md) if that is unacceptable.
3. Set the following host environment variables using your resource IDs.

```sh
BUNNY_HOLE_DOMAIN=example.com
BUNNY_HOLE_TRUSTED_HTTP_ZONE=example.com
BUNNY_HOLE_PROVISION_DNS_ZONE_ID=123
BUNNY_HOLE_PROVISION_PULL_ZONE_ID=456
BUNNY_HOLE_PROVISION_DNS_TARGET=example.b-cdn.net
```

Supply exactly one credential privately. Prefer `BUNNY_HOLE_PROVISION_API_KEY_FILE`
pointing to an absolute, owner-only 0600 regular file preloaded for UID 65532.
Alternatively set `BUNNY_HOLE_PROVISION_API_KEY` through private runtime configuration.
Anyone with access to container settings or Terraform state may be able to read an
environment value. Never put it in a tracked file, agent input, CLI arguments,
Terraform or logs. Leave `BUNNY_HOLE_PROVISION_PUBLIC_KEY` unset.

4. Approve the trusted HTTP zone in **Devices**. Existing approvals retain their
   terms. Run `bunny-hole http 3000 --name demo` with the connector running.
   Check `bunny-hole status <request-id>` until serving. Then test
   `https://demo.example.com` with a known response from your local app.

## What happens

The host checks a live temporary loopback HTTP request, then creates a marked
CNAME, registers the exact custom hostname and asks Bunny to issue its free
certificate. DNS propagation and certificate issuance can take time. Until
the public CNAME and verified HTTPS probe succeed, the host returns 404
without contacting the local service. A pre-existing unmarked CNAME pointing
to the configured target and an already certified matching custom hostname
can be used read-only. Conflicts block publication. Inspect DNS, the application
Pull Zone, key permissions and the host ledger before stopping and retrying.

If issuance finishes after the API request times out, the integrated host
can observe a certificate on the same recorded Pull Zone hostname ID. It
keeps checking public DNS and HTTPS before enabling the tunnel. This
observation never authorizes certificate removal. An ambiguous or changed
hostname remains blocked.

Stopping or revoking a route ends dispatch, including when a provider operation
is in flight. It retains DNS and HTTPS resources. Treat all trusted devices in
one zone as sharing available names. Keep stable identities on exact grants.
Budget for cumulative names, certificate quotas and API usage. Include
`publication.sqlite3` in the stopped host's private state backup.
The host only issues Ensure operations. Release below describes the separate
ledger contract. No automatic provider deletion occurs in either deployment.

## Intent contract

`SignedIntent` uses hybrid `Ed25519 + ML-DSA-65` verification (both algorithms must accept) with a pinned host key and a
purpose-separated canonical byte encoding. It carries:

- `id`: unique idempotency key for this operation. Re-delivery with different signed
  contents is a conflict.
- `route_id`: stable host-generated identity for one authorized route across ensure and
  release operations.
- `operation`: `Ensure` or `Release`.
- Exact lowercase `hostname` under the operator-configured dedicated worker DNS zone.
- `grant_id`, grant revision, route revision, and session generation.

The worker fixes the zone, application Pull Zone, and DNS target in its own
`WorkerConfig`. No intent field can name a provider operation, resource, zone, URL,
record ID, destination, or secret. The management hostname and zone apex are rejected.
Only exact names are accepted; wildcards, uppercase labels, trailing dots, and names
outside the dedicated subdomain fail closed.

`Authority::current` is called before each provider write or delete and before reporting
Ready or Released. Its implementation must check the intended state, grant, current
grant and route revisions, and active session generation against current host state in
one read. An Ensure is allowed only while the exact route remains authorized. A Release
is allowed only while the exact released state remains current. Queue authentication
does not replace this check.

## State and recovery

The SQLite ledger persists each idempotency key and signed intent before effects. A
separate durable route row holds only provider-owned DNS, hostname, and TLS resource IDs.
The required order is DNS → hostname → TLS; release runs in reverse. Each resource ID is
committed before the next provider effect. A unique route claim serializes duplicate
delivery across threads and worker processes; the claim expires after 60 seconds so a
crashed worker does not hold it forever. Adapters must bound each request below that
lease and recheck authorization immediately before writes.

Before an update or deletion, the worker observes the recorded resource ID and requires
the provider adapter to confirm that the resource is still owned by this route. Unknown
or foreign resources are quarantined. After a create or delete timeout, it reads back
state before retrying. It never infers ownership only from a matching hostname or DNS
value. A transient failure returns a bounded exponential retry time (capped at five
minutes); the queue scheduler owns retry timing. Public readiness is recorded only
after the adapter verifies the expected public state. Release is complete only after
public verification confirms the hostname is no longer served.

If the worker crashes after an effect but before recording its resource ID, the next
delivery must recover ownership through an adapter-supported ownership marker. If it
cannot prove ownership, it quarantines the intent for operator reconciliation and does
not guess or delete. A permanently ambiguous resource remains quarantined; there is no
automatic immediate name reuse. Keep the durable ledger on the worker's persistent
private storage and include it in worker backup and restore procedures before live use.

## Provider and deployment status

The deployment template's worker key is scoped to one dedicated DNS zone and the
application Pull Zone, separate from the host and Terraform workflow. Those provider
scopes still grant broad writes within the selected zone and Pull Zone; see the
template's residual-authority notes before assigning a key. The host can never select
those resources. The [adapter tests](../tests/bunny_provider.rs) use a fake CLI.
Validate ownership, public probes and certificate issuance on isolated infrastructure
before production use. Provider changes and host revocation are independent operations.
