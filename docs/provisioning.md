# Automatic HTTP names on Bunny

For a single-host installation, let the Rust host call Bunny's APIs for the site DNS
zone and the application Pull Zone so new subdomains are provisioned automatically. No
wildcard, child zone, shell, Bunny CLI, or second deployment is needed.

## Quick setup (integrated Bunny provisioning)

1. Confirm your application Pull Zone preserves `Host`, bypasses caching, and forwards
   to port `8081` (keep dashboard traffic on the separate management Pull Zone). Record
   the application Pull Zone ID and its managed CDN hostname.
2. In Bunny, create a **scoped API key** limited to:
   - `DnsZone.Read` and `DnsZone.Update` on the site DNS zone only.
   - `PullZone.Read` and `PullZone.Update` on the application Pull Zone only.

   Do not use an account key. Host compromise exposes write access to that full DNS zone
   (including management records). Use the [isolated worker](provision-worker.md) if that
   is unacceptable.
3. Set these host environment variables using your resource IDs:

   ```sh
   CARROTHOLE_DOMAIN=example.com
   CARROTHOLE_TRUSTED_HTTP_ZONE=example.com
   CARROTHOLE_PROVISION_DNS_ZONE_ID=123
   CARROTHOLE_PROVISION_PULL_ZONE_ID=456
   CARROTHOLE_PROVISION_DNS_TARGET=example.b-cdn.net
   ```

   Supply **exactly one** credential privately. Prefer `CARROTHOLE_PROVISION_API_KEY_FILE`
   pointing to an absolute, owner-only `0600` regular file readable by UID 65532.
   Alternatively set `CARROTHOLE_PROVISION_API_KEY` through private runtime
   configuration (anyone with access to container settings or Terraform state may read an
   env value). Leave `CARROTHOLE_PROVISION_PUBLIC_KEY` unset. Never put the key in a
   tracked file, agent input, CLI argument, Terraform variable, or log.
4. Approve the trusted HTTP zone for the device in **Devices** (existing approvals keep
   their previous terms). With the connector running, request a subdomain:

   ```sh
   carrothole http 3000 --name demo --wait
   ```

   The command prints a tunnel number and request ID (such as `#1` and `req_0123abcd...`)
   and waits until DNS, TLS, and forwarding are ready. List active tunnels with
   `carrothole list`, or check and close one with `carrothole status <number|request-id>`
   and `carrothole stop <number|request-id>`. Test `https://demo.example.com` against
   your local app.

## What happens

The host checks a live temporary loopback HTTP request, then creates a marked CNAME,
registers the exact custom hostname, and requests a free Bunny TLS certificate. Until
public DNS and a verified HTTPS probe succeed, the host returns `404` without contacting
the local service.

- A pre-existing unmarked CNAME pointing to the configured target and an already
  certified matching custom hostname are reused read-only. Conflicts block publication.
- If certificate issuance finishes after an API timeout, the host can observe the
  certificate on the same recorded Pull Zone hostname ID while continuing to check
  public DNS and HTTPS (observation never authorizes certificate removal).
- Stopping or revoking a route stops dispatch immediately, including while a provider
  call is in flight, and retains existing DNS and HTTPS resources. No automatic provider
  deletion occurs.
- Treat all trusted devices in one zone as sharing available names, budget for
  cumulative names/certificates/API usage, and include `publication.sqlite3` in the
  stopped host's private state backup.

## Advanced: isolated worker and ledger contract

Use this section when running the [separate provisioning worker](provision-worker.md)
or auditing the ledger invariants.

### Signed intent contract

`SignedIntent` uses hybrid `Ed25519 + ML-DSA-65` verification (both algorithms must
accept) with a pinned host key and a purpose-separated canonical byte encoding:

- `id`: unique idempotency key for this operation (re-delivery with different signed
  contents is a conflict).
- `route_id`: stable host-generated identity for one authorized route across ensure and
  release operations.
- `operation`: `Ensure` or `Release` (the integrated host issues `Ensure` only).
- `hostname`: exact lowercase name under the dedicated worker DNS zone (management
  hostname, zone apex, wildcards, uppercase labels, and trailing dots fail closed).
- `grant_id`, grant revision, route revision, and session generation.

The worker fixes the zone, application Pull Zone, and DNS target in its own
`WorkerConfig`; no intent field can name a provider operation, resource, zone, URL,
record ID, destination, or secret. `Authority::current` checks the intended state,
grant, current grant and route revisions, and active session generation against current
host state immediately before each provider write/delete and before reporting Ready or
Released.

### State and recovery

- The SQLite ledger persists each idempotency key and signed intent before effects. A
  separate route row records only provider-owned DNS, hostname, and TLS resource IDs.
- Creation order is DNS -> hostname -> TLS; release runs in reverse, committing each
  resource ID before the next effect.
- A unique route claim serializes duplicate delivery with a 60-second expiry. Adapters
  bound each request below that lease and recheck authorization immediately before
  writes.
- Before updating or deleting, the worker reads back the recorded resource ID and
  confirms ownership; unknown or foreign resources are quarantined. After a timeout, it
  reads back state before retrying.
- Transient failures use bounded exponential backoff (capped at 5 minutes). Readiness
  requires verified public state; release requires verifying the hostname is no longer
  served.
- Crash recovery relies on adapter ownership markers; if ownership cannot be proved, the
  intent is quarantined for operator reconciliation with no automatic immediate name
  reuse. Keep the worker ledger on persistent private storage and include it in backups.

### Provider and deployment status

The deployment template's worker key is scoped to one dedicated DNS zone and the
application Pull Zone, separate from the host and Terraform workflow (those scopes still
grant broad writes within the selected zone and Pull Zone; review residual authority
before assigning a key). The [adapter tests](../tests/bunny_provider.rs) use a fake CLI;
validate ownership, public probes, and certificate issuance on isolated infrastructure
before production use. Provider changes and host revocation are independent operations.
