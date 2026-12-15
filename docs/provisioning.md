# Route provisioning worker (O06)

The host does not hold a Bunny API key or call provider APIs. It submits a signed,
versioned intent to a separately deployed worker. The worker's provider credential is
loaded by that worker's private runtime secret store. It is not part of the host API,
connector configuration, CI, intent, result, database ledger, or logs.

The current implementation is the worker state machine and provider contract in
[`src/provision/mod.rs`](../src/provision/mod.rs), exercised with a fake provider by
[`tests/provision.rs`](../tests/provision.rs). A Bunny REST adapter and queue transport
are not implemented. Do not deploy this module as a live publisher until an adapter can
prove resource ownership, enforce request timeouts, verify public DNS/HTTPS, and pass
the same provider contract tests. The hosted provider observations in
[`templates/bunny-deployment/PROVISIONING.md`](../templates/bunny-deployment/PROVISIONING.md)
verify that the resource operations can work; they do not prove a safe ownership token
or atomic idempotency interface for an adapter.

## Intent contract

`SignedIntent` uses strict Ed25519 verification with a pinned host key and a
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
those resources. The current fake provider contract covers ownership, ambiguous
outcomes, retries, stale authorization, and cleanup. Live API behavior, provider-side
resource ownership markers, queue authentication/transport, public DNS and HTTPS probes,
and persistent worker deployment remain unverified in this Rust implementation.

No live checks, provider credentials, or deployment operations are part of local tests.
