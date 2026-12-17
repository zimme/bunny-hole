# Publish HTTP names through Bunny DNS and the application Pull Zone

Accepted for evaluation in RC 18.

A trusted developer should be able to request a new label from the CLI without
maintaining a second service. The single host can reconcile live HTTP grants on
a dedicated thread with a scoped Bunny key. Use a single site DNS zone, exact
CNAME records, a separate application Pull Zone and Bunny-managed certificates.
The existing connector session remains the only route to the origin.

Keep automatic publication opt-in. The DNS credential can change the entire
selected zone, including management records. Keep the optional isolated publisher
and delegated zone for deployments that cannot accept that exposure. Never
configure both modes. Keep credentials out of Terraform, public probes and logs.

Integrated dispatch waits for public verification and the same live lease.
Provider writes are external effects. A request already sent can outlive
revocation, so stop dispatch independently and retain provider resources.
Reusing a certified operator-owned binding is read-only. Conflicting resources
require operator review. See [configuration and recovery](../provisioning.md).

Evidence includes [provider scenarios](../../tests/bunny_provider.rs),
[transport and DNS checks](../../src/provision/native.rs), [lease fencing](../../src/api/server/application.rs)
and [credential handling](../../src/api/server/integrated.rs).
