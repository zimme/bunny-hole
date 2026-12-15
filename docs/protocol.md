# Protocol

Pair with the HTTPS management origin via `/.well-known/bunny-hole`. Verify the
fingerprint independently and retain the host key. Enrollment approval and authorization
to expose a service are separate decisions. See [control operations](rfcs/control.openapi.yaml)
for the proposed API and [process tests](../tests/control.rs) for implemented behavior.

The connector obtains the host-signed certificate binding from
`/.well-known/bunny-hole/quic`. It uses direct QUIC or opens
`/bunny-hole/v1/connect` with subprotocol `bunny-hole.v1` and
[inner TLS](decisions/wss-inner-tls.md). Both ends authenticate the session.
The [wire implementation](../src/transport.rs) defines framing and bounds.
Use matching binaries during evaluation. Wire revisions are internal.

An HTTP viewer selects only a configured hostname. The host checks route ownership
and session state before dispatch. Preserve backpressure and propagate cancellation.
See [HTTP tests](../tests/http_bridge.rs) and [cleanup timing](development.md#http-through-a-separate-application-cdn).
