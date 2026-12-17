# Trust boundaries

- Treat DNS, CDN responses and enrollment requests as untrusted. Independently confirm
  the paired key. Require signed challenges and host admission. A CDN can observe
  viewer HTTP traffic and affect availability. Inner TLS protects connector payloads.
- Keep owner credentials, device signing keys, host state and provisioning credentials
  separate. Do not copy private keys into dashboard fields, logs, Terraform or chat.
- Reject ambiguous hostnames, spoofed forwarding fields and hop-by-hop headers.
  Enforce exact grants, protocol and public port. Limit origins to loopback unless
  private networking is explicitly authorized. Keep management off application ingress.
- Treat Trusted as reviewed endpoints plus any explicitly signed HTTP zone. An existing device gains
  access only after a fresh owner signature over its identity, current revision
  and ordered permissions. Use a distinct signature subject for access extensions.
  Zone access allows claiming unreserved direct children. Give it only to
  devices trusted with those names. Route quotas limit concurrent usage, not
  cumulative DNS or certificate costs. Integrated publication puts the scoped
  credential in host memory. A compromised host can change **any** record in
  the selected DNS zone, even management DNS, and the selected application Pull Zone.
  Pin the API destination and omit credentials from every viewer probe. Restrict the [worker](provision-worker.md)
  to dedicated resources. Provider effects already in flight can outlast revocation.
  Keep checking live authority on ingress independently of DNS and certificate state.
- Bound reads, queues and lifetimes. Fence replaced sessions and expired leases.
  Verify revocation, disconnect and cleanup under concurrency. A single host is a
  deliberate availability limit. Protect offline backups like signing keys.
