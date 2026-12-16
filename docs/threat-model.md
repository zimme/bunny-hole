# Trust boundaries

- Treat DNS, CDN responses and enrollment requests as untrusted. Independently confirm
  the paired key. Require signed challenges and host admission. A CDN can observe
  viewer HTTP traffic and affect availability. Inner TLS protects connector payloads.
- Keep owner credentials, device signing keys, host state and provisioning credentials
  separate. Do not copy private keys into dashboard fields, logs, Terraform or chat.
- Reject ambiguous hostnames, spoofed forwarding fields and hop-by-hop headers.
  Enforce exact grants, protocol and public port. Limit origins to loopback unless
  private networking is explicitly authorized. Keep management off application ingress.
- Treat Trusted as a snapshot of reviewed endpoints. An existing device gains
  access only after a fresh owner signature over its identity, current revision
  and ordered permissions. Use a distinct signature subject for access extensions.
  Do not inherit endpoints added after approval or change existing grant terms.
- Bound reads, queues and lifetimes. Fence replaced sessions and expired leases.
  Verify revocation, disconnect and cleanup under concurrency. A single host is a
  deliberate availability limit. Protect offline backups like signing keys.
