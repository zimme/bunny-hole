# Sanitized handoff schema

Use this record to resume work without transferring credentials. It is a communication
contract, not Terraform state and not deployment authorization. Values must be public or
intentionally non-sensitive operational facts.

Replace the release placeholders with the exact verified version and image digest; a
completed handoff must identify immutable artifacts.

```json
{
  "schema": "bunny-hole-setup/v1",
  "status": "pending-manual-items",
  "release": {
    "version": "<verified-published-version>",
    "imageDigest": "sha256:<immutable-tested-digest>",
    "provenanceVerified": true
  },
  "bunny": {
    "applicationId": "public-id",
    "containerName": "host",
    "region": "public-region",
    "endpointIds": { "management": "public-id", "application": "public-id" },
    "pullZoneIds": { "management": "public-id", "application": "public-id" },
    "pullZoneNames": {
      "management": "generated-management-pull-zone-name",
      "application": "generated-application-pull-zone-name"
    },
    "cdnDomains": {
      "management": "management.b-cdn.net",
      "application": "application.b-cdn.net"
    }
  },
  "edge": {
    "managementHostname": "bunny-hole.example.com",
    "routeHostnames": ["service.example"],
    "tls": "not-requested",
    "dns": "external-not-verified",
    "managementWss": "not-verified"
  },
  "pendingManualItems": [
    "publish DNS and verify propagation before enabling hostname TLS"
  ],
  "nextAction": "review the separate TLS-stage plan"
}
```

Allowed values are resource IDs, generated Pull Zone names, public CDN domains, public
hostnames, public keys, immutable image digests, version, region, route IDs,
verification phrases, booleans describing verified settings, health timestamps, and a
redacted target summary. Use `null` or omit an unknown value. Retain the generated management and application Pull Zone IDs and names from bootstrap
so the full plan can prove it is adopting, not replacing, those zones.

Reject a handoff containing an API key, backend credential, registry credential, owner
or device private key, passkey response or credential ID, connector config, Kubernetes
Secret/token, cookie, session token, raw Terraform state, plan file, or secret-bearing
log. A handoff never grants approval to apply, import, destroy, approve, or revoke.

Valid statuses are `scaffolded`, `awaiting-resource-authorization`,
`awaiting-edge-or-identity`, `pending-manual-items`, `verified`, and `blocked`.
