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
    "endpointIds": {
      "management": "public-id",
      "public": "public-id"
    },
    "pullZoneIds": {
      "management": "public-id",
      "public": "public-id"
    },
    "pullZoneNames": {
      "management": "generated-management-pull-zone-name",
      "public": "generated-public-pull-zone-name"
    },
    "cdnDomains": {
      "management": "management.b-cdn.net",
      "public": "public.b-cdn.net"
    },
    "healthyAt": "2026-09-12T12:00:00Z"
  },
  "edge": {
    "managementHostname": "bunny-hole.example.com",
    "routeHostnames": ["service.example"],
    "tls": "verified",
    "dns": "verified",
    "managementWss": "verified",
    "cacheDisabled": "verified",
    "websockets": "configured-not-verified"
  },
  "enrollment": {
    "id": "public-enrollment-id",
    "verificationPhrase": "public phrase",
    "grantSummary": "exact service.example, http/https, max 1 route",
    "session": "connected"
  },
  "routes": [
    {
      "id": "public-route-id",
      "hostname": "service.example",
      "protocol": "http",
      "targetSummary": "loopback target configured privately"
    }
  ],
  "pendingManualItems": [
    "none"
  ],
  "nextAction": "verify external exact-host request"
}
```

## Allowed and forbidden fields

Allowed values are resource IDs, generated Pull Zone names, public CDN domains, public
hostnames, public keys or commitments, immutable image digests, version, region, route
IDs, verification phrases, booleans describing verified settings, health timestamps, and
a redacted target summary. Use `null` or omit an unknown value. Retain the generated
management and application Pull Zone IDs and names from bootstrap so the full plan can
prove it is adopting, not replacing, those zones.

Reject a handoff containing any API key, backend credential, registry credential, owner
or device private key, passkey response or credential ID, connector config, Kubernetes
Secret or token, cookie, session token, raw Terraform state, plan file, secret-bearing
log, or private origin credentials. A handoff never grants authorization to apply,
import, destroy, approve, or revoke.

Valid statuses are:

- `scaffolded`: offline checks passed; no live mutation performed;
- `awaiting-resource-authorization`: paused before private Bunny/backend work;
- `awaiting-edge-or-identity`: paused before DNS/TLS/registry/passkey/enrollment work;
- `pending-manual-items`: infrastructure may exist, but documented settings remain;
- `verified`: all requested checks passed and no manual item remains; or
- `blocked`: an external prerequisite or provider limitation prevents safe progress.
