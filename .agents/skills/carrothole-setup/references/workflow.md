# Consumer setup workflow

This reference is the detailed procedure for the `carrothole-setup` skill. It assumes
the consumer has a released repository template and has read its own README and
`docs/deployment-template.md` if present. Provider schemas and Bunny UI names are
time-sensitive: verify them against the current official documentation before making a
claim or changing a resource.

## 1. Discover and classify the request

Record a short, non-secret intake:

```text
release: <verified-published-version>
image_digest: sha256:...
region: <Bunny region>
application: <name>
management_hostname: carrothole.example.com
route_hostnames: [service.example]
origin: http://127.0.0.1:8123
dns_owner: consumer | another operator
path: cli | dashboard
runtime: native | compose | kubernetes
```

The image digest must belong to a published ComVer release that was tested by the
repository's release workflow and must match the selected architecture. Do not accept an
unqualified tag as a substitute. Do not request the private half of any key.

Classify the task as scaffold, provision, resume, or audit. A consumer fork may change
names, sizing, region, and public route data, but must not change the tunnel protocol,
authentication, transport behavior, or one-instance invariant as part of setup.

## 2. Inspect the template without credentials

Read the deployment template README, `carrothole.json`, and workflows. Run only
offline/read-only checks first:

- validate `carrothole.json` offline (`carrothole --validate carrothole.json`);
- repository docs and static template checks;
- secret scanning and mutable-reference checks;
- image digest, port, probe, volume, region, and replica assertions; and
- a diff review of all generated files.

The repository must not contain an API key, registry password, owner private key, device
key, passkey, Kubernetes Secret, webhook secret, GitHub PAT, or session token. Keep
local state files ignored.

## 3. Choose CLI GitOps or dashboard

### Bunny CLI and `carrothole --initial-setup`

When `bunny` is installed, ask which `--profile <name>` is authorized (pause for the
human to run `bunny login` privately if needed). Run `carrothole --initial-setup` with
that profile so all Bunny resource creation, scoped key minting, encrypted Edge Script
secret uploads, webhook registration, and optional loopback PAT handoff stay inside the
compiled `carrothole` binary.

Magic Containers creates a CDN Pull Zone as a side effect for each endpoint. The
reconciler waits for both generated zones, hardens their cache/retry/TLS/WebSocket
policy, attaches the exact hostnames, optionally creates Bunny DNS CNAME records, and
requests free TLS with retries before enabling `ForceSSL`. If `pending_tls` is still
non-empty after setup and Bunny nameservers are already active (`dig +short NS <domain>`),
run `carrothole --deploy carrothole.json --bunny-profile <profile>` once to finish TLS.

For safe read-only lookups, pipe JSON output through `jq` to non-secret fields only:

- `bunny dns zones list -p <profile> -o json | jq '[.[] | {Id, Domain}]'`
- `bunny dns zones nameservers <domain> -p <profile>`
- `bunny api GET /mc/registries -p <profile> | jq '[(.items // .)[] | select(.displayName == "GitHub Public") | {id, displayName}]'`

Never run `bunny config show`, `bunny storage zones credentials`, or raw secret-producing
pipes inside an agent shell.

For Day-1+ updates, edit `carrothole.json`, verify `Check deployment` passes on a PR,
then push a CalVer tag (recommended, for example `2026.12.27` or `2026.12.27.1`;
SemVer tags and matching GitHub Releases are also accepted) so the pull-based Bunny
Edge Script converges the pinned resources. Set optional `gitops.tag_prefix` only for
custom multi-environment prefixes. To run the same reconciler manually,
use `carrothole --deploy carrothole.json --plan --bunny-profile <profile>` followed by
`carrothole --deploy carrothole.json --plan-hash <sha256:...> --bunny-profile <profile>`.

After apply, report only app/container/endpoint/pull-zone IDs, region, image digest,
hostnames, and health status. Keep keys and logs private.

### Dashboard fallback

When the provider cannot configure a setting, pause and give the human a click-by-click
checklist from the current Bunny dashboard. The checklist must include: one region and
one instance; a digest-pinned image; ports 8080 and 8081; persistent
`/data` with private state under `/data/state`; documented public environment values; `/healthz`; signed discovery;
and non-root/read-only settings where supported;
a management endpoint on 8080 with caching disabled and WSS enabled; and a separate
public-application endpoint on 8081 with caching disabled and no WebSocket upgrades.

Certificate/DNS validation, registry credentials, and any genuinely unsupported endpoint
policy remain human-only steps. Return IDs and public verification facts, not
screenshots containing secrets or copied private values.

## 4. Complete the private checkpoints

Use two explicit checkpoints:

**Checkpoint A: resource authorization.** The consumer privately creates or authorizes
the Bunny application, backend, and deployment credentials. The agent waits. Resume with
app/container/endpoint or pull-zone IDs, selected region, image digest, and health
state. If a user pastes a credential, tell them to rotate it and provide a redacted
summary instead.

**Checkpoint B: edge and identity.** The consumer privately completes DNS/TLS,
registry-credential entry, owner identity generation, passkey ceremony, and any
connector or Kubernetes credential creation. The agent waits. Resume with public
hostnames, enrollment ID, verification phrase, route IDs, and health state only.

An owner public key may be placed in configuration. The owner private key remains in the
consumer's protected file and is never passed to the agent. A Kubernetes enrollment
manifest or Secret is redirected to a protected file and delivered through the
consumer's secret manager; never ask the agent to inspect or apply it.

## 5. Enroll and route a connector

The consumer uses the released CLI or documented Compose/Kubernetes path in a private
terminal. The agent can explain the sequence but cannot handle device keys or secret
configuration. Verify the enrollment ID and short verification phrase out-of-band before
approval. The grant must be least privilege: exact hostnames or explicit suffixes,
protocols, and a bounded route count. Do not grant a wildcard or turn the connector into
a general proxy.

Create an exact route to the intended loopback origin, run the documented host check,
and connect over outbound WSS. Do not expose the connector listener directly. Keep
application authentication enabled; Carrothole authenticates connectors and owners, not
public viewers.

## 6. Verify and hand off

Verify `/healthz`, signed discovery, the exact management hostname, connector WSS through
management, one healthy host instance, persistent volume, image digest, and endpoint
separation. Test an external request to the exact route from another network. Confirm that an unknown hostname is not
routed, an inactive connector gives the documented public failure, cache headers are not
causing dynamic content to persist, and a reconnect replaces the prior active connector.
Do not claim multi-region, multi-replica, or end-to-end HTTP/2 support, or default/unconfigured application WebSocket, TCP, or UDP support (all three are disabled by default and require explicit host configuration, owner grants, and provider/Anycast mapping).

Write a sanitized handoff according to [handoff-schema.md](handoff-schema.md). It may
include IDs, URLs/hostnames, version/digest, region, route IDs, verification phrase,
health timestamp, and unresolved manual items. It must not include credentials, keys,
passkeys, connector config, Kubernetes Secret data, session tokens, raw state, or plan
output. If any unresolved manual item affects security or reachability, leave the task
at `pending-manual-items` rather than claiming completion.

## 7. Update, rollback, and revoke

During a maintenance window, record the current digest and state compatibility before
replacement. Approve an update or rollback separately. Deploy the previous tested
digest, expect the single instance replacement to drop active requests and the
connector, then verify `/healthz`, signed discovery, reconnect, and exact routing. Never roll
back to a mutable tag or untested image.

For rotation, enroll and verify the new device first, cut over, then explicitly revoke
the old enrollment. Revocation invalidates sessions and routes; stop the old connector
and remove its local secret state in the private terminal. Destruction is a separate
explicit approval and must include a backup/retention decision for the persistent volume
and a warning that it removes identity, enrollments, passkeys, grants, routes, and audit
history.

For explicit RC evaluation, use the canonical lowercase `MAJOR.MINOR.0-rc.N` release,
verify the attested deployment archive and pinned host digest, and set
`"channel": "rc"` in `carrothole.json`. Stable release use remains the default.
