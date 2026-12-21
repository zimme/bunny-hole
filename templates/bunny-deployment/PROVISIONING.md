# Provisioning boundary, ownership and permissions

This is the provisioning contract for the Carrothole deployment template. Claims that depend on
Bunny's live behavior carry a status. **VERIFIED (2026-12-12)** rows were exercised in
an authorized live probe on a Bunny trial account: a throwaway Magic Containers app with
the template's resource shape (one region, autoscaling 1/1, two CDN endpoints, one
volume) running a public `nginx` image, a dedicated test DNS zone plus a second probe
zone, and scoped keys created through the API and deleted afterwards. The Carrothole
host itself was not exercised. Rows still marked **UNVERIFIED** were not exercised.
Nothing here authorizes a live operation.

## Topology (enforced by Terraform validation and `scripts/check_contract.py`)

- One region (`region`, a single uppercase code) and one fixed host instance
  (`replica_count` must equal 1; autoscaling min and max both use it).
- One required persistent volume `state`, sized by `volume_size_gb` (1-100) and mounted
  at `/data`; the host state directory is `/data/state`.
- Two separate endpoints: management/WSS on container port 8080 and exact public
  application traffic on 8081, each with its own Pull Zone. The management hostname is
  `carrothole.<domain>`; `application_hostnames` contains only exact application names
  and may not include the management hostname. No separate connector hostname exists.
- `/healthz` probes and operational settings (JSON logs, request timeout) are
  Terraform-owned container configuration, not public routing inputs.
- Terraform passes public settings and, in integrated mode, a private-file path.

## Credential domains

| Domain                         | Holds                                            | Runs where                                                              | Never reachable from                                             |
| ------------------------------ | ------------------------------------------------ | ----------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Terraform operator (this repo) | `BUNNYNET_PLAN/BOOTSTRAP/APPLY_KEY`, state token | Manual, default-branch, `production`-environment workflows              | Pull-request jobs, host, connector, agent commands               |
| Provisioning worker (separate) | One scoped worker key                            | Its own deployment, private runtime secret store (delivered by a human) | This repo's workflows and variables, host, connector, CI, agents |
| Integrated host provisioning   | One scoped host provisioning key                 | Host runtime only, from a private file provided by the operator         | Terraform state/inputs, workflows, connector, CI, agents         |

The worker key is **not** a Terraform variable, workflow secret or environment variable
of this template. Terraform accepts only `worker_key_scopes`, a public declaration of
what the human created, so reviewers can diff it. `check_contract.py` fails if a
workflow references a worker credential or a credential variable is declared.

## Integrated host setup

1. Complete bootstrap and Pull Zone adoption, converge the application Pull Zone
   policy, and confirm the exact application CDN hostname from the handoff. Use a
   released host image that supports integrated provisioning and key-file loading.
2. In your private operator environment, create one scoped key with
   `DnsZone.Read` and `DnsZone.Update` selected only for the site DNS zone, and
   `PullZone.Read` and `PullZone.Update` selected only for the application Pull
   Zone. Give the key an expiry, and use an IP allowlist if deployment egress has
   been verified stable. The selected DNS grant spans the apex, management record,
   and all other DNS records and settings; the selected Pull Zone grant spans all
   its hostnames, TLS and delivery settings. Keep the management Pull Zone out of
   scope. Use reviewed setup or the separate worker if this residual authority is
   unacceptable.
3. Before enabling the mode, use a privately operated volume provisioning path to
   place the key in `/data/provision-api-key` on the existing persistent volume.
   The regular file must be owned and readable by the host UID 65532, with mode
   `0600`. Keep its contents out of shell arguments, terminal output, Terraform,
   workflow secrets and any shared logs or backups. Restrict any volume backup that
   contains the key as credential material.
4. Commit the public inputs in the [deployment README](README.md#automatic-http-hostname-provisioning)
   and use the protected full plan and apply. Terraform supplies
   `CARROTHOLE_PROVISION_DNS_ZONE_ID`, `CARROTHOLE_PROVISION_PULL_ZONE_ID`,
   `CARROTHOLE_PROVISION_DNS_TARGET`, and `CARROTHOLE_TRUSTED_HTTP_ZONE`
   together with `CARROTHOLE_PROVISION_API_KEY_FILE=/data/provision-api-key`.
   Confirm host readiness and an owner-approved test hostname before treating the
   setup as verified. Leave the feature disabled until the private file is in place.

Bunny documents [manual environment settings](https://bunny.net/docs/magic-containers/environment-variables)
as name/value pairs. Adding a literal `CARROTHOLE_PROVISION_API_KEY` to that list on a
Terraform-managed app risks provider refresh copying the value into state or planning a
configuration change that removes it. No provider-managed secret reference has been
verified for this template. The standard [Bunny console](https://bunny.net/docs/magic-containers/console)
requires a shell and the released host image is distroless. The template supplies no
private file upload path. If your Magic Containers environment has no approved way to
preload the file, keep integrated mode disabled here. Outside Terraform, a host
running under a supervisor with private secret injection can supply
`CARROTHOLE_PROVISION_API_KEY` directly instead of the file variable.

Rotate by privately replacing the key file with the same ownership and mode, then
restarting the host and confirming provisioning works before revoking the old key.
Use a separately reviewed change to remove the public configuration when disabling
provisioning. Keep existing Terraform exact names out of changes that would transfer
their ownership to the runtime. Integrated mode may reuse compatible exact DNS and
TLS resources read-only. Conflicting resources require operator review.

## Queue and API boundary

With the optional external worker configured, the host submits intents and the
separately deployed worker alone calls Bunny. The template supplies only the worker's
public key and delegated zone to the host.

```text
host --(authenticated, versioned intent)--> queue/API --> worker --> Bunny API
```

Intent (JSON, `carrothole-provision/v1`): `intentId` (idempotency key), `operation`
(`ensure-hostname` | `release-hostname`), `hostname`, `grantRevision`, `routeRevision`,
`sessionGeneration`. Rejected by the worker: any field naming a provider operation,
zone, record ID, credential or URL; hostnames outside `worker_dns_zone_domain`; the
management hostname (reserved, Terraform-owned); a hostname that is not
exact. The worker persists intent, idempotency key and each created resource ID before
advancing, verifies ownership from its ledger before every update or delete, reads back
ambiguous outcomes, and quarantines (never deletes) a resource whose ownership is
unknown. Results returned to the host contain status and non-secret IDs only.

## Resource ownership inventory

`terraform output ownership_inventory` emits the Terraform-known subset (secret-free).
"Owner" is the only principal allowed to update or delete the resource.

| Resource                                                  | Owner                               | Deletion guard                                                                | Status                                                                                            |
| --------------------------------------------------------- | ----------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| Magic Containers app `application_name`, container `host` | Terraform                           | `prevent_destroy`                                                             | Verified by static test                                                                           |
| Persistent volume `state` mounted at `/data`, state in `/data/state` | Terraform (inside app)              | `prevent_destroy` on the app                                                  | Static test; **VERIFIED**: data survives image updates and restarts, attach is exclusive (below)  |
| Endpoints `management`/WSS (8080) and `application` (8081) | Terraform (inside app)              | `prevent_destroy` on the app                                                  | Verified by static test                                                                           |
| Generated Pull Zones (management, application) | Terraform (adopted by import)       | `prevent_destroy`, ID/name handoff preconditions                              | Static test; **VERIFIED**: not deleted with the app, delete explicitly on retirement              |
| Pull Zone hostnames and managed TLS (listed names)        | Terraform                           | `prevent_destroy`                                                             | **VERIFIED** via API: hostname add, managed TLS, force SSL; provider resource path **UNVERIFIED** |
| DNS records in `dns_zone_domain` (optional)               | Terraform                           | `prevent_destroy`                                                             | Verified by static test                                                                           |
| Management and application hostnames/records | Terraform (reserved)                | as above; excluded from worker zone by precondition                           | Verified by Terraform test                                                                        |
| Dynamic exact DNS records and hostnames for integrated provisioning | Carrothole host | Ownership evidence; conflicting resources require operator review | Live hosted behavior **UNVERIFIED** |
| DNS records inside `worker_dns_zone_domain`               | Provisioning worker (ledger-backed) | Worker ledger ownership check; Terraform excludes the zone from `dns_records` | Separate worker deployment is operator-managed                                                                 |
| Worker-created application hostnames/TLS                  | Provisioning worker                 | Ledger ownership check                                                        | Worker deployment is operator-managed; permission **VERIFIED** (see residual authority)                           |
| Terraform state                                           | Operator-held backend               | Backend access control; never an artifact                                     | Human-configured                                                                                  |
| Worker key, Terraform keys, owner private key             | Human operator                      | Secret stores only                                                            | Not in repo by scan                                                                               |

## Live platform observations (VERIFIED 2026-12-12)

- **Scoped keys are API-manageable.** `POST /apikey/scoped`, `GET /apikey/scoped`,
  `GET /apikey/scoped/permissions` and `DELETE /apikey/scoped/{id}` work with the
  account key; a scoped key without `GlobalAllow` gets 401 on them. Keys still cannot be
  edited.
- **Permission names** returned by `GET /apikey/scoped/permissions` (`*` =
  wildcard-only): `DnsZone.{Read,Update,Delete,Statistics,Logs,Create*}`,
  `PullZone.{Read,Update,Purge,Delete,Statistics,Logs,Create*}`,
  `MagicContainers.{Read,Update,Delete,Statistics,Logs,Create*}`, plus Billing,
  AuditLog, StorageZone, LoadBalancer, Shield, EdgeScript, VideoLibrary and Database.
  There is **no separate DNS-record, hostname, certificate or container-registry
  permission**: records fall under `DnsZone.Update`; hostnames, TLS, force-SSL and
  settings under `PullZone.Update`.
- **Resource selection works per product** (`Resources` keyed `dnszone`, `pullzone`,
  `magiccontainers`; Magic Containers app IDs are accepted as strings). Unselected
  zones, Pull Zones and apps return 403 `scopedApiKey.forbidden`; selected keys cannot
  list (`GET /dnszone`, `GET /pullzone`, `GET /mc/apps` return 403).
- **Create is wildcard-only in effect.** A key with `MagicContainers.Create` on a
  selected app is accepted at creation but `POST /mc/apps` returns 403; with `"*"` the
  request passes authorization (the trial account then hit its one-app limit, 409).
- **IP allowlist** enforcement: a key restricted to another address got 403.
- **Magic Containers permissions reach the app's generated Pull Zones.** A key holding
  only `MagicContainers.Read`/`Update` on the app could `GET`, update settings of, and
  add hostnames to both endpoint-generated Pull Zones. The image-update key therefore
  also has edge authority over those zones.
- **Generated Pull Zones** start with `EnableSmartCache=true` (the template's adoption
  and convergence that disable caching are required), are absent from `GET /pullzone`
  and are **not deleted when the app is deleted**; they stayed until deleted explicitly.
- **Volume:** the `state` volume is attached to exactly one pod. A marker file survived
  four image updates and a restart. On every update Bunny first scheduled the new pod;
  its container creation failed ("Failed to create container config") until the old pod
  received SIGQUIT 15-20 s later, then the retry attached the volume. No overlap of two
  running containers on the volume was observed; expect a short outage per update.
  Deleting the app removed its volume; data does not survive app deletion/recreation.
- **Registry:** with a scoped plan key the provider's registry discovery
  (`bunnynet_compute_container_imageregistry`) fails ("Could not find the Compute Image
  Registry"); there is no registry permission. Set `public_ghcr_registry_id`. The public
  `GitHub Public` registry is a global entry (account `global`). A credentialed GHCR
  registry entry also pulled and started the released host image by digest.
- **TLS:** after a `PullZone`-type DNS record and `addHostname`,
  `GET /pullzone/loadFreeCertificate?hostname=` issued a Let's Encrypt certificate that
  verified from a client about two minutes later; force-SSL returned 301 to HTTPS.
- **Provider 0.18.2 quirks:** omitting `image_digest` after changing the image kept the
  previous computed digest (wrong image); the template always sets the digest. Endpoint
  IDs show as "known after apply" in update plans but stayed stable, and the
  endpoint-generated Pull Zone IDs survived image and container-port changes.

## Permission inventory

| Principal / purpose                      | Permissions needed (names)                                                         | Resource selection                                            | Status                                                                                                                         |
| ---------------------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Terraform plan key (`BUNNYNET_PLAN_KEY`) | `MagicContainers.Read`, `PullZone.Read`, `DnsZone.Read`                            | Selected app, both Pull Zones, one zone                       | **VERIFIED**: refresh-only plan succeeded once `public_ghcr_registry_id` was set; writes 403                                   |
| Terraform bootstrap key                  | `MagicContainers.Create` and `MagicContainers.Read` on `*`                         | All apps (Create has no effect when selected)                 | **VERIFIED** for create authorization; Pull Zone import with this key **UNVERIFIED** (MC permissions did read generated zones) |
| Terraform apply key                      | `MagicContainers.Read`/`Update`, `PullZone.Read`/`Update`, `DnsZone.Read`/`Update` | Selected app, both Pull Zones, one zone                       | **VERIFIED** via API (records, hostnames, certificates); full template apply **UNVERIFIED**                                    |
| Image-update key (optional workflow)     | `MagicContainers.Read`/`Update`                                                    | Selected app                                                  | **VERIFIED**: provider image update succeeded; also grants writes to the app's generated Pull Zones                            |
| Provisioning worker key                  | `DnsZone.Read`/`Update`, `PullZone.Read`/`Update`                                  | `dnszone` = exactly `worker_dns_zone_id`; `pullzone` = application | **VERIFIED**: other zone, other Pull Zone, Magic Containers, billing and keys 403; authority inside the selection is broad     |
| Integrated host provisioning             | `DnsZone.Read`/`Update`, `PullZone.Read`/`Update`                                  | One site DNS zone and one application Pull Zone               | Provider authority is zone-wide as observed above; hosted integrated provisioning **UNVERIFIED**                               |
| Connector, PR CI, agents                 | None                                                                               | None                                                          | Enforced by repository checks                                                                                                  |

The worker key must never hold Magic Containers, account, billing, API-key or team
permissions, `All`/`Admin` grants, or an empty (all-resources) selection;
`worker_key_scopes` validation rejects each of these.

## Residual authority

- **DNS is zone-level (VERIFIED).** `DnsZone.Update` on the worker zone created, changed
  and deleted any record in it, including records it did not create, changed zone
  settings and enabled DNSSEC. `DnsZone.Delete` is needed only to delete the zone. The
  zone must therefore be dedicated: nothing Terraform owns, and no apex or management
  record, may live in it. Terraform's `worker_dns_zone_domain` validation refuses
  overlap with `dns_zone_domain` and preconditions refuse the management hostname inside it. The worker could also create a `PullZone`-type record pointing at a Pull
  Zone it cannot access; that alone serves nothing because attaching the hostname to
  that zone and issuing its certificate both returned 403.
- **Pull Zone authority is whole-zone (VERIFIED).** `PullZone.Update` on the application
  zone allowed `addHostname`, `DELETE removeHostname` (including a hostname it did not
  add), `setForceSSL`, certificate issuance, `purgeCache` (without `PullZone.Purge`) and
  arbitrary settings changes such as caching and WebSockets. The template places the
  management hostname only on the separate management Pull Zone, so a key selected for
  the application zone cannot detach management or change management WSS settings. It can
  still change every application hostname, caching, TLS, and WebSocket setting on the
  application zone. Hostname and certificate operations are confined to the selected
  Pull Zone. Keep `worker_key_scopes` restricted to the application zone and review that
  broad whole-zone authority before using a runtime worker key; otherwise prefer reviewed
  provisioning (add hostnames through `application_hostnames` and the protected workflows).
- **Magic Containers keys reach edge configuration (VERIFIED).** Any key with
  `MagicContainers.Update` on the app can modify both generated Pull Zones. Treat the
  image-update key as an edge credential too.
- Create and list actions are account-wide; the worker key must not be granted any
  create action.
- Key leakage is bounded only by expiry, IP allowlist and rotation; keys cannot be
  edited, so scope changes mean a new key and revocation of the old one.

## Human steps remaining (private; not agent-executable)

1. Re-check `GET /apikey/scoped/permissions` (or the dashboard) for changes since the
   2026-12-12 observations; update any row whose names or scoping differ.
2. For integrated mode, follow [Integrated host setup](#integrated-host-setup). For the
   separate worker, create its dedicated DNS zone and record its ID in `worker_dns_zone_id`.
3. Create the three Terraform keys and any selected runtime key privately, with
   expiry and, when possible, an IP allowlist. Declare the separate worker's scopes
   in `worker_key_scopes` for review.
4. Create the protected `production` environment (required reviewers, default-branch
   only, no admin bypass) before storing any Terraform key there.
5. Authorize each live plan, apply, import and rotation explicitly.
