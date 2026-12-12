# Provisioning boundary, ownership and permissions

This is the O04 contract for the Bunny Hole deployment template. It is offline review
material: no live Bunny permission model was exercised. Every claim that depends on
Bunny's live behavior is marked **UNVERIFIED** and must be confirmed by the human
operator in the dashboard before a key is created. Nothing here authorizes a live
operation.

## Topology (enforced by Terraform validation and `scripts/check_contract.py`)

- One region (`region`, a single uppercase code) and one fixed host instance
  (`replica_count` must equal 1; autoscaling min and max both use it).
- One required persistent volume `state`, sized by `volume_size_gb` (1-100) and mounted
  at `/var/lib/bunny-hole`.
- Two separate endpoints: management/public on container port 8080 and connector on
  7000, each with its own Pull Zone. Management, connector and route hostnames must be
  distinct (`application_hostnames` may not contain either reserved name).
- Health and operational settings (`/healthz`, `/readyz` probes, JSON logs, request
  timeout) are Terraform-owned container configuration, not public routing inputs.
- No credential reaches the host container environment.

## Two credential domains

| Domain                         | Holds                                            | Runs where                                                              | Never reachable from                                             |
| ------------------------------ | ------------------------------------------------ | ----------------------------------------------------------------------- | ---------------------------------------------------------------- |
| Terraform operator (this repo) | `BUNNYNET_PLAN/BOOTSTRAP/APPLY_KEY`, state token | Manual, default-branch, `production`-environment workflows              | Pull-request jobs, host, connector, agent commands               |
| Provisioning worker (separate) | One scoped worker key                            | Its own deployment, private runtime secret store (delivered by a human) | This repo's workflows and variables, host, connector, CI, agents |

The worker key is **not** a Terraform variable, workflow secret or environment variable
of this template. Terraform accepts only `worker_key_scopes`, a public declaration of
what the human created, so reviewers can diff it. `check_contract.py` fails if a
workflow references a worker credential or a credential variable is declared.

## Queue and API boundary

The host never calls Bunny and never holds a Bunny key. It submits intents; the worker
alone talks to Bunny. The worker is deployed separately (its implementation and
deployment resources are work order O06, not this template).

```text
host --(authenticated, versioned intent)--> queue/API --> worker --> Bunny API
```

Intent (JSON, `bunny-hole-provision/v1`): `intentId` (idempotency key), `operation`
(`ensure-hostname` | `release-hostname`), `hostname`, `grantRevision`, `routeRevision`,
`sessionGeneration`. Rejected by the worker: any field naming a provider operation,
zone, record ID, credential or URL; hostnames outside `worker_dns_zone_domain`; the
management and connector hostnames (reserved, Terraform-owned); a hostname that is not
exact. The worker persists intent, idempotency key and each created resource ID before
advancing, verifies ownership from its ledger before every update or delete, reads back
ambiguous outcomes, and quarantines (never deletes) a resource whose ownership is
unknown. Results returned to the host contain status and non-secret IDs only.

## Resource ownership inventory

`terraform output ownership_inventory` emits the Terraform-known subset (secret-free).
"Owner" is the only principal allowed to update or delete the resource.

| Resource                                                  | Owner                               | Deletion guard                                                                | Status                                                               |
| --------------------------------------------------------- | ----------------------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Magic Containers app `application_name`, container `host` | Terraform                           | `prevent_destroy`                                                             | Verified by static test                                              |
| Persistent volume `state` at `/var/lib/bunny-hole`        | Terraform (inside app)              | `prevent_destroy` on the app                                                  | Verified by static test; data survival on replacement **UNVERIFIED** |
| Endpoints `connector` (7000) and `public` (8080)          | Terraform (inside app)              | `prevent_destroy` on the app                                                  | Verified by static test                                              |
| Generated Pull Zones (public, connector)                  | Terraform (adopted by import)       | `prevent_destroy`, ID/name handoff preconditions                              | Verified by static test                                              |
| Pull Zone hostnames and managed TLS (listed names)        | Terraform                           | `prevent_destroy`                                                             | Behavior against live Bunny **UNVERIFIED**                           |
| DNS records in `dns_zone_domain` (optional)               | Terraform                           | `prevent_destroy`                                                             | Verified by static test                                              |
| Management and connector hostnames/records                | Terraform (reserved)                | as above; excluded from worker zone by precondition                           | Verified by Terraform test                                           |
| DNS records inside `worker_dns_zone_domain`               | Provisioning worker (ledger-backed) | Worker ledger ownership check; Terraform excludes the zone from `dns_records` | Worker side not implemented (O06)                                    |
| Worker-created application hostnames/TLS                  | Provisioning worker                 | Ledger ownership check                                                        | Not implemented (O06); API permission **UNVERIFIED**                 |
| Terraform state                                           | Operator-held backend               | Backend access control; never an artifact                                     | Human-configured                                                     |
| Worker key, Terraform keys, owner private key             | Human operator                      | Secret stores only                                                            | Not in repo by scan                                                  |

## Permission inventory

Source relied on: Bunny scoped API keys documentation,
<https://bunny.net/docs/account/scoped-api-keys>, read offline-adjacent during O04
preparation; the page carries no version or date. What it states: permissions are
`<Product>.<Action>` (examples `PullZone.Purge`, `DnsZone.Read`); each product can be
limited to "Selected" resources; an empty list means all resources of that product;
create and list actions always apply to all resources; a key limited to selected Pull
Zones cannot list Pull Zones; keys cannot be edited after creation; a "grant all" option
bypasses checks; keys can expire and have an optional IP allowlist. The page does not
list the full permission set and does not mention DNS records, hostnames, certificates
or Magic Containers. The provider schema (BunnyWay/bunnynet 0.18.2) is pinned in the
lock file, which holds hashes only, so no per-resource permission mapping could be read
offline.

| Principal / purpose                      | Permissions needed (names)                                                                                   | Resource selection                                                            | Status                                                                                                                         |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Terraform plan key (`BUNNYNET_PLAN_KEY`) | Read of app, Pull Zones, DNS zone                                                                            | Selected where possible                                                       | **UNVERIFIED**: product/action names and whether reads can be resource-scoped                                                  |
| Terraform bootstrap key                  | Create app; import/adopt Pull Zones                                                                          | Create/list apply to all resources (doc)                                      | Create-is-account-wide stated by docs; rest **UNVERIFIED**                                                                     |
| Terraform apply key                      | Update app, Pull Zones, hostnames, DNS records in `dns_zone_id`                                              | Selected app, both Pull Zones, one zone                                       | **UNVERIFIED**: hostname and certificate permission names and scoping                                                          |
| Image-update key (optional workflow)     | `MagicContainers.Update` on the app (per `docs/deployment.md`)                                               | Selected app                                                                  | **UNVERIFIED** here (repo claim, not re-read)                                                                                  |
| Provisioning worker key                  | DNS record changes in the dedicated zone; hostname add/remove and certificate issuance on Pull Zone `public` | `DnsZone` = exactly `worker_dns_zone_id`; Pull Zone = exactly the public zone | **UNVERIFIED**: whether record changes need zone-level write; whether hostname/cert operations can be limited to one Pull Zone |
| Host, connector, PR CI, agents           | None                                                                                                         | None                                                                          | Enforced by repository checks                                                                                                  |

The worker key must never hold Magic Containers, account, billing, API-key or team
permissions, `All`/`Admin` grants, or an empty (all-resources) selection;
`worker_key_scopes` validation rejects each of these.

## Residual authority

- A zone-level write permission, if Bunny implements DNS permissions per zone rather
  than per record, lets the worker alter any record in `worker_dns_zone_id`. That is why
  the zone must be dedicated: nothing Terraform owns, and no apex or management record,
  may live in it. Terraform's `worker_dns_zone_domain` validation refuses overlap with
  `dns_zone_domain` and preconditions refuse management/connector names inside it.
- If Bunny cannot limit hostname or certificate operations to one Pull Zone, the worker
  key can attach hostnames to any Pull Zone it can fetch. If the operator cannot verify
  isolation, do not create a worker key: use reviewed provisioning (add the hostname to
  `application_hostnames` and run the protected plan/apply workflows) instead of
  broadening a runtime credential.
- Create and list actions are account-wide per the docs; the worker key therefore must
  not be granted any create action beyond what the dedicated zone needs.
- Key leakage is bounded only by expiry, IP allowlist and rotation; keys cannot be
  edited, so scope changes mean a new key and revocation of the old one.

## Human steps remaining (private; not agent-executable)

1. In the Bunny dashboard, inspect the real permission list. Confirm names for DNS
   records, hostnames, certificates and Magic Containers; update the UNVERIFIED rows.
2. Create the dedicated DNS zone; record its ID as `worker_dns_zone_id`.
3. Create the three Terraform keys and the separate worker key privately, with expiry
   and (where possible) IP allowlist; store them only in their secret stores. Declare
   the chosen scopes in `worker_key_scopes` for review.
4. Create the protected `production` environment (required reviewers, default-branch
   only, no admin bypass) before storing any Terraform key there.
5. Authorize each live plan, apply, import and rotation explicitly.
