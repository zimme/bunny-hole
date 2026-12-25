# Agent-assisted Carrothole deployment

This guide is for someone deploying a released Carrothole template from a consumer
repository. It complements the repository's [deployment guide](deployment.md) and the
[`carrothole-setup` skill](../.agents/skills/carrothole-setup/SKILL.md). The skill has
the detailed procedure and
[sanitized handoff schema](../.agents/skills/carrothole-setup/references/handoff-schema.md);
this page explains how to work safely with an agent.

## What the agent can do

An agent can inspect the template, read the provider schema, fill non-secret values,
format and validate Terraform without a backend, run static checks, review action and
provider pins, compare an image digest with release evidence, draft dashboard steps, and
interpret public health/identity facts returned by the operator.

An agent must not receive or handle a Bunny API key, Terraform/backend credential,
registry credential, owner private key, device key, passkey response, connector
configuration, Kubernetes Secret, session token, raw Terraform state, plan artifact, or
secret-bearing command output. Do not paste these into chat, issues, logs, shell
arguments, `tfvars`, workflow outputs, or generated handoff files. If one is pasted,
stop and rotate it before continuing.

The agent also cannot infer approval from a previous message. A human must explicitly
approve each live plan/apply/import, DNS/TLS or CDN change, image replacement, rollback,
revocation, and destruction. A protected GitHub Environment is useful only when it was
pre-created with reviewers and branch restrictions; a workflow naming an environment
does not create those protections.

## A safe staged session

```mermaid
flowchart LR
  subgraph Agent["Agent-visible work"]
    Draft["Public configuration and offline checks"] --> Review["Review proposed changes and sanitized plan summary"]
    Safe["Record public IDs, digests, hostnames, and verified health"]
  end
  subgraph Human["Human-controlled private steps"]
    Approve["Approve the exact operation"] --> Execute["Use protected workflow or private terminal"]
  end
  Review --> Approve
  Execute -->|Sanitized results only| Safe
  Safe -->|Next stage needs its own review| Review
```

Credentials, state, binary plans, and private enrollment material stay out of the
agent-visible path. Each live stage requires the documented explicit approval.

1. **Prepare public inputs.** Provide the released `MAJOR.MINOR.0` version, tested image
   digest, region, app name, management hostname, exact route hostnames,
   local origin summary, DNS ownership, and Terraform/dashboard preference.
2. **Offline review.** Have the agent read the consumer template README and
   `docs/deployment-template.md` when present. Ask it to run formatting, backend-free
   validation, docs/static checks, secret scanning, and immutable-reference checks. Do
   not provide credentials to make these checks pass.
3. **Resource checkpoint.** In a private terminal or Bunny dashboard, the operator
   creates or authorizes the app/backend and, if needed, enters registry credentials.
   Pause. Return only public resource IDs, selected region, image digest, and health
   state. For Terraform, ask for a sanitized plan summary. The human records the public
   reviewed commit and plan digest from the protected workflow, then gives a new
   explicit approval before entering them into the apply dispatch.
4. **Edge and identity checkpoint.** After bootstrap imports the two
   Magic-Container-generated management and public Pull Zones, return its sanitized
   handoff with each actual generated Pull Zone ID/name and CDN domain. Commit those exact
   values, then review a separate full policy/DNS plan with hostname TLS disabled. The
   operator publishes and verifies DNS (Bunny DNS records or external CNAME/alias records), then reviews a
   distinct TLS-stage plan that creates managed-TLS exact hostnames. The operator
   privately completes certificate validation, owner identity, passkey, and enrollment.
   Pause. Return only public hostnames/IDs, the verification phrase, route IDs, and
   health status.
5. **Connector and verification.** In the private connector terminal, approve a
   least-privilege exact/suffix grant, create the exact route, and connect over WSS.
   Test the exact hostname from another network. Verify one healthy instance, `/healthz`,
   signed discovery, image digest, no cache, endpoint separation, replacement behavior,
   and documented 404/502/503 responses.
6. **Handoff.** Ask the agent to produce a sanitized record using the schema. Keep
   unresolved dashboard/DNS/TLS or registry items as `pending-manual-items`; do not
   claim `verified` until each requested check has evidence.

The pinned provider can manage the application, adopted management and public Pull Zones,
WebSocket/cache policy, exact custom hostnames, managed TLS, and optional records in an
existing Bunny DNS zone. It cannot atomically create and manage a Magic Container
endpoint's side-effect Pull Zone: bootstrap therefore creates only the application,
imports both generated zones, records their actual IDs/names, and stops. The template-pinned provider
treats Pull Zone name as replacement-only, so the template fails a full plan unless the
committed handoff names match the zones at its recorded IDs. The protected apply must
reproduce both the reviewed commit and canonical plan digest. First review/apply policy
and DNS with custom hostname TLS disabled; only after propagation is verified should a
separately reviewed plan enable managed TLS. Use the dashboard only for provider gaps
and certificate/DNS validation, and never claim a setting is verified without checking
the deployed result. Management and public endpoint renames require a separate review
because they may recreate a Pull Zone.

## Provisioning worker and key boundary

The template separates the host runtime, the pull-based Bunny Edge Script GitOps
reconciler (see [`templates/bunny-deployment/README.md`](../templates/bunny-deployment/README.md)),
and an optional independently deployed provisioning worker with its own scoped key. An
agent may edit `carrothole.json` (`provisioning.mode`, `worker_dns_zone_domain`, and
`provision_public_key`). It must never create, request,
read, paste or rotate either credential, and the worker key must not appear in a
workflow, `tfvars`, shell argument or chat. Permission claims marked UNVERIFIED stay
unverified until the operator reports the dashboard's actual permission names and
resource scoping as non-secret text. If isolation to one zone or Pull Zone cannot be
confirmed, stop and recommend reviewed provisioning rather than a broader key.

## Prompt to give an agent

```text
Set up a Carrothole host for <domain> in region <REGION> using
https://github.com/zimme/carrothole. Read AGENTS.md, .agents/skills/carrothole-setup/SKILL.md,
and docs/agent-assisted-deployment.md first. Keep secrets, credentials, private keys,
passkey responses, raw state, and plan artifacts out of chat and logs, pause for my
private terminal/dashboard steps, and ask for explicit approval before every live plan,
apply, import, replacement, rollback, revoke, or destroy. Produce a sanitized handoff
when stopping.
```

For review-only work, add: "Do not mutate live resources; use the deployment review
checklist and report evidence, uncertainty, and risks."
