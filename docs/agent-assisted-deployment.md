# Agent-assisted Carrothole deployment

This guide is for someone deploying a released Carrothole template from a consumer
repository. It complements the repository's [deployment guide](deployment.md) and the
[`carrothole-setup` skill](../.agents/skills/carrothole-setup/SKILL.md). The skill has
the detailed procedure and
[sanitized handoff schema](../.agents/skills/carrothole-setup/references/handoff-schema.md);
this page explains how to work safely with an agent.

## What the agent can do

An agent can inspect the template, fill non-secret values in `carrothole.json`, run
`carrothole --validate carrothole.json` offline, run static checks, review action pins,
compare an image digest with release evidence, draft dashboard steps, and interpret
public health/identity facts returned by the operator.

An agent must not receive or handle a Bunny API key, GitHub PAT, webhook secret,
registry credential, owner private key, device key, passkey response, connector
configuration, Kubernetes Secret, session token, or secret-bearing command output. Do
not paste these into chat, issues, logs, shell arguments, workflow outputs, or
generated handoff files. If one is pasted, stop and rotate it before continuing.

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

1. **Prepare public inputs.** Provide the domain, region, Bunny CLI profile to
   authorize, GitHub deployment repository, and release channel (`stable` by default, or
   `rc` when evaluating a pre-release).
2. **Offline review.** Have the agent read the deployment template README and run
   `carrothole --validate carrothole.json` plus static checks without credentials.
3. **Resource checkpoint.** With explicit approval, run `carrothole --initial-setup`
   using the authorized `--bunny-profile`. All secret generation, scoping, encrypted
   Edge Script upload, webhook registration, and optional loopback PAT handoff happen
   inside the compiled `carrothole` binary. Return only public resource IDs, region,
   image digest, and health state.
4. **Edge and identity checkpoint.** Verify DNS delegation (`dig +short NS <domain>`),
   TLS issuance, and `https://carrothole.<domain>/healthz`. If `pending_tls` is
   non-empty while Bunny nameservers are already active, retry
   `carrothole --deploy carrothole.json --bunny-profile <profile>` once. The operator
   privately completes owner passkey registration and connector enrollment.
5. **Connector and verification.** In the private connector terminal, approve a
   least-privilege exact/suffix grant, create the exact route, and connect over WSS.
   Test the exact hostname from another network. Verify one healthy instance, `/healthz`,
   signed discovery, image digest, no cache, endpoint separation, replacement behavior,
   and documented 404/502/503 responses.
6. **Handoff.** Ask the agent to produce a sanitized record using the schema. Keep
   unresolved dashboard/DNS/TLS or registry items as `pending-manual-items`; do not
   claim `verified` until each requested check has evidence.

The hidden `carrothole --initial-setup` operator command and pull-based Bunny Edge
Script GitOps reconciler configure the Magic Containers app, both generated Pull Zones
(hardened policy, exact hostnames, free TLS, `ForceSSL`), and optional Bunny DNS
records. Use the dashboard only for gaps or manual verification, and never claim a
setting is verified without checking the deployed result. Management and public
endpoint renames require a separate review because they may recreate a Pull Zone.

## Provisioning worker and key boundary

The template separates the host runtime, the pull-based Bunny Edge Script GitOps
reconciler (see [`templates/bunny-deployment/README.md`](../templates/bunny-deployment/README.md)),
and an optional independently deployed provisioning worker with its own scoped key. An
agent may edit `carrothole.json` (`provisioning.mode`, `worker_dns_zone_domain`, and
`provision_public_key`). It must never create, request, read, paste, or rotate either
credential, and the worker key must not appear in a workflow, shell argument, or chat.
Permission claims marked UNVERIFIED stay unverified until the operator reports the
dashboard's actual permission names and resource scoping as non-secret text. If
isolation to one zone or Pull Zone cannot be confirmed, stop and recommend reviewed
provisioning rather than a broader key.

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
