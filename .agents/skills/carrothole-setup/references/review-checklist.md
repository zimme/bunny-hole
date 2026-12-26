# Deployment review checklist

Use this reference for a read-only audit. Report evidence and uncertainty; do not repair
or mutate live infrastructure during an audit unless the user separately asks for
implementation and approves each external action.

## Contributor versus consumer boundary

- A consumer edits template variables, docs, and private dashboard state only.
- A repository contributor changes host/connector/protocol/release code, provider
  integrations, workflows, or tests and must follow `AGENTS.md` and the relevant
  contributor skill.
- A deployment request must not silently alter protocol claims, authentication, public
  API, release tags, or CI trust boundaries.

## Attacker review

- Pull-request jobs use read-only permissions, no deployment secrets, and no privileged
  checkout of contributor-controlled code.
- No `pull_request_target`, unreviewed `workflow_run` artifact, issue-comment command,
  shell interpolation of untrusted event data, or mutable action reference can reach a
  Bunny credential.
- The Bunny API key is used only by the authorized `--bunny-profile` (or a
  pre-protected private terminal) and is never printed, logged, committed, or placed in
  GitHub Actions secrets or `carrothole.json`.
- Owner private keys, device keys, passkeys, registry credentials, Kubernetes Secrets,
  session tokens, and raw state/plan output never enter agent context.
- Public routing uses exact hostnames. Wildcards, viewer-selected tunnels, direct
  connector ports, arbitrary origins, and broad grants are rejected.

## Operator review

- The selected image is an immutable, tested ComVer `MAJOR.MINOR.0` digest (or an
  explicitly authorized published `MAJOR.MINOR.0-rc.N` candidate with RC opt-in) with
  provenance/SBOM evidence and the architecture is supported.
- Region and replicas are both fixed at one. There is one durable volume mounted at
  `/data` with private state under `/data/state`; the operator understands rolling replacement drops live
  connections and makes no zero-downtime claim.
- Port 8080 is the management endpoint and carries connector WSS. Port 8081 is the
  separate exact-host application endpoint. WebSocket upgrades are enabled only on the
  management endpoint. Verify `/healthz` and `/.well-known/carrothole`.
- CDN dynamic traffic is uncached; methods, bodies, query strings, auth headers,
  cookies, and `Set-Cookie` are preserved as required. TLS/DNS and custom hostnames are
  verified rather than assumed.
- The connector is outbound WSS, origins are loopback-only by default, route grants are
  least privilege, and application authentication remains enabled.
- Backups, state retention, maintenance window, rollback digest, and revocation plan are
  recorded without copying secret data.

## Supply-chain review

- CI actions, base images, release versions, and OCI image digests are pinned to
  reviewed immutable references.
- No `latest`, branch action, floating reference, unreviewed plan, or image digest that
  differs from the tested release is accepted.
- Manifest validation (`carrothole --validate carrothole.json`) and static checks run
  without credentials; zero Bunny secrets live in GitHub.
- Any setting not yet reconciled automatically (for example pending DNS delegation or
  TLS issuance) is recorded as a manual item rather than assumed complete.
- Endpoint names and generated pull-zone identity are stable. Imports/adoptions and
  resource renames are reviewed for replacement risk.

## Evidence to request

Request only public/non-sensitive evidence: commit or release version, image digest and
provenance result, app/container/endpoint/pull-zone IDs, region, public hostnames,
health timestamps, verification phrase, route IDs, and a list of unresolved manual
items. Ask the consumer to summarize private checks instead of pasting screenshots,
terminal output, state, manifests, credentials, or logs.
