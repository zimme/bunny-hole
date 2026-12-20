---
name: bunny-deployment
description: Work on Bunny Magic Container, CDN, release image, and credential-safe deployment configuration.
---

# Bunny deployment work

Read `AGENTS.md`, `docs/architecture.md`, and `docs/deployment.md`. Recheck current
official Bunny and GitHub documentation before changing platform claims or APIs.

Keep releases tag-only and immutable. Pin actions to stable releases; never use a
mutable branch action. Never expose deployment secrets to pull requests or coding
agents. Pause for human-only dashboard and private-terminal steps and resume only from
non-sensitive IDs, hostnames, image digests, and health status.

Do not enable multiple regions or host replicas. Keep legacy TLS 1.0/1.1 disabled
(`tls_support = []`) on both Pull Zones. Verify production containers are
non-root, health endpoints match probe roles, dynamic traffic is not cached, and the
deployed image is one already tested and published by the release workflow.

For a consumer deployment, use the `bunny-hole-setup` skill and the copyable template.
When changing that template, verify the provider schema, the two-stage Pull Zone
adoption boundary, protected default-branch workflows, remote-state handling, and the
standalone instructions copied with it.

For Terraform review, check variable validation, locked remote state, sensitive plan
handling, adoption and destruction guards, and that apply uses the reviewed revision.
Trace bootstrap, already-adopted, and partial-failure paths.
