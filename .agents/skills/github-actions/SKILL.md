---
name: github-actions
description: Change or review Bunny Hole GitHub Actions workflows, composite actions, and Copilot setup.
---

# GitHub Actions work

Read `AGENTS.md`, `scripts/check-workflows.sh`, and the relevant workflow or action. For
development setup, also read `docs/development.md` and `compose.yaml`.

Pin third-party actions to full commit SHAs, scope job permissions to what each job
uses, and keep PR jobs free of deployment credentials. Treat workflow inputs and event
fields as untrusted; pass dynamic values through `env:` and quote them in shell code.
Preserve protected environments and required validation gates.

Run sh scripts/check-workflows.sh and sh scripts/check-product.sh.
Keep the pinned toolchain in sync with CI and development. Only the protected Release
job may publish tested artifacts. Never approve your own deployment or release.
