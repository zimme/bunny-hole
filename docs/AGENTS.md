# Documentation instructions

This file governs edits under `docs/` and applies alongside the root [AGENTS.md](../AGENTS.md).

## One home per fact

Put each fact in one owning document and link there from everywhere else.

| Document tier | Owns | Does not own |
| --- | --- | --- |
| Root [`AGENTS.md`](../AGENTS.md) | Standing rules, skill routing, validation entry point, and invariants needed in every session | Worked tutorials, restated procedures, duplicated command lists |
| `docs/AGENTS.md` | Documentation placement, writing discipline, and record lifecycles | Product contracts or repo-wide runtime rules |
| [`README.md`](../README.md) | Role selector, quick install, and starting links | Full CLI flag reference or internal architecture |
| `docs/*.md` | Current contracts and operator/developer guides (`architecture.md`, `protocol.md`, `threat-model.md`, `correctness.md`, `configuration.md`, `controllers.md`, `deployment.md`, `operations.md`, `development.md`, `versioning.md`) | Development history, PR narration, or speculative roadmaps |
| `docs/decisions/` | Durable architectural and process choices with meaningful alternatives | Change logs, routine refactors, or task plans |
| `docs/rfcs/` | Live HTTP control contract ([`control.openapi.yaml`](rfcs/control.openapi.yaml)) and numbered design RFCs | Duplicate tutorials or unversioned scratch notes |
| `.agents/skills/*/SKILL.md` | Reusable, tool-agnostic procedures (`agentskills.io` format) | Product contracts duplicated from `docs/` |
| `templates/bunny-deployment/` | Self-contained, copyable consumer deployment template and its own [`AGENTS.md`](../templates/bunny-deployment/AGENTS.md) | Contributor internals |

## Writing rules

- Describe **current reality**, not the repository's development journey. Avoid "previously", "now", "no longer", PR numbers, or status labels like "implemented!" in durable docs; name the live mechanism instead.
- Link to authoritative sources rather than copying command lists, env var catalogs, or schema tables into multiple documents.
- Use relative Markdown links that resolve to real files and real `#heading-anchor` fragments. `sh scripts/check-product.sh` validates both.
- Separate task tutorials from lookup references when both are substantial.
- Preserve exact domain terminology established in [`architecture.md`](architecture.md) and [`protocol.md`](protocol.md); do not invent synonyms.
- Never include real credentials, live customer hostnames, private state paths, or generated artifacts.
- Avoid em dashes; use colons, commas, or separate sentences. `sh scripts/check-product.sh` enforces this outside fenced code blocks.

## Decision records (`docs/decisions/`)

Create a decision record only when a change chooses among meaningful alternatives that future maintainers may reasonably revisit. Routine changes, mechanical refactors, and bug fixes already governed by an accepted decision belong in commits and tests.

Lifecycle:

- `Proposed`: under consideration; not yet shipped.
- `Accepted`: shipped reality; keep factual references accurate without changing the decision itself.
- `Deprecated`: no longer recommended, without a single successor.
- `Superseded by [title](file.md)`: replaced by a newer decision record; cross-link both.

Never rewrite an `Accepted` decision record into its opposite. To change a decision, add a new record and mark the previous one `Superseded by`.

## RFCs (`docs/rfcs/`)

- [`control.openapi.yaml`](rfcs/control.openapi.yaml) is the live HTTP control API specification and must stay in sync with `src/api/`.
- Numbered RFCs (`0001-*.md`, `0002-*.md`) record design contracts; update factual paths or links when code moves, or supersede them with a new RFC when the design changes materially.
