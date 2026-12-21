---
name: code-review
description: Review Carrothole pull requests for concrete correctness, security, readability, documentation, and operability defects.
---

# Code review

Read `AGENTS.md`, the diff, and the contracts for the changed area (plus `docs/AGENTS.md` when Markdown or skills change). Verify behavior against code and tests rather than relying on the pull request description. For trust-boundary changes, read `docs/architecture.md`, `docs/protocol.md`, and `docs/threat-model.md`. Load the relevant domain skill when that area is involved.

## Triage

Classify every finding as:

- **Blocking** — correctness, security, contract, lifecycle, or readability defects that make behavior unreliable to infer, hide effects or cost, break established boundaries, or violate an invariant.
- **Advisory** — subjective polish or optional improvements that do not affect correctness, security, or maintainability risk.

Avoid speculative style comments and do not restate checks already guaranteed by green CI.

## Code and security checks

Trace changed success, failure, timeout, cancellation, retry, and cleanup paths. Check exact-host routing, authorization, state transitions, secret handling, and streaming behavior where relevant. Verify that asynchronous work is awaited, returned, or has an explicit error handler. For deployment or workflow changes, verify pinned inputs, protected environments, credential boundaries, and whether a failure leaves the system in a safe state.

## Human readability and boundary discipline

Read changed code from its entry point downward; the primary path should stay clear without jumping through unnecessary indirection. Challenge:

- forwarding-only wrappers or abstractions that hide little complexity;
- mixed abstraction levels or logic placed outside its owning boundary;
- speculative generality, unused compatibility shims, or unrelated changes;
- new synonyms for existing domain nouns or state-transition verbs.

## Semantic review of prose and agent-facing text

Critically review added or changed Markdown, skills, comments, CLI help, and diagnostics as text a fresh human or AI agent will read:

- Verify claims, defaults, commands, and links match the owning code.
- Keep one home per fact (link instead of duplicating inventories or procedures).
- Reject development-journey narration, rotting status annotations, and stale branding.

## Evidence and reporting

Report actionable findings with file and line references, severity (Blocking or Advisory), and concrete impact. Run focused checks for the changed behavior when feasible, and state what could not be verified.
