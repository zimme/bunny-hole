## Summary

## Security and compatibility impact

## Validation

For protocol, authorization, persistence, or lifecycle changes, identify the invariant
and link the behavior tests for applicable input, identity, time, lifecycle,
concurrency, partial-effect, and exposure cases. Explain inapplicable cases using an
enforced invariant. Security changes must maintain a mutation witness.

- [ ] `sh scripts/check-all.sh --full` (or note which gates ran and which could not run)
- [ ] Documentation updated following [docs/AGENTS.md](docs/AGENTS.md)
- [ ] No secrets, live hostnames, stale branding, or customer data included
