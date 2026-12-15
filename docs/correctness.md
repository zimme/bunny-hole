# Correctness evidence

For every changed control, map input, identity, time, lifecycle, concurrency, partial
effects and exposure cases to behavior tests or explain the enforced invariant.
Include rejection and cleanup, stale revisions, simultaneous requests, replay,
timeouts, cancellation and restart where relevant. Check that failed operations leave
no unintended public route or credential disclosure.

Add a mutation witness to [the validation gate](../scripts/check-rust.sh) for each
security control. A witness must compile and fail the intended assertion when that
control is disabled. Preserve existing witnesses or replace them with equivalent
evidence when moving code. Run [production image checks](../scripts/check-image.sh)
for listener isolation. Record hosted observations separately from local results.
