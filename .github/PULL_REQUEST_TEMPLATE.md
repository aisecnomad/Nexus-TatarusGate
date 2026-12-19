## Summary

<!-- One to three bullet points on what this PR does and why. -->

## Changes

<!-- Brief description of the changes. For security-sensitive changes, note which invariant is affected. -->

## Testing

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo test --workspace --locked` passes (or the affected crates)
- [ ] Verified CI is green on the exact head being merged
- [ ] New code has tests that exercise the change
- [ ] Security-sensitive changes include regression tests

## Security checklist

<!-- Delete items that do not apply. -->

- [ ] No new `unsafe` blocks in library code
- [ ] No security check, lint, gate, or test was weakened, skipped, or disabled
- [ ] No hardcoded secrets, keys, or credentials
- [ ] Untrusted input parsed or compared is bounded by `Limits` and refused on error
- [ ] Errors deny by default (no fail-open paths)
- [ ] Model output is treated as untrusted data
- [ ] Any reviewer-identified limit not fixed here is recorded in `docs/kernel/known-limits.md`
- [ ] New dependencies reviewed per [docs/how-to/add-a-dependency.md](https://github.com/aisecnomad/Nexus-TatarusGate/blob/main/docs/how-to/add-a-dependency.md)

## Related

<!-- Link issues, ADRs, or prior PRs. -->
