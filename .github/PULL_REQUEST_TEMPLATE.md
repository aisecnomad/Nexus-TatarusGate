## Summary

<!-- One to three bullet points on what this PR does and why. -->

## Changes

<!-- Brief description of the changes. For security-sensitive changes, note which invariant is affected. -->

## Testing

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo test --workspace --locked` passes (or the affected crates)
- [ ] New code has tests that exercise the change
- [ ] Security-sensitive changes include regression tests

## Security checklist

<!-- Delete items that do not apply. -->

- [ ] No new `unsafe` blocks in library code
- [ ] No hardcoded secrets, keys, or credentials
- [ ] Errors deny by default (no fail-open paths)
- [ ] Model output is treated as untrusted data
- [ ] New dependencies reviewed per [docs/how-to/add-a-dependency.md](https://github.com/aisecnomad/Nexus-TatarusGate/blob/main/docs/how-to/add-a-dependency.md)

## Related

<!-- Link issues, ADRs, or prior PRs. -->
