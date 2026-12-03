## Summary

<!-- The concrete problem, the resulting behaviour, and how you validated it. -->

## Ledger and specification

<!-- Work package (WP-…, defined in docs/work-packages.md) and your live claim in the Coordination Merge Ledger, issue #1, the spec section it implements, and any
decision in docs/decisions.md it relies on or changes. Confirm your claim is live and that no open
pull request covers the same work package. Write "None" for a fix outside the ledger. -->

## Type of change

- [ ] Bug fix
- [ ] New capability (spec item moves forward in docs/traceability.md)
- [ ] Breaking change
- [ ] Security fix (see SECURITY.md; do not describe an unfixed vulnerability here)
- [ ] Documentation
- [ ] Refactoring (no behaviour change)

## Checklist

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] Tests cover the new or changed behaviour; a security fix includes a test that fails without it
- [ ] Dependency changes pin exact versions and pass `cargo deny check`
- [ ] `docs/traceability.md` and `CHANGELOG.md` updated
- [ ] No secrets, keys or real tokens anywhere in the diff

## Security review

- [ ] Trust boundary and abuse case stated
- [ ] Errors still deny; outages still answer 503; unknown outcomes still answer 504
- [ ] Nothing new reaches callers beyond the fixed reason list
- [ ] No new network access, credential handling or crypto without a decision record

## Review record

<!-- Who reviewed the full diff after Verified CI finished, and when. Name any AI assistance used to
write or review the change, and whether its review ran outside the session that wrote it. -->

## Limitations

<!-- What this change does not cover, and what it assumes. -->
