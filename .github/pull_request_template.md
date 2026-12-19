<!--
Every change lands through a pull request that Verified CI checks. This template asks
for the evidence a reviewer needs; it is a layout, not a promise. Delete a section that
does not apply and say why in one line.
-->

## What changes and why

<!-- One paragraph. Name the component (crate, lane, document) and the behaviour that is
     different after the merge. Link the ledger claim or the issue that asked for it. -->

## Evidence

<!-- A claim without a named, passing test is partial (docs/governance/code-provenance.md). -->

- Tests added or changed, by name:
- Commands run locally and their result (`cargo test --locked -p <crate>`, lane scripts, ...):
- Release 1a claim affected (docs/release-contract.md), if any, and what still needs a deployment:

## Security review

- [ ] No security check, lint, gate or test was weakened, skipped or disabled.
- [ ] Untrusted input this change parses or compares is bounded by `Limits` and refused on error.
- [ ] Secrets and key material stay out of logs, `Debug` output and test fixtures.
- [ ] A limit the reviewer found and this change does not fix is recorded in `docs/kernel/known-limits.md`.
- [ ] A new dependency follows `docs/how-to/add-a-dependency.md` (exact pin, `deny.toml` passes).

## Merge conditions

- [ ] Verified CI is green on the exact head being merged.
- [ ] Every inline review thread is resolved on that head.
- [ ] The ledger (issue #1) carries the claim and will carry the merge record.
