# Governance

## Roles

- **Owner.** Sets direction, settles owner decisions (recorded in the Coordination Merge Ledger, issue #1, and summarised in `docs/work-packages.md`), and holds the repository's administrative rights. Currently the repository owner.
- **Maintainers.** Review and merge. They are listed in `.github/CODEOWNERS`.
- **Contributors.** Anyone, human or agent, working through the ledger.

## How decisions are made

- **Technical choices** inside the specification's bounds are made in the pull request that implements them and recorded in `docs/decisions.md`.
- **Changes to the specification's guarantees,** or anything the specification says is "never traded", need the owner's explicit approval in the ledger. Never traded means:
  - the kill switch and its drill;
  - signed receipts and the WAL;
  - approval display integrity;
  - key custody;
  - the release-pipeline controls;
  - errors deny.
- **Widening changes** need two people: relaxing a floor rule, lifting a revocation, approving a component, re-pinning a tool. This mirrors the product's own two-person rules.

## Review independence

A security-relevant change needs a reviewer who did not write it. For agent-written changes, that means a review run outside the session that wrote the code. While there is a single maintainer, that limit is stated openly in the pull request rather than papered over.
