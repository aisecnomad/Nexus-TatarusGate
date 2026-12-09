# Protection for `main`

This document records what the repository's rulesets enforce, and what they deliberately do not. Applying or changing a ruleset is an owner action in the GitHub settings. Nothing in this repository's workflows changes rulesets, branch protection, or any other repository setting.

## What is true today

Read from the API on 7 December 2026 at 14:20 UTC (`GET /repos/{owner}/{repo}/rulesets`). The repository has two rulesets.

### Ruleset `main` (28669761), applied 2026-12-07

| Setting | Value |
| --- | --- |
| Targets | `~DEFAULT_BRANCH` and `refs/heads/main`; no excludes |
| Enforcement | active, no bypass actors |
| Deletion and force-push | blocked |
| Pull request | required; 0 approving reviews; review threads must be resolved; stale reviews are dismissed on push; merge, squash and rebase allowed |
| Code scanning | CodeQL results required; a security alert of high or higher, or an error, blocks |
| Code quality | errors block |
| Copilot code review | requested on pull requests, including drafts; not on push |
| Required status checks | strict (up to date with `main`) is on; the list names **`Verified CI`**, posted by the GitHub Actions app (`integration_id` 15368) |

What that enforces: no push to `main` except through a pull request, no force-push or deletion, no merge that CodeQL or code quality fails, no merge with an unresolved review thread, and no merge whose `Verified CI` is red or missing on a head that is not up to date with `main`. The ledger's conditions for a merge are now platform rules.

What it still does not: 0 approving reviews are required, so a pull request can be merged by its own author under the same account. That stays until there is a second maintainer who can review (see below).

### Ruleset `release tags` (28939859), applied 2026-12-07

Targets `refs/tags/v*` with no excludes. Creation of a new tag is open; **deletion, non-fast-forward and update of an existing tag are all blocked**, so a release tag is immutable once cut. No tag exists yet; the ruleset was applied before the first release so no tag is ever mutable. `recommended-tag-ruleset.json` beside this file is the file this ruleset was applied from.

Two statements in the coordination ledger disagree on merge method. One says to bring `main` into a branch with a merge commit. Another says to squash-merge with the pull request title. Pull request #4 landed as a merge commit. This recommendation does not choose a merge method. That choice is a repository setting, and the ledger does not contain a single rule.

## The recommended files

`recommended-ruleset.json` beside this file is the file the `main` rules were applied from (the applied ruleset additionally retains the CodeQL, code-quality and Copilot rules that the recommended file does not list). It:

- Targets `refs/heads/main` and no other branch
- Blocks deletion and force-pushes
- Requires a pull request and resolved review threads
- Requires the status check `Verified CI` to be green on a branch that is up to date with `main`

`Verified CI` is the aggregate job of `.github/workflows/verified-ci.yml`, on `main` since pull request #11. It runs on every pull request, every push to `main` and every merge-queue run, with no path filter, so it can be required: a path-filtered workflow cannot, because a pull request that does not touch its paths never runs it, and GitHub then waits forever. It has run on `main`, so the ruleset picker offers it.

The recommended check names the GitHub Actions app (`integration_id` 15368, read from the check runs of this repository). Without it, a commit status called `Verified CI` posted by any other app or token would satisfy the rule.

`tools/ci/tests/test_governance.py` keeps this file honest: the required check must be the `name:` of the aggregate job, and the workflow must have no path filter. It also keeps the gates behind that check from being weakened without a test change:

- each lane job runs exactly when `inventory` reports its lane, and the three repository-wide jobs always run;
- the gates are pinned as they run, job header and steps: the Rust lane's gates come first and whole, and so do the contract digests; the `deny`, `msrv` and `traceability` jobs are pinned whole. An action's SHA is left out, so a Dependabot bump is not a gate change;
- only `deny` and `msrv` change `RUSTFLAGS`, and no job sets `RUSTC`, a compiler wrapper or `CARGO_ENCODED_RUSTFLAGS`; no `.cargo/config.toml` is tracked, since one could run every test binary through `true`;
- no job or step may carry `continue-on-error`;
- every step runs under `shell: bash`, so a pipeline fails when any of its commands fails. A job with its own `defaults:` says it again, because a job's `defaults.run` replaces the workflow's;
- every `pip install` is hash-locked and binary-only, or offline;
- every lane a job waits for is reported by `tools/ci/lanes.py`;
- no lock file is sourced.

`tools/ci/tests/test_aggregate_gate.py` runs the aggregate's script, as GitHub runs it, against each combination of job results.

Required approving reviews stay at zero until there is a second maintainer who can review. Requiring a signature on every commit is not in this ruleset. The history is not signed, and turning that rule on now would reject the current contributors. Signed commits and tags belong in the ruleset after the maintainers have published the keys they will sign with.

Code-owner review is not required yet. The root `CODEOWNERS`, the repository's only one, names the paths that should gain that requirement when it is turned on. The settings the review policy asks for, and the order to apply them in, are in [review-policy.md](review-policy.md).

## Settings that are not a ruleset

These are separate owner actions. This repository does not perform them.

- Secret scanning, secret-scanning push protection and Dependabot security updates are on (read from the API on 7 December 2026). Pull request #11's secret scan covers history reachable from the pull request; push protection stops a secret before it is pushed, which a CI scan cannot do.
- Keep private vulnerability reporting enabled. The ledger records it as enabled. Confirm that in the Security settings.
- CodeQL default setup is already enabled. Pull request #16's first run uploaded an advanced-setup analysis and GitHub rejected it: advanced setup cannot be processed while default setup is on. This repository therefore does not add `.github/workflows/codeql.yml`. Turning default setup off, in order to use an advanced workflow, is an owner action. The default setup runs `Analyze` checks across all five configured languages (`actions`, `go`, `javascript-typescript`, `python`, `rust`).
- Choose one merge method. Until the ledger's two statements are reconciled, do not describe either as the rule.
- `recommended-tag-ruleset.json` is applied (ruleset `release tags`, 28939859, applied 2026-12-07 before the first release). It makes a `v*` tag immutable: it cannot be moved, force-pushed or deleted once it exists. The release gate (`.github/workflows/slsa-provenance.yml`) binds an attestation to a tag name and refuses a tag on a commit that `main` does not contain. It cannot stop a tag that is moved after the attestation was made, and only this ruleset can.
- Every agent session acts as the owner's GitHub login. No ruleset can tell a session's tag from the maintainer's, so creating a `v*` tag is not restricted here; a separate publication identity is what would separate them (see `SECURITY.md`).
