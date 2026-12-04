# Recommended protection for `main`

This document is a recommendation. Applying it is an owner action in the GitHub settings. Nothing in this repository's workflows changes rulesets, branch protection, or any other repository setting.

## What is true today

Read from the API on 4 December 2026 at 16:05 UTC (`GET /repos/{owner}/{repo}/rulesets/28669761`). The ruleset `main` was last changed that day at 07:44 UTC. It is the only ruleset in the repository.

| Setting | Value |
| --- | --- |
| Targets | `~DEFAULT_BRANCH` and `refs/heads/main`; no excludes |
| Enforcement | active, no bypass actors |
| Deletion and force-push | blocked |
| Pull request | required; 0 approving reviews; review threads need not be resolved; stale reviews are not dismissed; merge, squash and rebase allowed |
| Code scanning | CodeQL results required; a security alert of high or higher, or an error, blocks |
| Code quality | errors block |
| Copilot code review | requested on pull requests, including drafts; not on push |
| Required status checks | strict (up to date with `main`) is on, **and the list of required checks is empty** |
| Tags | no ruleset; a `v*` tag can be created, moved or deleted |

What that enforces: no push to `main` except through a pull request, no force-push or deletion, and no merge that CodeQL or code quality fails. What it does not: a head that is behind `main`, or a head whose `Verified CI` is red or missing, can still be merged, because strict mode applies only to the checks in the list, and the list is empty. Until the list names `Verified CI`, the ledger's conditions for a merge are a process rule, not a platform one.

Two statements in the coordination ledger disagree on merge method. One says to bring `main` into a branch with a merge commit. Another says to squash-merge with the pull request title. Pull request #4 landed as a merge commit. This recommendation does not choose a merge method. That choice is a repository setting, and the ledger does not contain a single rule.

## Ruleset to apply

`recommended-ruleset.json` beside this file is the ruleset to create or to edit the existing one into. It:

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

Code-owner review is not required yet. `CODEOWNERS` names the paths that should gain that requirement when it is turned on.

## Settings that are not a ruleset

These are separate owner actions. This repository does not perform them.

- Turn on secret scanning and push protection for this repository. Pull request #11's secret scan covers history reachable from the pull request. Push protection stops a secret before it is pushed, which a CI scan cannot do.
- Keep private vulnerability reporting enabled. The ledger records it as enabled. Confirm that in the Security settings.
- CodeQL default setup is already enabled. Pull request #16's first run uploaded an advanced-setup analysis and GitHub rejected it: advanced setup cannot be processed while default setup is on. This repository therefore does not add `.github/workflows/codeql.yml`. Turning default setup off, in order to use an advanced workflow, is an owner action. The default setup's `Analyze (python)` check is the SAST that runs today.
- Choose one merge method. Until the ledger's two statements are reconciled, do not describe either as the rule.
- Before the first release, apply `recommended-tag-ruleset.json`. It makes a `v*` tag immutable: it cannot be moved, force-pushed or deleted once it exists. The release gate (`.github/workflows/slsa-provenance.yml`) binds an attestation to a tag name and refuses a tag on a commit that `main` does not contain. It cannot stop a tag that is moved after the attestation was made, and only this ruleset can.
- Every agent session acts as the owner's GitHub login. No ruleset can tell a session's tag from the maintainer's, so creating a `v*` tag is not restricted here; a separate publication identity is what would separate them (see `SECURITY.md`).
