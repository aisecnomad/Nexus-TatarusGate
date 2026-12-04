# Recommended protection for `main`

This document is a recommendation. Applying it is an owner action in the GitHub settings. Nothing in this repository's workflows changes rulesets, branch protection, or any other repository setting.

## What is true today

The ledger recorded a ruleset named `main` (id 28669761) with enforcement active and with rules for deletion, non-fast-forward, and pull request, and with an empty `conditions.ref_name.include`. The branches API reported `main` as unprotected. An empty include list does not select `refs/heads/main`, so the ruleset does not protect the default branch. There is no required status check.

Two statements in the coordination ledger disagree on merge method. One says to bring `main` into a branch with a merge commit. Another says to squash-merge with the pull request title. Pull request #4 landed as a merge commit. This recommendation does not choose a merge method. That choice is a repository setting, and the ledger does not contain a single rule.

## Ruleset to apply

`recommended-ruleset.json` beside this file is the ruleset to create or to edit the existing one into. It:

- Targets `refs/heads/main` and no other branch
- Blocks deletion and force-pushes
- Requires a pull request and resolved review threads
- Requires the status check `Verified CI` to be green on a branch that is up to date with `main`

`Verified CI` is the aggregate job in pull request #11, which is the item E workflow. This pull request does not add `.github/workflows/verified-ci.yml`. A path-filtered workflow cannot be a required check, because a pull request that does not touch its paths never runs it, and GitHub then waits forever. GitHub only offers a check in the ruleset picker after it has run once on `main`.

Required approving reviews stay at zero until there is a second maintainer who can review. Requiring a signature on every commit is not in this ruleset. The history is not signed, and turning that rule on now would reject the current contributors. Signed commits and tags belong in the ruleset after the maintainers have published the keys they will sign with.

Code-owner review is not required yet. `CODEOWNERS` names the paths that should gain that requirement when it is turned on.

## Settings that are not a ruleset

These are separate owner actions. This repository does not perform them.

- Turn on secret scanning and push protection for this repository. Pull request #11's secret scan covers history reachable from the pull request. Push protection stops a secret before it is pushed, which a CI scan cannot do.
- Keep private vulnerability reporting enabled. The ledger records it as enabled. Confirm that in the Security settings.
- CodeQL default setup is already enabled. Pull request #16's first run uploaded an advanced-setup analysis and GitHub rejected it: advanced setup cannot be processed while default setup is on. This repository therefore does not add `.github/workflows/codeql.yml`. Turning default setup off, in order to use an advanced workflow, is an owner action. The default setup's `Analyze (python)` check is the SAST that runs today.
- Choose one merge method. Until the ledger's two statements are reconciled, do not describe either as the rule.
- When the first release exists, protect the `v*` tag pattern the same way: no force-push, and the SLSA provenance workflow must have run for the tag.
