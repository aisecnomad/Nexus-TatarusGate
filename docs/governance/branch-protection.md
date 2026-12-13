# Protection for `main`

What the repository's rulesets enforce and what they do not. Rulesets are owner actions in GitHub settings — no workflow changes them.

## Active rulesets

Read from the API on 7 December 2026. Two rulesets.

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

**Enforces:** no direct push to `main`, no force-push, no merge without green `Verified CI` on an up-to-date head, no merge with unresolved review threads, no merge that CodeQL or code quality fails.

**Does not enforce:** 0 approving reviews required — a PR can be merged by its author. Stays this way until a second maintainer exists.

### Ruleset `release tags` (28939859), applied 2026-12-07

Targets `refs/tags/v*`. This ruleset permits creating new tags. **Deletion, non-fast-forward, and update of existing tags are blocked** — a release tag is immutable once cut. Applied before the first release. Source: `recommended-tag-ruleset.json` beside this file.

## The recommended files

`recommended-ruleset.json` is the source for the `main` rules (the applied ruleset adds CodeQL, code-quality, and Copilot rules). `Verified CI` is the aggregate job of `.github/workflows/verified-ci.yml` — no path filter, runs on every PR, merge group and push to `main`, pinned to the GitHub Actions app (`integration_id` 15368).

`tools/ci/tests/test_governance.py` keeps this file honest:

- `inventory` selects conditional lanes, including `fork` via `fork_mode`. The `middleware` job runs after a successful inventory regardless of lane markers.
- Gates are pinned as they run (job headers and steps); action SHAs are excluded so Dependabot bumps are not gate changes
- No job or step may carry `continue-on-error`. Every `run` step uses `shell: bash`.
- Only `deny` and `msrv` change `RUSTFLAGS`; no `.cargo/config.toml` tracked
- Every `pip install` is hash-locked and binary-only, or offline
- No lock file is sourced

`tools/ci/tests/test_aggregate_gate.py` runs the aggregate script against each combination of job results.

**Not yet enforced:** required approving reviews (zero until a second maintainer exists), signed commits (until maintainers publish signing keys), code-owner review (`CODEOWNERS` names paths for when it is turned on).

## Enabling independent review

The [independent review ruleset](independent-review.json) is a proposed
additional rule for `main`. It has no effect until an owner applies it.
Keep the existing rulesets, including Verified CI and CodeQL. Replacing
them with this file would drop their other checks.

Before activation, add a second eligible code owner for every protected
path in [CODEOWNERS](../../CODEOWNERS) and check that both can review
changes. Test the rule in a staging repository. A pull request by either
maintainer must remain blocked until another eligible owner approves the
current revision. Push a new commit, confirm the old approval no longer
counts and have someone other than the last pusher approve again. Check
unresolved threads and failed required checks still block the merge.

After activation, retain the effective ruleset export and the review
test results here. If the owner needs to withdraw the overlay, remove
only the additional rule and verify the original protections. Review of
a pull request does not satisfy the separate two-maintainer release policy.

## Settings outside rulesets

Separate owner actions. This repository does not perform them.

- **Secret scanning and push protection:** on. Push protection stops a secret before it is pushed.
- **Private vulnerability reporting** is recorded as enabled in the coordination ledger. Confirm it in the repository’s Security settings.
- **CodeQL default setup:** on, covering five languages (`actions`, `go`, `javascript-typescript`, `python`, `rust`). No `.github/workflows/codeql.yml` — advanced setup conflicts with default setup.
- **Tag immutability:** `recommended-tag-ruleset.json` applied as ruleset `release tags`. A `v*` tag cannot be moved, force-pushed, or deleted. The SLSA provenance workflow binds an attestation to the tag and refuses a tag on a commit `main` does not contain. It cannot stop a tag that is moved after the attestation was made, and only this ruleset can.
- **Agent sessions:** act as the owner's GitHub login. No ruleset can tell a session's tag from the maintainer's, so creating a `v*` tag is not restricted here; a separate publication identity is what would separate them (see `SECURITY.md`).
