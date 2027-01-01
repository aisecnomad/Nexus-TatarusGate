# Protection for `main`

What the repository's rulesets enforce and what they do not. Rulesets are owner actions in GitHub settings — no workflow changes them.

## Active rulesets

The GitHub API returned two active rulesets on 13 December 2026. A fresh
read of [the main ruleset](https://github.com/aisecnomad/Nexus-TatarusGate/rules/28669761)
on 1 January 2027 confirmed the review requirement was still pending. A
same-day run of `tools/governance/apply-review-gate.sh --check` reported
exactly two remaining gaps: `required_approving_review_count` is 0 (expected 1)
and `require_last_push_approval` is false (expected true). The write invitation
to the second maintainer (`Immanueldahunsi`, sent 19 December 2026) has since
expired unaccepted, so it must be resent before the roster precondition for
enabling the gate can be reconfirmed.

### Ruleset `main` (28669761), applied 2026-12-07

| Setting | Value |
| --- | --- |
| Targets | `~DEFAULT_BRANCH` and `refs/heads/main`; no excludes |
| Enforcement | active, no bypass actors |
| Deletion and force-push | blocked |
| Pull request | required; 0 approving reviews; review threads must be resolved; stale reviews are dismissed on push; extra approval required for unattributed changes; merge, squash and rebase allowed |
| Code scanning | CodeQL results required; a security alert of high or higher, or an error, blocks |
| Code quality | errors block |
| Copilot code review | requested on pull requests, including drafts; not on push |
| Required status checks | strict (up to date with `main`) is on; the list names **`Verified CI`**, posted by the GitHub Actions app (`integration_id` 15368) |

**Enforces:** no direct push to `main`, no force-push, no merge without green `Verified CI` on an up-to-date head, no merge with unresolved review threads, no merge that CodeQL or code quality fails.

On 1 January 2027 the read-only preview proposed raising the required review
count from zero to one and enabling approval of the most recent reviewable
push. Neither setting was applied by the preview.

The [Release 1a candidate preflight](../how-to/review-release-candidate.md#check-the-branch-policy)
rejects that policy. It checks the independently supplied GitHub export during
review and verification and includes its digest in both maintainer signatures.
This offline release check leaves the live merge rules unchanged.

### Ruleset `release tags` (28939859), applied 2026-12-07

Targets `refs/tags/v*`. This ruleset permits creating new tags. **Deletion, non-fast-forward, and update of existing tags are blocked** — a release tag is immutable once cut. Applied before the first release. Source: `recommended-tag-ruleset.json` beside this file.

## The recommended files

The [recommended baseline](recommended-ruleset.json) retains the observed targets, CodeQL, code quality, Copilot, history protections and status checks. It adds an independent review for every PR. `Verified CI` is the aggregate job of `.github/workflows/verified-ci.yml` — no path filter, runs on every PR, merge group and push to `main`, pinned to the GitHub Actions app (`integration_id` 15368).

`tools/ci/tests/test_governance.py` keeps this file honest:

- `inventory` selects conditional lanes, including `fork` via `fork_mode`. The `middleware` job runs after a successful inventory regardless of lane markers.
- Gates are pinned as they run (job headers and steps); action SHAs are excluded so Dependabot bumps are not gate changes
- No job or step may carry `continue-on-error`. Every `run` step uses `shell: bash`.
- Only `deny` and `msrv` change `RUSTFLAGS`; no `.cargo/config.toml` tracked
- Every `pip install` is hash-locked and binary-only, or offline
- No lock file is sourced

`tools/ci/tests/test_aggregate_gate.py` runs the aggregate script against each combination of job results.

## Enabling independent review

Keep the existing ruleset and its checks. Applying these settings requires an owner.
CI validates the committed recommendation on every PR. It cannot change or prove live settings.

1. Confirm a second trusted maintainer has accepted direct write access and can review the
   owner's PRs. Sessions using the same GitHub login cannot approve each other's
   work. With only two maintainers, have the author push all revisions so the other
   maintainer can approve the latest push.
2. Rehearse in a staging repository. In the [existing main ruleset](https://github.com/aisecnomad/Nexus-TatarusGate/rules/28669761),
   require **at least one approving review** and **approval of the most recent
   reviewable push**. Keep dismissal of stale reviews, resolution of all threads,
   extra approval for unattributed changes, the existing scan thresholds and
   strict Verified CI. Keep the bypass list empty.
   Apply only these two review changes in the live settings once the rehearsal passes.
   Do not replace the live ruleset with a static copy or lower a stronger review count.
   The rehearsal passed on 1 January 2027 in the public staging repository
   [`aisecnomad/tatarusgate-gate-rehearsal`](https://github.com/aisecnomad/tatarusgate-gate-rehearsal)
   (public because repository rulesets require a paid plan on private repositories):
   ruleset 31044639 mirrored the recommended review rules, an unapproved pull
   request was refused with HTTP 405 ("New changes require approval from
   someone other than the last pusher") and `REVIEW_REQUIRED`, and a direct
   push to `main` was declined with a rule violation. The staging repository
   and its blocked pull request are kept as evidence.
3. Follow the [maintainer procedure](../how-to/add-a-maintainer.md) to
   check current access and enforcement. Obtain a fresh export with an
   identity that can read the direct collaborator list and bypass list. In a
   separately reviewed checkout, run the following from the repository root.

```sh
set -eu
tools/governance/apply-review-gate.sh --check
out="$(mktemp -d)"
gh api repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761 > "$out/main.json"
python3 -I tools/ci/check_main_ruleset.py "$out/main.json"
```

The live check requires two distinct direct user accounts with push access.
The offline checker validates the ruleset export alone. It exits nonzero for
the 1 January snapshot, a template without the repository identity, a missing
bypass list or an unmet protection. The owner must verify the export's source and freshness
and keep it with the rehearsal results. If GitHub reports a changed policy, review
the difference before acting. Preserve all stronger protections.

4. On a test PR from each maintainer, confirm an unapproved change is blocked.
   Push a new revision after approval and confirm another eligible approval is
   needed. Verify unresolved threads and failed required checks still block the
   merge. Record the PR links, revisions, reviewer identities and timestamp before
   updating the snapshot above.

The optional [code owner overlay](independent-review.json) adds a separate
restriction. Enable it only after a second eligible code owner is listed for
every protected path in [CODEOWNERS](../../CODEOWNERS) and tested. Removing
this overlay must leave the baseline independent review in place. Signed
commits remain pending publication of signing keys. Approval of a pull request
does not satisfy the separate two-maintainer release policy.

[GitHub ruleset reference](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)

## Repository description

After the scope change lands, the owner should update the GitHub **About**
description to match the [README](../../README.md). Proposed wording follows.

> A deterministic MCP gateway for tool calls routed through Envoy.

Reload the repository page and verify the public description. Record the
date and result in the [coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).
The broader Agent Control Plane remains a design goal. Editing the README
or applying branch protection leaves the GitHub description unchanged.

## Settings outside rulesets

Separate owner actions. This repository does not perform them.

- **Secret scanning and push protection:** on. Push protection stops a secret before it is pushed.
- **Private vulnerability reporting** is recorded as enabled in the coordination ledger. Confirm it in the repository’s Security settings.
- **CodeQL default setup:** on, covering five languages (`actions`, `go`, `javascript-typescript`, `python`, `rust`). No `.github/workflows/codeql.yml` — advanced setup conflicts with default setup.
- **Tag immutability:** `recommended-tag-ruleset.json` applied as ruleset `release tags`. A `v*` tag cannot be moved, force-pushed, or deleted. The SLSA provenance workflow binds an attestation to the tag and refuses a tag on a commit `main` does not contain. It cannot stop a tag that is moved after the attestation was made, and only this ruleset can.
- **Agent sessions:** act as the owner's GitHub login. No ruleset can tell a session's tag from the maintainer's, so creating a `v*` tag is not restricted here; a separate publication identity is what would separate them (see `SECURITY.md`).
