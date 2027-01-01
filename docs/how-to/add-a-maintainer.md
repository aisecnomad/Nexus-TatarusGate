# How to add the second maintainer

The `main` [ruleset](../governance/branch-protection.md) requires a pull request, a strict
`Verified CI` gate, CodeQL and resolved review threads. The pre-activation
ruleset requires **zero approving reviews**. [SECURITY.md](../../SECURITY.md) keeps two `main` review settings on the
list of controls that must be in place before any release publication: one
approving review per pull request, and approval of the most recent push. The
committed baseline that carries both is
[docs/governance/recommended-ruleset.json](../governance/recommended-ruleset.json); it also keeps every
protection already enforced (no force-push, no deletion, CodeQL thresholds,
Copilot review, the strict required `Verified CI` check).

Apply it only after the second maintainer holds write access. With a single
maintainer the gate would make every merge impossible. Both `--apply` and
`--check` fail in that state. A preview remains available.

## Preview the change

Run the following command from a reviewed checkout with read access.

```bash
tools/governance/apply-review-gate.sh --plan
```

With no arguments the script also previews. It reads the target ruleset,
validates its source and ID, checks the proposed configuration against both
policy checkers and prints just the two settings that would change. A plan
always has `applied: false`. An empty change list means the settings already
meet the baseline. Run `--check` to verify both current maintainer access
and the live ruleset.
A successful plan cannot be used as evidence of live enforcement.

## Prerequisites

- The second maintainer has accepted an invitation with at least **Write**
  permission and has demonstrated the repository's own custody expectations
  (commit identity, 2FA on the GitHub account).
- You run this on the repository owner's account. Its `gh` credential needs
  repository **Administration: write** to update the ruleset. An integration
  authenticated as the owner may still return HTTP 403 for that operation.
- Announce the change ahead of time in the coordination ledger (issue
  [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1)) so there is a record before any
  settings change.
- The staging-repository rehearsal that [branch protection](../governance/branch-protection.md#enabling-independent-review)
  step 2 describes has passed, with its results kept.

## Procedure

From a clean checkout of `main`:

1. **Verify the current state matches what the docs describe.** Confirm zero
   required approvals and no bypass actors:

   ```bash
   gh api repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761 \
     --jq '{enforcement, bypass_actors, review: [.rules[] | select(.type == "pull_request") | .parameters]}'
   ```

2. **Preview the change.** Confirm the second maintainer's identity and
   accepted direct write access separately in GitHub.

   ```bash
   tools/governance/apply-review-gate.sh --plan
   ```

   Check the repository, ruleset ID and proposed changes. This read-only
   preview examines the ruleset alone. It does not list collaborators or
   select a reviewer.

3. **Turn on the gate.** The script checks direct collaborators and
   exports the current ruleset before applying the changes. Keep the
   snapshot for rollback.

   ```bash
   tools/governance/apply-review-gate.sh --apply
   ```

   The script requires two distinct direct user accounts with push access
   across all pages. A user account may belong to automation. The owner
   must independently confirm both identities and their custody arrangements.
   Serialize ruleset edits. The script compares a second read with the
   backup before writing and checks the returned settings against the
   submitted payload. Concurrent edits between the last read and write
   remain possible. Stop on a mismatch and review a fresh export before
   taking further action.

   Following [branch protection](../governance/branch-protection.md#enabling-independent-review),
   the script does not replace the live ruleset with the committed file. It
   raises only the two review settings on the live export (one approving
   review, approval of the most recent push), never lowering a stronger
   setting, writes that back, and immediately re-reads the live ruleset. It
   fails unless the fresh export enforces every control in
   `docs/governance/recommended-ruleset.json` and passes
   `tools/ci/check_main_ruleset.py`, the checker that page prescribes.

4. **Recheck access and enforcement.** Run this read-only check again
   whenever maintainer access changes.

   ```bash
   tools/governance/apply-review-gate.sh --check
   ```

   The command needs access to the direct collaborator list and the
   ruleset including bypass actors. An unavailable list or an incomplete
   API request fails the check. Confirm in `Settings → Rules → Rulesets → main`
   that GitHub requires at least one approval, stale-review dismissal, last-push approval, thread
   resolution, CodeQL, code quality, Copilot review, and the strict
   `Verified CI` required check.

5. **Prove the gate with a pull request.** Open a trivial PR (this runbook or
   a typo). It must not be mergeable until the second maintainer approves the
   most recent push and `Verified CI` is green on an up-to-date head.

## After the gate holds

- Update the snapshot in [branch-protection.md](../governance/branch-protection.md) — the
  settings table and the sentence recording that zero reviews were required.
  That page is prose, kept by hand; what CI checks is
  `docs/governance/recommended-ruleset.json`, through `tools/ci/check_main_ruleset.py`
  in `tools/ci/tests/test_governance.py`, and the gate tools, through
  `tools/ci/tests/test_review_gate.py`.
- Update [external-audit.md](../governance/external-audit.md): row M2 and the
  "Independent-review gate" register row record this step.
- Update [SECURITY.md](../../SECURITY.md): the two deferred `main` review settings are no
  longer deferred. The other publication gates (second builder, two-maintainer
  publishing identity, keyless Sigstore signatures, signed CycloneDX SBOM,
  customer verification rehearsal) remain open until each is shown.
- The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/aisecnomad/Nexus-TatarusGate)
  Code-Review check should rise from 0 on the next weekly run; record the new
  score in the tracking issue and close it.

## Rollback

Only as an incident action (the second maintainer's account is lost or
compromised), restore the pre-change ruleset and then re-do the access review:

```bash
tools/governance/apply-review-gate.sh --restore /path/to/saved-snapshot
```

Check for intervening ruleset changes before restoring. A full restore replaces
all writable settings. The script checks the repository and ruleset ID, verifies
the other baseline protections, and strips read-only fields before writing.
It compares a fresh export with the submitted settings, including the original
approval count, which may be zero. Record the rollback
in the coordination ledger with the reason; a silent
return to zero-approval merging is exactly the state this procedure exists to
end.
