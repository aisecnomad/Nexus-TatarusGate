# How to add the second maintainer

The `main` [ruleset](../governance/branch-protection.md) requires a pull request, a strict
`Verified CI` gate, CodeQL and resolved review threads, but today requires
**zero approving reviews** — a documented, deliberate gap while the repository
has one maintainer. [SECURITY.md](../../SECURITY.md) keeps two `main` review settings on the
list of controls that must be in place before any release publication: one
approving review per pull request, and approval of the most recent push. The
committed baseline that carries both is
[docs/governance/recommended-ruleset.json](../governance/recommended-ruleset.json); it also keeps every
protection already enforced (no force-push, no deletion, CodeQL thresholds,
Copilot review, the strict required `Verified CI` check).

Apply it only after the second maintainer holds write access. With a single
maintainer the gate would make every merge impossible; the script below
refuses to run in that state.

## Prerequisites

- The second maintainer has accepted an invitation with at least **Write**
  permission and has demonstrated the repository's own custody expectations
  (commit identity, 2FA on the GitHub account).
- You run this on the repository owner's account, with the `gh` CLI
  authenticated (`gh auth status` shows the owner).
- Announce the change ahead of time in the coordination ledger (issue
  [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1)) so there is a record before any
  settings change.

## Procedure

From a clean checkout of `main`:

1. **Verify the current state matches what the docs describe.** Confirm zero
   required approvals and no bypass actors:

   ```bash
   gh api repos/aisecnomad/Nexus-TatarusGate/rulesets/28669761 \
     --jq '{enforcement, bypass_actors, rules: [.rules[].type]}'
   ```

2. **Apply the baseline.** The script exports the current ruleset to a
   timestamped snapshot first — keep that file; it is the rollback path.

   ```bash
   tools/governance/apply-review-gate.sh
   ```

   The script applies `docs/governance/recommended-ruleset.json` over the API
   and immediately re-reads the live ruleset, failing unless every control in
   the baseline is enforced.

3. **Spot-check in the UI.** `Settings → Rules → Rulesets → main` should show
   one approving review, stale-review dismissal, last-push approval, thread
   resolution, CodeQL, code quality, Copilot review, and the strict
   `Verified CI` required check.

4. **Prove the gate with a pull request.** Open a trivial PR (this runbook or
   a typo). It must not be mergeable until the second maintainer approves the
   most recent push and `Verified CI` is green on an up-to-date head.

## After the gate holds

- Update the snapshot in [branch-protection.md](../governance/branch-protection.md) — the
  settings table and the sentence recording that zero reviews were required.
  `tools/ci/tests/test_governance.py` checks that page against the workflows,
  so read its failure output if the edit drifts.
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
tools/governance/apply-review-gate.sh --restore /tmp/tatarusgate-ruleset-backup.XXXXXXXX.json
```

Record the rollback in the coordination ledger with the reason; a silent
return to zero-approval merging is exactly the state this procedure exists to
end.
