# Governance tooling

Owner-operated scripts for repository settings that live outside Git. The
state they manage is described in [docs/governance](../../docs/governance/branch-protection.md);
GitHub applies it, and no workflow can change it.

- `apply-review-gate.sh` — turn on the independent-review gate in the `main`
  ruleset once a second maintainer holds write access, or restore a snapshot.
  As [branch protection](../../docs/governance/branch-protection.md#enabling-independent-review)
  requires, it patches only the two review settings onto the live ruleset
  (no static replacement, no weakened setting), then re-reads the live
  ruleset and runs both checkers: `verify_review_gate.py` against the
  committed baseline and `tools/ci/check_main_ruleset.py`. Refuses to run
  unless two distinct direct GitHub User accounts can push. Set `REVIEWER`
  to an exact login to check that specific account's access and distinguish
  it from the operator. `--plan` performs the same access and policy checks
  and prints the proposed payload using only read requests. The owner
  confirms independent custody and 2FA. Procedure:
  [How to add the second maintainer](../../docs/how-to/add-a-maintainer.md).
- `verify_review_gate.py` — compare a live ruleset export against a committed
  baseline ([recommended-ruleset.json](../../docs/governance/recommended-ruleset.json))
  and report every control that is weaker; a stricter live setting is
  compliant. `--prepare-apply` writes the live export with only the two
  review settings raised. `--prepare-restore` checks the snapshot against
  `--repository`, `--ruleset-id` and the other baseline protections before
  stripping read-only fields. `--verify-restore` compares a fresh export
  with the submitted settings. Exercised by
  [tools/ci/tests/test_review_gate.py](../ci/tests/test_review_gate.py) on every Verified CI run.
