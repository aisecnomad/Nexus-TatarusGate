# Governance tooling

The repository owner manages [branch protection](../../docs/governance/branch-protection.md)
in GitHub. CI checks the proposed settings and exercises the tooling with
fixtures. The [About description](../../docs/governance/branch-protection.md#repository-description)
is a separate owner action.

- `apply-review-gate.sh` defaults to a read-only preview (`--plan`).
  [review_plan.py](review_plan.py) checks the target identity and proposed
  settings and reports the exact changes. A preview reads only the ruleset.
- `apply-review-gate.sh --check` reads all pages of direct collaborators
  and checks the live ruleset. Both `--check` and `--apply` require at least
  two distinct GitHub `User` IDs with push access. The owner must separately
  confirm who controls each account and whether they can independently review.
- `apply-review-gate.sh --apply` saves a rollback snapshot, raises only the
  two independent-review settings and verifies the resulting ruleset. For
  activation, verification and emergency restore, follow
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
