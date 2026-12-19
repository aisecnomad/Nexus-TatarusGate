# Governance tooling

Owner-operated scripts for repository settings that live outside Git. The
state they manage is described in [docs/governance](../../docs/governance/branch-protection.md);
GitHub applies it, and no workflow can change it.

- `apply-review-gate.sh` — apply the independent-review baseline
  ([recommended-ruleset.json](../../docs/governance/recommended-ruleset.json)) to the `main`
  ruleset once a second maintainer holds write access, or restore a snapshot.
  Refuses to run while the repository has a single maintainer. Procedure:
  [How to add the second maintainer](../../docs/how-to/add-a-maintainer.md).
- `verify_review_gate.py` — compare a live ruleset export against a committed
  baseline and report every control that is weaker. Exercised by
  [tools/ci/tests/test_review_gate.py](../ci/tests/test_review_gate.py) on every Verified CI run.
