"""Phase 0 foundation invariant (RMP-003): the release provenance gate has no audit or log-only mode.

Verifies both:
1. ``tools/ci/release_gate.py`` refuses any audit/log-only/mode key in ``release.lock``
   with ``LockError`` (strict pinned-key allowlist).
2. The checked-in ``tools/ci/release.lock`` and ``.github/workflows/slsa-provenance.yml``
   contain no audit-only or log-only toggle.
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest

from tools.ci import release_gate

ROOT = pathlib.Path(__file__).resolve().parents[3]
RELEASE_LOCK = ROOT / "tools" / "ci" / "release.lock"
SLSA_WORKFLOW = ROOT / ".github" / "workflows" / "slsa-provenance.yml"


class Phase0ReleaseGateHasNoAuditMode(unittest.TestCase):
    def test_release_lock_rejects_audit_and_log_only_keys(self) -> None:
        base = RELEASE_LOCK.read_text(encoding="utf-8")
        forbidden_lines = (
            "RELEASE_AUDIT_MODE=true",
            "AUDIT_MODE=true",
            "LOG_ONLY=true",
            "RELEASE_MODE=audit",
            "ENFORCEMENT_MODE=audit",
        )
        with tempfile.TemporaryDirectory(prefix="rmp003-lock-") as tmp:
            for idx, extra in enumerate(forbidden_lines):
                with self.subTest(extra=extra):
                    candidate = pathlib.Path(tmp) / f"release-{idx}.lock"
                    candidate.write_text(f"{base}\n{extra}\n", encoding="utf-8")
                    with self.assertRaises(release_gate.LockError) as ctx:
                        release_gate.read_lock(candidate)
                    self.assertIn("not a pinned name", str(ctx.exception))

    def test_checked_in_release_lock_and_workflow_have_no_audit_mode_setting(self) -> None:
        lock_values = release_gate.read_lock(RELEASE_LOCK)
        for key in lock_values:
            lower = key.lower()
            self.assertNotIn("audit", lower)
            self.assertNotIn("log_only", lower)
            self.assertNotIn("dry_run", lower)

        workflow_text = SLSA_WORKFLOW.read_text(encoding="utf-8").lower()
        for forbidden in ("audit_mode", "audit-only", "log_only", "log-only", "continue-on-error: true"):
            self.assertNotIn(
                forbidden,
                workflow_text,
                f"Phase 0 release provenance workflow must not contain {forbidden!r}",
            )


if __name__ == "__main__":
    unittest.main()
