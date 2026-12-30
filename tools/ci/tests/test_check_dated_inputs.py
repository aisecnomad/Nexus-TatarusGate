"""Tests for tools/ci/check_dated_inputs.py (`QL-13`)."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_dated_inputs as checker  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]


def _write_dated_tree(
    root: Path,
    *,
    floor_ms: int = 1800109624805,
    exception_expires: str = "2027-01-17T00:00:00Z",
    osv_until: str = "2027-06-01",
    cve: str = "CVE-2026-136270",
) -> None:
    floor_path = root / "deploy" / "distribution" / "policy" / "engineering" / "verification.json"
    floor_path.parent.mkdir(parents=True, exist_ok=True)
    floor_path.write_text(
        json.dumps(
            {
                "as_of_ms": 1797517624805,
                "expires_at_ms": floor_ms,
                "bundle_sha256": "sha256:" + "a" * 64,
                "roots_sha256": "sha256:" + "b" * 64,
                "floor_sha256": "sha256:" + "c" * 64,
            }
        ),
        encoding="utf-8",
    )

    exc_path = root / "tools" / "ci" / "image-scan-exceptions.json"
    exc_path.parent.mkdir(parents=True, exist_ok=True)
    exc_path.write_text(
        json.dumps(
            {
                "schema": "tatarusgate/image-scan-exceptions/v1",
                "exceptions": [
                    {
                        "image": "envoy",
                        "cve": cve,
                        "package": "libc6",
                        "severity": "HIGH",
                        "expires_at": exception_expires,
                        "justification": "Distroless non-root runtime mitigation.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    (root / "osv-scanner.toml").write_text(
        f'[[IgnoredVulns]]\nid = "RUSTSEC-2026-0543"\nignoreUntil = {osv_until}\nreason = "inactive"\n',
        encoding="utf-8",
    )


class DatedInputsTests(unittest.TestCase):
    def test_repository_inputs_report_warnings_ahead_of_expiry_and_fail_under_candidate_window(self):
        as_of = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        report = checker.collect_dated_inputs(REPO_ROOT, as_of=as_of, warn_days=30, fail_days=0)
        self.assertEqual(len(report["entries"]), 5)
        self.assertEqual(len(report["expiring_soon"]), 4)
        self.assertEqual(report["failing"], [])

        sources = {entry["source"] for entry in report["entries"]}
        self.assertEqual(
            sources,
            {
                "deploy/distribution/policy/engineering/verification.json",
                "tools/ci/image-scan-exceptions.json",
                "osv-scanner.toml",
            },
        )

        # Candidate freeze check with fail_days=30 catches all 4 January 2027 expiries.
        strict = checker.collect_dated_inputs(REPO_ROOT, as_of=as_of, warn_days=60, fail_days=30)
        self.assertEqual(len(strict["failing"]), 4)

    def test_far_future_dates_pass_without_warnings_or_errors(self):
        with tempfile.TemporaryDirectory(prefix="dated-ok-") as tmp:
            root = Path(tmp)
            _write_dated_tree(
                root,
                floor_ms=1900000000000,
                exception_expires="2030-03-01T00:00:00Z",
                osv_until="2030-06-01",
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = checker.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T12:00:00Z",
                        "--warn-days",
                        "30",
                        "--fail-days",
                        "0",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["expiring_soon"], [])
            self.assertEqual(payload["failing"], [])
            self.assertTrue(all(e["status"] == "ok" for e in payload["entries"]))

    def test_expired_input_fails_with_default_fail_days_zero(self):
        with tempfile.TemporaryDirectory(prefix="dated-exp-") as tmp:
            root = Path(tmp)
            _write_dated_tree(
                root,
                floor_ms=1900000000000,
                exception_expires="2026-12-29T23:59:59Z",
                osv_until="2030-06-01",
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = checker.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T00:00:00Z",
                        "--warn-days",
                        "30",
                        "--fail-days",
                        "0",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("[FAILING]", stdout.getvalue())

    def test_rejects_symlinks_duplicate_json_keys_booleans_and_missing_files(self):
        with tempfile.TemporaryDirectory(prefix="dated-adv-") as tmp:
            root = Path(tmp)
            _write_dated_tree(root)
            osv = root / "osv-scanner.toml"
            target = root / "real.toml"
            target.write_text(osv.read_text(encoding="utf-8"), encoding="utf-8")
            osv.unlink()
            os.symlink(target, osv)

            as_of = datetime(2026, 12, 30, 0, 0, tzinfo=timezone.utc)
            with self.assertRaisesRegex(checker.DatedInputError, "unable to open safely"):
                checker.collect_dated_inputs(root, as_of=as_of)

        with tempfile.TemporaryDirectory(prefix="dated-dup-") as tmp:
            root = Path(tmp)
            _write_dated_tree(root)
            floor_path = root / "deploy" / "distribution" / "policy" / "engineering" / "verification.json"
            floor_path.write_text('{"expires_at_ms": 1900000000000, "expires_at_ms": 1900000000001}', encoding="utf-8")
            with self.assertRaisesRegex(checker.DatedInputError, "duplicate JSON key"):
                checker.collect_dated_inputs(root, as_of=as_of)

            floor_path.write_text('{"expires_at_ms": true}', encoding="utf-8")
            with self.assertRaisesRegex(checker.DatedInputError, "positive integer"):
                checker.collect_dated_inputs(root, as_of=as_of)

            floor_path.unlink()
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                rc = checker.main(["--root", str(root), "--as-of", "2026-12-30T00:00:00Z"])
            self.assertEqual(rc, 1)

    def test_sanitizes_control_sequences_in_annotations(self):
        with tempfile.TemporaryDirectory(prefix="dated-ctrl-") as tmp:
            root = Path(tmp)
            _write_dated_tree(
                root,
                floor_ms=1900000000000,
                exception_expires="2027-01-05T00:00:00Z",
                osv_until="2030-06-01",
                cve="CVE-2026-1\n::error::spoofed",
            )
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                rc = checker.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T00:00:00Z",
                        "--warn-days",
                        "30",
                        "--fail-days",
                        "0",
                        "--github-annotations",
                    ]
                )
            self.assertEqual(rc, 0)
            output = stdout.getvalue()
            self.assertNotIn("\n::error::spoofed", output)
            self.assertIn("::warning file=tools/ci/image-scan-exceptions.json", output)


if __name__ == "__main__":
    unittest.main()
