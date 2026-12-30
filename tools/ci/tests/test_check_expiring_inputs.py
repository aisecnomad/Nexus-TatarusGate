"""Unit and adversarial tests for tools/ci/check_expiring_inputs.py (QL-13)."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_expiring_inputs as mod


def _write_repo_fixtures(
    root: Path,
    *,
    exc_expires: str = "2027-01-17T00:00:00Z",
    osv_until: str = "2027-06-01",
    floor_ms: int = 1800109624805,
) -> None:
    exc_path = root / "tools/ci/image-scan-exceptions.json"
    exc_path.parent.mkdir(parents=True, exist_ok=True)
    exc_path.write_text(
        json.dumps(
            {
                "exceptions": [
                    {
                        "image": "envoy",
                        "cve": "CVE-2026-136270",
                        "expires_at": exc_expires,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    osv_path = root / "osv-scanner.toml"
    osv_path.write_text(
        f'[[IgnoredVulns]]\nid = "RUSTSEC-2026-0543"\nignoreUntil = {osv_until}\n',
        encoding="utf-8",
    )
    eng = root / "deploy/distribution/policy/engineering"
    eng.mkdir(parents=True, exist_ok=True)
    (eng / "trust-roots.json").write_text(
        json.dumps(
            {
                "roots": [{"class": "issuer", "not_after": floor_ms}],
                "signers": [{"subject": "person:alpha", "not_after": floor_ms}],
            }
        ),
        encoding="utf-8",
    )
    (eng / "verification.json").write_text(
        json.dumps({"expires_at_ms": floor_ms}),
        encoding="utf-8",
    )


class CheckExpiringInputsTests(unittest.TestCase):
    def test_warns_without_failing_when_within_warn_window(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mod.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T12:00:00Z",
                        "--warn-days",
                        "30",
                    ]
                )
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("::warning file=tools/ci/image-scan-exceptions.json::", text)
            self.assertIn("::warning file=deploy/distribution/policy/engineering/trust-roots.json::", text)
            self.assertIn("ok osv-scanner.toml RUSTSEC-2026-0543", text)

    def test_fails_when_expired_or_within_fail_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mod.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2027-01-17T00:00:00Z",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("::error file=tools/ci/image-scan-exceptions.json::", out.getvalue())

            out_threshold = io.StringIO()
            with redirect_stdout(out_threshold):
                rc_threshold = mod.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T12:00:00Z",
                        "--fail-within-days",
                        "20",
                    ]
                )
            self.assertEqual(rc_threshold, 1)

    def test_json_output_schema_and_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root)
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mod.main(
                    [
                        "--root",
                        str(root),
                        "--as-of",
                        "2026-12-30T00:00:00Z",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["schema"], "tatarus.expiring-inputs/v1")
            self.assertEqual(len(payload["findings"]), 5)

    def test_refuses_symlinks_duplicate_keys_and_non_utc_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.json"
            target.write_text('{"exceptions": []}', encoding="utf-8")
            link = root / "tools/ci/image-scan-exceptions.json"
            link.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, link)
            err = io.StringIO()
            with redirect_stderr(err):
                rc = mod.main(["--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("symlinks are refused", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exc = root / "tools/ci/image-scan-exceptions.json"
            exc.parent.mkdir(parents=True, exist_ok=True)
            exc.write_text('{"exceptions": [], "exceptions": []}', encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = mod.main(["--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("duplicate JSON key", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root, exc_expires="2027-01-17T00:00:00+02:00")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = mod.main(["--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("ending in 'Z'", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root)
            (root / "osv-scanner.toml").unlink()
            err = io.StringIO()
            with redirect_stderr(err):
                rc = mod.main(["--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("missing", err.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(root)
            real_dir = root / "real-ci"
            (root / "tools/ci").rename(real_dir)
            os.symlink(real_dir, root / "tools/ci")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = mod.main(["--root", str(root)])
            self.assertEqual(rc, 2)
            self.assertIn("symlinks are refused", err.getvalue())

    def test_unrounded_boundary_does_not_fail_early(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo_fixtures(
                root,
                exc_expires="2027-01-17T00:05:00Z",
                osv_until="2027-06-01",
                floor_ms=1800144300000,
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mod.main(
                    ["--root", str(root), "--as-of", "2027-01-17T00:00:00Z", "--fail-within-days", "0"]
                )
            self.assertEqual(rc, 0)
            self.assertIn("warning(s), 0 failing", out.getvalue())

    def test_rejects_negative_thresholds(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = mod.main(["--warn-days", "-1"])
        self.assertEqual(rc, 2)

    def test_rejects_boolean_or_nonpositive_epoch_ms(self) -> None:
        for bad in (True, False, 0, -100, "1800109624805"):
            with self.assertRaises(ValueError):
                mod._parse_epoch_ms(bad, "test")

    def test_sanitizes_control_characters_in_terminal_output(self) -> None:
        sanitized = mod._sanitize_for_terminal("ok\x1b[31m\nboom")
        self.assertNotIn("\x1b", sanitized)
        self.assertNotIn("\n", sanitized)

    def test_live_repository_inputs_parse_cleanly(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        items = mod.collect_dated_inputs(repo_root)
        sources = {item.source for item in items}
        self.assertEqual(
            sources,
            {
                "tools/ci/image-scan-exceptions.json",
                "osv-scanner.toml",
                "deploy/distribution/policy/engineering/trust-roots.json",
                "deploy/distribution/policy/engineering/verification.json",
            },
        )
        findings = mod.evaluate_inputs(
            items, dt.datetime(2026, 12, 30, 12, 0, tzinfo=dt.timezone.utc)
        )
        self.assertTrue(all(f.status in {"ok", "warning", "expired"} for f in findings))


if __name__ == "__main__":
    unittest.main()
