"""The capability pack cannot pass by filtering out or skipping a required case."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import capability_pack as pack


class CapabilityPackTests(unittest.TestCase):
    def test_package_and_target_both_matter(self):
        root = Path("/test-workspace")
        items = [
            {
                "reason": "compiler-artifact",
                "target": {"kind": ["test"], "name": target},
                "manifest_path": str(root / "crates" / package / "Cargo.toml"),
                "executable": str(root / package / target),
            }
            for package, target, _ in pack.REQUIRED
        ]
        self.assertEqual(len(pack.select(items, root)), 5)
        for invalid in (items[1:], [*items, items[0]]):
            with self.assertRaises(ValueError):
                pack.select(invalid, root)
        items[0]["manifest_path"] = str(root / "other" / "Cargo.toml")
        with self.assertRaises(ValueError):
            pack.select(items, root)

    def test_zero_ignored_duplicate_and_unrelated_results_fail(self):
        line = "test required ... ok"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 filtered out"
        pack.require_one(f"{line}\n{summary}", "required", execute=True)
        pack.require_one("required: test", "required", execute=False)
        for text in (
            "",
            "test result: ok. 0 passed; 0 failed; 0 ignored;",
            "required: test",
            f"test required ... ignored\n{summary}",
            f"test unrelated ... ok\n{summary}",
            f"{line}\n{line}\n{summary}",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                pack.require_one(text, "required", execute=True)

    def test_missing_external_fixtures_fail_before_execution(self):
        for environment in ({}, {"TATARUS_KUBE_FIXTURES": "."}):
            with self.assertRaises(ValueError):
                pack.prerequisites(environment)
        with (
            tempfile.TemporaryDirectory() as path,
            self.assertRaisesRegex(ValueError, "kube-apiserver"),
        ):
            pack.prerequisites(
                {"TATARUS_KUBE_FIXTURES": path, "TATARUS_MEDIA_FIXTURES": path}
            )

    def test_partial_run_cannot_publish_a_report(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            output = root / "report.json"
            with self.assertRaisesRegex(ValueError, "incomplete"):
                pack.record(output, root, "1" * 40, "linux", root / "cli", [])
            self.assertFalse(output.exists())

    def test_reports_require_real_ancestry_and_cannot_replace_a_previous_run(self):
        rows = [
            {
                "package": package,
                "target": target,
                "test": name,
                "result": "passed",
                "sha256": "0" * 64,
            }
            for package, target, name in pack.REQUIRED
        ]
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=local@example.org",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "test",
                ],
                cwd=root,
                check=True,
            )
            parent = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            output = root / "result.json"
            binary = root / "cli"
            binary.write_bytes(b"fixture")
            args = (output, root, parent, "linux", binary, rows)
            with patch.object(pack, "PARENTS", {"source": parent}):
                pack.record(*args)
                report = json.loads(output.read_text())
                self.assertEqual(report["parents"], {"source": parent})
                self.assertEqual(report["cli_sha256"], pack.digest(binary))
                binary.write_bytes(b"other")
                with self.assertRaises(FileExistsError):
                    pack.record(*args)
                self.assertEqual(json.loads(output.read_text()), report)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=local@example.org",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "unrelated to first build",
                ],
                cwd=root,
                check=True,
            )
            later = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            with (
                patch.object(pack, "PARENTS", {"source": later}),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                pack.record(root / "absent", *args[1:])
            self.assertFalse((root / "absent").exists())
