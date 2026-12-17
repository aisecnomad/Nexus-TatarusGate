"""Exercise the candidate evidence step without building a cryptographic module."""

import hashlib
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from tools.ci import build_fips


ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = (ROOT / ".github/workflows/fips-candidate.yml").read_text()
STEP = "      - name: Record the tested source and binary\n        run: |\n"
TARGET = "x86_64-unknown-linux-gnu"


class FipsCandidateTests(unittest.TestCase):
    def test_workspace_patch_applies_to_the_exact_checkout_and_pins_fips(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = build_fips.prepare_workspace(Path(tmp))
            manifest = (source / "Cargo.toml").read_text()
            self.assertIn('features = ["fips"]', manifest)
            build_fips.verify_pins(source)

    def test_full_candidate_runs_for_pull_requests_and_protected_main(self):
        events = WORKFLOW.split("\non:\n", 1)[1].split("\n\n", 1)[0]
        self.assertRegex(events + "\n", r"(?m)^  pull_request:\n(?=  \S|\Z)")
        self.assertRegex(events + "\n", r"(?m)^  push:\n    branches: \[main\]\n(?=  \S|\Z)")
        regression = '        run: python3 -B tools/ci/build_fips.py --target-dir "$RUNNER_TEMP/tatarus-fips" --regression --capability-report "$RUNNER_TEMP/capability-report.json"\n'
        self.assertIn(regression + STEP, WORKFLOW)
        self.assertIn("fetch-depth: 0", WORKFLOW)
        self.assertIn("bash tools/ci/phase5-fixtures.sh", WORKFLOW)
        self.assertIn("if-no-files-found: error", WORKFLOW)
        self.assertNotIn("continue-on-error:", WORKFLOW)

    def test_evidence_binds_the_checkout_and_fails_before_writing_on_error(self):
        lines = []
        for line in WORKFLOW.split(STEP, 1)[1].splitlines():
            if line and not line.startswith("          "):
                break
            lines.append(line)
        # The CI policy tests have no Rust toolchain prerequisite.
        shell = f'rustc() {{ [[ "$*" == "--print host-tuple" ]] && echo {TARGET}; }}\n'
        shell += textwrap.dedent("\n".join(lines))
        commit, tree = subprocess.check_output(
            ["git", "rev-parse", "HEAD", "HEAD^{tree}"], cwd=ROOT, text=True
        ).splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "tatarus-fips" / TARGET / "release/tatarusctl"
            binary.parent.mkdir(parents=True)
            summary = Path(tmp) / "summary"
            environment = dict(os.environ, RUNNER_TEMP=tmp, GITHUB_STEP_SUMMARY=str(summary))

            def run(sha):
                return subprocess.run(["bash", "-c", shell], cwd=ROOT, capture_output=True,
                                      env=dict(environment, GITHUB_SHA=sha))

            self.assertNotEqual(run(commit).returncode, 0)
            self.assertFalse(summary.exists())
            artifact = b"candidate evidence test"
            binary.write_bytes(artifact)
            self.assertNotEqual(run("0" * 40).returncode, 0)
            self.assertFalse(summary.exists())
            self.assertNotEqual(run(commit).returncode, 0)
            self.assertFalse(summary.exists())
            (Path(tmp) / "capability-report.json").write_text(json.dumps({
                "capabilities": {"1": "routing", "2": "auditing"},
                "tests": [{"row": row, "result": "passed"} for row in ("external", "external", "governance")],
                "release_measurements_pending": ["timing-a", "timing-b"],
            }))
            result = run(commit)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = summary.read_text()
            self.assertIn("Passed 2 architecture rows and 2 external tests. 2 release measurements are pending.", report)
            for field in (commit, tree, TARGET, hashlib.sha256(artifact).hexdigest()):
                self.assertIn(f"`{field}`", report)
