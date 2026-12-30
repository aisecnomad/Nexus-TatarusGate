"""Check the boundary between local engineering output and owner-only cluster work."""

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[3] / ".github/workflows"
ENGINEERING = (WORKFLOWS / "engineering-claims.yml").read_text()
DISPATCH = (WORKFLOWS / "test-environment-claims.yml").read_text()


class EngineeringWorkflow(unittest.TestCase):
    def test_only_the_local_checks_run_on_pull_requests(self):
        self.assertIn("  pull_request:\n", ENGINEERING)
        self.assertIn("  workflow_call:\n", ENGINEERING)
        self.assertNotIn("pull_request", DISPATCH)
        for job, workflow in (("engineering", "engineering-claims"), ("qualify", "engineering-distribution")):
            body = DISPATCH.split(f"\n  {job}:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("    needs: preflight", body)
            self.assertIn("    permissions:\n      contents: read", body)
            self.assertIn(f"    uses: $/.github/workflows/{workflow}.yml", body)
        self.assertIn('--revision "$GITHUB_SHA"', ENGINEERING)
        for option in ("--proofs", "--deployment", "--image-inventory", "--environment", "--profile"):
            self.assertNotIn(option, ENGINEERING)
        self.assertIn("name: engineering-checks-${{ github.sha }}", ENGINEERING)
        self.assertIn("path: ${{ runner.temp }}/engineering.json", ENGINEERING)

    def test_summary_checks_all_groups_counts_shared_tests_once_and_rejects_other_scopes(self):
        step = ENGINEERING.split("      - name: Verify scope and report counts", 1)[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        sha = "a" * 40
        groups = {f"RC-{n}": {"passed_local_tests": [f"private-{n}", "shared"]} for n in range(1, 11)}
        report = {"schema": "tatarus.engineering-claims.v1", "scope": "local", "release_authorized": False,
                  "source": {"revision": sha}, "claims": groups, "unique_tests": 11,
                  "validator_fixture_tests": {"private-path": 2}, "checked_observations": None}

        def run(data, expected):
            with TemporaryDirectory() as tmp:
                (Path(tmp) / "engineering.json").write_text(json.dumps(data))
                summary = Path(tmp) / "summary"
                env = {"GITHUB_SHA": sha, "RUNNER_TEMP": tmp, "GITHUB_STEP_SUMMARY": str(summary)}
                result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                        env=env, capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                if expected:
                    self.assertEqual(json.loads(result.stdout), {
                        "scope": "local", "revision": sha, "unique_tests": 11, "validator_tests": 2,
                        "groups": {claim: 2 for claim in groups},
                    })
                    self.assertNotIn("private", summary.read_text())
                    self.assertIn("| RC-10 | 2 |", summary.read_text())
                else:
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(summary.exists())

        run(report, True)
        for change in ({"scope": "measured"}, {"source": {"revision": "b" * 40}},
                       {"release_authorized": True}, {"checked_observations": {"private": "proof"}},
                       {"claims": {k: v for k, v in groups.items() if k != "RC-1"}},
                       {"claims": groups | {"RC-1": {"passed_local_tests": []}}},
                       {"claims": groups | {"RC-1": {"passed_local_tests": ["private-1", "private-1"]}}},
                       {"unique_tests": 20}, {"validator_fixture_tests": {"private-path": 0}}):
            with self.subTest(changed=list(change)):
                run(report | change, False)
