"""The step that decides the one required check, run as bash against each answer a job can give.

test_governance.py checks that `Verified CI` is the name of the aggregate job, that it runs
`if: always()` and that it needs every other job. None of that says what the job does with the
results, and the script is what makes a failed lane fail the check. Here the script is taken from
the workflow and run with each combination of results, so that weakening it fails a test.
"""

import pathlib
import re
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_release_on_main import code_lines  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
VERIFIED_CI = ROOT / ".github" / "workflows" / "verified-ci.yml"


def aggregate_step():
    """(env lines, script) of the single step of the `verified-ci` job."""
    code = code_lines(VERIFIED_CI.read_text(encoding="utf-8"))
    body = code[code.index("jobs:") + 1:]
    job = []
    for line in body[body.index("  verified-ci:") + 1:]:
        if not line.startswith("    "):
            break
        job.append(line)
    env = [line.strip() for line in job[job.index("        env:") + 1:] if line.startswith("          ") and not line.startswith("          for ")][:4]
    start = job.index("        run: |")
    script = []
    for line in job[start + 1:]:
        if not line.startswith("          "):
            break
        script.append(line[10:])
    return env, "\n".join(script) + "\n"


def verdict(inventory="success", workflows="success", secrets="success", lanes=None):
    """Exit status of the aggregate script for these results."""
    if lanes is None:
        lanes = f"{inventory} {workflows} {secrets} success skipped"
    _, script = aggregate_step()
    run = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        env={"PATH": "/usr/bin:/bin", "INVENTORY": inventory, "WORKFLOWS": workflows, "SECRETS": secrets, "LANES": lanes},
        capture_output=True, text=True,
    )
    return run.returncode


class TheAggregateStepDecidesTheRequiredCheck(unittest.TestCase):
    def test_it_reads_every_result_of_every_job_it_needs(self):
        env, _ = aggregate_step()
        self.assertEqual(env, [
            "INVENTORY: ${{ needs.inventory.result }}",
            "WORKFLOWS: ${{ needs.workflows.result }}",
            "SECRETS: ${{ needs.secrets.result }}",
            "LANES: ${{ join(needs.*.result, ' ') }}",
        ])

    def test_success_and_a_lane_that_does_not_exist_pass(self):
        self.assertEqual(verdict(), 0)
        self.assertEqual(verdict(lanes="success success success skipped skipped skipped"), 0)

    def test_the_three_repository_wide_jobs_must_have_succeeded(self):
        for name in ("inventory", "workflows", "secrets"):
            for result in ("failure", "cancelled", "skipped"):
                with self.subTest(job=name, result=result):
                    self.assertNotEqual(verdict(**{name: result}, lanes=f"success success success {result}"), 0)
                    # and when the lanes list leaves the result out, the job's own variable still decides
                    self.assertNotEqual(verdict(**{name: result}, lanes="success success success"), 0)

    def test_a_lane_that_did_not_succeed_fails_the_check(self):
        for result in ("failure", "cancelled", "neutral", "timed_out"):
            for position in range(3):
                lanes = ["success"] * 6
                lanes[position] = result
                with self.subTest(result=result, position=position):
                    self.assertNotEqual(verdict(lanes=" ".join(lanes)), 0)

    def test_a_failure_is_not_hidden_by_other_lanes_that_passed(self):
        self.assertNotEqual(verdict(lanes="success " * 9 + "failure"), 0)
        self.assertNotEqual(verdict(lanes="failure " + "success " * 9), 0)


if __name__ == "__main__":
    unittest.main()
