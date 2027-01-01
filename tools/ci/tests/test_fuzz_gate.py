"""The required smoke call and longer campaigns share one bounded fuzz runner."""

import json
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from test_governance import job_lines, job_parts  # noqa: E402
from test_release_on_main import code_lines  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
TARGET_LIMITS = {
    "fuzz_canon_parse": 1052672,
    "fuzz_schema_compile": 131072,
    "fuzz_schema_validate": 1052672,
    "fuzz_mcp_sse": 1052672,
    "fuzz_mcp_request": 1052672,
    "fuzz_mcp_response": 4198400,
    "fuzz_extproc_peer_cert": 131072,
    "fuzz_extproc_proto": 1052672,
    "fuzz_token_verify": 131072,
    "fuzz_wal_record": 131072,
    "fuzz_inspection_fast_path": 131072,
    "fuzz_registry_envelope": 1052672,
}


def fuzz_steps():
    code = code_lines((WORKFLOWS / "fuzz.yml").read_text(encoding="utf-8"))
    return job_parts(code, "fuzz")[1]


def run_script(name):
    step = next(step for step in fuzz_steps() if step[0].strip() == f"- name: {name}")
    start = step.index("        run: |")
    return "\n".join(line[10:] for line in step[start + 1:]) + "\n"


class RequiredFuzzSmoke(unittest.TestCase):
    def test_the_required_lane_calls_the_shared_workflow_with_a_fixed_budget(self):
        code = code_lines((WORKFLOWS / "verified-ci.yml").read_text(encoding="utf-8"))
        self.assertEqual(job_lines(code, "fuzz-smoke"), [
            "    name: Fuzz smoke (twelve parser targets)",
            "    needs: inventory",
            "    if: needs.inventory.outputs.has_fuzz == 'true'",
            "    uses: $/.github/workflows/fuzz.yml",
            "    with:",
            "      seconds: 10",
        ])
        aggregate = job_lines(code, "verified-ci")
        needs = next(line for line in aggregate if line.startswith("    needs:"))
        self.assertIn("fuzz-smoke", needs.split("[", 1)[1].rstrip("]").replace(" ", "").split(","))

    def test_shared_workflow_keeps_pins_and_resource_limits(self):
        code = code_lines((WORKFLOWS / "fuzz.yml").read_text(encoding="utf-8"))
        header, steps = job_parts(code, "fuzz")
        self.assertEqual(header, [
            "    name: cargo-fuzz (twelve parser targets)",
            "    runs-on: ubuntu-24.04",
            "    timeout-minutes: 90",
            "    env:",
            "      SECONDS_PER_TARGET: ${{ inputs.seconds }}",
        ])
        timeout_minutes = int(next(line for line in header if "timeout-minutes:" in line).split(":", 1)[1].strip())
        # Weekly schedule runs each target for 300s sequentially; keep >=15 min
        # headroom for toolchain installation, fuzz build, and per-target startup.
        self.assertGreaterEqual(timeout_minutes * 60, len(TARGET_LIMITS) * 300 + 900)
        self.assertIn("  workflow_call:", code)
        self.assertIn("        required: true", code)
        self.assertIn("  group: fuzz-${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}", code)
        self.assertIn("  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", code)
        self.assertEqual({line.strip() for line in code if "shell:" in line}, {"shell: bash"})
        self.assertFalse(any("continue-on-error" in line for line in code))
        self.assertIn([
            "      - name: Install the pinned nightly toolchain and cargo-fuzz",
            "        run: |",
            "          rustup toolchain install nightly-2026-12-06 --profile minimal --no-self-update",
            "          rustup component add rustfmt --toolchain nightly-2026-12-06",
            "          cargo install --locked --version 0.13.2 cargo-fuzz",
        ], steps)
        build = next(i for i, step in enumerate(steps) if step[0].strip() == "- name: Verify fuzz/Cargo.lock and build every target before any run")
        run = next(i for i, step in enumerate(steps) if step[0].strip() == "- name: Run every target for the budget")
        self.assertLess(build, run)
        self.assertEqual(steps[build], [
            "      - name: Verify fuzz/Cargo.lock and build every target before any run",
            "        run: |",
            "          set -euo pipefail",
            "          cargo +nightly-2026-12-06 fetch --locked --manifest-path fuzz/Cargo.toml",
            "          cargo +nightly-2026-12-06 fuzz build",
        ])

    def test_explicit_smoke_budget_wins_even_when_the_caller_is_scheduled(self):
        script = run_script("Choose the campaign budget")
        cases = (("pull_request", "", "60"), ("schedule", "", "300"),
                 ("workflow_dispatch", "90", "90"), ("pull_request", "10", "10"),
                 ("schedule", "10", "10"))
        with tempfile.TemporaryDirectory(prefix="fuzz-budget-") as directory:
            output = pathlib.Path(directory) / "output"
            for event, seconds, expected in cases:
                with self.subTest(event=event, seconds=seconds):
                    output.write_text("", encoding="utf-8")
                    subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                                   env={"PATH": "/usr/bin:/bin", "GITHUB_EVENT_NAME": event,
                                        "SECONDS_PER_TARGET": seconds, "GITHUB_OUTPUT": str(output)},
                                   capture_output=True, text=True, check=True)
                    self.assertEqual(output.read_text(encoding="utf-8"), f"seconds={expected}\n")


class BoundedRunner(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="fuzz-runner-")
        self.addCleanup(self.temp.cleanup)
        self.directory = pathlib.Path(self.temp.name)
        self.log = self.directory / "calls.jsonl"
        cargo = self.directory / "cargo"
        cargo.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "with open(os.environ['FUZZ_TEST_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[4] == os.environ.get('FUZZ_TEST_FAIL_TARGET'):\n"
            "    raise SystemExit(77)\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)

    def run_targets(self, seconds="10", failing_target=""):
        completed = subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run_script("Run every target for the budget")],
            env={"PATH": f"{self.directory}:/usr/bin:/bin", "BUDGET_SECONDS": seconds,
                 "FUZZ_TEST_LOG": str(self.log), "FUZZ_TEST_FAIL_TARGET": failing_target},
            capture_output=True, text=True, check=False,
        )
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()] if self.log.exists() else []
        return completed, calls

    def test_every_manifest_target_runs_with_the_same_bounded_options(self):
        manifest = tomllib.loads((ROOT / "fuzz" / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual({target["name"] for target in manifest["bin"]}, set(TARGET_LIMITS))
        completed, calls = self.run_targets()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(calls, [
            ["+nightly-2026-12-06", "fuzz", "run", target, "--", "-max_total_time=10",
             f"-max_len={maximum}", "-timeout=5", "-rss_limit_mb=4096"]
            for target, maximum in TARGET_LIMITS.items()
        ])

    def test_a_target_failure_fails_the_job_instead_of_running_past_it(self):
        completed, calls = self.run_targets(failing_target="fuzz_schema_compile")
        self.assertEqual(completed.returncode, 77)
        self.assertEqual([call[3] for call in calls], ["fuzz_canon_parse", "fuzz_schema_compile"])

    def test_invalid_budgets_never_start_a_target(self):
        for seconds in ("", "0", "-1", "1.5", "3601", "abc", "10; exit 0"):
            with self.subTest(seconds=seconds):
                completed, calls = self.run_targets(seconds=seconds)
                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
