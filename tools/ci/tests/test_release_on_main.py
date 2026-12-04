"""tools/ci/release_on_main.sh against a throwaway repository.

The release workflow has never run, so the rule it enforces is tested here, on
every Verified CI run: a release (a tag) on a commit that main does not contain
is refused with exit 1, a dispatched build of such a commit is only reported,
and anything the script cannot check ends with exit 2, never 0 or 1.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "release_on_main.sh"
WORKFLOW = pathlib.Path(__file__).resolve().parents[3] / ".github" / "workflows" / "slsa-provenance.yml"
NOWHERE = "0" * 40


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()


class ReleaseOnMain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if shutil.which("git") is None:
            raise RuntimeError("git is required for this test and is not on PATH")
        cls.tmp = tempfile.TemporaryDirectory(prefix="release-on-main-")
        cls.repo = pathlib.Path(cls.tmp.name)
        git(cls.repo, "init", "--quiet", "--initial-branch=main")
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "first")
        cls.first = git(cls.repo, "rev-parse", "HEAD")
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "second")
        cls.head = git(cls.repo, "rev-parse", "HEAD")
        # A side branch from the first commit: main does not contain its tip.
        git(cls.repo, "checkout", "--quiet", "-b", "side", cls.first)
        git(cls.repo, "commit", "--quiet", "--allow-empty", "-m", "off main")
        cls.side = git(cls.repo, "rev-parse", "HEAD")
        git(cls.repo, "checkout", "--quiet", "main")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_script(self, *args):
        result = subprocess.run(
            [str(SCRIPT), *args], cwd=self.repo, capture_output=True, text=True,
        )
        return result.returncode, result.stdout + result.stderr

    def test_the_script_is_executable_as_the_workflow_calls_it(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK), SCRIPT)

    def test_a_commit_on_main_passes_for_a_release_and_for_a_dispatch(self):
        for sha in (self.head, self.first):
            for is_tag in ("true", "false"):
                with self.subTest(sha=sha[:7], is_tag=is_tag):
                    code, out = self.run_script(sha, is_tag, "main")
                    self.assertEqual(code, 0, out)
                    self.assertIn("is on main", out)
                    self.assertNotIn("REFUSED", out)

    def test_a_release_on_a_commit_main_does_not_contain_is_refused(self):
        code, out = self.run_script(self.side, "true", "main")
        self.assertEqual(code, 1, out)
        self.assertIn("REFUSED", out)
        self.assertIn(self.side, out)
        self.assertIn("::error::", out)

    def test_a_dispatched_build_of_such_a_commit_is_reported_not_refused(self):
        code, out = self.run_script(self.side, "false", "main")
        self.assertEqual(code, 0, out)
        self.assertIn("would be refused", out)
        self.assertNotIn("REFUSED:", out)

    def test_the_default_main_ref_is_origin_main(self):
        # No origin/main in the throwaway repository: the check cannot run, and
        # that is exit 2, not a pass.
        code, out = self.run_script(self.side, "true")
        self.assertEqual(code, 2, out)
        self.assertIn("origin/main", out)

    def test_what_cannot_be_checked_is_exit_2_never_a_pass_or_a_refusal(self):
        cases = {
            "no arguments": (),
            "one argument": (self.head,),
            "four arguments": (self.head, "true", "main", "extra"),
            "short sha": (self.head[:7], "true", "main"),
            "upper-case sha": (self.head.upper(), "true", "main"),
            "not a sha": ("HEAD", "true", "main"),
            "unknown commit": (NOWHERE, "true", "main"),
            "is-tag not a boolean": (self.side, "yes", "main"),
            "is-tag TRUE": (self.side, "TRUE", "main"),
            "unknown main ref": (self.side, "true", "release"),
        }
        for name, args in cases.items():
            with self.subTest(case=name):
                code, out = self.run_script(*args)
                self.assertEqual(code, 2, out)
                self.assertIn("cannot run", out)
                self.assertNotIn("REFUSED", out)
                self.assertNotIn("is on", out)

    def test_an_argument_is_never_run_as_git_syntax(self):
        # A revision expression in place of a SHA is rejected before git sees it.
        for arg in ("main^", "side@{0}", "--all", "-h", f"{self.side};echo x"):
            with self.subTest(arg=arg):
                code, out = self.run_script(arg, "true", "main")
                self.assertEqual(code, 2, out)
                self.assertIn("not a 40-hex commit SHA", out)


def workflow_step(name):
    """The text of one step of the release workflow, from its `- name:` line
    to the next step's. A plain text search, so no YAML library is needed."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    header = f"      - name: {name}"
    starts = [i for i, line in enumerate(lines) if line == header]
    if len(starts) != 1:
        raise AssertionError(f"expected one step named {name!r} in {WORKFLOW}, found {len(starts)}")
    body = []
    for line in lines[starts[0] + 1:]:
        if line.startswith("      - ") or (line and not line.startswith("        ")):
            break
        body.append(line)
    return "\n".join(body)


class TheWorkflowCallsTheScript(unittest.TestCase):
    """The offline tests above prove the script; these pin the workflow's
    calls to it, which no test above runs. A change here is a change to the
    release path, and it must come with a change to this test."""

    def test_the_release_condition_step_passes_the_real_tag_flag(self):
        step = workflow_step("Release condition — the commit is on main")
        self.assertIn("IS_TAG: ${{ github.ref_type == 'tag' }}", step)
        calls = [line.strip() for line in step.splitlines() if "release_on_main.sh" in line]
        self.assertEqual(calls, ['tools/ci/release_on_main.sh "$GITHUB_SHA" "$IS_TAG"'])
        # The step runs on every run, and its failure fails the job.
        for weakening in ("\n        if:", "continue-on-error", "|| true", "set +e"):
            self.assertNotIn(weakening, "\n" + step, weakening)
        self.assertIn("set -euo pipefail", step)

    def test_the_drill_puts_an_off_main_commit_through_the_script_as_a_release(self):
        step = workflow_step("Drill — a release on a commit that is not on main is refused")
        self.assertIn('tools/ci/release_on_main.sh "$fake" true', step)
        self.assertIn('if [ "$status" != 1 ]; then', step)
        self.assertIn('grep -q "REFUSED"', step)
        for weakening in ("\n        if:", "continue-on-error", "set +e"):
            self.assertNotIn(weakening, "\n" + step, weakening)

    def test_the_condition_runs_before_anything_is_checked_or_verified(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        condition = text.index("      - name: Release condition — the commit is on main")
        for later in ("      - name: Install the pinned slsa-verifier", "      - name: Gate, first check"):
            self.assertLess(condition, text.index(later), later)


def code_lines(text):
    """Lines without blank lines and comments, which cannot change what a
    step runs."""
    return [line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


CONDITION_STEP = [
    "        env:",
    "          IS_TAG: ${{ github.ref_type == 'tag' }}",
    "        run: |",
    "          set -euo pipefail",
    "          git fetch --no-tags --quiet origin main",
    '          tools/ci/release_on_main.sh "$GITHUB_SHA" "$IS_TAG"',
]

DRILL_STEP = [
    "        run: |",
    "          set -euo pipefail",
    "          fake=$(git -c user.name=drill -c user.email=drill@invalid"
    ' commit-tree "HEAD^{tree}" -p HEAD -m "drill: not on main")',
    "          status=0",
    '          tools/ci/release_on_main.sh "$fake" true >"$RUNNER_TEMP/condition.out" 2>&1 || status=$?',
    '          if [ "$status" != 1 ]; then',
    '            echo "::error::release_on_main.sh exited $status'
    ' for a release on off-main commit $fake; 1 was required"',
    '            cat "$RUNNER_TEMP/condition.out"; exit 1',
    "          fi",
    '          grep -q "REFUSED" "$RUNNER_TEMP/condition.out"',
    """          echo "refused as expected:"; sed 's/^/  /' "$RUNNER_TEMP/condition.out\"""",
    '          tools/ci/release_on_main.sh "$fake" false | tee "$RUNNER_TEMP/condition.out"',
    '          grep -q "would be refused" "$RUNNER_TEMP/condition.out"',
]


class TheReleaseStepsAreExactlyThese(unittest.TestCase):
    """The tests above pin single lines. An `exit 0` before the call, a
    reassigned IS_TAG or GITHUB_SHA, a shell `if` around the call or a
    `shell:` key keeps those lines and still skips the check, so the two
    steps are pinned whole, comments aside. Change this text together with
    the steps."""

    def test_the_release_condition_step(self):
        step = workflow_step("Release condition — the commit is on main")
        self.assertEqual(code_lines(step), CONDITION_STEP)

    def test_the_drill(self):
        step = workflow_step("Drill — a release on a commit that is not on main is refused")
        self.assertEqual(code_lines(step), DRILL_STEP)

    def test_no_defaults_block_can_change_their_shell(self):
        # `defaults: run: shell:` at the workflow or job level changes how
        # both steps run without changing their text.
        lines = code_lines(WORKFLOW.read_text(encoding="utf-8"))
        keys = [line.split(":", 1)[0].strip().strip("'\"") for line in lines]
        self.assertNotIn("defaults", keys)


class NothingBeforeTheConditionCanChangeWhatItRuns(unittest.TestCase):
    """release_on_main.sh calls git by name. A step that writes GITHUB_PATH
    puts another git first on PATH for every later step, and GITHUB_ENV can
    set variables such as BASH_ENV or GIT_DIR. Neither is written anywhere in
    the release path, and in the gate job only the pinned checkout runs
    before the condition."""

    RELEASE_PATH = (
        WORKFLOW,
        SCRIPT,
        SCRIPT.parent / "fetch_slsa_verifier.sh",
        SCRIPT.parent / "release_gate.py",
    )

    def test_no_file_of_the_release_path_writes_the_runner_path_or_environment(self):
        for path in self.RELEASE_PATH:
            text = path.read_text(encoding="utf-8")
            for name in ("GITHUB_PATH", "GITHUB_ENV"):
                with self.subTest(file=path.name, name=name):
                    self.assertNotIn(name, text)

    def test_in_the_gate_job_only_checkout_runs_before_the_condition(self):
        lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
        start = lines.index("  gate:")
        job = []
        for line in lines[start + 1:]:
            if line and not line.startswith("    "):
                break
            job.append(line)
        steps = [line for line in job if line.startswith("      - ")]
        self.assertGreaterEqual(len(steps), 2, steps)
        self.assertTrue(
            steps[0].startswith("      - uses: actions/checkout@") and "# v" in steps[0],
            steps[0],
        )
        self.assertEqual(steps[1], "      - name: Release condition — the commit is on main")


if __name__ == "__main__":
    unittest.main()
