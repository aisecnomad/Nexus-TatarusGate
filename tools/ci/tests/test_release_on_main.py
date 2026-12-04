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


if __name__ == "__main__":
    unittest.main()
