"""Tag pushes skip an unchanged fork rehearsal and still rehearse a change.

The selection used to live only in verified-ci.yml. On a tag push there is no
base commit in github.event.before (it is forty zeros), so the rehearsal ran
unconditionally and fetched GitHub with persist-credentials false. Pull
requests, pushes to main, the weekly schedule and a manual dispatch keep the
previous rule.
"""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "tools" / "ci" / "fork_rehearsal_mode.sh"
WORKFLOW = ROOT / ".github" / "workflows" / "verified-ci.yml"
ZERO = "0" * 40


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout.strip()


def write(repo, relative, text):
    path = pathlib.Path(repo) / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class ForkRehearsalMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fork-mode-")
        self.repo = pathlib.Path(self.tmp.name)
        git(self.repo, "init", "--quiet", "--initial-branch=main")
        write(self.repo, "deny.toml", "base\n")
        write(self.repo, "tools/ci/read_lock.sh", "echo base\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")
        write(self.repo, "deny.toml", "changed\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "change the fork input")
        self.changed = git(self.repo, "rev-parse", "HEAD")
        # A later commit that does not touch the fork inputs. Its parent is
        # self.changed, so a tag of this commit must skip.
        write(self.repo, "README.md", "not a fork input\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "leave the fork inputs alone")
        self.same = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        self.tmp.cleanup()

    def mode(self, event, ref, before, repo=None):
        result = subprocess.run(
            ["bash", str(SCRIPT), event, ref, before],
            cwd=repo or self.repo, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("\n"), 1, result.stdout)
        return result.stdout.strip()

    def at(self, sha):
        git(self.repo, "checkout", "--quiet", "--detach", sha)

    def test_a_main_push_skips_when_the_fork_inputs_are_unchanged(self):
        self.at(self.same)
        self.assertEqual(self.mode("push", "refs/heads/main", self.changed), "skip")

    def test_a_main_push_rehearses_when_the_fork_inputs_change(self):
        self.at(self.changed)
        self.assertEqual(self.mode("push", "refs/heads/main", self.base), "pinned")

    def test_a_change_to_the_rehearsal_selector_requires_replay(self):
        write(self.repo, "tools/ci/fork_rehearsal_mode.sh", "new selector\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "--quiet", "-m", "update selector")
        self.assertEqual(self.mode("push", "refs/heads/main", self.same), "pinned")
        self.assertEqual(self.mode("push", "refs/tags/v1.2.3", ZERO), "pinned")

    def test_a_main_push_with_no_before_commit_still_rehearses(self):
        # Forty zeros match the SHA shape and are not a commit. The parent is
        # present and has the same fork inputs, and a main push still does not
        # use it: only a tag does.
        self.at(self.same)
        self.assertEqual(self.mode("push", "refs/heads/main", ZERO), "pinned")

    def test_a_missing_before_commit_on_main_still_rehearses(self):
        self.at(self.base)
        self.assertEqual(self.mode("push", "refs/heads/main", "a" * 40), "pinned")

    def test_a_tag_push_skips_when_the_parent_has_the_same_fork_inputs(self):
        self.at(self.same)
        self.assertEqual(self.mode("push", "refs/tags/v0.1.0", ZERO), "skip")
        self.assertEqual(self.mode("push", "refs/tags/v0.1.0-rc.1", ZERO), "skip")

    def test_a_tag_push_rehearses_when_the_tagged_commit_changes_the_inputs(self):
        self.at(self.changed)
        self.assertEqual(self.mode("push", "refs/tags/v0.1.0", ZERO), "pinned")

    def test_a_tag_on_a_root_commit_still_rehearses(self):
        root = tempfile.TemporaryDirectory(prefix="fork-mode-root-")
        self.addCleanup(root.cleanup)
        git(root.name, "init", "--quiet", "--initial-branch=main")
        write(root.name, "deny.toml", "only\n")
        git(root.name, "add", ".")
        git(root.name, "commit", "--quiet", "-m", "root")
        self.assertEqual(self.mode("push", "refs/tags/v0.1.0", ZERO, repo=root.name), "pinned")

    def test_schedule_and_dispatch_rehearse_even_when_the_parent_matches(self):
        self.at(self.same)
        self.assertEqual(self.mode("schedule", "refs/heads/main", self.changed), "pinned")
        self.assertEqual(self.mode("workflow_dispatch", "refs/heads/main", ""), "pinned")

    def test_a_pull_request_uses_the_base_checkout_not_the_parent(self):
        base = self.repo / ".ci" / "base"
        base.mkdir(parents=True)
        git(base, "init", "--quiet", "--initial-branch=main")
        write(base, "deny.toml", "from-base\n")
        write(base, "tools/ci/read_lock.sh", (self.repo / "tools/ci/read_lock.sh").read_text(encoding="utf-8"))
        git(base, "add", ".")
        git(base, "commit", "--quiet", "-m", "pr base")
        # Head matches its parent and differs from the pull request base.
        self.at(self.same)
        self.assertEqual(self.mode("pull_request", "refs/pull/1/merge", ""), "pinned")
        write(base, "deny.toml", (self.repo / "deny.toml").read_text(encoding="utf-8"))
        git(base, "add", ".")
        git(base, "commit", "--quiet", "-m", "same tree")
        self.assertEqual(self.mode("pull_request", "refs/pull/1/merge", ""), "skip")
        self.assertEqual(self.mode("merge_group", "refs/heads/main", ""), "skip")

    def test_the_workflow_calls_this_script_and_keeps_the_parent_in_the_clone(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("bash tools/ci/fork_rehearsal_mode.sh", text)
        self.assertIn("fetch-depth: 2", text)
        self.assertNotIn("before_tree=", text)

    def test_wrong_arguments_are_exit_2(self):
        result = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
