"""Exercise the fork rehearsal with two local Git repositories and no network."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

CI = Path(__file__).resolve().parents[1]


class ForkRehearsal(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": str(self.root / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        self.upstream = self.root / "upstream"
        self.fork = self.root / "fork"
        self.git(self.root, "init", "-q", str(self.upstream))
        (self.upstream / "Cargo.lock").write_text("# fixture\n")
        (self.upstream / "control").write_text("original\n")
        self.git(self.upstream, "add", ".")
        self.git(self.upstream, "commit", "-qm", "upstream")
        self.base = self.git(self.upstream, "rev-parse", "HEAD")
        self.git(self.upstream, "tag", "v1.8.1")
        self.git(self.root, "clone", "-q", str(self.upstream), str(self.fork))
        (self.fork / "control").write_text("fork\n")
        self.git(self.fork, "commit", "-qam", "fork")
        (self.fork / "control").write_text("corrected\n")

        self.tools = self.root / "tools" / "ci"
        harness = self.tools / "agentgateway"
        harness.mkdir(parents=True)
        shutil.copy(CI / "read_lock.sh", self.tools)
        shutil.copy(CI / "agentgateway" / "rehearse.sh", harness)
        (harness / "compatibility.patch").write_text(self.git(self.fork, "diff") + "\n")
        for remote, local in [("agentgateway/agentgateway", self.upstream), ("aisecnomad/agentgateway", self.fork)]:
            self.git(self.root, "config", "--global", f"url.{local.as_uri()}.insteadOf", f"https://github.com/{remote}.git")

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, text=True,
                              capture_output=True, check=True).stdout.rstrip("\n")

    def rehearse(self):
        fork_head = self.git(self.fork, "rev-parse", "HEAD")
        (self.tools / "agentgateway.lock").write_text(
            f"AGENTGATEWAY_VERSION=v1.8.1\nAGENTGATEWAY_UPSTREAM_COMMIT={self.base}\n"
            f"AGENTGATEWAY_FORK_COMMIT={fork_head}\n"
        )
        return subprocess.run(["bash", str(self.tools / "agentgateway" / "rehearse.sh"),
                               str(self.root / "result"), "pinned"], env=self.env, text=True, capture_output=True)

    def test_source_tree_is_replayed_and_both_remote_heads_are_preserved(self):
        fork_head = self.git(self.fork, "rev-parse", "HEAD")
        result = self.rehearse()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("changed paths 1", result.stdout)
        self.assertEqual((self.root / "result" / "control").read_text(), "corrected\n")
        self.assertEqual(self.git(self.upstream, "rev-parse", "HEAD"), self.base)
        self.assertEqual(self.git(self.fork, "rev-parse", "HEAD"), fork_head)

    def test_moved_release_tag_is_refused(self):
        self.git(self.upstream, "commit", "-q", "--allow-empty", "-m", "different commit")
        self.git(self.upstream, "tag", "-f", "v1.8.1")
        result = self.rehearse()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from its reviewed commit", result.stderr)

    def test_file_budget_counts_added_paths(self):
        for number in range(20):
            (self.fork / f"new-{number}").touch()
        self.git(self.fork, "add", "--", *(f"new-{number}" for number in range(20)))
        self.git(self.fork, "commit", "-qm", "larger fork")
        result = self.rehearse()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exceeds the 20-file patch budget (21 paths)", result.stderr)

    def test_a_fork_without_the_reviewed_upstream_history_is_refused(self):
        self.git(self.fork, "commit", "-qam", "save fixture change")
        self.git(self.fork, "switch", "--orphan", "unrelated")
        (self.fork / "other").touch()
        self.git(self.fork, "add", "other")
        self.git(self.fork, "commit", "-qm", "unrelated root")
        result = self.rehearse()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing the pinned upstream history", result.stderr)

    def test_existing_directory_is_preserved(self):
        existing = self.root / "result"
        existing.mkdir()
        marker = existing / "keep"
        marker.write_text("existing checkout")
        result = self.rehearse()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(marker.read_text(), "existing checkout")
        self.assertFalse((existing / ".git").exists())

    def test_stale_patch_is_refused(self):
        (self.fork / "control").write_text("diverged\n")
        self.git(self.fork, "commit", "-qam", "different source")
        result = self.rehearse()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("patch does not apply", result.stderr)
