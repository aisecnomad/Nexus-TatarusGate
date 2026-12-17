"""Exercise the fork rehearsal with two local Git repositories and no network."""

from __future__ import annotations

import json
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
        # A developer or Actions token must not change the offline rehearsal.
        self.env.pop("FORK_FETCH_TOKEN", None)
        self.env.pop("GITHUB_TOKEN", None)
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

    def latest_release(self, *, tag, draft=False, prerelease=False):
        # Only the HTTPS metadata call is replaced. Tag fetching and rebasing
        # still use real Git against the two test repositories.
        fixture = self.root / "release.json"
        fixture.write_text(json.dumps({"tag_name": tag, "draft": draft, "prerelease": prerelease}))
        commands = self.root / "bin"
        commands.mkdir()
        curl = commands / "curl"
        curl.write_text(
            '#!/bin/sh\nset -eu\nwhile [ "$1" != --output ]; do shift; done\n'
            'cp "$RELEASE_FIXTURE" "$2"\n'
        )
        curl.chmod(0o755)
        self.env.update(RELEASE_FIXTURE=str(fixture), PATH=str(commands) + os.pathsep + self.env["PATH"])

    def rehearse(self, mode="pinned"):
        fork_head = self.git(self.fork, "rev-parse", "HEAD")
        (self.tools / "agentgateway.lock").write_text(
            f"AGENTGATEWAY_VERSION=v1.8.1\nAGENTGATEWAY_UPSTREAM_COMMIT={self.base}\n"
            f"AGENTGATEWAY_FORK_COMMIT={fork_head}\n"
        )
        return subprocess.run(["bash", str(self.tools / "agentgateway" / "rehearse.sh"),
                               str(self.root / "result"), mode], env=self.env, text=True, capture_output=True)

    def test_a_fetch_token_is_not_written_into_the_candidate_checkout(self):
        for name in ("FORK_FETCH_TOKEN", "GITHUB_TOKEN"):
            with self.subTest(name=name):
                shutil.rmtree(self.root / "result", ignore_errors=True)
                token = "not-a-real-token"
                self.env.pop("FORK_FETCH_TOKEN", None)
                self.env.pop("GITHUB_TOKEN", None)
                self.env[name] = token
                result = self.rehearse()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn(token, result.stdout)
                self.assertNotIn(token, result.stderr)
                config = (self.root / "result" / ".git" / "config").read_text(encoding="utf-8")
                self.assertNotIn(token, config)
                self.assertNotIn("extraheader", config)

    def test_an_unreadable_fork_remote_falls_back_to_the_upstream_repository(self):
        fork_head = self.git(self.fork, "rev-parse", "HEAD")
        self.git(self.upstream, "fetch", "--no-tags", str(self.fork), fork_head)
        config = Path(self.env["GIT_CONFIG_GLOBAL"])
        kept = [
            line for line in config.read_text(encoding="utf-8").splitlines(keepends=True)
            if "aisecnomad/agentgateway" not in line
        ]
        config.write_text("".join(kept), encoding="utf-8")
        result = self.rehearse()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("fetching it from https://github.com/agentgateway/agentgateway.git", result.stderr)
        self.assertEqual((self.root / "result" / "control").read_text(), "corrected\n")

    def test_source_tree_is_replayed_and_both_remote_heads_are_preserved(self):
        fork_head = self.git(self.fork, "rev-parse", "HEAD")
        result = self.rehearse()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("changed paths 1", result.stdout)
        self.assertEqual((self.root / "result" / "control").read_text(), "corrected\n")
        self.assertEqual(self.git(self.upstream, "rev-parse", "HEAD"), self.base)
        self.assertEqual(self.git(self.fork, "rev-parse", "HEAD"), fork_head)

    def test_latest_replays_on_a_new_stable_release(self):
        (self.upstream / "upstream-only").write_text("new release")
        self.git(self.upstream, "add", "upstream-only")
        self.git(self.upstream, "commit", "-qm", "next release")
        self.git(self.upstream, "tag", "v1.8.2")
        self.latest_release(tag="v1.8.2")
        result = self.rehearse("latest")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(self.git(self.upstream, "rev-parse", "v1.8.2"), result.stdout)
        self.assertEqual((self.root / "result" / "upstream-only").read_text(), "new release")
        self.assertEqual((self.root / "result" / "control").read_text(), "corrected\n")

    def test_latest_refuses_unpublished_releases(self):
        self.latest_release(tag="v1.8.1", draft=True)
        result = self.rehearse("latest")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Expected a published stable upstream release", result.stderr)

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
