"""Exercise upstream draft generation against a local, disposable topic history."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


CI = Path(__file__).resolve().parents[1]
SRC = "crates/agentgateway/src/"
BODY = ["Cargo.lock", "crates/agentgateway/Cargo.toml", SRC + "mcp/guardrails/mod.rs",
        SRC + "proxy/httpproxy.rs"]
MESSAGES = [SRC + path for path in ("mcp/guardrails/client.rs", "mcp/guardrails/mod.rs",
                                    "mcp/handler.rs", "mcp/session.rs", "mcp/upstream/stdio.rs",
                                    "proxy/mod.rs")]
TRANSPORT = SRC + "transport/peer_cred.rs"


class HookDrafts(unittest.TestCase):
    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.source, env=self.env, check=True,
                              text=True, capture_output=True).stdout.strip()

    def tree(self, edits):
        for name, body in edits.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        self.git("add", ".")
        return self.git("write-tree")

    def commit(self, edits):
        self.tree(edits)
        self.git("commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "fork"
        self.source.mkdir()
        self.tools = self.root / "ci" / "agentgateway"
        self.tools.mkdir(parents=True)
        self.out = self.root / "out"
        self.env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_ALLOW_PROTOCOL": "file"}
        shutil.copy(CI / "read_lock.sh", self.tools.parent)
        shutil.copy(CI / "agentgateway/prepare-hooks.sh", self.tools)
        self.git("init", "-q")
        self.git("config", "user.name", "fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        # Both topics edit disjoint hunks of the same guardrails module.
        shared = BODY[2]
        middle = "".join(f"padding {index}\n" for index in range(12))
        original = {p: "base\n" for p in [*BODY, *MESSAGES, TRANSPORT]}
        original[shared] = "base\n" + middle + "base\n"
        self.base = self.commit(original)
        self.other = self.commit({TRANSPORT: "private\n"})
        pins = {}
        pins["MUTATION"] = self.commit({p: "body\n" for p in BODY[:2]})
        pins["TRANSLATION"] = self.commit({BODY[3]: "translation\n"})
        pins["ERRORS"] = self.commit({MESSAGES[3]: "errors\n", MESSAGES[5]: "proxy\n"})
        stream = {p: "stream\n" for p in MESSAGES[:3]}
        stream[shared] += middle + "base\n"
        pins["STREAM"] = self.commit(stream)
        lock = self.tools.parent / "agentgateway.lock"
        lock.write_text(f"AGENTGATEWAY_UPSTREAM_COMMIT={self.base}\n"
                        f'AGENTGATEWAY_FORK_COMMIT={pins["STREAM"]}\n')

        compat = {p: "compatibility\n" for p in [BODY[3], MESSAGES[3], MESSAGES[4], TRANSPORT, BODY[0]]}
        review = {p: "review\n" for p in [MESSAGES[2], MESSAGES[5]]}
        review[shared] = "stream\n" + middle + "review\n"
        for name, edits in [("compatibility", compat), ("hook-review", review)]:
            self.tree(edits)
            (self.tools / f"{name}.patch").write_text(self.git("diff", "--cached") + "\n")
            self.git("restore", "--source=HEAD", "--staged", "--worktree", ".")
        outbound = {p: "body\n" for p in BODY[:2]}
        outbound[shared] = "base\n" + middle + "review\n"
        outbound[BODY[3]] = "compatibility\n"
        messages = {**stream, **review, shared: stream[shared]}
        messages.update({p: "compatibility\n" for p in MESSAGES[3:5]})
        combined = {**outbound, **messages, shared: review[shared]}
        for name, edits in [("OUTBOUND", outbound), ("MESSAGES", messages), ("COMBINED", combined)]:
            self.git("restore", "--source=" + self.base, "--staged", "--worktree", ".")
            pins[name + "_TREE"] = self.tree(edits)
        self.git("restore", "--source=HEAD", "--staged", "--worktree", ".")
        self.pinfile = self.tools / "hooks.lock"
        self.pinfile.write_text("".join(f"HOOK_{key}={value}\n" for key, value in pins.items()))
        self.pins = pins

    def run_drafts(self):
        return subprocess.run(["bash", self.tools / "prepare-hooks.sh", self.source, self.out],
                              env=self.env, text=True, capture_output=True)

    def test_export_is_independent_and_reproducible_and_preserves_the_checkout(self):
        self.tree({TRANSPORT: "operator change\n"})
        before = self.git("write-tree")
        result = self.run_drafts()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, self.git("write-tree"))
        self.assertEqual((self.source / TRANSPORT).read_text(), "operator change\n")
        for name, allowed in [("01-outbound", BODY), ("02-messages", MESSAGES)]:
            path = self.out / (name + ".patch")
            paths = self.git("apply", "--numstat", str(path)).splitlines()
            self.assertEqual(sorted(line.split("\t")[2] for line in paths), sorted(allowed))
            self.assertNotIn("private", path.read_text())
        previous = self.out
        self.out = self.root / "again"
        self.assertEqual(self.run_drafts().returncode, 0)
        for path in previous.iterdir():
            self.assertEqual(path.read_bytes(), (self.out / path.name).read_bytes())
        self.assertNotEqual(self.run_drafts().returncode, 0)

    def test_wrong_base_in_the_fork_history_never_exports(self):
        lock = self.tools.parent / "agentgateway.lock"
        lock.write_text(lock.read_text().replace(self.base, self.other))
        result = self.run_drafts()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected 01-outbound tree", result.stderr)
        self.assertFalse(self.out.exists())

    def test_wrong_checkout_never_exports(self):
        self.git("switch", "--quiet", "--detach", self.base)
        result = self.run_drafts()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pinned fork", result.stderr)
        self.assertFalse(self.out.exists())

    def test_changed_compatible_patch_never_exports(self):
        path = self.tools / "compatibility.patch"
        path.write_text(path.read_text().replace("+compatibility", "+substituted"))
        result = self.run_drafts()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected 01-outbound tree", result.stderr)
        self.assertFalse(self.out.exists())

    def test_unrelated_topic_is_refused(self):
        self.pinfile.write_text(self.pinfile.read_text().replace(self.pins["MUTATION"], self.other))
        result = self.run_drafts()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unexpected paths", result.stderr)
        self.assertFalse(self.out.exists())
