import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tatarusgate_hooks import rules, skills


class RuleActivationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        (self.root / "editor").mkdir()
        self.path = "editor/rules.md"
        self.data = "Use cafe\u0301.\r\nבדיקה\tok\n".encode()
        (self.root / self.path).write_bytes(self.data)
        self.prepared = rules.prepare_rule(self.data)
        self.inputs = {self.path: (self.fd, self.prepared.pins)}
        self.start = Mock()

    def activate(self, packages=None):
        return rules.start_session_with_rules(packages or {}, self.inputs, self.start)

    def refused(self):
        with self.assertRaises(skills.ActivationError):
            self.activate()
        self.start.assert_not_called()

    def test_review_and_session_consume_identical_normalized_snapshot(self):
        expected = "Use café.\nבדיקה\tok\n".encode()
        self.assertEqual(self.prepared.content, expected)
        self.assertEqual(self.prepared.pins.normalized_sha256, hashlib.sha256(expected).hexdigest())
        self.assertEqual(rules.prepare_rule(expected).pins.normalized_sha256, self.prepared.pins.normalized_sha256)
        for path in ("AGENTS.md", "CLAUDE.md"):
            (self.root / path).write_bytes(self.data)
            self.inputs[path] = (self.fd, self.prepared.pins)
        self.start.side_effect = lambda _, snapshots: snapshots
        snapshots = self.activate()
        self.assertEqual(dict(snapshots), {path: expected for path in self.inputs})
        with self.assertRaises(TypeError):
            snapshots[self.path] = b"replacement"
        (self.root / self.path).write_bytes(expected)
        self.assertEqual(snapshots[self.path], expected)
        # Canonical equivalents agree in review, but changing the source invalidates its approval.
        self.start.reset_mock()
        self.refused()

    def test_invisible_or_invalid_content_is_refused_at_review_and_load(self):
        for hidden in ("\u200b", "\u200d", "\U000e0061", "\u202e", "\u2066", "\u034f",
                       "\ufe0f", "\u3164", "\U000e0100", "\x00", "\r", "\x1b"):
            with self.subTest(codepoint=hex(ord(hidden))):
                data = f"visible{hidden}instruction".encode()
                with self.assertRaises(skills.ActivationError):
                    rules.prepare_rule(data)
                (self.root / self.path).write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                self.inputs[self.path] = (self.fd, rules.RulePins(digest, digest))
                self.refused()
        for bad in (b"\xff", ("a" + "\u0301" * 31).encode(), ("\u0f73" * 16).encode()):
            with self.assertRaises(skills.ActivationError):
                rules.prepare_rule(bad)

    def test_source_and_normalized_pins_are_independent(self):
        pins = self.prepared.pins
        for approved in (rules.RulePins("0" * 64, pins.normalized_sha256),
                         rules.RulePins(pins.source_sha256, "0" * 64)):
            self.inputs[self.path] = (self.fd, approved)
            self.refused()

    def test_missing_rule_linked_file_linked_parent_and_fifo_refuse_start(self):
        path = self.root / self.path
        path.rename(self.root / "saved")
        self.refused()
        path.symlink_to(self.root / "saved")
        self.refused()
        path.unlink()
        os.mkfifo(path)
        self.refused()
        path.unlink()
        (self.root / "saved").rename(path)
        (self.root / "editor").rename(self.root / "real")
        (self.root / "editor").symlink_to(self.root / "real")
        self.refused()

    def test_paths_stay_relative_to_trusted_directory(self):
        for name in ("/etc/hosts", "../rules", "a/../rules", "a//b", "x\x00", "./rules"):
            self.inputs = {name: (self.fd, self.prepared.pins)}
            self.refused()

    def test_normalized_expansion_counts_toward_the_session_limit(self):
        data = "\u0344".encode()
        prepared = rules.prepare_rule(data)
        self.assertGreater(len(prepared.content), len(data))
        (self.root / self.path).write_bytes(data)
        self.inputs[self.path] = (self.fd, prepared.pins)
        with patch.object(skills, "MAX_SESSION_BYTES", len(data)):
            self.refused()

    def test_failure_in_later_rule_or_skill_cannot_mint(self):
        (self.root / "skill").mkdir()
        skill = os.open(self.root / "skill", os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, skill)
        (self.root / "skill/SKILL.md").write_bytes(b"reviewed")
        pins = {"SKILL.md": hashlib.sha256(b"reviewed").hexdigest()}
        with patch.object(skills, "MAX_SESSION_BYTES", len(self.data) + len(b"reviewed") - 1):
            with self.assertRaises(skills.ActivationError):
                self.activate({"one": (skill, pins)})
        (self.root / "skill/SKILL.md").write_bytes(b"changed")
        with self.assertRaises(skills.ActivationError):
            self.activate({"one": (skill, pins)})
        self.start.assert_not_called()
