import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tatarusgate_hooks import skills


class ActivationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.content = {"SKILL.md": b"reviewed", "scripts/main": b"resource"}
        (self.root / "scripts").mkdir()
        for path, data in self.content.items():
            (self.root / path).write_bytes(data)
        self.pins = {p: hashlib.sha256(b).hexdigest() for p, b in self.content.items()}
        self.start = Mock()

    def activate(self):
        return skills.start_session({"example": (self.fd, self.pins)}, self.start)

    def refused(self):
        with self.assertRaises(skills.ActivationError):
            self.activate()
        self.start.assert_not_called()

    def test_callback_receives_immutable_verified_bytes_on_each_activation(self):
        self.start.side_effect = lambda packages: packages["example"]
        snapshot = self.activate()
        self.assertEqual(snapshot, self.content)
        with self.assertRaises(TypeError):
            snapshot["SKILL.md"] = b"new"
        (self.root / "SKILL.md").write_bytes(b"changed")
        self.assertEqual(snapshot["SKILL.md"], b"reviewed")
        self.start.reset_mock()
        self.refused()

    def test_modified_resource_prevents_start(self):
        (self.root / "scripts/main").write_bytes(b"changed")
        self.refused()

    def test_extra_file_prevents_start(self):
        (self.root / ".new").touch()
        self.refused()

    def test_missing_file_prevents_start(self):
        (self.root / "scripts/main").unlink()
        self.refused()

    def test_directory_link_is_refused(self):
        (self.root / "scripts").rename(self.root / "moved")
        (self.root / "scripts").symlink_to("moved")
        self.refused()

    def test_fifo_and_links_are_refused_before_read(self):
        path = self.root / "SKILL.md"
        path.unlink()
        os.mkfifo(path)
        self.refused()
        path.unlink()
        path.symlink_to("scripts/main")
        self.refused()

    def test_session_budget_is_shared_and_failure_skips_callback(self):
        first_size = sum(map(len, self.content.values()))
        with patch.object(skills, "MAX_SESSION_BYTES", 2 * first_size - 1):
            with self.assertRaises(skills.ActivationError):
                skills.start_session({"one": (self.fd, self.pins), "two": (self.fd, self.pins)}, self.start)
        self.start.assert_not_called()
