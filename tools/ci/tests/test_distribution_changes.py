"""The required distribution lane may skip only unchanged build inputs."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from tools.ci import distribution_changes as changes


class DistributionChangesTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name) / "source"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "CI test")
        self.git("config", "user.email", "ci@example.invalid")
        (self.repo / "Cargo.toml").write_text("initial\n")
        self.commit()
        self.before = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args], text=True,
            stderr=subprocess.DEVNULL,
        )

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-qm", "test")

    def test_unknown_deleted_or_unreadable_base_builds(self):
        for before in (None, "", "bad-ref", "0" * 40, "f" * 40):
            with self.subTest(before=before):
                self.assertEqual(changes.mode(self.repo, before=before), "build")
        self.assertEqual(changes.mode(self.repo, base=self.repo / "absent"), "build")

    def test_identical_inputs_and_documentation_only_change_skip(self):
        self.assertEqual(changes.mode(self.repo, before=self.before), "skip")
        (self.repo / "README.md").write_text("documentation\n")
        self.commit()
        self.assertEqual(changes.mode(self.repo, before=self.before), "skip")

    def test_every_build_input_path_activates_the_lane(self):
        for index, prefix in enumerate(changes.PATHS):
            with self.subTest(path=prefix):
                before = self.git("rev-parse", "HEAD").strip()
                path = self.repo / prefix
                if "." not in path.name or path.name == ".cargo":
                    path /= "input"
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"changed {index}\n")
                self.commit()
                self.assertEqual(changes.mode(self.repo, before=before), "build")

    def test_base_checkout_is_compared_as_committed_tree(self):
        base = self.repo.parent / "base"
        subprocess.run(["git", "clone", "--quiet", str(self.repo), str(base)], check=True)
        self.assertEqual(changes.mode(self.repo, base=base), "skip")
        (self.repo / "Cargo.toml").write_text("changed\n")
        self.commit()
        self.assertEqual(changes.mode(self.repo, base=base), "build")


if __name__ == "__main__":
    unittest.main()
