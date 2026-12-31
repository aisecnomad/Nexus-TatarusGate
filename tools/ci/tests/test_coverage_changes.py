"""Coverage may skip only proven prose-only changes under the base checker."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tools.ci import coverage_changes as changes


ROOT = Path(__file__).resolve().parents[3]


class CoverageChanges(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = Path(self.temporary.name) / "head"
        self.base = self.repo.parent / "base"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "CI test")
        self.git("config", "user.email", "ci@example.invalid")
        self.write("Cargo.toml", "initial\n")
        self.write("README.md", "prose\n")
        self.write("tools/ci/coverage_changes.py", (ROOT / "tools/ci/coverage_changes.py").read_text())
        self.commit()
        subprocess.run(["git", "clone", "--quiet", str(self.repo), str(self.base)], check=True)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args],
                                       stderr=subprocess.DEVNULL, text=True)

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-qm", "fixture")

    def test_identical_or_explicit_root_prose_only_changes_can_skip(self):
        self.assertEqual(changes.mode(self.repo, self.base), "skip")
        for path in changes.PROSE:
            self.write(path.decode(), "changed prose\n")
        self.commit()
        self.assertEqual(changes.mode(self.repo, self.base), "skip")

    def test_missing_or_unreadable_base_requires_measurement(self):
        self.assertEqual(changes.mode(self.repo), "measure")
        self.assertEqual(changes.mode(self.repo, self.repo / "absent"), "measure")

    def test_all_source_dependency_fixture_and_unknown_paths_measure(self):
        for path in (
            "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml",
            "crates/gateway/src/lib.rs", "crates/gateway/tests/fixture.md",
            "tests/fixtures/request.json", "contracts/jcs/corpus/input.ndjson",
            "sdk/python/fixture.py", "conformance/vectors/decisions.json",
            "docs/policy-guide.md", "docs/adr/new.md", "examples/test.rs",
            ".github/workflows/coverage.yml", ".github/workflows/verified-ci.yml",
            "tools/ci/coverage_changes.py", "unknown-input",
        ):
            with self.subTest(path=path):
                self.write(path, "changed input\n")
                self.commit()
                self.assertEqual(changes.mode(self.repo, self.base), "measure")
                self.git("reset", "--hard", "HEAD~1")

    def test_removed_inputs_and_symlinks_disguised_as_prose_measure(self):
        (self.repo / "Cargo.toml").unlink()
        self.commit()
        self.assertEqual(changes.mode(self.repo, self.base), "measure")
        self.git("reset", "--hard", "HEAD~1")
        (self.repo / "README.md").unlink()
        (self.repo / "README.md").symlink_to("Cargo.toml")
        self.commit()
        self.assertEqual(changes.mode(self.repo, self.base), "measure")

    def test_candidate_cannot_use_its_own_selector_to_skip(self):
        self.write("tools/ci/coverage_changes.py", "print('mode=skip')\n")
        self.write("crates/gateway/src/lib.rs", "changed input\n")
        self.commit()
        checked = subprocess.run(
            [sys.executable, "-I", str(self.base / "tools/ci/coverage_changes.py"),
             "--head", str(self.repo), "--base", str(self.base)],
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(checked.stdout, "mode=measure\n")


if __name__ == "__main__":
    unittest.main()
