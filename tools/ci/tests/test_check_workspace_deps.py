"""Unit and repository-ground-truth tests for tools/ci/check_workspace_deps.py (CCA-009)."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_workspace_deps as cwd  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]


def _write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


class CheckWorkspaceDeps(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="wsdeps-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_workspace(self, ws_deps: str, member_deps: str) -> None:
        _write(
            self.root / "Cargo.toml",
            f'[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\n{ws_deps}\n',
        )
        _write(
            self.root / "crates" / "demo" / "Cargo.toml",
            f'[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\n{member_deps}\n',
        )

    def test_real_repository_workspace_passes(self):
        errors = cwd.check_workspace(ROOT)
        self.assertEqual(errors, [], f"repository violates workspace dep policy: {errors}")

    def test_clean_synthetic_workspace_passes(self):
        self._make_workspace(
            'serde = { version = "=1.0.229", default-features = false, features = ["std"] }',
            "serde.workspace = true",
        )
        self.assertEqual(cwd.check_workspace(self.root), [])

    def test_caret_tilde_and_wildcard_pins_fail(self):
        for bad in ('"1.0.0"', '"^1.0.0"', '"~1.0.0"', '"*"', '">=1.0.0"'):
            with self.subTest(version=bad):
                self._make_workspace(
                    f"serde = {{ version = {bad}, default-features = false }}",
                    "serde.workspace = true",
                )
                errors = cwd.check_workspace(self.root)
                self.assertTrue(any("exact `=x.y.z`" in e for e in errors), errors)

    def test_missing_default_features_false_fails(self):
        self._make_workspace(
            'serde = { version = "=1.0.229" }',
            "serde.workspace = true",
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("default-features = false" in e for e in errors), errors)

    def test_member_level_features_override_fails(self):
        self._make_workspace(
            'serde_json = { version = "=1.0.157", default-features = false, features = ["std"] }',
            'serde_json = { workspace = true, features = ["raw_value"] }',
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("must not add `features" in e for e in errors), errors)

        # Even on an allowlisted crate path, any unapproved extra feature is rejected.
        _write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\n'
            'serde_json = { version = "=1.0.157", default-features = false, features = ["std"] }\n',
        )
        _write(
            self.root / "crates" / "tatarus-idp-events" / "Cargo.toml",
            '[package]\nname = "tatarus-idp-events"\nversion = "0.1.0"\n\n[dependencies]\n'
            'serde_json = { workspace = true, features = ["raw_value", "alloc"] }\n',
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("must not add `features" in e for e in errors), errors)

    def test_member_declaring_third_party_version_directly_fails(self):
        self._make_workspace(
            'serde = { version = "=1.0.229", default-features = false }',
            'serde = "=1.0.229"',
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("workspace = true" in e for e in errors), errors)

    def test_git_or_custom_registry_in_workspace_fails(self):
        self._make_workspace(
            'foo = { version = "=1.0.0", git = "https://example.com/foo", default-features = false }',
            "foo.workspace = true",
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("git dependencies are forbidden" in e for e in errors), errors)

    def test_patch_snake_case_path_escape_and_member_feature_unification_fail(self):
        # 1. [patch.crates-io] is rejected.
        _write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\n'
            'serde = { version = "=1.0.229", default-features = false }\n\n'
            '[patch.crates-io]\nserde = { git = "https://example.com/evil" }\n',
        )
        _write(
            self.root / "crates" / "demo" / "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\nserde.workspace = true\n',
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("[patch]" in e for e in errors), errors)

        # 2. Legacy snake_case `default_features = true` and member `[features]` unification fail.
        _write(
            self.root / "Cargo.toml",
            '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\n'
            'serde = { version = "=1.0.229", default-features = false }\n',
        )
        _write(
            self.root / "crates" / "demo" / "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\n'
            'serde = { workspace = true, default_features = true }\n'
            'rogue = { path = "../../outside" }\n\n'
            '[features]\ndefault = ["serde/derive"]\n',
        )
        errors = cwd.check_workspace(self.root)
        self.assertTrue(any("default_features" in e for e in errors), errors)
        self.assertTrue(any("not a declared workspace member" in e for e in errors), errors)
        self.assertTrue(any("must not activate third-party feature" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
