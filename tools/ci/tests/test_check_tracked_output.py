"""Unit tests for check_tracked_output.py. Run: python3 -m unittest discover -s tools/ci/tests"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_tracked_output import main, offenders  # noqa: E402
from unittest.mock import patch


class CheckTrackedOutput(unittest.TestCase):
    def test_root_target_is_caught_whatever_it_holds(self):
        self.assertEqual(offenders(["target/notes.txt", "src/lib.rs"]), ["target/notes.txt"])

    def test_cargo_markers_are_caught_at_any_depth(self):
        paths = [
            "labs/phase0/target/CACHEDIR.TAG",
            "labs/phase0/target/.rustc_info.json",
            "labs/phase0/target/.cargo-lock",
            "crates/x/target/debug/build/foo/out/bar.rs",
            "crates/x/target/x86_64-unknown-linux-gnu/release/app",
            "crates/x/target/aarch64-unknown-linux-gnu/debug/deps/libfoo.rlib",
            "crates/x/target/doc/tatarus/index.html",
            "crates/x/target/flycheck0/stderr",
            "tools/target/release/tatarusctl",
        ]
        self.assertEqual(offenders(paths), sorted(paths))

    def test_ordinary_paths_named_target_are_not_caught(self):
        paths = [
            "docs/target-architecture.md",
            "src/target.rs",
            "conformance/vectors/target/README.md",
            "schemas/retargeting.json",
            "tests/fixtures/contracts/target/SHA256SUMS",
        ]
        self.assertEqual(offenders(paths), [])

    def test_empty_listing_is_clean(self):
        self.assertEqual(offenders([]), [])

    def test_unknown_cli_arguments_fail_closed(self):
        self.assertEqual(main(["check_tracked_output.py", "--bogus"]), 2)

    def test_empty_git_index_fails_closed(self):
        with patch("check_tracked_output.tracked_paths", return_value=[]):
            self.assertEqual(main(["check_tracked_output.py"]), 1)


if __name__ == "__main__":
    unittest.main()
