"""Unit tests for check_tracked_output.py. Run: python3 -m unittest discover -s tools/ci/tests"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_tracked_output import offenders  # noqa: E402


class CheckTrackedOutput(unittest.TestCase):
    def test_root_target_is_caught_whatever_it_holds(self):
        self.assertEqual(offenders(["target/notes.txt", "src/lib.rs"]), ["target/notes.txt"])

    def test_cargo_markers_are_caught_at_any_depth(self):
        paths = [
            "labs/phase0/target/CACHEDIR.TAG",
            "labs/phase0/target/.rustc_info.json",
            "crates/x/target/debug/build/foo/out/bar.rs",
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


if __name__ == "__main__":
    unittest.main()
