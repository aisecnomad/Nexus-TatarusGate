"""Unit tests for lanes_guard.py. Run: python3 -m unittest discover -s tools/ci/tests"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import lanes  # noqa: E402
import lanes_guard  # noqa: E402

REAL_LANES = Path(__file__).resolve().parents[1] / "lanes.py"


def tree(root: Path, markers: list[str], lanes_source: str | None = None) -> Path:
    root.mkdir(parents=True)
    script = root / lanes_guard.LANES_SCRIPT
    script.parent.mkdir(parents=True)
    if lanes_source is None:
        shutil.copy(REAL_LANES, script)
    else:
        script.write_text(lanes_source, encoding="utf-8")
    for marker in markers:
        path = root / marker
        if marker.endswith("/"):
            path.mkdir(parents=True, exist_ok=True)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")
    return root


class LaneMarkers(unittest.TestCase):
    def test_each_lane_is_found_by_exactly_these_markers(self):
        # A lane's job runs when one of its markers exists. A marker added here that is
        # always present keeps a lane on; one removed or misspelt switches a lane off in a
        # tree that still has its code, and a skipped lane passes the aggregate job. So a
        # change to this mapping has to change this test too, where a reviewer sees it.
        self.assertEqual(lanes.LANES, {
            "cargo": ["Cargo.toml"],
            "fuzz": ["fuzz/Cargo.toml"],
            "controller": ["controller/go.mod"],
            "reference": ["reference/tests", "tests/fixtures/contracts/symbiote-tool-pins"],
            "contracts": ["tests/fixtures/contracts", "tests/check_contracts.py"],
            "conformance": ["conformance/package.json"],
            "sidecar": ["deploy/sidecar"],
            "traceability": ["docs/traceability/requirements", "tools/traceability"],
        })

    def test_every_lane_is_present_in_this_repository(self):
        # `any` lets a wrong second marker pass here. That is safe only because the exact
        # mapping above pins every marker; keep both tests rather than folding into this one.
        root = Path(__file__).resolve().parents[3]
        for name, markers in lanes.LANES.items():
            with self.subTest(lane=name):
                self.assertTrue(any((root / marker).exists() for marker in markers))


class LanesGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="lanes-guard-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_guard(self, base: Path, head: Path) -> int:
        return lanes_guard.main(["lanes_guard.py", "--base", str(base), "--head", str(head)])

    def test_inventory_reads_the_trees_own_script(self):
        base = tree(self.root / "base", ["controller/go.mod", "conformance/package.json"])
        lanes = lanes_guard.inventory(base)
        self.assertTrue(lanes["controller"])
        self.assertTrue(lanes["conformance"])
        self.assertFalse(lanes["cargo"])

    def test_same_lanes_pass(self):
        base = tree(self.root / "base", ["controller/go.mod", "Cargo.toml"])
        head = tree(self.root / "head", ["controller/go.mod", "Cargo.toml", "conformance/package.json"])
        self.assertEqual(self.run_guard(base, head), 0)

    def test_a_lane_switched_off_by_deleting_its_marker_fails(self):
        base = tree(self.root / "base", ["controller/go.mod", "conformance/package.json"])
        head = tree(self.root / "head", ["conformance/package.json"])
        problems, notices = lanes_guard.compare(lanes_guard.inventory(base), lanes_guard.inventory(head))
        self.assertEqual(len(problems), 1)
        self.assertIn("'controller'", problems[0])
        self.assertEqual(notices, [])
        self.assertEqual(self.run_guard(base, head), 1)

    def test_a_lane_removed_from_lanes_py_is_a_reviewed_removal(self):
        base = tree(self.root / "base", ["controller/go.mod"])
        without_controller = REAL_LANES.read_text(encoding="utf-8").replace(
            '    "controller": ["controller/go.mod"],\n', ""
        )
        self.assertNotIn('"controller"', without_controller)
        head = tree(self.root / "head", [], lanes_source=without_controller)
        problems, notices = lanes_guard.compare(lanes_guard.inventory(base), lanes_guard.inventory(head))
        self.assertEqual(problems, [])
        self.assertEqual(len(notices), 1)
        self.assertEqual(self.run_guard(base, head), 0)

    def test_removing_the_fuzz_manifest_cannot_silently_skip_the_smoke_gate(self):
        base = tree(self.root / "base", ["Cargo.toml", "fuzz/Cargo.toml"])
        head = tree(self.root / "head", ["Cargo.toml"])
        problems, notices = lanes_guard.compare(lanes_guard.inventory(base), lanes_guard.inventory(head))
        self.assertEqual(len(problems), 1)
        self.assertIn("'fuzz'", problems[0])
        self.assertEqual(notices, [])
        self.assertEqual(self.run_guard(base, head), 1)

    def test_a_base_without_the_script_is_skipped_and_a_head_without_it_fails(self):
        base = self.root / "base"
        base.mkdir()
        head = tree(self.root / "head", ["Cargo.toml"])
        self.assertIsNone(lanes_guard.inventory(base))
        self.assertEqual(self.run_guard(base, head), 0)
        self.assertEqual(self.run_guard(head, base), 1)

    def test_unexpected_inventory_output_is_an_error_not_a_pass(self):
        base = tree(self.root / "base", ["Cargo.toml"], lanes_source='print("has_cargo=yes")\n')
        with self.assertRaises(lanes_guard.InventoryError):
            lanes_guard.inventory(base)
        head = tree(self.root / "head", ["Cargo.toml"])
        self.assertEqual(self.run_guard(base, head), 1)

    def test_a_crashing_inventory_is_an_error(self):
        base = tree(self.root / "base", [], lanes_source="raise SystemExit(3)\n")
        head = tree(self.root / "head", [])
        self.assertEqual(self.run_guard(base, head), 1)


if __name__ == "__main__":
    unittest.main()
