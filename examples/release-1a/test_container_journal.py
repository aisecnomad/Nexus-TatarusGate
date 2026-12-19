"""Refuse incomplete or malformed journal inventories before claiming a drain."""

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("container_rehearsal", Path(__file__).with_name("run-containers.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RunnerWithoutItsChart(unittest.TestCase):
    """Known limit DOC-6: the chart this runner renders was folded into
    deploy/helm/tatarusgate. The runner stops before it touches Docker."""

    def test_a_missing_chart_stops_the_run_before_anything_is_created(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = module.ROOT
            module.ROOT = root
            try:
                with self.assertRaises(SystemExit) as stopped:
                    module.require_per_service_chart(root / "charts/tatarusgate")
            finally:
                module.ROOT = original
        self.assertIn("Nothing was created", str(stopped.exception))
        self.assertIn("DOC-6", str(stopped.exception))

    def test_the_guard_and_the_tree_agree(self):
        if (module.PER_SERVICE_CHART / "Chart.yaml").is_file():
            module.require_per_service_chart()
        else:
            with self.assertRaises(SystemExit):
                module.require_per_service_chart()


class JournalSnapshotTests(unittest.TestCase):
    def test_only_the_current_generation_defines_the_backlog(self):
        data = (b"0000000002-00000000000000000001.log 160\n"
                b"0000000003-00000000000000000001.log 0\n")
        self.assertEqual(module.journal_snapshot(data), {"generation": 3, "segments": 1, "bytes": 0})

    def test_an_empty_tail_cannot_hide_other_current_records(self):
        data = (b"0000000003-00000000000000000001.log 160\n"
                b"0000000003-00000000000000000003.log 0\n")
        self.assertEqual(module.journal_snapshot(data)["bytes"], 160)

    def test_missing_duplicate_malformed_and_partial_inventories_are_refused(self):
        for data in (b"", b"bad.log 0\n", b"0000000003-00000000000000000002.log 0\n",
                     b"0000000003-00000000000000000001.log 0\n" * 2,
                     b"0000000003-00000000000000000001.log 0\n0000000003-00000000000000000003.log 0\n"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                module.journal_snapshot(data)

    def test_real_inventory_refuses_links_directories_and_pipes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            segment = root / "0000000003-00000000000000000001.log"
            target = root / "target"
            target.write_bytes(b"")

            def inventory():
                return subprocess.run(["/bin/sh", "-ec", module.JOURNAL_INVENTORY_SCRIPT,
                                       "journal-inventory", str(root)], capture_output=True, check=False)

            segment.write_bytes(b"")
            result = inventory()
            self.assertEqual(result.returncode, 0)
            self.assertEqual(module.journal_snapshot(result.stdout)["bytes"], 0)
            segment.unlink()
            for create in (lambda: segment.symlink_to(target),
                           lambda: segment.symlink_to(root / "missing"), segment.mkdir,
                           lambda: os.mkfifo(segment, 0o600)):
                create()
                result = inventory()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"INVALID\n")
                if segment.is_dir():
                    segment.rmdir()
                else:
                    segment.unlink()

    def test_missing_segments_request_retry_and_never_count_as_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(["/bin/sh", "-ec", module.JOURNAL_INVENTORY_SCRIPT,
                                     "journal-inventory", temporary], capture_output=True, check=False)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"CHANGED\n")
            with self.assertRaises(ValueError):
                module.journal_snapshot(result.stdout)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.prefix = "r1a-rehearsal-fixture"
        self.resources = {"container": {self.prefix + "-gateway", "ephemeral_helper"},
                          "volume": {self.prefix + "-secret"},
                          "network": {self.prefix + "-control"}, "image": set()}
        self.refuse_remove = set()
        self.query_failure = None
        self.removed = []

    def docker(self, *args, **kwargs):
        kind, action = args[:2]
        if action == "ls":
            if self.query_failure == kind:
                raise ValueError("daemon query failed")
            return "".join(name + "\n" for name in sorted(self.resources[kind])).encode()
        self.assertEqual(action, "rm")
        name = args[-1]
        self.removed.append((kind, name))
        if (kind, name) in self.refuse_remove:
            return 1
        present = name in self.resources[kind]
        self.resources[kind].discard(name)
        return 0 if present else 1

    def cleanup(self):
        return module.cleanup_owned(self.docker, self.prefix, [self.prefix + "-gateway"],
                                    [self.prefix + "-secret"], self.prefix + "-control", [])

    def test_partial_startup_helpers_are_removed_and_absence_is_verified(self):
        result = self.cleanup()
        self.assertTrue(result["absence_verified"])
        self.assertIn(("container", "ephemeral_helper"), self.removed)
        self.assertFalse(any(result["remaining"].values()))

    def test_failed_secret_volume_removal_cannot_report_cleanup(self):
        self.refuse_remove.add(("volume", self.prefix + "-secret"))
        result = self.cleanup()
        self.assertFalse(result["absence_verified"])
        self.assertEqual(result["remaining"]["volume"], [self.prefix + "-secret"])

    def test_failed_daemon_queries_are_not_proof_of_absence(self):
        self.query_failure = "volume"
        result = self.cleanup()
        self.assertFalse(result["absence_verified"])
        self.assertTrue(result["query_errors"])
        self.assertIn(("volume", self.prefix + "-secret"), self.removed)

    def test_foreign_volume_name_is_never_removed(self):
        self.resources["volume"].add("unrelated-volume")
        result = self.cleanup()
        self.assertFalse(result["absence_verified"])
        self.assertNotIn(("volume", "unrelated-volume"), self.removed)


if __name__ == "__main__":
    unittest.main()
