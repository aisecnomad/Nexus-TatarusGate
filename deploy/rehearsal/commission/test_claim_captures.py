"""Offline checks for journal metadata, capture staging and drill timing."""

import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import subprocess

import claim_captures
import claim_journal
import claim_revocation as revocation


def store_bytes(journal):
    payload = json.dumps({"records": {"sample-1": {"body": "secret-body", "notes": []}},
                          "journal": journal, "next_note": 1}).encode()
    return hashlib.sha256(payload).digest() + payload


class JournalExport(unittest.TestCase):
    def test_journal_export_omits_record_bodies_and_notes(self):
        raw = store_bytes([{
            "record": "sample-1",
            "note": "private-note",
            "retracted": False,
            "evidence": {"operation": "op-1"},
        }])
        parsed = claim_journal.parse_store(raw)
        exported = json.dumps(parsed)
        self.assertEqual(parsed["journal_entries"], 1)
        self.assertNotIn("secret-body", exported)
        self.assertNotIn("private-note", exported)
        self.assertEqual(parsed["operations"][0]["record"], "sample-1")

    def test_copy_backend_store_requires_commissioned_cluster_name(self):
        with TemporaryDirectory() as tmp:
            for bad in (None, "", "kind", "other-cluster", "tg-read-../bad"):
                with self.subTest(cluster=bad), self.assertRaisesRegex(ValueError, "cluster name"):
                    claim_journal.copy_backend_store(bad, Path(tmp) / "out")

    def test_fixture_archive_packages_all_commission_claim_modules(self):
        repo = Path(__file__).resolve().parents[3]
        build_sh = (repo / "deploy/distribution/build.sh").read_text(encoding="utf-8")
        for name in ("qualify_kind.py", "qualify_claims.py", "claim_revocation.py",
                     "claim_captures.py", "claim_journal.py", "claim_collect.py", "claim_write.py"):
            self.assertIn(f"deploy/rehearsal/commission/{name}", build_sh)


class CaptureStaging(unittest.TestCase):
    def test_incomplete_rc1_observations_are_refused(self):
        with TemporaryDirectory() as tmp:
            proofs = Path(tmp)
            candidate = {"commit": "a" * 40, "deployment_sha256": "b" * 64, "environment": "kind"}
            with self.assertRaises(Exception):
                claim_captures.stage_claim(proofs, candidate, "RC-1", {
                    "connector_read": {"attempts": 1, "accepted": 1},
                })
            self.assertFalse((proofs / "RC-1.capture").exists())

    def test_case_counts_require_positive_attempts(self):
        with self.assertRaises(ValueError):
            claim_captures.cases(0, 0)


class DrillTiming(unittest.TestCase):
    def test_missing_timing_fails_the_sample(self):
        kube = revocation.cluster_kube("/private/kubeconfig", "kind-tg-read-0123456789abcdef")
        with patch.object(revocation.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"no timing\n")
            with self.assertRaisesRegex(RuntimeError, "timing is missing"):
                revocation.read_timing(kube, 1)

    def test_matching_timing_line_is_accepted(self):
        kube = revocation.cluster_kube("/private/kubeconfig", "kind-tg-read-0123456789abcdef")
        line = json.dumps({"head": {"sequence": 2}, "monotonic_ns": 99}).encode()
        with patch.object(revocation.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"noise\n" + line + b"\n")
            self.assertEqual(revocation.read_timing(kube, 2), 99)


if __name__ == "__main__":
    unittest.main()
