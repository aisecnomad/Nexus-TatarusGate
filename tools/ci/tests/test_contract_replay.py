"""Exercise the same isolated entry point that Verified CI runs."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3] / "tests"


class ContractReplayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copy2(ROOT / "check_contracts.py", self.root)
        self.data = self.root / "fixtures" / "contracts"
        shutil.copytree(ROOT / "fixtures" / "contracts", self.data)

    def run_gate(self, *, valid=False, optimized=False):
        flags = ["-I", "-O"] if optimized else ["-I"]
        result = subprocess.run(
            [sys.executable, *flags, "check_contracts.py"], cwd=self.root,
            capture_output=True, check=False, timeout=15,
        )
        if valid:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
        return result.stderr

    def change(self, name, mutate):
        path = self.data / name
        old = path.read_bytes()
        value = json.loads(old)
        mutate(value)
        new = json.dumps(value).encode()
        path.write_bytes(new)
        manifest = path.parent / "SHA256SUMS"
        manifest.write_text(manifest.read_text().replace(
            hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest()))

    def test_complete_corpus_passes(self):
        self.run_gate(valid=True)
        self.run_gate(valid=True, optimized=True)

    def test_changed_unsigned_key_id_fails_with_a_refreshed_manifest(self):
        self.change("symbiote-agentbom.dsse.json", lambda v: v["signatures"][0].update(keyid="a" * 64))
        self.run_gate()

    def test_optimized_replay_still_enforces_incomplete_status(self):
        self.change("shadow-incomplete.json", lambda v: v["summary"].update(complete=True))
        self.run_gate(optimized=True)

    def test_removed_negative_suite_is_never_silently_skipped(self):
        shutil.rmtree(self.data / "shadowscan")
        self.run_gate()

    def test_changed_signature_with_good_label_and_updated_digest_is_refused(self):
        self.change("symbiote-cyclonedx.dsse.json", lambda v: v["signatures"][0].update(sig="AAAA"))
        self.run_gate()

    def test_negative_case_and_expected_outcome_must_survive_a_recapture(self):
        suite = "shadowscan/findings-contract-suite.json"
        self.change(suite, lambda v: v["cases"][-1].update(expect_holds=1))
        self.assertIn(b"incorrect discovery expectation", self.run_gate())
        self.change(suite, lambda v: v["cases"].pop())
        self.assertIn(b"missing discovery case", self.run_gate())

    def test_unlisted_input_is_never_silently_skipped(self):
        (self.data / "input" / "extra.json").write_text("{}")
        self.run_gate()

    def test_manifest_cannot_omit_duplicate_or_escape(self):
        path = self.data / "SHA256SUMS"
        original = path.read_text()
        first, rest = original.split("\n", 1)
        for replacement in (rest, first + "\n" + original, original.replace("input/", "../input/", 1)):
            with self.subTest(first_line=replacement.splitlines()[0]):
                path.write_text(replacement)
                self.run_gate()

    def test_substitution_and_symlink_are_refused(self):
        path = self.data / "input" / "clean.md"
        copy = self.root / "clean.md"
        path.rename(copy)
        path.symlink_to(copy)
        self.run_gate()
        path.unlink()
        path.write_bytes(copy.read_bytes() + b"\n")
        self.run_gate()
