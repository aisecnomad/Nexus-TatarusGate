"""Exercise the public receipt export and its SQLite snapshot boundary."""

import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tatarusgate import evidence, lab


class ReceiptExport(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        node = self.root / "node"
        node.mkdir()
        self.db = node / "evidence.db"
        evidence.initialize(self.db)
        self.key = Ed25519PrivateKey.generate()
        (self.root / "audit.pub").write_bytes(lab.pub(self.key))
        evidence.sync_anchor(self.db, self.key)

    def append(self):
        with evidence.transaction(self.db, write=True) as conn:
            receipt = evidence.append(conn, self.key, {"reason": "local_revocation"})
        evidence.sync_anchor(self.db, self.key)
        return receipt

    def wires(self):
        with evidence.transaction(self.db) as conn:
            return b"".join(wire + b"\n" for wire, in conn.execute("SELECT wire FROM receipt ORDER BY seq"))

    def export(self, *args):
        return subprocess.run([sys.executable, "-m", "tatarusgate", "--state", str(self.root), "export", *args],
                              cwd=Path(__file__).resolve().parents[1], capture_output=True)

    def assert_refused(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"Receipt export failed", result.stderr)

    def test_external_key_and_exact_head_export_the_original_wire_bytes(self):
        self.append()
        head = self.append()
        expected = self.wires()
        self.assert_refused(self.export())
        ok = self.export("--head", head)
        self.assertEqual((ok.returncode, ok.stdout), (0, expected), ok.stderr)
        trusted = self.root / "retained.pub"
        (self.root / "audit.pub").rename(trusted)
        (self.root / "audit.pub").write_bytes(lab.pub(Ed25519PrivateKey.generate()))
        self.assert_refused(self.export("--head", head))
        anchored = self.export("--public-key", str(trusted), "--head", head)
        self.assertEqual((anchored.returncode, anchored.stdout), (0, expected), anchored.stderr)

    def test_corrupt_last_record_never_releases_a_valid_prefix(self):
        self.append()
        head = self.append()
        with evidence.transaction(self.db) as conn:
            body, sig, wire = conn.execute("SELECT body,signature,wire FROM receipt WHERE seq=2").fetchone()
        for label, values in (("signature", (body, b"invalid", wire)),
                              ("body", (b"{}", sig, wire)),
                              ("wire commitment", (body, sig, b"{}")),
                              ("wire encoding", (body, sig, wire + b" "))):
            with self.subTest(label=label):
                with evidence.transaction(self.db, write=True) as conn:
                    conn.execute("UPDATE receipt SET body=?, signature=?, wire=? WHERE seq=2", values)
                self.assert_refused(self.export("--head", head))

    def test_anchor_detects_a_valid_truncated_chain_and_an_empty_one(self):
        self.append()
        self.append()
        for last_seq in (2, 1):
            with self.subTest(last_seq=last_seq):
                _, head = evidence.verify(self.db, self.key.public_key())
                with evidence.transaction(self.db, write=True) as conn:
                    conn.execute("DELETE FROM receipt WHERE seq=?", (last_seq,))
                # Default export enforces head.anchor.json and refuses truncation fail-closed.
                self.assert_refused(self.export())
                # Explicit --allow-unanchored skips the file anchor unless --head is supplied.
                unanchored = self.export("--allow-unanchored")
                self.assertEqual((unanchored.returncode, unanchored.stdout), (0, self.wires()), unanchored.stderr)
                self.assert_refused(self.export("--allow-unanchored", "--head", head))
        empty = self.export("--allow-unanchored", "--head", evidence.GENESIS)
        self.assertEqual((empty.returncode, empty.stdout), (0, b""), empty.stderr)

    def test_empty_snapshot_still_requires_an_ed25519_trust_anchor(self):
        (self.root / "audit.pub").write_bytes(lab.pub(ec.generate_private_key(ec.SECP256R1())))
        self.assert_refused(self.export("--head", evidence.GENESIS))

    def test_append_during_verification_stays_outside_the_anchored_export(self):
        self.append()
        head = self.append()
        before = self.wires()
        original = evidence.verified_record

        def append_while_reading(row, key, seq, previous):
            record = original(row, key, seq, previous)
            if seq == 1:
                self.append()  # A separate writer commits to the WAL while the reader is open.
            return record

        output = io.BytesIO()
        with patch.object(evidence, "verified_record", append_while_reading):
            result = evidence.export_verified(self.db, self.key.public_key(), output, expected_head=head)
        self.assertEqual(result, (2, head))
        self.assertEqual(output.getvalue(), before)
        self.assertEqual(evidence.verify(self.db, self.key.public_key())[0], 3)
        self.assert_refused(self.export("--head", head))

    def test_sync_anchor_refuses_live_receipt_truncation(self):
        self.append()
        self.append()
        evidence.sync_anchor(self.db, self.key)
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("DELETE FROM receipt WHERE seq = 2")
        with self.assertRaisesRegex(ValueError, "regressed below signed anchor"):
            evidence.sync_anchor(self.db, self.key)

    def test_a_resigned_anchor_does_not_export_without_the_retained_head(self):
        """TG-AUD-014: deleting the anchor and signing a truncated chain with the node key must not export."""
        self.append()
        retained = self.append()
        anchor = self.db.parent / evidence.ANCHOR_FILENAME
        anchor.unlink()
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("DELETE FROM receipt WHERE seq=2")
        evidence.sync_anchor(self.db, self.key)
        self.assert_refused(self.export())
        self.assert_refused(self.export("--head", retained))
        output = io.BytesIO()
        with self.assertRaisesRegex(ValueError, "out-of-band expected head"):
            evidence.export_verified(
                self.db, self.key.public_key(), output, anchor_path=anchor)
        kept = self.export("--allow-unanchored")
        self.assertEqual(kept.returncode, 0, kept.stderr)
