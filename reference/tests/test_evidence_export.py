"""Exercise the public receipt export and its SQLite snapshot boundary."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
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

    def test_recover_anchor_if_forward_advances_after_crash_and_refuses_tampering(self):
        anchor_path = self.db.parent / evidence.ANCHOR_FILENAME
        # Commit receipt 1 and sync anchor, then simulate a crash after committing
        # receipt 2 to SQLite before head.anchor.json could be updated.
        with evidence.anchored_transaction(self.db, self.key) as conn:
            first_head = evidence.append(conn, self.key, {"reason": "first"})
        anchor1 = evidence.read_anchor(anchor_path, self.key.public_key())
        self.assertEqual((anchor1["seq"], anchor1["head"]), (1, first_head))

        with evidence.transaction(self.db, write=True) as conn:
            second_head = evidence.append(conn, self.key, {"reason": "second"})
        # Anchor still points to seq=1 while verified chain is at seq=2 extending first_head.
        anchor_stale = evidence.read_anchor(anchor_path, self.key.public_key())
        self.assertEqual((anchor_stale["seq"], anchor_stale["head"]), (1, first_head))
        self.assertEqual(evidence.recover_anchor_if_forward(self.db, self.key), (2, second_head))
        anchor2 = evidence.read_anchor(anchor_path, self.key.public_key())
        self.assertEqual((anchor2["seq"], anchor2["head"]), (2, second_head))

        # Truncation below anchor must still be refused by recover_anchor_if_forward.
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("DELETE FROM receipt WHERE seq = 2")
        with self.assertRaisesRegex(ValueError, "regressed below signed anchor"):
            evidence.recover_anchor_if_forward(self.db, self.key)

        # Equivocation (re-appending a different seq=2 receipt with a different head)
        # must also be refused.
        with evidence.transaction(self.db, write=True) as conn:
            evidence.append(conn, self.key, {"reason": "equivocated"})
        with self.assertRaisesRegex(ValueError, "diverged from signed anchor"):
            evidence.recover_anchor_if_forward(self.db, self.key)

    def test_anchor_rejects_non_canonical_base64_signature_bits(self):
        import base64
        import json

        with evidence.anchored_transaction(self.db, self.key) as conn:
            evidence.append(conn, self.key, {"reason": "canonical_check"})
        anchor_path = self.db.parent / evidence.ANCHOR_FILENAME
        doc = json.loads(anchor_path.read_bytes())
        sig = doc["signature"]
        # 64-byte standard base64 ends with "==" and the character before "=="
        # has 4 unused trailing bits. Flipping an unused bit decodes to the same
        # 64 bytes under non-canonical decoders and must be refused.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx = alphabet.index(sig[-3])
        malleated = sig[:-3] + alphabet[idx ^ 1] + sig[-2:]
        self.assertEqual(base64.b64decode(malleated), base64.b64decode(sig))
        doc["signature"] = malleated
        anchor_path.write_bytes(json.dumps(doc).encode("utf-8"))
        with self.assertRaisesRegex(ValueError, "non-canonical"):
            evidence.read_anchor(anchor_path, self.key.public_key())

    def test_anchor_refuses_active_tampering_enforces_idp_revocation_and_reads_ro_dir(self):
        anchor_path = self.db.parent / evidence.ANCHOR_FILENAME
        with evidence.anchored_transaction(
            self.db, self.key, allow_active_change=True, allow_revoked_change=True
        ) as conn:
            conn.execute("INSERT OR REPLACE INTO active(singleton, generation, id) VALUES (1, 1, 'a0')")
            evidence.append(conn, self.key, {"reason": "idp_revocation", "txn": "del-00000000-0000-4000-8000-000000000001"})
            conn.execute("INSERT INTO revoked(txn) VALUES (?)", ("del-00000000-0000-4000-8000-000000000001",))

        # 1. Same-generation active route equivocation must be refused even with allow_active_change=True (`R2-H8`).
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("UPDATE active SET id='forged' WHERE singleton=1")
        with self.assertRaisesRegex(ValueError, "strictly advance"):
            evidence.sync_anchor(self.db, self.key, allow_active_change=True)
        with self.assertRaisesRegex(ValueError, "differs from signed external anchor"):
            evidence.sync_anchor(self.db, self.key)

        # Restore active and test deleting an IdP revocation row must fail closed (`R2-H8`).
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("UPDATE active SET id='a0' WHERE singleton=1")
            conn.execute("DELETE FROM revoked")
        with self.assertRaisesRegex(ValueError, "missing signed revocation"):
            evidence.sync_anchor(self.db, self.key)
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("INSERT INTO revoked(txn) VALUES (?)", ("del-00000000-0000-4000-8000-000000000001",))

        # 2. verify() succeeds against a read-only directory without writable lock file (`R2-L7`).
        lock_file = anchor_path.with_suffix(".lock")
        if lock_file.exists():
            lock_file.unlink()
        self.db.parent.chmod(0o555)
        try:
            count, _ = evidence.verify(self.db, self.key.public_key(), anchor_path=anchor_path)
            self.assertEqual(count, 1)
        finally:
            self.db.parent.chmod(0o755)

    def test_anchored_transaction_rolls_back_invariant_violations_and_rejects_symlink_lock_and_gaps(self):
        anchor_path = self.db.parent / evidence.ANCHOR_FILENAME
        lock_path = anchor_path.with_suffix(".lock")
        with evidence.anchored_transaction(self.db, self.key, allow_active_change=True) as conn:
            conn.execute("INSERT OR REPLACE INTO active(singleton, generation, id) VALUES (1, 1, 'a0')")
            evidence.append(conn, self.key, {"reason": "seed"})

        # Mutating active without allow_active_change must roll back SQLite instead of committing stale state.
        with self.assertRaisesRegex(ValueError, "active route differs"):
            with evidence.anchored_transaction(self.db, self.key) as conn:
                conn.execute("UPDATE active SET id='rolled-back' WHERE singleton=1")
                evidence.append(conn, self.key, {"reason": "must_rollback"})
        with evidence.transaction(self.db) as conn:
            self.assertEqual(conn.execute("SELECT id FROM active WHERE singleton=1").fetchone()[0], "a0")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipt").fetchone()[0], 1)

        # Gaps (seq > COUNT(*)) must fail closed in sync_anchor.
        with evidence.transaction(self.db, write=True) as conn:
            row = conn.execute("SELECT body,signature,wire FROM receipt WHERE seq=1").fetchone()
            conn.execute("INSERT INTO receipt VALUES (2, ?, ?, ?)", row)
            conn.execute("DELETE FROM receipt WHERE seq=1")
        with self.assertRaisesRegex(ValueError, "gaps or inconsistent row count"):
            evidence.sync_anchor(self.db, self.key)

        # Symlink lock file must be refused by both exclusive and shared lock helpers.
        target = self.db.parent / "victim"
        target.write_bytes(b"")
        if lock_path.exists():
            lock_path.unlink()
        lock_path.symlink_to(target)
        try:
            with self.assertRaises(OSError):
                evidence.sync_anchor(self.db, self.key)
            with self.assertRaises(OSError):
                evidence.verify(self.db, self.key.public_key(), anchor_path=anchor_path)
        finally:
            lock_path.unlink()

    def test_crash_recovery_only_seals_revocations_with_signed_receipts(self):
        anchor = self.db.parent / evidence.ANCHOR_FILENAME
        original = anchor.read_bytes()
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("INSERT INTO revoked(txn) VALUES ('t1'), ('t2')")
            head = evidence.append(conn, self.key, {"reason": "local_revocation", "txn": "t1"})
        with self.assertRaisesRegex(ValueError, "unsigned revocation entries"):
            evidence.recover_anchor_if_forward(self.db, self.key)
        self.assertEqual(anchor.read_bytes(), original)
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("DELETE FROM revoked WHERE txn='t2'")
        self.assertEqual(evidence.recover_anchor_if_forward(self.db, self.key), (1, head))

    def test_anchor_refuses_injected_revoked_rows_forged_receipts_and_missing_anchor_on_live_tx(self):
        # CA-H3: SQLite-only tampering injecting an extra row into `revoked` must
        # NOT be silently re-signed by normal anchored_transaction or sync_anchor.
        anchor_path = self.db.parent / evidence.ANCHOR_FILENAME
        bogus_txn = "del-00000000-0000-4000-8000-000000009999"
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("INSERT INTO revoked(txn) VALUES (?)", (bogus_txn,))
        with self.assertRaisesRegex(ValueError, "revoked set differs"):
            with evidence.anchored_transaction(self.db, self.key) as conn:
                evidence.append(conn, self.key, {"reason": "allow", "txn": "t1"})
        with evidence.transaction(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipt").fetchone()[0], 0)
        with self.assertRaisesRegex(ValueError, "unsigned revocation entries"):
            evidence.sync_anchor(self.db, self.key, allow_revoked_change=True)

        # Even if the SQLite-only attacker inserts a forged revocation receipt row
        # with an invalid signature, _sync_anchor_locked verifies the signature and fails.
        with evidence.transaction(self.db, write=True) as conn:
            tail_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) FROM receipt").fetchone()[0]
            forged_body = json.dumps({"reason": "local_revocation", "txn": bogus_txn}).encode("utf-8")
            conn.execute(
                "INSERT INTO receipt VALUES (?, ?, ?, ?)",
                (tail_seq + 1, forged_body, b"\x00" * 64, b"{}"),
            )
        with self.assertRaises(InvalidSignature):
            evidence.sync_anchor(self.db, self.key, allow_revoked_change=True)

        # Clean up tampered rows and verify deleting head.anchor.json causes live
        # anchored_transaction to fail closed without mutating SQLite.
        with evidence.transaction(self.db, write=True) as conn:
            conn.execute("DELETE FROM receipt WHERE seq > 0")
            conn.execute("DELETE FROM revoked")
        anchor_path.unlink()
        with self.assertRaisesRegex(ValueError, "missing external evidence anchor"):
            with evidence.anchored_transaction(self.db, self.key) as conn:
                evidence.append(conn, self.key, {"reason": "allow", "txn": "t2"})
        self.assertFalse(anchor_path.exists())
        with evidence.transaction(self.db) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM receipt").fetchone()[0], 0)
