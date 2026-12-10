"""Run the CI entry point with real peer-produced reviewed and generated envelopes."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nexus_symbiote import attestation
from nexus_symbiote.runtime import key_id

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "tests/fixtures/contracts"
REVISION = "a" * 40


class ReviewedInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key()
        (self.root / "public").write_bytes(public.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.key_id = key_id(public)
        self.subject = (FIXTURES / "symbiote-agentbom.json").read_bytes()
        (self.root / "inventory").write_bytes(self.subject)

        self.projection = (FIXTURES / "symbiote-cyclonedx.json").read_bytes()
        (self.root / "cyclonedx").write_bytes(self.projection)
        self.sign_projection()

    def sign(self, *, purpose="reviewed", age=0, revision=REVISION, projection=False, key=None):
        stamp = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=age)
        name = "cyclonedx" if projection else "inventory"
        statement = attestation.build_statement(
            (self.root / name).read_bytes(), name=name, purpose=purpose,
            signed_at=stamp, source_revision=revision)
        envelope = attestation.sign_statement(statement, [key or self.key])
        envelope_name = "cyclonedx-envelope" if projection else "envelope"
        (self.root / envelope_name).write_text(envelope.model_dump_json(by_alias=True))

    def sign_projection(self, **kwargs):
        self.sign(projection=True, **kwargs)

    def invoke(self):
        return subprocess.run([
            sys.executable, "-I", str(HERE / "verify_reviewed.py"),
            "--inventory", "inventory", "--envelope", "envelope", "--cyclonedx", "cyclonedx", "--cyclonedx-envelope", "cyclonedx-envelope",
            "--public-key", "public",
            "--key-id", self.key_id, "--source-revision", REVISION, "--max-age-seconds", "3600",
        ], cwd=self.root, capture_output=True, timeout=10)

    def refused(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr.strip(), b"AgentBOM review verification refused")

    def test_reviewed_native_inventory_only_emits_facts(self):
        self.sign()
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        facts = json.loads(result.stdout)
        self.assertEqual(facts, {
            "source_revision": REVISION, "signer_key_id": self.key_id,
            "inventory_sha256": hashlib.sha256(self.subject).hexdigest(),
            "envelope_sha256": hashlib.sha256((self.root / "envelope").read_bytes()).hexdigest(),
            "cyclonedx_sha256": hashlib.sha256(self.projection).hexdigest(),
            "cyclonedx_envelope_sha256": hashlib.sha256((self.root / "cyclonedx-envelope").read_bytes()).hexdigest(),
            "content_digest": "sha256:10606c7504edd43c4ad0ce70626e6c349e28b55157e858976a57e9902771cbba",
        })

    def test_generated_wrong_revision_and_expired_reviews_refused(self):
        for case in ({"purpose": "generated"}, {"revision": None}, {"revision": "b" * 40}, {"age": 7200}):
            with self.subTest(case=case):
                self.sign(**case)
                self.refused()

    def test_signed_projection_is_insufficient(self):
        self.subject = (FIXTURES / "symbiote-cyclonedx.json").read_bytes()
        (self.root / "inventory").write_bytes(self.subject)
        self.sign()
        self.refused()

    def test_changed_unsigned_and_wrong_key_refused(self):
        self.refused()
        self.sign()
        (self.root / "inventory").write_bytes(self.subject + b"\n")
        self.refused()
        (self.root / "inventory").write_bytes(self.subject)
        self.key_id = "0" * 64
        self.refused()

    def test_projection_requires_its_own_review_for_the_same_revision(self):
        self.sign()
        (self.root / "cyclonedx-envelope").unlink()
        self.refused()
        for options in ({"purpose": "generated"}, {"revision": "b" * 40},
                        {"age": 7200}, {"key": Ed25519PrivateKey.generate()}):
            with self.subTest(case=tuple(options)):
                self.sign_projection(**options)
                self.refused()

    def test_individually_signed_changed_projection_cannot_be_substituted(self):
        self.sign()
        changed = json.loads(self.projection)
        changed["metadata"]["component"]["name"] = "different-reviewed-agent"
        (self.root / "cyclonedx").write_text(json.dumps(changed, indent=2))
        self.refused()  # Exact-byte signature no longer matches.
        self.sign_projection()
        self.refused()  # Both reviews now verify but the documents disagree.

    def test_fifo_does_not_block(self):
        self.sign()
        (self.root / "inventory").unlink()
        os.mkfifo(self.root / "inventory")
        self.refused()
