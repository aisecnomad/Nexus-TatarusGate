"""Verify the OMS signer fixture and the real pre-mint callback boundary."""

import base64
import hashlib
import json
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

from tatarusgate_hooks import admission, rules
from tatarusgate_hooks.skills import ActivationError


FIXTURE = Path(__file__).parent / "fixtures" / "approved_skill"


def report():
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "skillspector", "version": "2.13.8"}},
        "results": [],
        "invocations": [{
            "executionSuccessful": True,
            "properties": {"analysisCompleteness": {
                "isComplete": True, "status": "complete", "coveragePercent": 100,
                "fullyInspectedFiles": 1, "partiallyInspectedFiles": 0,
                "entirelyUninspectedFiles": 0, "ledgerExceptionCount": 0,
                "scopeExclusionCount": 0, "limitationCount": 0, "notificationsTruncated": False,
            }},
        }],
    }]}


class ManagedAdmission(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "SKILL.md"
        self.content = (FIXTURE / "safe" / "SKILL.md").read_bytes()
        self.file.write_bytes(self.content)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.key = (FIXTURE / "publisher.pem").read_bytes()
        self.sig = (FIXTURE / "safe.sig.json").read_bytes()
        self.records = []
        self.minted = []
        self.scans = []
        self.review, self.evidence = self.prepare(json.dumps(report()).encode())

    def prepare(self, data, scanner=("skillspector", "2.13.8")):
        def scan(files):
            self.assertEqual(files, {"SKILL.md": self.content})
            self.scans.append(files)
            return data
        return admission.prepare("shop", "safe", "vendor", self.key, self.fd,
                                 self.sig, scan=scan, scanner=scanner)

    def activate(self, *, tenant="shop", persist=True, rule_sources=None):
        def record(event):
            self.records.append(event)
            return persist

        return admission.start_session(
            tenant, {"safe": self.review}, {"vendor": self.key},
            {"safe": (self.fd, self.evidence)}, rule_sources or {}, record,
            lambda packages, normalized: self.minted.append((packages, normalized)),
        )

    def refused(self, **kwargs):
        with self.assertRaises(ActivationError):
            self.activate(**kwargs)
        self.assertEqual(self.minted, [])

    def test_verified_snapshot_and_receipt_then_fail_closed_on_reload(self):
        self.activate()
        self.assertEqual(self.records[0].expected, self.records[0].observed)
        self.assertTrue(self.records[0].allowed)
        snapshot, _ = self.minted.pop()
        self.file.write_bytes(self.content + b"!")
        self.assertEqual(snapshot["safe"]["SKILL.md"], self.content)
        self.refused()
        self.assertFalse(self.records[-1].allowed)
        self.assertIsNone(self.records[-1].observed)

    def test_signer_ignored_files_are_still_rejected(self):
        (self.root / ".gitignore").write_bytes(b"unreviewed")
        self.refused()

    def test_tenant_report_signature_and_independent_review_are_required(self):
        self.refused(tenant="another")
        self.refused(persist=False)
        original = self.evidence
        self.evidence = replace(original, report=original.report + b" ")
        self.refused()
        self.evidence = replace(original, signature=b"")
        self.refused()
        self.evidence = original
        self.review = replace(self.review, directory_sha256="0" * 64)
        self.refused()
        with self.assertRaises(ActivationError):
            admission.start_session("shop", {}, {"vendor": self.key},
                                    {"safe": (self.fd, self.evidence)}, {}, self.records.append,
                                    lambda *args: self.minted.append(args))
        self.assertEqual(self.minted, [])

    def test_corrupt_signature_and_wrong_publisher_never_reach_scanner(self):
        obj = json.loads(self.sig)
        signed = obj["dsseEnvelope"]["signatures"][0]
        raw = bytearray(base64.b64decode(signed["sig"]))
        raw[-1] ^= 1
        signed["sig"] = base64.b64encode(raw).decode("ascii")
        self.sig = json.dumps(obj).encode()
        with self.assertRaises(ActivationError):
            self.prepare(self.evidence.report)
        # Non-canonical base64 (embedded newline/whitespace) must also be refused.
        obj_ws = json.loads(self.evidence.signature)
        obj_ws["dsseEnvelope"]["signatures"][0]["sig"] += "\n"
        self.sig = json.dumps(obj_ws).encode()
        with self.assertRaises(ActivationError):
            self.prepare(self.evidence.report)
        self.sig = self.evidence.signature
        self.refused_signature_variants()
        self.key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaises(ActivationError):
            self.prepare(self.evidence.report)
        self.refused()
        self.assertEqual(len(self.scans), 1)

    def refused_signature_variants(self):
        """Pin the canonical-base64 rule: bytes that still verify must not be accepted."""
        signed = json.loads(self.evidence.signature)["dsseEnvelope"]["signatures"][0]["sig"]
        # The fixture signature is padded with "==", so its last character carries four
        # unused bits. Setting one keeps the decoded bytes (and the signature) identical
        # while the text is non-canonical. strict-padding decoders accept it; ours must not.
        self.assertTrue(signed.endswith("=="), "fixture no longer has trailing slack")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        last = alphabet.index(signed[-3])
        self.assertEqual(last & 0x0F, 0, "fixture is not canonical")
        loose = signed[:-3] + alphabet[last | 0x01] + "=="
        self.assertNotEqual(loose, signed)
        self.assertEqual(base64.b64decode(loose, validate=True),
                         base64.b64decode(signed, validate=True))
        for field, value in (("sig", loose), ("sig", None), ("sig", 7),
                             ("payload", None), ("payload", 7), ("payload", [])):
            obj = json.loads(self.evidence.signature)
            envelope = obj["dsseEnvelope"]
            if field == "sig":
                envelope["signatures"][0]["sig"] = value
            else:
                envelope["payload"] = value
            self.sig = json.dumps(obj).encode()
            with self.assertRaises(ActivationError, msg=f"{field}={value!r}"):
                self.prepare(self.evidence.report)
        self.sig = self.evidence.signature

    def test_scan_errors_partial_reports_and_findings_cannot_produce_a_review(self):
        for field, value in [
            ("fullyInspectedFiles", 0), ("fullyInspectedFiles", True),
            ("coveragePercent", 98), ("scopeExclusionCount", 1),
            ("isComplete", False), ("status", "complete_with_caveats"),
            ("notificationsTruncated", True),
        ]:
            obj = report()
            invocation = obj["runs"][0]["invocations"][0]
            invocation["properties"]["analysisCompleteness"][field] = value
            with self.subTest(field=field), self.assertRaises(ActivationError):
                self.prepare(json.dumps(obj).encode())
        unsuccessful = report()
        unsuccessful["runs"][0]["invocations"][0]["executionSuccessful"] = False
        findings = report()
        findings["runs"][0]["results"].append({"level": "warning"})
        for bad in [b"{}", b"not JSON", json.dumps(unsuccessful).encode(),
                    json.dumps(findings).encode(), b'{"runs":[],"runs":[]}',
                    self.evidence.report.replace(b'"results": []', b'"results": [1], "results": []')]:
            with self.assertRaises(ActivationError):
                self.prepare(bad)

    def test_second_scanner_must_cover_every_digest(self):
        doc = report()
        run = doc["runs"][0]
        run["tool"]["driver"] = {"name": "independent", "version": "1.2"}
        run["invocations"] = [{"executionSuccessful": True}]
        scanner = ("independent", "1.2")
        with self.assertRaises(ActivationError):
            self.prepare(json.dumps(doc).encode(), scanner)
        artifact = {"location": {"uri": "SKILL.md"}, "hashes": {"sha-256": "0" * 64}}
        run["artifacts"] = [artifact]
        with self.assertRaises(ActivationError):
            self.prepare(json.dumps(doc).encode(), scanner)
        artifact["hashes"]["sha-256"] = hashlib.sha256(self.content).hexdigest()
        self.review, self.evidence = self.prepare(json.dumps(doc).encode(), scanner)
        run["invocations"][0]["properties"] = {"analysisCompleteness": {"isComplete": False}}
        with self.assertRaises(ActivationError):
            self.prepare(json.dumps(doc).encode(), scanner)
        self.activate()
        self.assertEqual(len(self.minted), 1)

    def test_existing_rule_gate_still_blocks_mint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                (Path(tmp) / "AGENTS.md").write_bytes(b"changed")
                self.refused(rule_sources={"AGENTS.md": (root, rules.prepare_rule(b"reviewed").pins)})
            finally:
                os.close(root)

    def test_missing_scanner_and_unavailable_report_fail(self):
        with self.assertRaises(ActivationError):
            admission.skillspector(self.root / "missing", {"SKILL.md": self.content})
        with self.assertRaises(ActivationError):
            self.prepare(b"")
