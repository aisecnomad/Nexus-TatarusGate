"""Run the CI entry point with real peer-produced reviewed and generated envelopes."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nexus_symbiote import attestation
from nexus_symbiote.core.aibom import AIBOM
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.runtime import key_id, tool_definition_digest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parents[1] / "tests/fixtures/contracts"
REVISION = "a" * 40
PIN_VECTOR = HERE / "fixtures/reviewed-tool-pins.json"
WORKLOAD = "spiffe://eval.example/ns/tenant-a/sa/summary-service"
IMAGE = "sha256:" + "d" * 64
COMPILE = ("--tool-pins-for", WORKLOAD, "--image-digest", IMAGE, "--tools-list", "list.json")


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

    def invoke(self, *flags):
        return subprocess.run([
            sys.executable, "-I", str(HERE / "verify_reviewed.py"),
            "--inventory", "inventory", "--envelope", "envelope", "--cyclonedx", "cyclonedx", "--cyclonedx-envelope", "cyclonedx-envelope",
            "--public-key", "public",
            "--key-id", self.key_id, "--source-revision", REVISION, "--max-age-seconds", "3600", *flags,
        ], cwd=self.root, capture_output=True, timeout=10)

    def refused(self, *flags):
        result = self.invoke(*flags)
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

    def workload_inventory(self):
        native = json.loads(self.subject)
        server = native["components"][-1]
        server["properties"].update({"tatarusgate.workload_spiffe_id": WORKLOAD, "tatarusgate.image_digest": IMAGE})
        descriptors = json.loads(PIN_VECTOR.read_bytes())["served"]
        for definition in descriptors:
            name = definition["name"]
            ref = f"tool:{name}"
            server["tool_refs"].append(ref)
            native["components"].append({"bom_ref": ref, "component_type": "tool", "name": name,
                                         "mcp_server_ref": server["bom_ref"],
                                         "definition_hash_version": "rfc8785-jcs-v2",
                                         "definition_hash": tool_definition_digest(definition)})
        server["tool_count"] = len(descriptors)
        (self.root / "list.json").write_text(json.dumps({"tools": descriptors}))
        return native, server, descriptors

    def review_pair(self, native):
        (self.root / "inventory").write_text(json.dumps(native))
        exporter = CycloneDXGenerator(projection_version=3, spec_version="1.7")
        (self.root / "cyclonedx").write_bytes(exporter.generate_json(AIBOM.from_native(native)).encode())
        self.sign()
        self.sign_projection()

    def test_compile_three_registry_pins_from_reviewed_pair(self):
        native, _, descriptors = self.workload_inventory()
        self.review_pair(native)
        result = self.invoke(*COMPILE)
        self.assertEqual(result.returncode, 0, result.stderr)
        candidate = json.loads(result.stdout)["tool_pin_candidate"]
        self.assertEqual(candidate, json.loads(PIN_VECTOR.read_bytes())["tool_pin_candidate"])
        fixture = json.loads((FIXTURES / "symbiote-tool-pins/vectors.json").read_bytes())
        lookup = next(v for v in fixture["vectors"] if v["id"] == "minimal")
        self.assertEqual(candidate["tools"][0]["pin"]["digest"], lookup["pin"].removeprefix("sha256:"))
        (self.root / "list.json").write_text(json.dumps({"tools": list(reversed(descriptors))}))
        self.assertEqual(self.invoke(*COMPILE).stdout, result.stdout)

    def test_compile_refuses_other_target_and_individually_valid_evidence_for_another_revision(self):
        native, _, _ = self.workload_inventory()
        self.review_pair(native)
        self.refused("--tool-pins-for", WORKLOAD.replace("tenant-a", "tenant-b"), *COMPILE[2:])
        self.refused(*COMPILE[:3], "sha256:" + "e" * 64, *COMPILE[4:])
        self.sign_projection(revision="b" * 40)
        self.refused(*COMPILE)

    def test_partial_compile_options_and_unsafe_capture_files_emit_nothing(self):
        native, _, _ = self.workload_inventory()
        self.review_pair(native)
        for flags in (COMPILE[:2], COMPILE[2:], COMPILE[:4]):
            with self.subTest(flags=flags):
                result = self.invoke(*flags)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
        path = self.root / "list.json"
        path.unlink()
        path.symlink_to(self.root / "inventory")
        self.refused(*COMPILE)
        path.unlink()
        os.mkfifo(path)
        self.refused(*COMPILE)
        path.unlink()
        path.write_bytes(b" " * (2**20 + 1))
        self.refused(*COMPILE)

    def test_incomplete_ambiguous_or_stale_signed_pins_emit_nothing(self):
        native, server, _ = self.workload_inventory()
        other = dict(server, bom_ref="mcp-server:other", properties={}, tool_refs=["tool:lookup"], tool_count=1)
        for change in ("old scheme", "tool ownership", "missing reverse reference", "shared tool",
                       "duplicate name", "duplicate workload"):
            with self.subTest(change=change):
                candidate = deepcopy(native)
                components = candidate["components"]
                first_tool = components[-3]
                target = next(c for c in components if c["bom_ref"] == server["bom_ref"])
                if change == "old scheme":
                    first_tool["definition_hash_version"] = "rfc8785-jcs-v1"
                elif change == "tool ownership":
                    first_tool["mcp_server_ref"] = other["bom_ref"]
                elif change == "missing reverse reference":
                    target["tool_refs"].pop()
                elif change == "shared tool":
                    components.append(other)
                elif change == "duplicate name":
                    first_tool["name"] = components[-1]["name"]
                else:
                    components.append(dict(target, bom_ref=other["bom_ref"]))
                self.review_pair(candidate)
                self.refused(*COMPILE)

    def test_drift_partial_lists_unknown_fields_and_duplicate_json_refuse_the_entire_candidate(self):
        native, _, descriptors = self.workload_inventory()
        self.review_pair(native)
        cases = [
            {"tools": [*descriptors[:2], dict(descriptors[2], title="changed")]},
            {"tools": [*descriptors, descriptors[0]]}, {"tools": descriptors[1:]},
            {"tools": descriptors, "nextCursor": "another-page"},
            {"tools": [*descriptors, {"name": "extra"}]},
            {"tools": [dict(descriptors[0], icons=[]), *descriptors[1:]]},
            {"tools": [dict(descriptors[0], description=None), *descriptors[1:]]},
        ]
        for listing in cases:
            (self.root / "list.json").write_text(json.dumps(listing))
            self.refused(*COMPILE)
        good = json.dumps({"tools": descriptors})
        for bad in (good.replace('"name": "lookup"', '"name": "ignored", "name": "lookup"'),
                    good.replace('"sample": true', '"sample": 9007199254740992.0')):
            (self.root / "list.json").write_text(bad)
            self.refused(*COMPILE)
