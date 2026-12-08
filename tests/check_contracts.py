"""Replay captured upstream contract samples. This test trusts only its fixture key."""

import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile

CONTRACTS = pathlib.Path(__file__).parent / "fixtures" / "contracts"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE = "https://github.com/Hunzee-VC/Nexus-Symbiote/attestation/inventory/v1"


def _no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def document(name):
    return json.loads(
        (CONTRACTS / name).read_bytes().decode("utf-8"),
        object_pairs_hook=_no_duplicate_keys,
    )


def assert_signed_subject(stem, subject_format):
    envelope = document(stem + ".dsse.json")
    assert envelope["payloadType"] == PAYLOAD_TYPE
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature, = envelope["signatures"]
    assert isinstance(signature.get("keyid"), str) and signature["keyid"], "missing DSSE signature keyid"
    signature = base64.b64decode(signature["sig"], validate=True)
    preamble = f"DSSEv1 {len(PAYLOAD_TYPE)} {PAYLOAD_TYPE} {len(payload)} ".encode()
    with tempfile.TemporaryDirectory(prefix="tatarus-contract-") as directory:
        directory = pathlib.Path(directory)
        message_file = directory / "pae"
        signature_file = directory / "signature"
        message_file.write_bytes(preamble + payload)
        signature_file.write_bytes(signature)
        subprocess.run([
            "openssl", "pkeyutl", "-verify", "-pubin", "-rawin",
            "-inkey", str(CONTRACTS / "symbiote-fixture.pub.pem"),
            "-in", str(message_file), "-sigfile", str(signature_file),
        ], check=True, capture_output=True, timeout=5)
    statement = json.loads(payload.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicateType"] == PREDICATE_TYPE
    name = stem + ".json"
    digest = hashlib.sha256((CONTRACTS / name).read_bytes()).hexdigest()
    assert statement["subject"] == [{"digest": {"sha256": digest}, "name": name}]
    assert statement["predicate"]["purpose"] == "generated"
    assert statement["predicate"]["subject_format"] == subject_format
    return statement["predicate"]


def check_symbiote():
    predicate = assert_signed_subject("symbiote-agentbom", "nexus-symbiote-aibom")
    assert predicate["content_profile"] == "nexus-symbiote/inventory-content/v1"
    assert predicate["content_digest"].startswith("sha256:")
    assert_signed_subject("symbiote-cyclonedx", "other")
    projection = document("symbiote-cyclonedx.json")
    assert projection["bomFormat"] == "CycloneDX"
    assert projection["specVersion"] == "1.7"


def check_shadowscan():
    clean = document("shadow-clean.json")
    finding = document("shadow-finding.json")
    incomplete = document("shadow-incomplete.json")
    for report in (clean, finding, incomplete):
        assert report["version"] == "0.1.4"
        assert report["finding_identity_schema"] == "shadowscan.finding-identity/v2"
        assert len(report["findings"]) == report["summary"]["total"]
    assert clean["summary"]["complete"] is True and clean["findings"] == []
    assert finding["summary"]["complete"] is True and finding["findings"][0]["shadow"] is True
    assert incomplete["summary"]["complete"] is False and incomplete["findings"][0]["shadow"] is True
    assert incomplete["summary"]["incomplete_reasons"] == {"subset-scan": 1}
    assert "invalid inventory" in (CONTRACTS / "shadow-invalid.stderr").read_text()
    assert (CONTRACTS / "shadow-card-stub.yaml").read_text().startswith("schema_version: 2\n")


if __name__ == "__main__":
    check_symbiote()
    check_shadowscan()
    print("Nexus tool fixture signatures, subjects, and report completeness passed.")
