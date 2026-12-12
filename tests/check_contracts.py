"""Fail closed on missing contract data and replay the pinned Phase 0 captures."""

import base64
import hashlib
import json
import pathlib
import re
import subprocess
import tempfile

CONTRACTS = pathlib.Path(__file__).resolve().parent / "fixtures" / "contracts"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE_TYPE = "https://github.com/Hunzee-VC/Nexus-Symbiote/attestation/inventory/v1"
FIXTURE_KEY_ID = "6054c0c2cece66490337e49b552e06b8ca49853d8d32aeb3ce86328d4bbb9eaf"

# A directory walk alone cannot detect a removed fixture and its manifest.
# Each reviewed corpus must still be present even when another lane consumes it.
REQUIRED = {
    ".": ("input/.mcp.json", "input/clean.md", "input/invalid-inventory.yaml",
          "input/unrelated-card.yaml", "shadow-card-stub.yaml", "shadow-clean.json",
          "shadow-finding.json", "shadow-incomplete.json", "shadow-invalid.stderr",
          "symbiote-agentbom.dsse.json", "symbiote-agentbom.json", "symbiote-cyclonedx.dsse.json",
          "symbiote-cyclonedx.json", "symbiote-fixture.pub.pem"),
    "jcs": ("vectors.json",),
    "reference-receipts": ("reference-audit.pub.pem", "reference-receipts.jsonl"),
    "shadowscan": ("capability-card-v2.json", "findings-contract-suite.json"),
    "symbiote": ("tool-definition-rfc8785-jcs-v2.json",),
    "symbiote-receipts": ("chain.jsonl", "expected.json"),
    "symbiote-tool-pins": ("vectors.json",),
    "tatarus-canon": ("number-rule-vectors.json", "strict-json-vectors.json"),
    "tatarus-registry": ("PROVENANCE.md", "registry-v1.dsse.json", "registry-v2.dsse.json",
                         "trust-roots.json"),
    "untrusted-headers": ("policy.json",),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def check_manifests():
    require(CONTRACTS.is_dir() and not CONTRACTS.is_symlink(), "missing contract directory")
    present = set()
    for path in CONTRACTS.rglob("*"):
        require(not path.is_symlink(), "symlink in contract corpus")
        if path.is_dir():
            continue
        require(path.is_file(), "non-regular contract file")
        if path.name not in ("PROVENANCE.md", "README.md"):
            present.add(path)
    expected = set()
    for directory, names in REQUIRED.items():
        root = CONTRACTS / directory
        manifest = root / "SHA256SUMS"
        expected.add(manifest)
        remaining = set(names)
        for line in manifest.read_text(encoding="ascii").splitlines():
            match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
            require(match is not None and match[2] in remaining, "unknown or duplicate manifest entry")
            digest, name = match.groups()
            remaining.remove(name)
            path = root / name
            require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, "fixture digest mismatch")
            if path.name not in ("PROVENANCE.md", "README.md"):
                expected.add(path)
        require(not remaining, "incomplete contract manifest")
    require(present == expected, "unreviewed contract data")
    return len(present) - len(REQUIRED)


def _no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON object key")
        obj[key] = value
    return obj


def _invalid_constant(_):
    raise ValueError("non-finite JSON value")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                      parse_constant=_invalid_constant)


def document(name):
    return decode((CONTRACTS / name).read_bytes())


def signed_subject(stem, subject_format):
    envelope = document(stem + ".dsse.json")
    require(envelope.keys() == {"payloadType", "payload", "signatures"}
            and envelope["payloadType"] == PAYLOAD_TYPE, "unexpected DSSE envelope")
    payload = base64.b64decode(envelope["payload"], validate=True)
    signature, = envelope["signatures"]
    require(signature.keys() == {"keyid", "sig"} and signature["keyid"] == FIXTURE_KEY_ID,
            "unexpected DSSE signer")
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
    statement = decode(payload)
    require(statement["_type"] == "https://in-toto.io/Statement/v1"
            and statement["predicateType"] == PREDICATE_TYPE, "wrong statement type")
    name = stem + ".json"
    digest = hashlib.sha256((CONTRACTS / name).read_bytes()).hexdigest()
    require(statement["subject"] == [{"digest": {"sha256": digest}, "name": name}],
            "signed subject mismatch")
    predicate = statement["predicate"]
    require(predicate["purpose"] == "generated" and predicate["subject_format"] == subject_format,
            "unexpected attestation purpose or subject format")
    return predicate


def check_symbiote():
    public = subprocess.run([
        "openssl", "pkey", "-pubin", "-in", str(CONTRACTS / "symbiote-fixture.pub.pem"),
        "-outform", "DER",
    ], check=True, capture_output=True, timeout=5).stdout
    require(hashlib.sha256(public).hexdigest() == FIXTURE_KEY_ID, "wrong fixture public key")
    predicate = signed_subject("symbiote-agentbom", "nexus-symbiote-aibom")
    require(predicate["content_profile"] == "nexus-symbiote/inventory-content/v1"
            and re.fullmatch("sha256:[0-9a-f]{64}", predicate["content_digest"]),
            "invalid inventory digest profile")
    signed_subject("symbiote-cyclonedx", "other")
    projection = document("symbiote-cyclonedx.json")
    require(projection["bomFormat"] == "CycloneDX" and projection["specVersion"] == "1.7",
            "wrong projection format")


def check_shadowscan():
    for case, count, complete in (("clean", 0, True), ("finding", 1, True), ("incomplete", 1, False)):
        report = document(f"shadow-{case}.json")
        summary = report["summary"]
        require(report["version"] == "0.1.4"
                and report["finding_identity_schema"] == "shadowscan.finding-identity/v2",
                "unexpected scan profile")
        require(summary["complete"] is complete and type(summary["total"]) is int
                and isinstance(report["findings"], list)
                and len(report["findings"]) == summary["total"] == count
                and all(item["shadow"] is True for item in report["findings"]),
                "scan completeness or findings mismatch")
        if not complete:
            require(summary["incomplete_reasons"] == {"subset-scan": 1}, "wrong incomplete reason")
    require("invalid inventory" in (CONTRACTS / "shadow-invalid.stderr").read_text(),
            "missing invalid inventory diagnostic")
    require((CONTRACTS / "shadow-card-stub.yaml").read_text().startswith("schema_version: 2\n"),
            "unexpected card version")


def check_discovery_vectors():
    # Pin the expected outcomes independently of the authored inputs. The
    # governance integration feeds these same cases through its findings API.
    expected = {
        "exit_0_clean": (0, 0, False),
        "exit_1_setup_error": (1, 0, False),
        "exit_2_unclassified_must_not_hold": (2, 0, False),
        "exit_2_stale_inventory_must_not_hold": (2, 0, False),
        "exit_2_unattested_runtime_identity_must_not_hold": (2, 0, False),
        "exit_2_valid_unregistered_mesh_workload_holds": (2, 1, False),
        "exit_3_incomplete_scan_freezes_but_holds_nothing": (3, 0, True),
    }
    for case in document("shadowscan/findings-contract-suite.json")["cases"]:
        name = case["name"]
        require(name in expected, "unknown or duplicate discovery case")
        code, holds, frozen = expected.pop(name)
        report = case["report"]
        require(type(report["exit_code"]) is int and report["exit_code"] == code
                and type(case["expect_holds"]) is int and case["expect_holds"] == holds
                and case["expect_frozen"] is frozen, "incorrect discovery expectation")
    require(not expected, "missing discovery case")


if __name__ == "__main__":
    count = check_manifests()
    check_symbiote()
    check_shadowscan()
    check_discovery_vectors()
    print(f"Verified {count} fixture files, both signed inventories and all four ShadowScan captures.")
