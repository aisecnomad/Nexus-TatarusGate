"""Admission and reload of publisher-signed skills in cooperative hosts.

Trusted inputs are the authenticated tenant, publisher anchors, scanner and
the current signed Registry's complete activation plan. Never let the agent
supply these inputs. A scan or a signature alone confers no authority.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import rules, skills
from .skills import ActivationError

MAX_REPORT = 2 << 20
MAX_SIGNATURE = 512 << 10
_PAYLOAD = "application/vnd.in-toto+json"
_DEFAULT = ("skillspector", "2.13.8")
type Files = Mapping[str, bytes]


def _require(condition: bool) -> None:
    if not condition:
        raise ActivationError("unverified skill evidence")


def _unique(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _invalid(number: str):
    raise ActivationError("invalid JSON number")


def _parse(raw: bytes, maximum: int) -> dict:
    _require(type(raw) is bytes and 0 < len(raw) <= maximum)
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)
    _require(type(obj) is dict)
    return obj


def _only(items: list) -> dict:
    _require(type(items) is list and len(items) == 1 and type(items[0]) is dict)
    return items[0]


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _valid_digest(text: str) -> bool:
    return isinstance(text, str) and re.fullmatch("[a-f0-9]{64}", text) is not None


def _manifest(name: str, bundle: bytes, anchor: bytes) -> dict[str, str]:
    """OpenSSF Model Signing v1 file profile, detached P-256 key only."""
    obj = _parse(bundle, MAX_SIGNATURE)
    _require(obj["mediaType"] == "application/vnd.dev.sigstore.bundle.v0.3+json")
    _require(set(obj) == {"mediaType", "verificationMaterial", "dsseEnvelope"})
    key = serialization.load_pem_public_key(anchor)
    _require(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1))
    pem = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    _require(obj["verificationMaterial"] == {"publicKey": {"hint": _digest(pem)}, "tlogEntries": []})
    envelope = obj["dsseEnvelope"]
    _require(set(envelope) == {"payloadType", "signatures", "payload"})
    _require(envelope["payloadType"] == _PAYLOAD)
    signed = _only(envelope["signatures"])
    _require(set(signed) == {"keyid", "sig"} and signed["keyid"] == "")
    sig_b64 = signed["sig"]
    payload_b64 = envelope["payload"]
    _require(isinstance(sig_b64, str) and isinstance(payload_b64, str))
    signature = base64.b64decode(sig_b64, validate=True)
    payload = base64.b64decode(payload_b64, validate=True)
    _require(base64.b64encode(signature).decode("ascii") == sig_b64)
    _require(base64.b64encode(payload).decode("ascii") == payload_b64)
    prefix = f"DSSEv1 {len(_PAYLOAD)} {_PAYLOAD} {len(payload)} ".encode("ascii")
    key.verify(signature, prefix + payload, ec.ECDSA(hashes.SHA256()))

    statement = _parse(payload, MAX_SIGNATURE)
    _require(statement["_type"] == "https://in-toto.io/Statement/v1")
    _require(statement["predicateType"] == "https://model_signing/signature/v1.0")
    subject = _only(statement["subject"])
    _require(subject["name"] == name)
    predicate = statement["predicate"]
    config = predicate["serialization"]
    _require(config["method"] == "files" and config["hash_type"] == "sha256")
    _require(config["allow_symlinks"] is False)
    resources = predicate["resources"]
    _require(isinstance(resources, list) and 1 <= len(resources) <= skills.MAX_ENTRIES)
    root = hashlib.sha256()
    pins = {}
    for resource in resources:
        path, digest = resource["name"], resource["digest"]
        skills._relative_parts(path)
        _require(path.isprintable() and "\\" not in path and path not in pins)
        _require(resource["algorithm"] == "sha256" and _valid_digest(digest))
        pins[path] = digest
        root.update(bytes.fromhex(digest))
    _require("SKILL.md" in pins and subject["digest"] == {"sha256": root.hexdigest()})
    # Never apply the signer's ignore_paths to disk. The loader compares
    # the complete directory against this exact set, including hidden files.
    return pins


def _completed(raw: bytes, scanner: tuple[str, str], pins: Mapping[str, str]) -> None:
    doc = _parse(raw, MAX_REPORT)
    _require(doc["version"] == "2.1.0")
    run = _only(doc["runs"])
    driver = run["tool"]["driver"]
    _require((driver["name"], driver["version"]) == scanner)
    _require(run["results"] == [] and not run.get("externalPropertyFileReferences"))
    _require(not doc.get("inlineExternalProperties"))
    invocation = _only(run["invocations"])
    _require(invocation["executionSuccessful"] is True)
    _require(not invocation.get("toolExecutionNotifications"))
    _require(not invocation.get("toolConfigurationNotifications"))
    if "exitCode" in invocation:
        _require(type(invocation["exitCode"]) is int and invocation["exitCode"] == 0)
    properties = invocation.get("properties", {})
    _require(isinstance(properties, dict))
    if scanner == _DEFAULT or "analysisCompleteness" in properties:
        info = properties["analysisCompleteness"]
        _require(info["isComplete"] is True and info["status"] == "complete")
        _require(info["coveragePercent"] == 100 and info["notificationsTruncated"] is False)
        _require(type(info["fullyInspectedFiles"]) is int and info["fullyInspectedFiles"] == len(pins))
        for counter in ("partiallyInspectedFiles", "entirelyUninspectedFiles",
                        "ledgerExceptionCount", "scopeExclusionCount", "limitationCount"):
            _require(type(info[counter]) is int and info[counter] == 0)
    if scanner != _DEFAULT:
        # Only accept an alternate trusted runner with a hash for every file.
        artifacts = run["artifacts"]
        _require(isinstance(artifacts, list) and len(artifacts) == len(pins))
        _require({a["location"]["uri"]: a["hashes"]["sha-256"] for a in artifacts} == pins)


@dataclass(frozen=True, slots=True)
class Review:
    """Store the entire value in the signed Registry after independent review."""

    tenant: str
    name: str
    publisher: str
    anchor_sha256: str
    directory_sha256: str
    signature_sha256: str
    scanner: tuple[str, str]
    report_sha256: str


@dataclass(frozen=True, slots=True)
class Evidence:
    signature: bytes = field(repr=False)
    report: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class Receipt:
    tenant: str
    name: str
    expected: str
    observed: str | None
    allowed: bool


def _directory(pins: Mapping[str, str]) -> str:
    # Bind paths as well as bytes. OMS's aggregate subject alone omits paths.
    return _digest(json.dumps(sorted(pins.items()), separators=(",", ":")).encode("ascii"))


def _validated(name: str, bundle: bytes, key: bytes) -> dict[str, str]:
    try:
        _require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", name) is not None)
        return _manifest(name, bundle, key)
    except (KeyError, TypeError, ValueError, RecursionError, InvalidSignature, UnsupportedAlgorithm):
        raise ActivationError("publisher verification failed") from None


def _review(tenant: str, name: str, publisher: str, key: bytes, evidence: Evidence,
            scanner: tuple[str, str], pins: Mapping[str, str]) -> Review:
    try:
        _require(bool(tenant and publisher and scanner[0] and scanner[1]))
        _completed(evidence.report, scanner, pins)
    except (KeyError, TypeError, ValueError, RecursionError, IndexError):
        raise ActivationError("incomplete or rejected skill scan") from None
    return Review(tenant, name, publisher, _digest(key), _directory(pins),
                  _digest(evidence.signature), scanner, _digest(evidence.report))


def skillspector(executable: Path, files: Files) -> bytes:
    """Run the administrator-installed static scanner in an isolated review worker."""
    _require(executable.is_absolute())
    try:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "candidate"
            for name, data in files.items():
                target = root.joinpath(*skills._relative_parts(name))
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.write_bytes(data)
            report = Path(tmp) / "report.sarif"
            subprocess.run(
                [str(executable), "scan", str(root), "--no-llm", "--fail-on-incomplete",
                 "--format", "sarif", "--output", str(report)],
                check=True, timeout=90, cwd=tmp, env={"HOME": tmp, "PATH": os.defpath},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            directory = os.open(tmp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                return skills._read_regular(directory, report.name, MAX_REPORT)
            finally:
                os.close(directory)
    except (OSError, subprocess.SubprocessError):
        raise ActivationError("skill scanner unavailable") from None


def prepare(
    tenant: str, name: str, publisher: str, anchor: bytes, root: int, signature: bytes,
    *, scan: Callable[[Files], bytes] | None = None, scanner: tuple[str, str] = _DEFAULT,
) -> tuple[Review, Evidence]:
    """Call only in the trusted intake worker. No session or approval is created."""
    pins = _validated(name, signature, anchor)
    files = MappingProxyType(skills._load(root, pins, skills.MAX_SESSION_BYTES))
    if scan is None:
        _require(scanner == _DEFAULT)
        report = skillspector(Path("/usr/local/bin/skillspector"), files)
    else:
        report = scan(files)
    evidence = Evidence(signature, report)
    return _review(tenant, name, publisher, anchor, evidence, scanner, pins), evidence


def start_session[T](
    tenant: str, approved: Mapping[str, Review], anchors: Mapping[str, bytes],
    sources: Mapping[str, tuple[int, Evidence]],
    rule_sources: Mapping[str, tuple[int, rules.RulePins]],
    record: Callable[[Receipt], bool],
    start: Callable[[Mapping[str, Files], Files], T],
) -> T:
    """Verify the entire nonempty managed plan before invoking the mint callback."""
    _require(0 < len(approved) <= skills.MAX_SKILLS)
    if approved.keys() != sources.keys():
        for name, review in approved.items():
            if name not in sources:
                record(Receipt(tenant, name, review.directory_sha256, None, False))
        raise ActivationError("unapproved or missing startup skill")
    packages = {}
    remaining = skills.MAX_SESSION_BYTES
    for name, review in approved.items():
        try:
            root, evidence = sources[name]
            anchor = anchors.get(review.publisher)
            if not anchor or review.name != name or review.tenant != tenant:
                raise ActivationError("missing skill authority")
            pins = _validated(name, evidence.signature, anchor)
            actual = _review(tenant, name, review.publisher, anchor, evidence, review.scanner, pins)
            _require(actual == review)
            snapshot = skills._load(root, pins, remaining)
            remaining -= sum(map(len, snapshot.values()))
            packages[name] = MappingProxyType(snapshot)
        except ActivationError:
            record(Receipt(tenant, name, review.directory_sha256, None, False))
            raise
        observed = _directory({path: _digest(data) for path, data in snapshot.items()})
        _require(record(Receipt(tenant, name, review.directory_sha256, observed, True)) is True)
    return rules._start_verified(MappingProxyType(packages), remaining, rule_sources, start)
