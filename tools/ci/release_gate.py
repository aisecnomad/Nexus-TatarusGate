#!/usr/bin/env python3
"""Refuse a release attestation that was not built from this repository, at a tag, by the pinned builder.

This is the pinned-values half of the release gate. The other half is the
pinned ``slsa-verifier`` release, which checks the Sigstore signature and the
Rekor entry. Both run in ``.github/workflows/slsa-provenance.yml`` and both
must pass. This script checks no signature: it reads the DSSE envelope's
payload as data and compares what the attestation claims against
``tools/ci/release.lock``, so a change to what a release may be built from is
a reviewed change to one small file.

Checked, every one a refusal on its own:

* the attestation carries a DSSE envelope, either directly or in the pinned
  generator's Sigstore v0.3 bundle, with at least one signature present;
* the statement is in-toto v0.1 with a SLSA provenance v0.2 predicate, the
  format the pinned generator emits; any other version is refused rather than
  guessed at;
* exactly one subject, named as the lock says, whose SHA-256 is the SHA-256 of
  the artifact file on disk;
* the builder id and build type equal the lock's values;
* the source is ``git+https://github.com/<repository>@refs/tags/<tag>`` for
  the pinned repository and the tag the caller expects, built from the pinned
  entry point, and the tag has the form ``vMAJOR.MINOR.PATCH``;
* the build ran on a tag push of the repository with the pinned immutable
  repository id and owner id, and the invocation and materials agree on the
  source commit. The workflow also pins that commit to the release run.

Exit status: 0 when every check passes, 1 when any check refuses, 2 on a
usage or read error. Standard library only.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

PAYLOAD_TYPE = "application/vnd.in-toto+json"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v0.1"
PREDICATE_TYPE = "https://slsa.dev/provenance/v0.2"
# Used with fullmatch only: `$` also matches before a trailing line feed.
TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA1_RE = re.compile(r"[0-9a-f]{40}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
# A lock line, exactly as bash reads an assignment that expands nothing: no blank
# around `=`, and no quote, `$`, backtick, `;`, `~`, blank or other character
# that makes bash run, expand or split anything.
LOCK_LINE_RE = re.compile(r"([A-Z][A-Z0-9_]*)=([A-Za-z0-9._/:@+=-]+)")
REQUIRED_LOCK_KEYS = (
    "RELEASE_SOURCE_REPOSITORY",
    "RELEASE_SOURCE_REPOSITORY_ID",
    "RELEASE_SOURCE_OWNER_ID",
    "RELEASE_ENTRY_POINT",
    "RELEASE_BUILDER_ID",
    "RELEASE_BUILD_TYPE",
    "RELEASE_SUBJECT_NAME",
)
MAX_ENVELOPE_BYTES = 1 << 20  # a provenance for one archive is a few kilobytes


class LockError(ValueError):
    """The lock file is missing, malformed or incomplete."""


def read_lock(path: Path) -> dict[str, str]:
    """Parse ``KEY=VALUE`` lines; comments and blank lines are ignored.

    The workflow reads this file with ``read_lock.sh``, and a reader of the diff
    reads it as bash would, so the rules are bash's: a blank is a space or a
    tab and a line break is a line feed. str.strip() and str.splitlines() also
    count U+00A0, U+2028 and other Unicode characters, so a line that starts
    with one and then ``#`` would be a comment here and not to bash. Every
    other line must be an assignment that bash cannot read differently
    (``LOCK_LINE_RE``), and only the pinned names may be set. The two readers
    are checked against each other in ``tests/test_read_lock.py``.
    """
    values: dict[str, str] = {}
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LockError(f"{path}: not UTF-8: {exc}") from exc
    if "\x00" in text:
        raise LockError(f"{path}: has a NUL byte")
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip(" \t")
        if not line or line.startswith("#"):
            continue
        match = LOCK_LINE_RE.fullmatch(line)
        if not match:
            raise LockError(f"{path}:{number}: expected KEY=VALUE, got {raw!r}")
        key, value = match.groups()
        if key not in REQUIRED_LOCK_KEYS:
            raise LockError(f"{path}:{number}: {key} is not a pinned name")
        if key in values:
            raise LockError(f"{path}:{number}: {key} is set twice")
        values[key] = value
    missing = [k for k in REQUIRED_LOCK_KEYS if k not in values]
    if missing:
        raise LockError(f"{path}: missing {', '.join(missing)}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", values["RELEASE_SOURCE_REPOSITORY"]):
        raise LockError(f"{path}: RELEASE_SOURCE_REPOSITORY must be owner/name")
    for key in ("RELEASE_SOURCE_REPOSITORY_ID", "RELEASE_SOURCE_OWNER_ID"):
        if not re.fullmatch(r"[0-9]+", values[key]):
            raise LockError(f"{path}: {key} must be a decimal integer")
    return values


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _get(obj: Any, *keys: str) -> Any:
    """Walk nested dicts; return None if any step is missing or not a dict."""
    for key in keys:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def decode_envelope(raw: bytes, refusals: list[str]) -> dict[str, Any] | None:
    """Read the in-toto statement in a bare DSSE envelope or Sigstore v0.3 bundle."""
    if len(raw) > MAX_ENVELOPE_BYTES:
        refusals.append(f"envelope exceeds the {MAX_ENVELOPE_BYTES}-byte limit")
        return None
    try:
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        refusals.append(f"envelope is not UTF-8 JSON: {exc}")
        return None
    if not isinstance(envelope, dict):
        refusals.append("envelope is not a JSON object")
        return None
    if "mediaType" in envelope or "dsseEnvelope" in envelope:
        if envelope.get("mediaType") != BUNDLE_TYPE:
            refusals.append("Sigstore bundle has an unsupported mediaType")
            return None
        if any(key in envelope for key in ("payloadType", "payload", "signatures", "messageSignature")):
            refusals.append("Sigstore bundle has ambiguous signed content")
            return None
        if not isinstance(envelope.get("verificationMaterial"), dict):
            refusals.append("Sigstore bundle has no verificationMaterial object")
            return None
        envelope = envelope.get("dsseEnvelope")
        if not isinstance(envelope, dict):
            refusals.append("Sigstore bundle has no dsseEnvelope object")
            return None
    if envelope.get("payloadType") != PAYLOAD_TYPE:
        refusals.append(f"payloadType is {envelope.get('payloadType')!r}, not {PAYLOAD_TYPE!r}")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures or not all(
        isinstance(s, dict) and isinstance(s.get("sig"), str) and s["sig"] for s in signatures
    ):
        refusals.append("envelope carries no signature (slsa-verifier checks it; this gate requires it to be present)")
    payload = envelope.get("payload")
    if not isinstance(payload, str):
        refusals.append("payload is missing or not a string")
        return None
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        refusals.append(f"payload is not strict base64: {exc}")
        return None
    try:
        statement = json.loads(decoded.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        refusals.append(f"payload is not UTF-8 JSON: {exc}")
        return None
    if not isinstance(statement, dict):
        refusals.append("statement is not a JSON object")
        return None
    return statement


def check_statement(
    statement: dict[str, Any],
    lock: dict[str, str],
    tag: str,
    artifact_sha256: str,
    *,
    expected_commit: str | None = None,
) -> tuple[list[str], list[str]]:
    """Compare the statement against the lock. Returns (refusals, facts verified)."""
    refusals: list[str] = []
    facts: list[str] = []

    if not TAG_RE.fullmatch(tag):
        refusals.append(f"expected tag {tag!r} is not of the form vMAJOR.MINOR.PATCH")

    if statement.get("_type") != STATEMENT_TYPE:
        refusals.append(f"statement _type is {statement.get('_type')!r}, not {STATEMENT_TYPE!r}")
    if statement.get("predicateType") != PREDICATE_TYPE:
        refusals.append(
            f"predicateType is {statement.get('predicateType')!r}, not {PREDICATE_TYPE!r}; "
            "the gate verifies only the format the pinned builder emits"
        )

    subjects = statement.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1:
        count = len(subjects) if isinstance(subjects, list) else "no"
        refusals.append(f"statement has {count} subjects; a source release has exactly one")
    else:
        subject = subjects[0]
        name = _get(subject, "name")
        digest = _get(subject, "digest", "sha256")
        if name != lock["RELEASE_SUBJECT_NAME"]:
            refusals.append(f"subject name is {name!r}, not {lock['RELEASE_SUBJECT_NAME']!r}")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            refusals.append("subject has no well-formed sha256 digest")
        elif digest != artifact_sha256:
            refusals.append(f"subject sha256 {digest} is not the artifact's {artifact_sha256}")
        else:
            facts.append(f"subject {name} sha256 {digest} matches the artifact")

    predicate = statement.get("predicate")
    if not isinstance(predicate, dict):
        refusals.append("statement has no predicate object")
        return refusals, facts

    builder_id = _get(predicate, "builder", "id")
    if builder_id != lock["RELEASE_BUILDER_ID"]:
        refusals.append(f"builder id is {builder_id!r}, not the pinned {lock['RELEASE_BUILDER_ID']!r}")
    else:
        facts.append(f"builder {builder_id}")
    build_type = predicate.get("buildType")
    if build_type != lock["RELEASE_BUILD_TYPE"]:
        refusals.append(f"buildType is {build_type!r}, not the pinned {lock['RELEASE_BUILD_TYPE']!r}")

    expected_ref = f"refs/tags/{tag}"
    expected_repository = f"git+https://github.com/{lock['RELEASE_SOURCE_REPOSITORY']}"
    expected_uri = f"{expected_repository}@{expected_ref}"
    source = _get(predicate, "invocation", "configSource")
    uri = _get(source, "uri")
    commit = _get(source, "digest", "sha1")
    entry_point = _get(source, "entryPoint")
    if not isinstance(uri, str):
        refusals.append("source URI is missing or not a string")
    else:
        repository, _, ref = uri.partition("@")
        if repository != expected_repository:
            refusals.append(f"source repository is {repository!r}, not {expected_repository!r}")
        if ref != expected_ref:
            refusals.append(f"source ref is {ref!r}, not {expected_ref!r}")
        if uri == expected_uri:
            facts.append(f"source {uri}")
    if not isinstance(commit, str) or not SHA1_RE.fullmatch(commit):
        refusals.append("source commit (configSource.digest.sha1) is missing or malformed")
        commit = None
    elif expected_commit is not None and commit != expected_commit:
        refusals.append(f"source commit is {commit!r}, not the release commit {expected_commit!r}")
    if entry_point != lock["RELEASE_ENTRY_POINT"]:
        refusals.append(f"entry point is {entry_point!r}, not {lock['RELEASE_ENTRY_POINT']!r}")

    env = _get(predicate, "invocation", "environment")
    if not isinstance(env, dict):
        refusals.append("invocation.environment is missing; the build's ref, event and repository id cannot be checked")
    else:
        def env_str(key: str) -> str | None:
            value = env.get(key)
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                return None
            return str(value)

        checks = {
            "github_ref": expected_ref,
            "github_ref_type": "tag",
            "github_event_name": "push",
            "github_repository_id": lock["RELEASE_SOURCE_REPOSITORY_ID"],
            "github_repository_owner_id": lock["RELEASE_SOURCE_OWNER_ID"],
        }
        for key, expected in checks.items():
            actual = env_str(key)
            if actual != expected:
                refusals.append(f"environment {key} is {actual!r}, not {expected!r}")
        if commit is not None and env_str("github_sha1") != commit:
            refusals.append(f"environment github_sha1 {env_str('github_sha1')!r} is not the source commit {commit}")
        if not refusals or all("environment" not in r for r in refusals):
            facts.append(
                f"built on a tag push of repository id {checks['github_repository_id']} "
                f"(owner id {checks['github_repository_owner_id']}) at {commit}"
            )

    materials = predicate.get("materials")
    if commit is not None and uri == expected_uri:
        if not isinstance(materials, list) or not any(
            isinstance(m, dict) and m.get("uri") == expected_uri and _get(m, "digest", "sha1") == commit
            for m in materials
        ):
            refusals.append("materials do not name the source repository at the source commit")

    return refusals, facts


def verify(
    provenance: Path,
    artifact: Path,
    tag: str,
    lock_path: Path,
    *,
    expected_commit: str | None = None,
) -> tuple[list[str], list[str]]:
    lock = read_lock(lock_path)
    refusals: list[str] = []
    with provenance.open("rb") as signed:
        statement = decode_envelope(signed.read(MAX_ENVELOPE_BYTES + 1), refusals)
    if statement is None:
        return refusals, []
    more, facts = check_statement(
        statement, lock, tag, sha256_file(artifact), expected_commit=expected_commit
    )
    return refusals + more, facts


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--provenance", required=True, type=Path, help="DSSE envelope (.intoto.jsonl)")
    parser.add_argument("--artifact", required=True, type=Path, help="the file the attestation is about")
    parser.add_argument("--tag", required=True, help="the release tag the attestation must name, vMAJOR.MINOR.PATCH")
    parser.add_argument("--commit", help="the Git commit selected by the release workflow")
    parser.add_argument("--lock", type=Path, default=Path(__file__).with_name("release.lock"))
    args = parser.parse_args(argv)
    try:
        refusals, facts = verify(
            args.provenance, args.artifact, args.tag, args.lock, expected_commit=args.commit
        )
    except (OSError, LockError) as exc:
        print(f"release gate: cannot run: {exc}", file=sys.stderr)
        return 2
    if refusals:
        print(f"release gate: REFUSED {args.artifact.name} for {args.tag}", file=sys.stderr)
        for reason in refusals:
            print(f"  refused: {reason}", file=sys.stderr)
        return 1
    print(f"release gate: accepted {args.artifact.name} for {args.tag}")
    for fact in facts:
        print(f"  verified: {fact}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
