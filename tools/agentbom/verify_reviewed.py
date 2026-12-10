"""Verify the input to the off-cluster AgentBOM compiler and emit immutable references."""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from nexus_symbiote import attestation
from nexus_symbiote.core.aibom import AIBOM, parse_native_bytes
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.runtime import key_id


def read_input(path: Path, limit: int) -> bytes:
    # An untrusted artifact may be a pipe or symlink. Never wait on its writer.
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid input file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds size limit")
    return data


def verify(args: argparse.Namespace) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", args.source_revision):
        raise ValueError("invalid expected source revision")
    if not 1 <= args.max_age_seconds <= 2**31 - 1:
        raise ValueError("invalid maximum review age")
    public = load_pem_public_key(read_input(args.public_key, 16384))
    if not isinstance(public, Ed25519PublicKey) or key_id(public) != args.key_id:
        raise ValueError("untrusted key")
    when = datetime.now(UTC)

    def reviewed(subject: bytes, envelope_path: Path):
        envelope = read_input(envelope_path, attestation.MAX_ENVELOPE_BYTES)
        result = attestation.verify_attestation(
            attestation.parse_envelope(envelope), subject,
            trusted_keys={args.key_id: public}, purpose="reviewed", match="bytes",
            max_age=timedelta(seconds=args.max_age_seconds), now=when,
        )
        if result.predicate.source_revision != args.source_revision:
            raise ValueError("source revision mismatch")
        return result, hashlib.sha256(envelope).hexdigest()

    inventory = read_input(args.inventory, attestation.MAX_SUBJECT_BYTES)
    native, native_envelope_digest = reviewed(inventory, args.envelope)
    if native.predicate.subject_format != attestation.NATIVE_FORMAT:
        raise ValueError("native inventory required")
    projection = read_input(args.cyclonedx, attestation.MAX_SUBJECT_BYTES)
    standard, standard_envelope_digest = reviewed(projection, args.cyclonedx_envelope)
    # Symbiote signs interchange documents as opaque byte subjects. Bind the
    # public projection to the reviewed native facts with its pinned exporter.
    bom = AIBOM.from_native(parse_native_bytes(inventory))
    exporter = CycloneDXGenerator(projection_version=3, spec_version="1.7")
    if projection != exporter.generate_json(bom).encode("utf-8"):
        raise ValueError("CycloneDX projection differs from reviewed inventory")
    return {
        "source_revision": args.source_revision,
        "signer_key_id": args.key_id,
        "inventory_sha256": native.subject_sha256,
        "envelope_sha256": native_envelope_digest,
        "content_digest": native.predicate.content_digest,
        "cyclonedx_sha256": standard.subject_sha256,
        "cyclonedx_envelope_sha256": standard_envelope_digest,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--envelope", type=Path, required=True)
    parser.add_argument("--cyclonedx", type=Path, required=True)
    parser.add_argument("--cyclonedx-envelope", type=Path, required=True)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--key-id", required=True, help="Signer fingerprint pinned for this namespace")
    parser.add_argument("--source-revision", required=True, help="Commit expected by trusted CI")
    parser.add_argument("--max-age-seconds", required=True, type=int)
    args = parser.parse_args()
    try:
        facts = verify(args)
    except (OSError, ValueError, UnsupportedAlgorithm, attestation.AttestationError):
        print("AgentBOM review verification refused", file=sys.stderr)
        return 1
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
