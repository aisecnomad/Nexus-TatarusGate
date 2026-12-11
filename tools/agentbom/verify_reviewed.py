"""Verify the input to the off-cluster AgentBOM compiler and emit immutable references."""

import argparse
import hashlib
import json
import os
import re
import runpy
import stat
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from nexus_symbiote import attestation
from nexus_symbiote.core.aibom import AIBOM, parse_native_bytes
from nexus_symbiote.core.models import MCPServerComponent, ToolComponent
from nexus_symbiote.generators.cyclonedx import CycloneDXGenerator
from nexus_symbiote.runtime import key_id, tool_definition_digest

PIN_SCHEME = "rfc8785-jcs-v2"
MAX_LIST_BYTES = 1 << 20  # contracts/jcs/python/canon.py input limit


def read_input(path: Path, limit: int) -> bytes:
    # An untrusted artifact may be a pipe or symlink. Never wait on its writer.
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("invalid input file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds size limit")
    return data


def reviewed_pins(bom: AIBOM, workload: str, image: str) -> dict[str, str]:
    """Resolve the reviewed tool inventory of exactly one protected workload."""
    identity = re.fullmatch(
        r"spiffe://[a-z0-9._-]{1,255}/ns/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        r"/sa/([a-zA-Z0-9._-]+)", workload,
    )
    if (not identity or len(workload) > 2048 or identity[1] in (".", "..")
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", image)):
        raise ValueError("invalid deployment target")
    if len({c.bom_ref for c in bom.components}) != len(bom.components):
        raise ValueError("ambiguous component references")
    owners = [
        component for component in bom.components
        if component.properties.get("tatarusgate.workload_spiffe_id") == workload
    ]
    if len(owners) != 1 or not isinstance(owners[0], MCPServerComponent):
        raise ValueError("workload must identify one MCP server")
    server = owners[0]
    if server.properties.get("tatarusgate.image_digest") != image:
        raise ValueError("image does not match reviewed workload")

    tools = [
        component for component in bom.components
        if isinstance(component, ToolComponent) and component.mcp_server_ref == server.bom_ref
    ]
    refs = {tool.bom_ref for tool in tools}
    if server.tool_count != len(tools) or len(server.tool_refs) != len(tools) or set(server.tool_refs) != refs:
        raise ValueError("incomplete or conflicting server tool inventory")
    for other in bom.components:
        if isinstance(other, MCPServerComponent) and other is not server and not refs.isdisjoint(other.tool_refs):
            raise ValueError("tool referenced by multiple servers")
    expected: dict[str, str] = {}
    for tool in tools:
        digest = tool.definition_hash
        if (tool.name in expected or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", tool.name)
                or tool.definition_hash_version != PIN_SCHEME
                or digest is None or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
            raise ValueError("invalid or ambiguous reviewed tool pin")
        expected[tool.name] = digest
    return expected


def compile_tool_pins(bom: AIBOM, workload: str, image: str, listing: bytes) -> dict:
    """Emit Registry pin fields after checking a complete captured MCP result."""
    expected = reviewed_pins(bom, workload, image)
    # Use the repository's Range profile on original number tokens. Parsing
    # them as binary64 first could lose the information needed to refuse one.
    contract = Path(__file__).resolve().parents[2] / "contracts/jcs/python/canon.py"
    result = json.loads(runpy.run_path(str(contract))["canonicalize"](listing))
    if (not isinstance(result, dict) or result.keys() - {"tools", "_meta"}
            or not isinstance(result.get("tools"), list) or not isinstance(result.get("_meta", {}), dict)):
        raise ValueError("one complete MCP tools/list result required")
    seen = set()
    for descriptor in result["tools"]:
        if not isinstance(descriptor, dict):
            raise ValueError("invalid live descriptor")
        name = descriptor.get("name")
        if not isinstance(name, str) or name not in expected or name in seen:
            raise ValueError("unexpected or duplicate live tool")
        # The native fingerprint permits an explicit null description. The Rust
        # Registry requires a string when present, so that form cannot be served.
        if descriptor.get("description", "") is None or tool_definition_digest(descriptor) != expected[name]:
            raise ValueError("live tool differs from the reviewed definition")
        seen.add(name)
    if seen != expected.keys():
        raise ValueError("reviewed tools missing from the live result")
    tools = [
        {"name": name, "pin": {"scheme": PIN_SCHEME, "digest": expected[name].removeprefix("sha256:")}}
        for name in sorted(expected)
    ]
    return {
        "workload_spiffe_id": workload,
        "image_digest": image,
        "tools": tools,
    }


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
    facts = {
        "source_revision": args.source_revision,
        "signer_key_id": args.key_id,
        "inventory_sha256": native.subject_sha256,
        "envelope_sha256": native_envelope_digest,
        "content_digest": native.predicate.content_digest,
        "cyclonedx_sha256": standard.subject_sha256,
        "cyclonedx_envelope_sha256": standard_envelope_digest,
    }
    if args.tool_pins_for is not None:
        facts["tool_pin_candidate"] = compile_tool_pins(
            bom, args.tool_pins_for, args.image_digest, read_input(args.tools_list, MAX_LIST_BYTES),
        )
    return facts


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
    parser.add_argument("--tool-pins-for", help="Exact workload SPIFFE ID from protected configuration")
    parser.add_argument("--image-digest", help="Expected workload image digest from protected configuration")
    parser.add_argument("--tools-list", type=Path, help="Complete captured MCP tools/list result")
    args = parser.parse_args()
    target = (args.tool_pins_for, args.image_digest, args.tools_list)
    if any(x is not None for x in target) and any(x is None for x in target):
        parser.error("--tool-pins-for, --image-digest and --tools-list must be supplied together")
    try:
        facts = verify(args)
    except (OSError, ValueError, RecursionError, UnsupportedAlgorithm, attestation.AttestationError):
        print("AgentBOM review verification refused", file=sys.stderr)
        return 1
    print(json.dumps(facts, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
