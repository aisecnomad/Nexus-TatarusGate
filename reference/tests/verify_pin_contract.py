"""Replay published descriptor inputs with a separately installed Nexus-Symbiote."""

import argparse
import json
from pathlib import Path

from nexus_symbiote.runtime import AuthorizationError, tool_definition_digest


def replay(path, commit):
    contract = json.loads(path.read_bytes())
    if (contract["repository"] != "aisecnomad/Nexus-Symbiote" or contract["commit"] != commit
            or contract["profile"] != "rfc8785-jcs-v2"
            or contract["source_function"] != "nexus_symbiote.runtime.tool_definition_digest"):
        raise ValueError("pin fixture provenance differs from the verifier checkout")
    seen = set()
    for vector in contract["vectors"]:
        name = vector["id"]
        if not name or name in seen:
            raise ValueError(f"missing or duplicate vector id: {name!r}")
        seen.add(name)
        try:
            actual = {"pin": tool_definition_digest(vector["descriptor"])}
        except AuthorizationError as err:
            actual = {"upstream_error": err.reason}
        expected = {key: value for key, value in vector.items() if key not in ("id", "descriptor")}
        if actual != expected:
            raise ValueError(f"{name}: expected {expected!r}, upstream returned {actual!r}")
    if not seen:
        raise ValueError("empty pin fixture")
    return len(seen)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    print(f"Verified {replay(args.fixture, args.source_commit)} descriptor vectors")
