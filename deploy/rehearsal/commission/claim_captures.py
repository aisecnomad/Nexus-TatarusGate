"""Write qualify_1a captures only from complete measured observations.

A missing case, a missing signed timing, or an incomplete join leaves that
claim without a capture. Synthetic unit-test fixtures are never written here.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools" / "traceability"))
import qualify_1a  # noqa: E402

PROFILE = "test-environment"
INDEX = "tatarus.release-evidence.v1"
CAPTURE = "tatarus.capture.v1"


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def write_bytes(path, data):
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def passing_result(candidate, claim):
    return {
        "candidate": candidate,
        "level": "deployed",
        "conditions": "test-environment kind cluster; not production evidence",
        "outcome": "pass",
        "evidence": f"https://github.com/aisecnomad/Nexus-TatarusGate/blob/{candidate['commit']}/docs/how-to/qualify-test-environment-1a.md#{claim.lower()}",
    }


def stage_claim(proofs, candidate, claim, observations):
    """Validate observations with the checker rules, then write the capture."""
    qualify_1a.observations(claim, observations, candidate, proofs, False, PROFILE)
    capture = {
        "schema": CAPTURE,
        "claim": claim,
        "candidate": candidate,
        "scope": "measured",
        "profile": PROFILE,
        "observations": observations,
    }
    digest = write_bytes(proofs / f"{claim}.capture", canonical(capture))
    write_bytes(proofs / claim, canonical({
        "schema": INDEX,
        "claim": claim,
        "result": passing_result(candidate, claim),
        "capture_sha256": digest,
    }))
    return digest


def stage_route(proofs, candidate, plan, capture):
    plan_digest = write_bytes(proofs / "RC-10.plan", canonical(plan))
    if capture.get("plan_sha256") != plan_digest:
        raise ValueError("route capture does not pin the reviewed plan")
    digest = write_bytes(proofs / "RC-10.capture", canonical(capture))
    write_bytes(proofs / "RC-10", canonical({
        "schema": INDEX,
        "claim": "RC-10",
        "result": passing_result(candidate, "RC-10"),
        "capture_sha256": digest,
    }))
    return digest


def cases(attempts, accepted):
    if type(attempts) is not int or attempts < 1 or type(accepted) is not int or accepted < 0:
        raise ValueError("case counts must be positive attempts and a nonnegative accepted count")
    return {"attempts": attempts, "accepted": accepted}
