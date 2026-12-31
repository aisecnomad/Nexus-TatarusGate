"""Render the release contract and roadmap register without inferring qualification."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import coverage
import evidence
import qualification_profile as profile

DOCS = Path(__file__).resolve().parents[2] / "docs"
MATRIX = DOCS / "traceability" / "acceptance.json"
RELEASE_1A = tuple(f"RC-{index}" for index in range(1, 11))
QUALIFIED_STATE = {
    profile.PRODUCTION: "Shown on the path",
    profile.TEST_ENVIRONMENT: "Shown in a test environment",
}
STATES = {"Not met", "Shown in a library", *QUALIFIED_STATE.values()}
LEVELS = ("library", "integrated", "deployed", "independent")
DEFERRAL_DECISION = (
    "https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592365448"
)


def unique(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key}")
        result[key] = value
    return result


def contract(text: str) -> dict[str, tuple[str, str]]:
    states = {}
    for block in re.split(r"^### ", text, flags=re.MULTILINE)[1:]:
        name = block.partition(". ")[0]
        labels = re.findall(r"^- State: \*\*([^*]+)\*\*", block, flags=re.MULTILINE)
        if name in states or len(labels) != 1 or labels[0].rstrip(".") not in STATES:
            raise ValueError(f"invalid or duplicate contract claim {name}")
        failure = block.partition("- Falsified by: ")[2].partition("\n- ")[0]
        if name == "RC-6":
            failure = " / ".join(
                line.split("|")[-2].strip()
                for line in block.splitlines()
                if line.startswith("| ") and "Falsified by" not in line
            )
        if not failure.strip():
            raise ValueError(f"{name} has no falsification condition")
        states[name] = (labels[0].rstrip("."), " ".join(failure.split()))
    return states


def required_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def stable_reference(value: str) -> bool:
    """Keep access parameters out of the register and its JSON output."""
    # urlsplit strips some control characters before parsing. Reject them first.
    if not value.isprintable() or any(c.isspace() for c in value) or "\\" in value:
        return False
    try:
        link = urlsplit(value)
        port = link.port
    except ValueError:
        return False
    return (
        link.scheme == "https"
        and bool(link.hostname)
        and link.username is None
        and port != 0
        and not link.netloc.endswith(":")
        and "%" not in link.netloc
        and not link.query
        and re.fullmatch(r"[a-zA-Z0-9._:-]*", link.fragment) is not None
    )


def verify_results(matrix: dict, gates: set[str]) -> set[str]:
    """Count only successful observations tied to a single immutable candidate."""
    candidate = matrix["candidate"]
    results = matrix["results"]
    if not isinstance(results, dict) or results.keys() - gates:
        raise ValueError("unknown gate or malformed results")
    if "tree" in matrix and (
        candidate is None or not isinstance(matrix["tree"], str)
        or not re.fullmatch("[0-9a-f]{40}", matrix["tree"])
    ):
        raise ValueError("invalid candidate tree pin")
    if candidate is None and not results:
        return set()
    if (
        not isinstance(candidate, dict)
        or set(candidate) != {"commit", "deployment_sha256", "environment"}
        or not all(required_text(field) for field in candidate.values())
        or not re.fullmatch("[0-9a-f]{40}", candidate["commit"])
        or not re.fullmatch("[0-9a-f]{64}", candidate["deployment_sha256"])
    ):
        raise ValueError("incomplete candidate identity")
    shown = set()
    for gate, result in results.items():
        if (
            not isinstance(result, dict)
            or set(result)
            != {"candidate", "level", "conditions", "outcome", "evidence"}
            or result["candidate"] != candidate
            or result["level"] not in LEVELS
            or result["outcome"] not in ("pass", "fail", "inconclusive")
            or not required_text(result["conditions"])
            or not required_text(result["evidence"])
        ):
            raise ValueError(f"{gate} missing or mismatched evidence")
        if not stable_reference(result["evidence"]):
            raise ValueError(f"{gate} invalid evidence URL")
        if (
            result["level"] in ("deployed", "independent")
            and result["outcome"] == "pass"
        ):
            shown.add(gate)
    return shown


def release_observations(output: dict, expected: dict, qualification: str) -> list[dict]:
    """Select the ten passes for exactly the requested build and profile."""
    if profile.require_profile(output.get("profile")) != profile.require_profile(qualification):
        raise ValueError("dashboard profile differs from requested review")
    if output["candidate"] is None or output["candidate"] != expected:
        raise ValueError("missing or mismatched deployment candidate")
    claims = [row for row in output["gates"] if "phase" not in row]
    by_id = {row["id"]: row for row in claims}
    if len(claims) != len(RELEASE_1A) or by_id.keys() != set(RELEASE_1A):
        raise ValueError("expected exactly the ten Release 1a claims")
    rows = [by_id[key] for key in RELEASE_1A]
    results = {row["id"]: row["result"] for row in rows if row["result"] is not None}
    passed = verify_results({"candidate": expected, "results": results}, set(RELEASE_1A))
    missing = [row["id"] for row in rows
               if row["id"] not in passed or row["state"] != QUALIFIED_STATE[qualification]]
    if missing:
        raise ValueError(f"missing {qualification} passes for " + ", ".join(missing))
    return rows


def deferred_qualification(requirements: list[dict]) -> dict:
    # The 2026-12-10 decision concerns buildout scope. RMP-120 is a deliverable
    # outside the exit rows. Neither a new exit nor a pass follows from deferral.
    expected = {"RMP-112": "4", "RMP-120": "5"}
    rows = {r["id"]: r for r in requirements if r["id"] in expected}
    if {key: row["phase"] for key, row in rows.items()} != expected:
        raise ValueError("deferred qualification disagrees with the roadmap")
    return {
        "decision": DEFERRAL_DECISION,
        "requirements": {key: rows[key]["verification"] for key in expected},
    }


def report(
    matrix: dict, states: dict, requirements: list[dict], entries: list[dict]
) -> dict:
    if matrix["schema_version"] != 1 or not required_text(matrix["route"]):
        raise ValueError("unknown acceptance schema or missing route")
    qualification = profile.require_profile(matrix.get("profile"))
    claims = matrix["claims"]
    if not claims or claims.keys() != states.keys():
        raise ValueError("contract and matrix claims disagree")
    gates = {
        r["id"]: r
        for r in requirements
        if r["spec_ref"].endswith(" > Exit gate") and r["id"].startswith("RMP-")
    }
    phases = matrix["phases"]
    expected = {}
    for phase, (owner, route, start, end) in phases.items():
        if not required_text(owner) or not required_text(route) or start > end:
            raise ValueError(f"invalid phase {phase}")
        for index in range(start, end + 1):
            key = f"RMP-{index:03d}"
            if key in expected:
                raise ValueError(f"duplicate exit gate {key}")
            expected[key] = phase
    if not expected or expected != {k: v["phase"] for k, v in gates.items()}:
        raise ValueError("exit gate set or phase disagrees with the roadmap")
    shown = verify_results(matrix, claims.keys() | gates.keys())
    deployed = shown if qualification == profile.PRODUCTION else set()
    test_environment = shown if qualification == profile.TEST_ENVIRONMENT else set()
    for selected, passes in ((profile.PRODUCTION, deployed), (profile.TEST_ENVIRONMENT, test_environment)):
        declared = {key for key, value in states.items() if value[0] == QUALIFIED_STATE[selected]}
        if passes & claims.keys() != declared:
            raise ValueError(f"contract {selected} claims disagree with recorded results")
    rows = []
    for key, (owner, test) in claims.items():
        if not required_text(owner) or not required_text(test):
            raise ValueError(f"{key} missing owner or test")
        rows.append(
            {
                "id": key,
                "owner": owner,
                "route": matrix["route"],
                "test": test,
                "state": states[key][0],
                "failure": states[key][1],
                "result": matrix["results"].get(key),
            }
        )
    for key, phase in expected.items():
        owner, route, *_ = phases[phase]
        rows.append(
            {
                "id": key,
                "phase": phase,
                "owner": owner,
                "route": route,
                "test": gates[key]["verification"],
                "failure": gates[key]["statement"],
                "result": matrix["results"].get(key),
            }
        )
    critical = {r["id"] for r in requirements if r["security_critical"]}
    counts = Counter(item["covers"] for item in entries)
    return {
        "candidate": matrix["candidate"],
        "profile": qualification,
        **({"tree": matrix["tree"]} if "tree" in matrix else {}),
        "claims": {"deployed": len(deployed & claims.keys()),
                   "test_environment": len(test_environment & claims.keys()), "total": len(claims)},
        "phase_gates": {
            phase: {
                "observed": sum(k in deployed for k, p in expected.items() if p == phase),
                "total": list(expected.values()).count(phase),
            }
            for phase in phases
        },
        "requirements": {
            "total": len(requirements),
            "full": counts["full"],
            "partial": counts["partial"],
            "critical": len(critical),
            "critical_linked": len(
                critical & {item["requirement"] for item in entries}
            ),
            "tests": len({t for e in entries for t in e["tests"]}),
        },
        "gates": rows,
    }


def load_with_register() -> tuple[dict, list[dict], list[dict]]:
    """Return the dashboard and the exact requirements and evidence used to build it."""
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"), object_pairs_hook=unique)
    states = contract((DOCS / "release-contract.md").read_text(encoding="utf-8"))
    if states.keys() != set(RELEASE_1A):
        raise ValueError("expected exactly the ten Release 1a claims")
    reqs = coverage.load_requirements()
    data = evidence.load_evidence()
    prefixes = dict.fromkeys(r["_prefix"] for r in reqs)
    previous = evidence.PREFIX_ORDER.copy()
    try:
        evidence.PREFIX_ORDER.update({p: i for i, p in enumerate(prefixes)})
        errors = evidence.check_static(data, {r["id"]: r for r in reqs})
    finally:
        evidence.PREFIX_ORDER.clear()
        evidence.PREFIX_ORDER.update(previous)
    if errors:
        raise ValueError(errors[0])
    output = report(matrix, states, reqs, data["evidence"])
    output["deferred_qualification"] = deferred_qualification(reqs)
    return output, reqs, data["evidence"]


def load() -> dict:
    return load_with_register()[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="Include individual checks and evidence"
    )
    args = parser.parse_args()
    output = load()
    if not args.json:
        del output["gates"]
    print(json.dumps(output, indent=2))
