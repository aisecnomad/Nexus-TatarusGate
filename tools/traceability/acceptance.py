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

DOCS = Path(__file__).resolve().parents[2] / "docs"
MATRIX = DOCS / "traceability" / "acceptance.json"
STATES = {"Not met", "Shown in a library", "Shown on the path"}
LEVELS = ("library", "integrated", "deployed", "independent")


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


def verify_results(matrix: dict, gates: set[str]) -> set[str]:
    """Count only successful observations tied to a single immutable candidate."""
    candidate = matrix["candidate"]
    results = matrix["results"]
    if not isinstance(results, dict) or results.keys() - gates:
        raise ValueError("unknown gate or malformed results")
    if candidate is None and not results:
        return set()
    if (
        not isinstance(candidate, dict)
        or set(candidate) != {"commit", "deployment_sha256", "environment"}
        or not re.fullmatch("[0-9a-f]{40}", candidate["commit"])
        or not re.fullmatch("[0-9a-f]{64}", candidate["deployment_sha256"])
        or not required_text(candidate["environment"])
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
        link = urlsplit(result["evidence"])
        if (
            link.scheme != "https"
            or not link.hostname
            or link.username
            or link.password
        ):
            raise ValueError(f"{gate} invalid evidence URL")
        if (
            result["level"] in ("deployed", "independent")
            and result["outcome"] == "pass"
        ):
            shown.add(gate)
    return shown


def report(
    matrix: dict, states: dict, requirements: list[dict], entries: list[dict]
) -> dict:
    if matrix["schema_version"] != 1 or not required_text(matrix["route"]):
        raise ValueError("unknown acceptance schema or missing route")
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
    if shown & claims.keys() != {
        key for key, value in states.items() if value[0] == "Shown on the path"
    }:
        raise ValueError("contract path claims disagree with recorded results")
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
        "claims": {"deployed": len(shown & claims.keys()), "total": len(claims)},
        "phase_gates": {
            phase: {
                "observed": sum(k in shown for k, p in expected.items() if p == phase),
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


def load() -> dict:
    matrix = json.loads(MATRIX.read_text(encoding="utf-8"), object_pairs_hook=unique)
    states = contract((DOCS / "release-contract.md").read_text(encoding="utf-8"))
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
    return report(matrix, states, reqs, data["evidence"])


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
