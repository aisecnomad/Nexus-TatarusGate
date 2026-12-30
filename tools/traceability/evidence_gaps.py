"""List security-critical requirements without a full named-test mapping."""

from __future__ import annotations

import argparse
import json

import acceptance
import validate

STATUSES = ("unlinked", "partial")


def report(
    dashboard: dict,
    requirements: list[dict],
    entries: list[dict],
    *,
    prefix: str | None = None,
    component: str | None = None,
    phase: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    exits_only: bool = False,
) -> dict:
    """Join only exact roadmap exit IDs. Evidence coverage never changes a gate result."""
    if not requirements or len({r["id"] for r in requirements}) != len(requirements):
        raise ValueError("empty register or duplicate requirement ID")
    if prefix is not None and not any(r["_prefix"] == prefix for r in requirements):
        raise ValueError(f"unknown requirement prefix {prefix!r}")
    links = {entry["requirement"]: entry for entry in entries}
    exits = {gate["id"]: gate for gate in dashboard["gates"] if "phase" in gate}
    deferred = dashboard["deferred_qualification"]["requirements"]
    gaps = []
    by_prefix = {}
    totals = dict.fromkeys(STATUSES, 0)
    for req in requirements:
        key = req["id"]
        if not isinstance(req["security_critical"], bool):
            raise ValueError(f"{key} has no valid security classification")
        if not req["security_critical"]:
            continue
        entry = links.get(key)
        coverage = entry["covers"] if entry else "unlinked"
        if (
            coverage == "full"
            or (status and status != coverage)
            or (prefix and prefix != req["_prefix"])
            or (component and component not in req["components"])
            or (phase and phase != str(req["phase"]))
            or (kind and kind != req["kind"])
            or (exits_only and key not in exits)
        ):
            continue
        gate = None
        if key in exits:
            result = exits[key]["result"]
            gate = {
                "owner": exits[key]["owner"],
                "level": result["level"] if result else None,
                "outcome": result["outcome"] if result else None,
            }
        totals[coverage] += 1
        section = by_prefix.setdefault(req["_prefix"], dict.fromkeys(STATUSES, 0))
        section[coverage] += 1
        gaps.append({
            "id": key,
            "title": req["title"],
            "kind": req["kind"],
            "phase": str(req["phase"]),
            "components": req["components"],
            "status": coverage,
            "verification": req["verification"],
            "not_shown": entry["not_shown"] if entry else None,
            "tests": entry["tests"] if entry else [],
            "exit_gate": gate,
            "deferred": key in deferred,
        })
    return {
        "profile": dashboard["profile"],
        "candidate_commit": (dashboard["candidate"] or {}).get("commit"),
        "totals": totals,
        "by_prefix": by_prefix,
        "gaps": gaps,
    }


def render(data: dict, details: bool) -> str:
    lines = [
        f"Security-critical evidence gaps ({data['profile']} profile)",
        "Prefix   Unlinked  Partial",
    ]
    for name, counts in [*data["by_prefix"].items(), ("Total", data["totals"])]:
        lines.append(f"{name:<7} {counts['unlinked']:>9} {counts['partial']:>8}")
    if details:
        for row in data["gaps"]:
            lines.append(f"\n{row['id']}  {row['status']}  {row['title']}")
            lines.append("  " + " ".join((row["not_shown"] or row["verification"]).split()))
            if gate := row["exit_gate"]:
                result = "no recorded result"
                if gate["outcome"]:
                    result = f"{gate['level']} {gate['outcome']}"
                lines.append(f"  Exit gate / {gate['owner']} / {result}")
            if row["deferred"]:
                lines.append("  Operational qualification deferred")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--prefix", type=str.upper, help="requirement section, e.g. REV")
    parser.add_argument("--component", choices=sorted(validate.COMPONENTS))
    parser.add_argument("--kind", choices=sorted(validate.KINDS))
    parser.add_argument("--phase", choices=sorted(validate.PHASES))
    parser.add_argument("--status", choices=STATUSES)
    parser.add_argument("--exits-only", action="store_true", help="only roadmap exit gates")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--details", action="store_true", help="include IDs and missing checks")
    output.add_argument("--json", action="store_true", help="include all matching records")
    args = vars(parser.parse_args(argv))
    as_json = args.pop("json")
    details = args.pop("details")
    try:
        data = report(*acceptance.load_with_register(), **args)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(data, indent=2) if as_json else render(data, details))


if __name__ == "__main__":
    main()
