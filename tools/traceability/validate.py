#!/usr/bin/env python3
"""Validate the requirements register under docs/traceability/requirements/.

The register is the list of normative statements taken from the TatarusGate
architecture specification. Every statement has a stable ID, so code, tests and
the status sheet can refer to it. This script is the gate that keeps the
register well-formed: it fails on a malformed file, a duplicate or out-of-order
ID, or a value outside the fixed vocabularies below.

Usage:
    python3 tools/traceability/validate.py            # validate every file
    python3 tools/traceability/validate.py FILE...    # validate named files
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTER_DIR = REPO_ROOT / "docs" / "traceability" / "requirements"

KINDS = {
    "invariant",      # a property that must always hold
    "behaviour",      # what a component does in a stated situation
    "limit",          # a number: a deadline, a cap, a lifetime, a size
    "interface",      # a wire format, an API, a claim, a header, a file format
    "process",        # something people or the pipeline must do
    "deployment",     # a condition on how the product is installed or run
    "non_goal",       # something the product explicitly does not do
    "claim",          # a statement about what is or is not asserted
    "residual_risk",  # an exposure the specification states and accepts
    "definition",     # a term other requirements rely on
}

PHASES = {"0", "1", "2", "3a", "3b", "4", "5", "post-r2", "n/a"}

EDITIONS = {"core", "enterprise", "both", "n/a"}

COMPONENTS = {
    "pep", "engine", "fast-path", "deep-path", "token-service",
    "approval-verifier", "approval-broker", "vault", "relationship-store",
    "policy-advisor", "receipt-wal", "revocation", "pap", "controller",
    "registry", "audit-ledger", "key-manager", "sandbox", "shim", "egress",
    "hook-daemon", "middleware-adapter", "sidecar", "cli", "memory-guard",
    "discovery-scanner", "agentbom-compiler", "console", "release-pipeline",
    "operations", "docs", "deployment", "envoy-servers", "sdk",
    "behaviour-detector", "state-store",
}

TOP_KEYS = {"schema_version", "section", "prefix", "spec_lines", "requirements", "issues"}
REQ_REQUIRED = {
    "id", "title", "statement", "spec_ref", "spec_lines", "kind", "components",
    "phase", "edition", "verification", "security_critical",
}
REQ_OPTIONAL = {"tunables", "notes"}
ISSUE_REQUIRED = {"id", "description", "spec_lines", "impact"}

ID_RE = re.compile(r"^([A-Z]{3,4})-(\d{3})$")
ISSUE_ID_RE = re.compile(r"^([A-Z]{3,4})-Q(\d{1,3})$")


def _line_pair(value, where: str, errors: list[str]) -> None:
    ok = (
        isinstance(value, list)
        and len(value) == 2
        and all(type(n) is int and n > 0 for n in value)
        and value[0] <= value[1]
    )
    if not ok:
        errors.append(f"{where}: spec_lines must be [first, last] with first <= last")


def validate_file(path: Path, seen_ids: dict[str, Path]) -> list[str]:
    import yaml

    errors: list[str] = []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{path.name}: not valid YAML: {exc}"]

    if not isinstance(doc, dict):
        return [f"{path.name}: top level must be a mapping"]

    unknown = set(doc) - TOP_KEYS
    if unknown:
        errors.append(f"{path.name}: unknown top-level keys {sorted(unknown)}")
    for key in ("schema_version", "section", "prefix", "spec_lines", "requirements"):
        if key not in doc:
            errors.append(f"{path.name}: missing top-level key '{key}'")
    if errors:
        return errors

    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        errors.append(f"{path.name}: schema_version must be 1")
    prefix = doc["prefix"]
    if not (isinstance(prefix, str) and re.fullmatch(r"[A-Z]{3,4}", prefix)):
        errors.append(f"{path.name}: prefix must be 3 or 4 capital letters")
    _line_pair(doc["spec_lines"], f"{path.name}", errors)

    reqs = doc["requirements"]
    if not isinstance(reqs, list) or not reqs:
        return errors + [f"{path.name}: requirements must be a non-empty list"]

    expected = 1
    for index, req in enumerate(reqs):
        where = f"{path.name}[{index}]"
        if not isinstance(req, dict):
            errors.append(f"{where}: requirement must be a mapping")
            continue
        rid = req.get("id", "?")
        where = f"{path.name}:{rid}"
        missing = REQ_REQUIRED - set(req)
        if missing:
            errors.append(f"{where}: missing keys {sorted(missing)}")
        unknown = set(req) - REQ_REQUIRED - REQ_OPTIONAL
        if unknown:
            errors.append(f"{where}: unknown keys {sorted(unknown)}")

        match = ID_RE.match(str(rid))
        if not match:
            errors.append(f"{where}: id must look like {prefix}-001")
        else:
            if match.group(1) != prefix:
                errors.append(f"{where}: id prefix must be {prefix}")
            if int(match.group(2)) != expected:
                errors.append(f"{where}: ids must be sequential, expected {prefix}-{expected:03d}")
            expected = int(match.group(2)) + 1
        if rid in seen_ids:
            errors.append(f"{where}: duplicate id, also in {seen_ids[rid].name}")
        seen_ids[rid] = path

        for key in ("title", "statement", "spec_ref", "verification"):
            value = req.get(key)
            if not (isinstance(value, str) and value.strip()):
                errors.append(f"{where}: '{key}' must be a non-empty string")
        title = req.get("title")
        if isinstance(title, str) and len(title) > 110:
            errors.append(f"{where}: title longer than 110 characters")
        if "spec_lines" in req:
            _line_pair(req["spec_lines"], where, errors)
        if req.get("kind") not in KINDS:
            errors.append(f"{where}: kind '{req.get('kind')}' not in {sorted(KINDS)}")
        if str(req.get("phase")) not in PHASES:
            errors.append(f"{where}: phase '{req.get('phase')}' not in {sorted(PHASES)}")
        if req.get("edition") not in EDITIONS:
            errors.append(f"{where}: edition '{req.get('edition')}' not in {sorted(EDITIONS)}")
        comps = req.get("components")
        if not (isinstance(comps, list) and comps):
            errors.append(f"{where}: components must be a non-empty list")
        else:
            bad = [c for c in comps if c not in COMPONENTS]
            if bad:
                errors.append(f"{where}: unknown components {bad}")
        if not isinstance(req.get("security_critical"), bool):
            errors.append(f"{where}: security_critical must be true or false")
        if "tunables" in req and not isinstance(req["tunables"], dict):
            errors.append(f"{where}: tunables must be a mapping of name to default")

    for index, issue in enumerate(doc.get("issues") or []):
        where = f"{path.name}:issues[{index}]"
        if not isinstance(issue, dict):
            errors.append(f"{where}: issue must be a mapping")
            continue
        missing = ISSUE_REQUIRED - set(issue)
        if missing:
            errors.append(f"{where}: missing keys {sorted(missing)}")
        iid = str(issue.get("id", ""))
        match = ISSUE_ID_RE.match(iid)
        if not match or match.group(1) != prefix:
            errors.append(f"{where}: id must look like {prefix}-Q1")
        if "spec_lines" in issue:
            _line_pair(issue["spec_lines"], where, errors)

    return errors


def main(argv: list[str]) -> int:
    import yaml

    paths = [Path(p) for p in argv] if argv else sorted(REGISTER_DIR.glob("*.yaml"))
    if not paths:
        print("no register files found", file=sys.stderr)
        return 1
    seen: dict[str, Path] = {}
    all_errors: list[str] = []
    total = 0
    for path in paths:
        errors = validate_file(path, seen)
        all_errors.extend(errors)
        if not errors:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            total += len(doc["requirements"])
    for error in all_errors:
        print(f"ERROR {error}", file=sys.stderr)
    if all_errors:
        print(f"{len(all_errors)} error(s) in {len(paths)} file(s)", file=sys.stderr)
        return 1
    print(f"ok: {total} requirement(s) in {len(paths)} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
