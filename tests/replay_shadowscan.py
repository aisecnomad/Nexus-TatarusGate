"""Replay the Phase 0 local-file corpus with its original ShadowScan producer."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "contracts"
# The captures were made in this directory and the replay runs in it again. ShadowScan
# derives an incomplete scan's reason from warning text that names the absolute scan
# root, so a random temporary name such as tatarus-shadow-replay-wbnzk401 turns the
# triage case's "subset-scan" into "access-denied".
CAPTURE_ROOT = Path("/tmp/tatarus-shadowscan")
SOURCE_COMMIT = "cecf6775edf99b39a03ad60da7eb59be4fe35889"


def run_peer(root, expected_code, *arguments):
    result = subprocess.run(
        [sys.executable, "-I", "-m", "shadowscan", *arguments], cwd=root,
        env={"PATH": os.defpath, "LC_ALL": "C.UTF-8", "NO_COLOR": "1", "TERM": "dumb",
             "XDG_CACHE_HOME": str(root / "cache"), "XDG_CONFIG_HOME": str(root / "config")},
        capture_output=True, timeout=60,
    )
    if result.returncode != expected_code:
        raise ValueError(f"ShadowScan {arguments[:2]} returned {result.returncode}, expected {expected_code}")
    return result


def check_times(record):
    start = datetime.fromisoformat(record.pop("started_at"))
    end = datetime.fromisoformat(record.pop("finished_at"))
    if start.utcoffset() is None or end.utcoffset() is None or start > end:
        raise ValueError("invalid scan time interval")


def normalized(report, root):
    """Check run-specific fields before comparing the remaining report to the capture."""
    check_times(report)
    scope = report["collection_scope"]
    if not re.fullmatch(r"[0-9a-f]{64}", scope.pop("fingerprint")):
        raise ValueError("invalid collection scope fingerprint")
    for stat in report["stats"]:
        check_times(stat)
        stat["warnings"] = [warning.replace(str(root) + "/", "<fixture-root>/") for warning in stat["warnings"]]
    for finding in report["findings"]:
        scan_root = root / "fixtures" / "mcp"
        if finding["resource"] != str(scan_root / ".mcp.json") or finding["metadata"]["scan_root"] != str(scan_root):
            raise ValueError("finding identifies a different fixture")
        # Identity v2 binds the absolute source path. Verify it before comparing the two roots.
        fields = ("identity_schema", "surface", "connector", "provider", "account", "region",
                  "resource", "identity_discriminator")
        identity = json.dumps([finding[field] for field in fields], separators=(",", ":")).encode()
        if finding.pop("id") != "ss-" + hashlib.sha256(identity).hexdigest()[:16]:
            raise ValueError("finding ID differs from its v2 identity")
        finding["resource"] = "fixtures/mcp/.mcp.json"
        finding["metadata"]["scan_root"] = "fixtures/mcp"
    # JSON distinguishes booleans from numbers, unlike Python mapping equality.
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)


def replay(root):
    inputs = FIXTURES / "input"
    for directory, name in (("clean", "clean.md"), ("mcp", ".mcp.json")):
        target = root / "fixtures" / directory
        target.mkdir(parents=True)
        shutil.copyfile(inputs / name, target / name)
    for name in ("invalid-inventory.yaml", "unrelated-card.yaml"):
        shutil.copyfile(inputs / name, root / "fixtures" / name)

    inventory = ("--inventory", "fixtures/unrelated-card.yaml", "--fail-on", "high")
    for case, target, expected_code, options in (
            ("clean", "clean", 0, ()),
            ("invalid", "mcp", 1, ("--inventory", "fixtures/invalid-inventory.yaml")),
            ("finding", "mcp", 2, inventory),
            ("incomplete", "mcp", 3, ("--triage", *inventory))):
        output = root / (case + ".json")
        result = run_peer(root, expected_code, "code", "fixtures/" + target, "--format", "json",
                          "--output", output.name, *options)
        if case == "invalid":
            if output.exists() or result.stderr != (FIXTURES / "shadow-invalid.stderr").read_bytes():
                raise ValueError("invalid inventory must return its recorded error without a report")
            continue
        expected = json.loads((FIXTURES / f"shadow-{case}.json").read_bytes())
        actual = json.loads(output.read_bytes())
        if normalized(actual, root) != normalized(expected, CAPTURE_ROOT):
            raise ValueError(f"{case} report differs from the recorded contract")

    run_peer(root, 0, "inventory", "stubs", "finding.json", "-o", "cards")
    card, = (root / "cards").glob("*.yaml")
    resource = "fixtures/mcp/.mcp.json"
    captured = (FIXTURES / "shadow-card-stub.yaml").read_bytes()
    expected_card = captured.replace(os.fsencode(CAPTURE_ROOT / resource), os.fsencode(root / resource))
    if card.read_bytes() != expected_card:
        raise ValueError("generated Capability Card differs from the recorded stub")
    run_peer(root, 0, "inventory", "check", "cards")
    run_peer(root, 0, "code", "fixtures/mcp", "--inventory", "cards", "--fail-on", "high",
             "--format", "json", "--output", "registered.json")
    registered = json.loads((root / "registered.json").read_bytes())
    finding, = registered["findings"]
    original, = json.loads((root / "finding.json").read_bytes())["findings"]
    if (registered["summary"]["complete"] is not True or registered["inventory_size"] != 1
            or finding["id"] != original["id"] or finding["shadow"] is not False
            or finding["registry_match"] != "mcp-json"):
        raise ValueError("ShadowScan did not match the original finding to the generated card")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", required=True)
    args = parser.parse_args()
    if args.source_commit != SOURCE_COMMIT or version("NexusShadowScan") != "0.1.4":
        parser.error("install ShadowScan at the captured source revision and version")
    try:
        CAPTURE_ROOT.mkdir(mode=0o700)
    except FileExistsError:
        parser.error(f"{CAPTURE_ROOT} exists; remove it, or wait for the replay that is using it")
    try:
        replay(CAPTURE_ROOT)
    finally:
        shutil.rmtree(CAPTURE_ROOT)
    print("ShadowScan replay passed exits 0, 1, 2 and 3, card generation and inventory matching.")
