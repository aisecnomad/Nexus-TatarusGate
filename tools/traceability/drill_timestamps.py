#!/usr/bin/env python3
"""Derive one connected RC-6 minute from independently pinned UTC observations."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import acceptance  # noqa: E402
import qualification_profile as profiles  # noqa: E402
import qualify_1a as review  # noqa: E402
import revocation_capture as capture  # noqa: E402
import release_drills as drills  # noqa: E402
from reference_rig import hex_value, require  # noqa: E402
from route_latency import count, fields, identifier  # noqa: E402

NS_PER_MS = 1_000_000
STREAMS = ("authority", "issuer", "gateways", "backend")
BINDINGS = {"candidate", "scope", "profile", "drill_id", "slot_ms", "roster", "deadline_ns"}
EVENT_KEYS = {
    "authority": {"at_ns", "kind"},
    "issuer": {"at_ns", "kind", "mint_id"},
    "gateways": {"at_ns", "kind", "gateway", "request_id", "mint_id"},
    "backend": {"at_ns", "kind", "gateway", "request_id"},
}
KINDS = {
    "authority": {"durable_kill"},
    "issuer": {"mint"},
    "gateways": {"dispatch", "revoked_deny"},
    "backend": {"arrival"},
}


class Interval(NamedTuple):
    earliest: int
    latest: int


def checked_plan(manifest):
    fields(manifest, {"schema", "sha256", "requests", *BINDINGS})
    candidate = manifest["candidate"]
    require(manifest["schema"] == "tatarus.drill-timestamps.v1" and manifest["scope"] == "measured"
            and isinstance(candidate, dict), "expected a measured timestamp manifest")
    acceptance.verify_results({"candidate": candidate, "results": {}}, set())
    profile = profiles.require_profile(manifest["profile"])
    require(identifier(manifest["drill_id"]) and identifier(manifest["roster"])
            and count(manifest["slot_ms"]) and manifest["slot_ms"] % drills.MINUTE_MS == 0
            and count(manifest["deadline_ns"]), "invalid drill plan")
    pins = manifest["sha256"]
    fields(pins, {"roster", *STREAMS})
    require(all(hex_value(pin, 64) for pin in pins.values()), "missing timestamp input digest")
    return capture.Plan(candidate, manifest["deadline_ns"], profile, False)


def events(root, manifest, role, sources, now_ns):
    raw, _ = review.document(root / f"{role}.json", manifest["sha256"][role])
    fields(raw, {"schema", "role", "source", "clock_error_ns", "from_ns", "through_ns",
                 "complete", "events", *BINDINGS})
    require(raw["schema"] == "tatarus.drill-events.v1" and raw["role"] == role
            and all(raw[key] == manifest[key] for key in BINDINGS)
            and count(raw["slot_ms"]) and count(raw["deadline_ns"]), "timestamp stream differs from plan")
    source = raw["source"]
    require(identifier(source) and source not in sources, "expected distinct observer identities")
    sources.add(source)
    start = manifest["slot_ms"] * NS_PER_MS
    end = start + drills.MINUTE_MS * NS_PER_MS
    if role == "backend":
        end += manifest["deadline_ns"]
    error, first, last = raw["clock_error_ns"], raw["from_ns"], raw["through_ns"]
    require(count(error) and count(first) and count(last) and raw["complete"] is True
            and first + error <= start and end <= last - error and last + error <= now_ns,
            "incomplete or uncertain observation interval")
    require(isinstance(raw["events"], list) and raw["events"], "missing timestamp observations")
    for event in raw["events"]:
        fields(event, EVENT_KEYS[role])
        require(isinstance(event["kind"], str) and event["kind"] in KINDS[role]
                and all(identifier(event[key]) for key in EVENT_KEYS[role] - {"at_ns", "kind"}),
                "invalid timestamp event")
        at = event["at_ns"]
        require(count(at) and start <= at - error and at + error < end,
                "event outside its UTC observation interval")
        yield event, Interval(at - error, at + error)


def derive(root, pin, now_ns):
    """Use worst-case offsets. Ambiguous ordering is a gap, never a zero sample."""
    require(hex_value(pin, 64), "missing independent manifest digest")
    manifest, _ = review.document(root / "manifest.json", pin)
    plan = checked_plan(manifest)
    inventory, _ = review.document(root / "roster.json", manifest["sha256"]["roster"])
    capture.measured(inventory, plan, "tatarus.drill-roster.v1", {"effective_ms", "roster", "gateways"})
    slot = manifest["slot_ms"]
    require(inventory["roster"] == manifest["roster"] and count(inventory["effective_ms"])
            and inventory["effective_ms"] <= slot, "wrong or late roster")
    members = drills.population(inventory["gateways"])
    requests = manifest["requests"]
    require(isinstance(requests, dict) and all(identifier(key) and identifier(value)
            for key, value in requests.items()) and set(requests.values()) == members,
            "request schedule must cover the whole roster")
    sources = set()
    kills = events(root, manifest, "authority", sources, now_ns)
    kill, commit = next(kills)
    require(next(kills, None) is None, "expected one durable commit")
    mints = {}
    for event, minted in events(root, manifest, "issuer", sources, now_ns):
        require(event["mint_id"] not in mints and minted.latest <= commit.earliest,
                "duplicate mint or possible mint after durable commit")
        mints[event["mint_id"]] = minted

    attempts, dispatches = set(), {}
    denials = {}
    controls, observed_mints = set(), set()
    last_dispatch = {}
    for event, observed in events(root, manifest, "gateways", sources, now_ns):
        request, gateway = event["request_id"], event["gateway"]
        mint = mints.get(event["mint_id"])
        require(requests.get(request) == gateway and request not in attempts
                and mint is not None and mint.latest <= observed.earliest,
                "unknown, duplicate or unissued gateway request")
        attempts.add(request)
        observed_mints.add(event["mint_id"])
        if event["kind"] == "revoked_deny":
            require(observed.earliest >= commit.latest, "denial may predate durable commit")
            if gateway not in denials or observed.earliest < denials[gateway].earliest:
                denials[gateway] = observed
        else:
            dispatches[request] = observed
            last_dispatch[gateway] = max(last_dispatch.get(gateway, 0), observed.latest)
            if observed.latest < commit.earliest:
                controls.add(gateway)
    require(observed_mints == mints.keys(), "issued mint missing from the scheduled workload")
    require(attempts == requests.keys() and controls == members and denials.keys() == members,
            "missing attempt, pre-commit dispatch or revocation denial")
    require(all(last_dispatch[g] <= denials[g].earliest for g in members),
            "possible dispatch after first denial")

    arrivals = set()
    last_arrival = {}
    for event, arrived in events(root, manifest, "backend", sources, now_ns):
        request, gateway = event["request_id"], event["gateway"]
        sent = dispatches.get(request)
        require(sent is not None and requests[request] == gateway and request not in arrivals,
                "unmatched or repeated backend arrival")
        require(sent.latest <= arrived.earliest and arrived.latest - sent.earliest <= plan.deadline,
                "arrival may precede dispatch or exceed its route deadline")
        arrivals.add(request)
        last_arrival[gateway] = max(last_arrival.get(gateway, 0), arrived.latest)
    require(arrivals == dispatches.keys(), "missing independent backend arrival")

    row = {
        "commit_ms": kill["at_ns"] // NS_PER_MS,
        "roster": manifest["roster"],
        "last_mint_ns": max(m.latest for m in mints.values()) - commit.earliest,
        "gateways": {g: {"state": "connected", "first_deny_ns": denials[g].latest - commit.earliest,
                         "last_dispatch_ns": last_dispatch[g] - commit.earliest,
                         "last_arrival_ns": last_arrival[g] - commit.earliest} for g in members},
    }
    drills.validate_minute(row, slot, {manifest["roster"]: members}, plan.deadline, now_ns // NS_PER_MS)
    return {"schema": "tatarus.drill-minute.v1", "scope": "measured", "candidate": plan.candidate,
            "profile": plan.profile, "deadline_ns": plan.deadline, "drill": row}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        capture.private_location(args.output)
        receipt = derive(args.directory, args.manifest_sha256, time.time_ns())
        # Publish a complete private file, refusing to replace an earlier receipt.
        with TemporaryDirectory(dir=args.output.parent) as work:
            path = Path(work) / "minute"
            pin = capture.stage(path, receipt)
            os.link(path, args.output)
    except (OSError, ValueError, OverflowError, RecursionError) as error:
        print(f"RC-6 timestamps refused: {error}", file=sys.stderr)
        return 1
    print(capture.encode({"manifest_sha256": args.manifest_sha256, "minute_sha256": pin,
                          "release_authorized": False}).decode(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
