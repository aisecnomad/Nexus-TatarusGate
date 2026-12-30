#!/usr/bin/env python3
"""Accumulate operator-supplied RC-6 measurements and prepare a rolling window for review."""

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
import time
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import deployment_manifest  # noqa: E402
import cluster_record  # noqa: E402
import qualification_profile as profiles  # noqa: E402
import qualify_1a as review  # noqa: E402
import release_drills as drills  # noqa: E402
import renewal_evidence  # noqa: E402
from reference_rig import MAX_REPORT_BYTES, require  # noqa: E402
from route_latency import count, fields, identifier  # noqa: E402

MINUTE = drills.MINUTE_MS


class Plan(NamedTuple):
    candidate: dict
    deadline: int
    profile: str
    legacy: bool

    @property
    def window(self):
        return profiles.drill_window(self.profile)


def encode(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_location(path):
    require(not path.resolve().is_relative_to(HERE.parents[1]), "keep evidence outside the checkout")


def initialize(args):
    # Every drill names this digest, so a wrong file would cost the whole window.
    deployment = deployment_manifest.load(args.deployment, args.image_inventory)
    require(deployment.commit == args.commit, "the deployment manifest is of another commit")
    candidate = {"commit": args.commit, "environment": args.environment, "deployment_sha256": deployment.sha256}
    review.acceptance.verify_results({"candidate": candidate, "results": {}}, set())
    require(count(args.deadline_ns), "invalid route deadline")
    qualification = profiles.require_profile(args.profile)
    args.store.mkdir(mode=0o700)
    database = args.store / "history.db"
    database.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(database)) as db:
        db.executescript("""
            CREATE TABLE plan(candidate BLOB NOT NULL, deadline INTEGER NOT NULL,
                              profile TEXT NOT NULL);
            CREATE TABLE inventory(effective INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
                                   members BLOB NOT NULL, source_sha256 TEXT NOT NULL);
            CREATE TABLE minutes(slot INTEGER PRIMARY KEY, receipt BLOB NOT NULL,
                                 source_sha256 TEXT NOT NULL, failed INTEGER NOT NULL);
        """)
        db.execute("INSERT INTO plan VALUES (?, ?, ?)", (encode(candidate), args.deadline_ns, qualification))
        db.commit()
    return {"candidate": candidate, "deadline_ns": args.deadline_ns,
            "profile": qualification, "legacy_store": False}


def open_store(store):
    info = store.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "use a private, owned store directory")
    path = store / "history.db"
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077,
            "expected a private local database")
    db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def read_plan(db):
    # Original stores have a two-column plan and untagged receipts. Never
    # migrate or relabel them. They use only the full production window.
    columns = tuple(row[1] for row in db.execute("PRAGMA table_info(plan)"))
    legacy = columns == ("candidate", "deadline")
    require(legacy or columns == ("candidate", "deadline", "profile"), "unknown collection plan")
    if legacy:
        (raw, deadline), = db.execute("SELECT candidate, deadline FROM plan")
        qualification = profiles.PRODUCTION
    else:
        (raw, deadline, qualification), = db.execute("SELECT candidate, deadline, profile FROM plan")
    require(isinstance(raw, bytes) and count(deadline), "invalid collection plan")
    candidate = json.loads(raw.decode("utf-8"), object_pairs_hook=review.acceptance.unique,
                           parse_constant=review._reject_constant)
    require(isinstance(candidate, dict), "invalid collection plan")
    review.acceptance.verify_results({"candidate": candidate, "results": {}}, set())
    return Plan(candidate, deadline, profiles.require_profile(qualification), legacy)


def measured(data, plan, schema, keys):
    if not plan.legacy:
        require(isinstance(data, dict) and data.get("profile") == plan.profile,
                "measurement profile differs from the plan")
        keys = keys | {"profile"}
    fields(data, {"schema", "scope", "candidate", *keys})
    require(data["schema"] == schema and data["scope"] == "measured"
            and data["candidate"] == plan.candidate, "expected measurements for this deployment")


def register(db, path, plan):
    data, pin = review.document(path)
    measured(data, plan, "tatarus.drill-roster.v1", {"effective_ms", "roster", "gateways"})
    effective, name = data["effective_ms"], data["roster"]
    require(count(effective) and identifier(name), "invalid inventory revision")
    members = drills.population(data["gateways"])
    # A new inventory can never change the denominator of an already imported minute.
    last = db.execute("SELECT max(slot) FROM minutes").fetchone()[0]
    prev = db.execute("SELECT max(effective) FROM inventory").fetchone()[0]
    require((last is None or effective >= last + MINUTE) and (prev is None or effective > prev),
            "retroactive or repeated inventory")
    db.execute("INSERT INTO inventory VALUES (?, ?, ?, ?)",
               (effective, name, encode(sorted(members)), pin))
    return {"roster": name, "effective_ms": effective, "source_sha256": pin}


def roster_at(db, commit):
    item = db.execute("SELECT name, members FROM inventory WHERE effective <= ? "
                      "ORDER BY effective DESC LIMIT 1", (commit,)).fetchone()
    require(item is not None, "no independent inventory for this commit")
    return item[0], json.loads(item[1])


def observation(raw, plan):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=review.acceptance.unique,
                      parse_constant=review._reject_constant)
    measured(data, plan, "tatarus.drill-minute.v1", {"deadline_ns", "drill"})
    require(count(data["deadline_ns"]) and data["deadline_ns"] == plan.deadline,
            "route deadline differs from the plan")
    row = data["drill"]
    require(isinstance(row, dict) and count(row.get("commit_ms")), "missing durable commit")
    return row


class MinuteResult(NamedTuple):
    slot: int
    roster: str
    matched: bool
    failure: ValueError | None


def insert_minute(db, raw, pin, plan, now, *, resume=False, expected=None):
    """Store one authenticated receipt. Preserve failed slots across archive retries."""
    row = observation(raw, plan)
    slot = row["commit_ms"] // MINUTE * MINUTE
    require(expected is None or expected == slot, "archive minutes must be consecutive")
    require(slot + MINUTE <= now, "minute has not closed")
    name, members = roster_at(db, row["commit_ms"])
    if resume:
        existing = db.execute("SELECT receipt, source_sha256, failed FROM minutes WHERE slot = ?",
                              (slot,)).fetchone()
        if existing is not None:
            require(existing[:2] == (raw, pin), f"conflicting archive minute at {slot}")
            failed = ValueError("previously failed minute") if existing[2] else None
            return MinuteResult(slot, name, True, failed)

    # Once the receipt is bound to a closed minute with a roster, a
    # failed measurement must also occupy that slot permanently.
    failure = None
    try:
        drills.validate_minute(row, slot, {name: set(members)}, plan.deadline, now)
    except ValueError as error:
        failure = error
    db.execute("INSERT INTO minutes VALUES (?, ?, ?, ?)", (slot, raw, pin, int(failure is not None)))
    return MinuteResult(slot, name, False, failure)


def record(db, path, plan, now):
    raw, pin = review.read(path)
    result = insert_minute(db, raw, pin, plan, now)
    if result.failure is not None:
        db.commit()
        raise ValueError(f"failed minute retained at {result.slot}: {result.failure}") from result.failure
    return {"slot_ms": result.slot, "roster": result.roster, "source_sha256": pin}


def import_day(db, path, expected_pin, plan, now):
    """Ingest one batch of consecutive receipts, keeping original bytes."""
    require(expected_pin is not None, "missing archive digest")
    data, pin = review.read(path, expected_pin)
    require(data.endswith(b"\n"), "archive requires LF after every receipt")
    _, minutes = plan.window
    require(data.count(b"\n") <= minutes, f"archive exceeds {minutes} minutes")
    first = expected = None
    imported = matched = failures = 0
    try:
        for number, raw in enumerate(io.BytesIO(data), 1):
            result = insert_minute(
                db, raw, digest(raw), plan, now, resume=True, expected=expected)
            if first is None:
                first = result.slot
            expected = result.slot + MINUTE
            imported += int(not result.matched)
            matched += int(result.matched)
            failures += int(result.failure is not None)
    except (ValueError, RecursionError, OverflowError) as error:
        # Never roll back a prior failed measurement because a subsequent
        # line is unreadable. A retry must match every retained byte.
        db.commit()
        retained = "no lines retained" if number == 1 else f"prefix of {number - 1} lines retained"
        raise ValueError(f"archive stopped at line {number}, {retained}") from error
    if failures:
        db.commit()
        raise ValueError(f"archive contains {failures} failed minutes, retained in status")
    return {"archive_sha256": pin, "start_ms": first, "end_exclusive_ms": expected,
            "imported": imported, "matched": matched}


def coverage(db, plan, end):
    days, minutes = plan.window
    start = end - days * minutes * MINUTE
    rows = db.execute("SELECT slot, failed FROM minutes WHERE slot >= ? AND slot < ? ORDER BY slot",
                      (start, end))
    cursor, present, failed, gaps = start, 0, [], []
    for slot, invalid in rows:
        require(slot % MINUTE == 0, "misplaced minute")
        if slot > cursor:
            gaps.append([cursor, slot])
        if invalid:
            failed.append(slot)
        cursor = slot + MINUTE
        present += 1
    if cursor < end:
        gaps.append([cursor, end])
    return {"start_ms": start, "end_exclusive_ms": end, "records": present,
            "missing_minutes": days * minutes - present, "gaps_ms": gaps,
            "failed_slots_ms": failed, "complete_population": not gaps and not failed}


def day(db, plan, start):
    data = {"schema": "tatarus.drill-day.v1", "scope": "measured", "candidate": plan.candidate,
            "rosters": {}, "drills": []}
    _, minutes = plan.window
    end = start + minutes * MINUTE
    size = 0
    rows = db.execute("SELECT receipt, source_sha256 FROM minutes WHERE slot >= ? AND slot < ? "
                      "ORDER BY slot", (start, end))
    for raw, pin in rows:
        require(digest(raw) == pin, "changed minute receipt")
        row = observation(raw, plan)
        name, members = roster_at(db, row["commit_ms"])
        require(row.get("roster") == name, "inventory changed")
        data["rosters"][name] = members
        size += len(encode(row))
        require(size <= MAX_REPORT_BYTES, "drill day too large")
        data["drills"].append(row)
    return data


def stage(path, data):
    raw = encode(data)
    require(len(raw) <= MAX_REPORT_BYTES, "capture exceeds the review size limit")
    path.write_bytes(raw)
    path.chmod(0o600)
    return digest(raw)


def export(db, plan, window, boundary, output, renewals=None,
           deployment_path=None, inventory_path=None):
    require(window["complete_population"], "missing or failed minutes, check status")
    source, boundary_pin = review.document(boundary)
    measured(source, plan, "tatarus.drill-boundary.v1", {"observed_ms", "boundary"})
    start = window["start_ms"]
    require(count(source["observed_ms"]) and start <= source["observed_ms"] < window["end_exclusive_ms"],
            "boundary observations outside selected window")
    private_location(output)
    with TemporaryDirectory(dir=output.parent) as work:
        root = Path(work)
        deployment = image_inventory = None
        if plan.profile == profiles.PRODUCTION:
            require(renewals is not None and deployment_path is not None and inventory_path is not None,
                    "production export needs renewal evidence and candidate build")
            image_inventory = cluster_record.read(inventory_path)
            deployment = deployment_manifest.check(cluster_record.read(deployment_path), image_inventory)
            require(deployment.sha256 == plan.candidate["deployment_sha256"]
                    and deployment.commit == plan.candidate["commit"],
                    "production renewal evidence names another candidate build")
            raw, _ = review.read(renewals)
            bundle = cluster_record.parse(raw)
            require(raw == renewal_evidence.encode(bundle),
                    "renewal evidence must use canonical JSON bytes")
            renewal_pin = stage(root / "RC-6.renewals", bundle)
        else:
            require(renewals is None and deployment_path is None and inventory_path is None,
                    "test-environment export takes no production renewal evidence")
        pins = []
        days, minutes = plan.window
        for index in range(days):
            offset = start + index * minutes * MINUTE
            pins.append(stage(root / f"RC-6.{index:02d}", day(db, plan, offset)))
        manifest = {"start_ms": start, "deadline_ns": plan.deadline, "days": pins,
                    "boundary": source["boundary"], "profile": plan.profile}
        if plan.profile == profiles.PRODUCTION:
            manifest["renewals_sha256"] = renewal_pin
        # Use the actual release evaluator, including every gateway, boundary and p99 check.
        results = review.observations("RC-6", manifest, plan.candidate, root, False, plan.profile,
                                      deployment, image_inventory)
        capture = {"schema": "tatarus.capture.v1", "candidate": plan.candidate, "scope": "measured",
                   "profile": plan.profile, "claim": "RC-6", "observations": manifest}
        pin = stage(root / "RC-6.capture", capture)
        output.mkdir(mode=0o700)
        # Publish the capture last. Never write a passing acceptance index.
        for file in sorted(root.iterdir()):
            os.link(file, output / file.name)
    return {"measurements": results, "capture_sha256": pin, "boundary_sha256": boundary_pin}


def wait_for_receipt(path, slot, grace):
    """A synchronized collector publishes a complete file atomically after each UTC slot."""
    end = slot + MINUTE
    wall = time.time_ns()
    tick = time.monotonic_ns()
    while True:
        current = time.time_ns()
        elapsed = time.monotonic_ns() - tick
        require(abs(current - wall - elapsed) <= 1_000_000_000, "collection clock stepped")
        now = current // 1_000_000
        if now >= end:
            try:
                info = path.lstat()
            except FileNotFoundError:
                require(now < end + grace, f"missing receipt for closed minute {slot}")
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                        and not info.st_mode & 0o077, "expected a private minute receipt")
                return now
        time.sleep(min(1, (end + grace - now) / 1000))


def follow(db, args):
    """Follow one series, keeping the database unlocked between published observations."""
    private_location(args.inbox)
    info = args.inbox.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, "use a private, owned inbox directory")
    plan = read_plan(db)
    days, minutes = plan.window
    total = days * minutes if args.minutes is None else args.minutes
    start = args.start_ms
    require(count(total) and total <= days * minutes, "invalid series length")
    require(count(start) and start % MINUTE == 0 and start <= time.time_ns() // 1_000_000 + MINUTE,
            "expected a UTC minute no later than the next slot")
    require(count(args.grace_ms) and args.grace_ms <= MINUTE, "invalid receipt grace period")
    matched = 0
    for index in range(total):
        slot = start + index * MINUTE
        path = args.inbox / f"{slot}.json"
        now = wait_for_receipt(path, slot, args.grace_ms)
        raw, pin = review.read(path)
        with db:
            db.execute("BEGIN IMMEDIATE")
            require(read_plan(db) == plan, "collection plan changed")
            result = insert_minute(db, raw, pin, plan, now, resume=True, expected=slot)
        # Commit before surfacing a failed drill. Never replace a failed slot on restart.
        if result.failure is not None:
            raise ValueError(f"failed minute retained at {slot}: {result.failure}") from result.failure
        matched += int(result.matched)
    return {"profile": plan.profile, "legacy_store": plan.legacy, "start_ms": start,
            "end_exclusive_ms": start + total * MINUTE, "imported": total - matched, "matched": matched}


def run(args):
    private_location(args.store)
    if args.action == "init":
        return initialize(args)
    with closing(open_store(args.store.absolute())) as db, db:
        if args.action == "follow":
            return follow(db, args)
        db.execute("BEGIN IMMEDIATE" if args.action in ("record", "roster", "import-day") else "BEGIN")
        now = time.time_ns() // 1_000_000
        plan = read_plan(db)
        if args.action == "roster":
            result = register(db, args.input, plan)
        elif args.action == "record":
            result = record(db, args.input, plan, now)
        elif args.action == "import-day":
            result = import_day(db, args.input, args.archive_sha256, plan, now)
        else:
            window = coverage(db, plan, now // MINUTE * MINUTE)
            if args.action == "status":
                result = {"candidate": plan.candidate, "deadline_ns": plan.deadline, **window}
            else:
                result = export(db, plan, window, args.boundary, args.output,
                                args.renewals, args.deployment, args.image_inventory)
        return {"profile": plan.profile, "legacy_store": plan.legacy, **result}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("store", type=Path, help="private, persistent directory outside the checkout")
    actions = parser.add_subparsers(dest="action", required=True)
    init = actions.add_parser("init", help="start an empty series bound to one deployment")
    init.add_argument("--profile", required=True, choices=profiles.PROFILES)
    init.add_argument("--commit", required=True)
    init.add_argument("--environment", required=True)
    init.add_argument("--deployment", required=True, type=Path, help="deployment manifest of the installed release")
    init.add_argument("--image-inventory", required=True, type=Path,
                      help="distribution.json of the build it was installed from")
    init.add_argument("--deadline-ns", required=True, type=int)
    for action in ("roster", "record"):
        actions.add_parser(action).add_argument("input", type=Path)
    stream = actions.add_parser("follow", help="monitor a private inbox of authenticated UTC minute receipts")
    stream.add_argument("inbox", type=Path)
    stream.add_argument("--start-ms", type=int, required=True, help="first UTC minute, inclusive")
    stream.add_argument("--minutes", type=int, help="default to one full profile window")
    stream.add_argument("--grace-ms", type=int, default=MINUTE, help="wait up to this long after minute close")
    archive = actions.add_parser("import-day", help="resume one batch of consecutive JSONL receipts")
    archive.add_argument("input", type=Path)
    archive.add_argument("--archive-sha256", required=True)
    actions.add_parser("status", help="show population and gaps in the selected window")
    finish = actions.add_parser("export", help="prepare RC-6.capture and daily files for review")
    finish.add_argument("--boundary", type=Path, required=True)
    finish.add_argument("--output", type=Path, required=True)
    finish.add_argument("--renewals", type=Path,
                        help="canonical production deployment snapshots and staged-input review pins")
    finish.add_argument("--deployment", type=Path, help="pinned production deployment manifest")
    finish.add_argument("--image-inventory", type=Path, help="distribution.json of its verified build")
    args = parser.parse_args(argv)
    try:
        result = run(args)
    except sqlite3.IntegrityError:
        print("Duplicate minute or roster refused", file=sys.stderr)
        return 1
    except (ValueError, OSError, sqlite3.Error, RecursionError, OverflowError) as error:
        print(f"RC-6 collection refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps({"release_authorized": False, **result}, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
