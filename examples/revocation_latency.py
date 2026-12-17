"""Run the recurring Phase 0 kill drill on a disposable same-host rig."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from local_drill import child_process, json_events, run_cli, wait_for_sockets


NS = 1_000_000_000
MINUTE_MS = 60_000
WINDOW_MS = 30 * 24 * 60 * MINUTE_MS
OBSERVATION_NS = 5 * NS
FRESHNESS_NS = 5 * NS
SCHEMA = "tatarusgate-local-kill-drill-v1"
MTLS_SCHEMA = "tatarusgate-local-mtls-kill-drill-v1"
MAX_EVIDENCE_LINE = 64 * 1024
OUTCOMES = ("denied", "disconnected", "unavailable", "missed", "invalid", "no_commit_evidence")


def collect(events, history, deadline_ns, stop_status):
    if history and not isinstance(history[-1][1], dict):
        return
    while True:
        try:
            item = events.get(timeout=max(0, (deadline_ns - time.monotonic_ns()) / NS))
        except queue.Empty:
            return
        history.append(item)
        observed_at, event = item
        if not isinstance(event, dict) or event.get("status") == stop_status:
            return
        if observed_at >= deadline_ns:
            return


def classify(events, commit_ns, head):
    """Count eligibility at commit and require a matching first denial."""
    before = "disconnected"
    last_clear = None
    previous = -1
    for received_ns, event in events:
        if event is None:
            if received_ns <= commit_ns:
                before = "disconnected"
            break
        if not isinstance(event, dict):
            return {"outcome": "invalid"}
        stamp = event.get("monotonic_ns")
        status = event.get("status")
        if (type(stamp) is not int or not 0 <= stamp <= received_ns or stamp < previous
                or status not in ("clear", "revoked", "unavailable")):
            return {"outcome": "invalid"}
        previous = stamp

        if stamp <= commit_ns and status != "revoked":
            before = status
            last_clear = stamp if status == "clear" else None
        elif status == "revoked":
            if stamp < commit_ns or not matches_head(head, event):
                return {"outcome": "invalid"}
            if before == "clear" and commit_ns - last_clear < FRESHNESS_NS:
                latency = stamp - commit_ns
                if latency > OBSERVATION_NS:
                    return {"outcome": "missed"}
                return {"outcome": "denied", "denied_monotonic_ns": stamp, "latency_ns": latency}
            break

    if before == "clear":
        return {"outcome": "missed" if commit_ns - last_clear < FRESHNESS_NS else "unavailable"}
    return {"outcome": before}


def valid_head(head):
    return (isinstance(head, dict) and type(head.get("sequence")) is int and head["sequence"] == 1
            and isinstance(head.get("hash"), str) and re.fullmatch("[0-9a-f]{64}", head["hash"]) is not None)


def matches_head(head, event):
    # Python equality alone treats True and 1.0 as the integer sequence 1.
    return (valid_head(head) and isinstance(event, dict)
            and valid_head(event.get("head")) and event["head"] == head)


def measure(binary, gateway_count, tls_fixture=None, workload_api=None):
    run_id = uuid.uuid4().hex
    schema = MTLS_SCHEMA if tls_fixture else SCHEMA
    sample = {"schema": schema, "run": run_id, "unix_ms": time.time_ns() // 1_000_000}
    names = [f"watcher-{n}" for n in range(1, gateway_count + 1)]
    # The authority admits a kill that names a real transaction identifier.
    target = ["--tenant", "drill", "--kind", "transaction", "--value", f"del-{uuid.UUID(run_id)}"]
    runtime = {**os.environ, "TOKIO_WORKER_THREADS": "2"}
    try:
        with tempfile.TemporaryDirectory(prefix="tatarus-latency-") as temporary, ExitStack() as stack:
            directory = Path(temporary)
            journal, secret, public = (directory / name for name in ("journal", "secret", "public"))
            freshness_secret = directory / "freshness.key"
            freshness_public = directory / "freshness.pub"
            route = ["--dir", directory, "--cluster", "local-drill"]
            run_cli(binary, "init-key", "--secret", secret, "--public", public)
            run_cli(binary, "init-key", "--secret", freshness_secret, "--public", freshness_public)
            run_cli(binary, "init-journal", "--journal", journal)
            serve_route = route
            watch_routes = [route for _ in names]
            if tls_fixture:
                with socket.socket() as reservation:
                    reservation.bind(("127.0.0.1", 0))
                    port = reservation.getsockname()[1]
                    identity = ["--workload-api", *workload_api] if workload_api else []
                    run_cli(tls_fixture, directory, port, gateway_count, *identity)
                serve_route = [*route, "--network-config", directory / "server.json"]
                watch_routes = [
                    ["--network-config", directory / f"reader-{index}.json", "--cluster", "local-drill"]
                    for index in range(gateway_count)
                ]
            authority = stack.enter_context(child_process(
                binary, "serve", *serve_route, "--journal", journal, "--key", secret,
                "--freshness-key", freshness_secret, "--drill-timing",
                env=runtime,
            ))
            wait_for_sockets(directory, authority)
            commits = json_events(authority)
            watchers = {
                name: (json_events(stack.enter_context(child_process(
                    binary, "watch", *watch_route, "--key", public, "--freshness-key", freshness_public,
                    *target, "--drill-timing", env=runtime,
                ))), [])
                for name, watch_route in zip(names, watch_routes, strict=True)
            }
            ready_by = time.monotonic_ns() + OBSERVATION_NS
            for events, history in watchers.values():
                collect(events, history, ready_by, "clear")

            submit_ns = time.monotonic_ns()
            record = json.loads(run_cli(
                binary, "kill", *route, "--key", public, *target,
                "--owner", "local-drill", "--reason-code", "latency-drill",
            ))
            reply_ns = time.monotonic_ns()
            head = {"sequence": record["body"]["sequence"], "hash": record["hash"]}
            _, marker = commits.get(timeout=3)
            if not matches_head(head, marker):
                raise RuntimeError("durable commit timing does not match the signed acknowledgment")
            commit_ns = marker.get("monotonic_ns")
            if type(commit_ns) is not int or not submit_ns <= commit_ns <= reply_ns:
                raise RuntimeError("durable commit time falls outside its request")

            sample["head"] = head
            sample["committed_monotonic_ns"] = commit_ns
            sample["gateways"] = []
            for name, (events, history) in watchers.items():
                collect(events, history, commit_ns + OBSERVATION_NS, "revoked")
                sample["gateways"].append({"gateway": name, **classify(history, commit_ns, head)})
            if tls_fixture:
                authority.terminate()
                if authority.wait(timeout=5) != 0:
                    raise RuntimeError("network authority did not drain on shutdown")
    except (OSError, subprocess.SubprocessError, queue.Empty, TypeError, ValueError, KeyError,
            RuntimeError) as error:
        sample["error"] = str(error) or type(error).__name__
        sample["gateways"] = [{"gateway": name, "outcome": "no_commit_evidence"} for name in names]

    denials = [gateway for gateway in sample["gateways"] if gateway["outcome"] == "denied"]
    sample["slowest"] = max(denials, key=lambda gateway: gateway["latency_ns"], default=None)
    return sample


def rolling_summary(samples, now_ms):
    recent = [sample for sample in samples if now_ms - WINDOW_MS <= sample["unix_ms"] <= now_ms]
    return summarize(recent)


def summarize(recent):
    gateways = [gateway for sample in recent for gateway in sample["gateways"]]
    counts = Counter(gateway["outcome"] for gateway in gateways)
    times = sorted(gateway["latency_ns"] for gateway in gateways if gateway["outcome"] == "denied")
    p99_ns = times[(99 * len(times) + 99) // 100 - 1] if times else None
    return {
        "window_days": 30,
        "rounds": len(recent),
        "outcomes": {outcome: counts[outcome] for outcome in OUTCOMES},
        "p99_ns": p99_ns,
        "meets_local_target": p99_ns is not None and p99_ns < NS and len(times) == len(gateways),
    }


def window_start(now_ms):
    # Retain all of the oldest closed minute, even when the next is in progress.
    return now_ms - now_ms % MINUTE_MS - WINDOW_MS


def sustained_summary(samples, now_ms):
    """Evaluate the last 30 days of closed UTC minutes, including failed rounds."""
    start = window_start(now_ms)
    end = start + WINDOW_MS
    closed = [row for row in samples if start <= row["unix_ms"] < end]
    minutes = {row["unix_ms"] // MINUTE_MS for row in closed}
    missing = WINDOW_MS // MINUTE_MS - len(minutes)
    extra = len(closed) - len(minutes)
    report = summarize(closed)
    samples_pass = report.pop("meets_local_target")
    return {
        **report,
        "binaries": closed[0].get("binaries") if closed else None,
        "start_ms": start,
        "end_exclusive_ms": end,
        "missing_minutes": missing,
        "extra_rounds": extra,
        "meets_sustained_local_target": missing == extra == 0 and samples_pass,
    }


@contextmanager
def evidence_file(path, *, readonly=False):
    if path is None:
        yield None
        return
    flags = os.O_RDONLY if readonly else os.O_RDWR | os.O_APPEND | os.O_CREAT
    fd = os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r" if readonly else "a+", encoding="utf-8") as file:
        metadata = os.fstat(file.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022):
            raise ValueError("evidence must be an owned, singly linked regular file writable only by its owner")
        lock = fcntl.LOCK_SH if readonly else fcntl.LOCK_EX
        fcntl.flock(file, lock | fcntl.LOCK_NB)
        file.seek(0)
        yield file


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate evidence field")
        result[key] = value
    return result


def stage_programs(directory, binary, fixture):
    """Hash and execute the same private copies, even if a build replaces the originals."""
    digests = {}
    for name, source in (("tatarusctl", binary), ("revocation_fixture", fixture)):
        if source is None:
            continue
        dest = directory / name
        try:
            metadata = os.stat(source, follow_symlinks=False)
            if not stat.S_ISREG(metadata.st_mode) or not os.access(source, os.X_OK):
                raise ValueError("expected a regular drill executable")
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as original:
                if not os.path.samestat(metadata, os.fstat(fd)):
                    raise ValueError("drill executable changed before it could be copied")
                with dest.open("xb") as snapshot:
                    shutil.copyfileobj(original, snapshot)
        except FileNotFoundError:
            # The absent private path yields a recorded failed round, never a fallback.
            return None
        with dest.open("rb") as stream:
            digests[name] = hashlib.file_digest(stream, "sha256").hexdigest()
        dest.chmod(0o500)
    return digests


def load_evidence(file, now_ms, schema=SCHEMA, gateway_count=None):
    recent = []
    identities = set()
    heads = set()
    previous_ms = 0
    start_ms = window_start(now_ms)
    expected = {f"watcher-{n}" for n in range(1, gateway_count + 1)} if gateway_count else None
    for line in iter(lambda: file.readline(MAX_EVIDENCE_LINE), ""):
        if not line.endswith("\n"):
            raise ValueError("evidence contains an incomplete or oversized row")
        row = json.loads(line, object_pairs_hook=unique_members)
        if (not isinstance(row, dict) or row["schema"] != schema or type(row["unix_ms"]) is not int
                or not previous_ms <= row["unix_ms"] <= now_ms
                or not isinstance(row["run"], str) or not re.fullmatch("[0-9a-f]{32}", row["run"])):
            raise ValueError("unknown evidence revision or invalid timestamp")
        previous_ms = row["unix_ms"]
        gateways = row["gateways"]
        if not isinstance(gateways, list) or not 1 <= len(gateways) <= 64:
            raise ValueError("evidence row must list its watcher population")
        names = set()
        for gateway in gateways:
            name = gateway["gateway"]
            outcome = gateway["outcome"]
            if not isinstance(name, str) or name in names or outcome not in OUTCOMES:
                raise ValueError("evidence contains an invalid gateway observation")
            names.add(name)
            if outcome == "denied":
                start = row.get("committed_monotonic_ns")
                end = gateway.get("denied_monotonic_ns")
                elapsed = gateway.get("latency_ns")
                if (any(type(value) is not int for value in (start, end, elapsed))
                        or start < 0 or elapsed != end - start or not 0 <= elapsed <= OBSERVATION_NS):
                    raise ValueError("evidence contains invalid denial timing")
        if row["unix_ms"] >= start_ms:
            if row["run"] in identities:
                raise ValueError("evidence repeats a drill round")
            identities.add(row["run"])
            if expected is not None and names != expected:
                raise ValueError("evidence watcher population differs from --gateways")
            if any(g["outcome"] == "denied" for g in gateways):
                head = row.get("head")
                if not valid_head(head) or head["hash"] in heads or "error" in row:
                    raise ValueError("invalid or repeated commit evidence")
                heads.add(head["hash"])
            if "binaries" in row:
                pins = row["binaries"]
                required = {"tatarusctl"}
                if schema == MTLS_SCHEMA:
                    required.add("revocation_fixture")
                if (not isinstance(pins, dict) or pins.keys() != required
                        or not all(isinstance(d, str) and re.fullmatch("[0-9a-f]{64}", d)
                                   for d in pins.values())):
                    raise ValueError("invalid drill binary digests")
            if recent and recent[0].get("binaries") != row.get("binaries"):
                raise ValueError("different drill binaries in the same window")
            denials = (g for g in gateways if g["outcome"] == "denied")
            slowest = max(denials, key=lambda g: g["latency_ns"], default=None)
            if (("binaries" in row and "slowest" not in row)
                    or ("slowest" in row and json.dumps(row["slowest"], sort_keys=True)
                        != json.dumps(slowest, sort_keys=True))):
                raise ValueError("incorrect slowest gateway evidence")
            recent.append(row)
    return recent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("target/debug/tatarusctl"))
    parser.add_argument("--gateways", type=int, default=2)
    parser.add_argument("--rounds", type=int, help="Stop after this many rounds")
    parser.add_argument("--interval", type=float, default=60, help="Seconds between rounds")
    parser.add_argument("--evidence", type=Path, help="Append round evidence to this JSONL file")
    parser.add_argument("--check-window", action="store_true",
                        help="Check the last 30 days of closed UTC minutes without starting a drill")
    parser.add_argument("--tls-fixture", type=Path, help="Use the revocation_fixture executable for SPIFFE mTLS")
    parser.add_argument("--fixture-workload-api", nargs=2, metavar=("SOCKET", "TRUST_DOMAIN"),
                        help="Have the mTLS fixture load enrolled identities from the given local SPIRE agent")
    parser.add_argument("--binary-sha256", help="required tatarusctl digest for collection or replay")
    parser.add_argument("--fixture-sha256", help="required companion digest for mTLS drills")
    args = parser.parse_args()
    expected = None
    if args.binary_sha256 is not None or args.fixture_sha256 is not None:
        expected = {"tatarusctl": args.binary_sha256}
        if args.tls_fixture:
            expected["revocation_fixture"] = args.fixture_sha256
        if ((args.fixture_sha256 is not None and not args.tls_fixture)
                or not all(pin and re.fullmatch("[0-9a-f]{64}", pin) for pin in expected.values())):
            parser.error("supply each required executable digest as lower-case SHA-256")
    if (not 1 <= args.gateways <= 64 or (args.rounds is not None and args.rounds <= 0)
            or not math.isfinite(args.interval) or args.interval < 0):
        parser.error("use 1–64 gateways, positive rounds, and a finite nonnegative interval")
    if args.fixture_workload_api and not args.tls_fixture:
        parser.error("--fixture-workload-api requires --tls-fixture")
    if args.check_window and (not args.evidence or args.rounds or args.fixture_workload_api
                              or args.interval != 60):
        parser.error("--check-window requires --evidence and does not run rounds")

    complete = True
    completed = 0
    binary = str(args.binary.resolve())
    fixture = str(args.tls_fixture.resolve()) if args.tls_fixture else None
    schema = MTLS_SCHEMA if fixture else SCHEMA
    try:
        with ExitStack() as stack:
            evidence = stack.enter_context(evidence_file(args.evidence, readonly=args.check_window))
            now_ms = time.time_ns() // 1_000_000
            recent = load_evidence(evidence, now_ms, schema, args.gateways) if evidence is not None else []
            if args.check_window:
                report = sustained_summary(recent, now_ms)
                if expected is not None and report["binaries"] != expected:
                    raise ValueError("the window does not match the required drill binaries")
                print(json.dumps(report))
                return 0 if report["meets_sustained_local_target"] else 1

            private = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="tatarus-drill-")))
            binaries = stage_programs(private, binary, fixture)
            if expected is not None and binaries != expected:
                raise ValueError("unexpected drill binary digest")
            if recent and recent[0].get("binaries") != binaries:
                raise ValueError("changed drill binaries or legacy evidence, use a fresh history")
            binary = str(private / "tatarusctl")
            fixture = str(private / "revocation_fixture") if fixture else None
            # A restart must not double count a minute that already has evidence.
            if recent and args.interval == 60:
                next_ms = recent[-1]["unix_ms"] + MINUTE_MS
                time.sleep(max(0, (next_ms - time.time_ns() // 1_000_000) / 1_000))
            scheduled = time.monotonic()
            while args.rounds is None or completed < args.rounds:
                sample = measure(binary, args.gateways, fixture, args.fixture_workload_api)
                if binaries is not None:
                    sample["binaries"] = binaries
                now_ms = time.time_ns() // 1_000_000
                if not (recent[-1]["unix_ms"] if recent else 0) <= sample["unix_ms"] <= now_ms:
                    raise ValueError("drill clock moved backwards")
                if evidence is not None:
                    evidence.write(json.dumps(sample, separators=(",", ":")) + "\n")
                    evidence.flush()
                    os.fsync(evidence.fileno())
                start_ms = window_start(now_ms)
                recent = [row for row in recent if row["unix_ms"] >= start_ms]
                recent.append(sample)
                print(json.dumps({"sample": sample, "rolling": rolling_summary(recent, now_ms),
                                  "sustained": sustained_summary(recent, now_ms)}), flush=True)
                complete &= all(gateway["outcome"] == "denied" for gateway in sample["gateways"])
                completed += 1
                if completed != args.rounds:
                    # Keep a fixed cadence. Never replay missed rounds in a burst.
                    scheduled = max(scheduled + args.interval, time.monotonic())
                    time.sleep(max(0, scheduled - time.monotonic()))
    except (OSError, TypeError, ValueError, KeyError, RecursionError) as error:
        print(f"revocation drill: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
