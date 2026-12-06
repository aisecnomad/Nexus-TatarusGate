"""Run the recurring Phase 0 kill drill on a disposable same-host rig."""

import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import queue
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from local_drill import child_process, json_events, run_cli, wait_for_sockets


NS = 1_000_000_000
WINDOW_MS = 30 * 24 * 60 * 60 * 1_000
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
            if stamp < commit_ns or event.get("head") != head:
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


def measure(binary, gateway_count, tls_fixture=None, workload_api=None):
    run_id = uuid.uuid4().hex
    schema = MTLS_SCHEMA if tls_fixture else SCHEMA
    sample = {"schema": schema, "run": run_id, "unix_ms": time.time_ns() // 1_000_000}
    names = [f"watcher-{n}" for n in range(1, gateway_count + 1)]
    target = ["--tenant", "drill", "--kind", "transaction", "--value", run_id]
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
            if (not isinstance(marker, dict) or marker.get("head") != head
                    or head["sequence"] != 1):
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


@contextmanager
def evidence_file(path):
    if path is None:
        yield None
        return
    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "a+", encoding="utf-8") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError("evidence must be a regular file with one filesystem link")
        fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        file.seek(0)
        yield file


def load_evidence(file, now_ms, schema=SCHEMA):
    recent = []
    identities = set()
    for line in iter(lambda: file.readline(MAX_EVIDENCE_LINE), ""):
        if not line.endswith("\n"):
            raise ValueError("evidence contains an incomplete or oversized row")
        row = json.loads(line)
        if (row["schema"] != schema or type(row["unix_ms"]) is not int
                or not isinstance(row["run"], str) or len(row["run"]) != 32):
            raise ValueError("unknown evidence revision or invalid timestamp")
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
        if row["unix_ms"] >= now_ms - WINDOW_MS:
            if row["run"] in identities:
                raise ValueError("evidence repeats a drill round")
            identities.add(row["run"])
            recent.append(row)
    return recent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", type=Path, default=Path("target/debug/tatarusctl"))
    parser.add_argument("--gateways", type=int, default=2)
    parser.add_argument("--rounds", type=int, help="Stop after this many rounds")
    parser.add_argument("--interval", type=float, default=60, help="Seconds between rounds")
    parser.add_argument("--evidence", type=Path, help="Append round evidence to this JSONL file")
    parser.add_argument("--tls-fixture", type=Path, help="Use the revocation_fixture executable for SPIFFE mTLS")
    parser.add_argument("--fixture-workload-api", nargs=2, metavar=("SOCKET", "TRUST_DOMAIN"),
                        help="Have the mTLS fixture load enrolled identities from the given local SPIRE agent")
    args = parser.parse_args()
    if (not 1 <= args.gateways <= 64 or (args.rounds is not None and args.rounds <= 0)
            or not math.isfinite(args.interval) or args.interval < 0):
        parser.error("use 1–64 gateways, positive rounds, and a finite nonnegative interval")
    if args.fixture_workload_api and not args.tls_fixture:
        parser.error("--fixture-workload-api requires --tls-fixture")

    complete = True
    completed = 0
    binary = str(args.binary.resolve())
    fixture = str(args.tls_fixture.resolve()) if args.tls_fixture else None
    schema = MTLS_SCHEMA if fixture else SCHEMA
    try:
        with evidence_file(args.evidence) as evidence:
            now_ms = time.time_ns() // 1_000_000
            recent = load_evidence(evidence, now_ms, schema) if evidence is not None else []
            while args.rounds is None or completed < args.rounds:
                started = time.monotonic()
                sample = measure(binary, args.gateways, fixture, args.fixture_workload_api)
                if evidence is not None:
                    evidence.write(json.dumps(sample, separators=(",", ":")) + "\n")
                    evidence.flush()
                    os.fsync(evidence.fileno())
                now_ms = time.time_ns() // 1_000_000
                recent = [row for row in recent if row["unix_ms"] >= now_ms - WINDOW_MS]
                recent.append(sample)
                print(json.dumps({"sample": sample, "rolling": rolling_summary(recent, now_ms)}), flush=True)
                complete &= all(gateway["outcome"] == "denied" for gateway in sample["gateways"])
                completed += 1
                if completed != args.rounds:
                    time.sleep(max(0, started + args.interval - time.monotonic()))
    except (OSError, TypeError, ValueError, KeyError) as error:
        print(f"revocation drill: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
