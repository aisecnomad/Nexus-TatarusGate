"""Collect, verify or render the gateway benchmark on Linux.

The harness is ``crates/tatarus-extproc-server/tests/gateway_benchmark.rs``:
the gateway the binary runs, behind its own listener, driven over loopback by
a client that speaks Envoy's two protocols. This script builds it in release
mode from a clean checkout, runs its four measurements, and keeps what they
wrote together with the commit, the build and the machine.

``verify`` works every percentile out again from the retained samples and
checks the properties the run must have had. ``render`` writes the tables of
``docs/benchmark-results-gateway.md``, so that no figure there is copied by
hand.

An engineering measurement: it authorises no release.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reference_rig import hex_value, object_members, percentiles, read_measurement, require

ROOT = Path(__file__).resolve().parents[2]
LEGACY_SCHEMA = "tatarus.gateway-benchmark.v1"
SCHEMA = "tatarus.gateway-benchmark.v2"
TEST = ("cargo", "test", "--release", "--locked", "-p", "tatarus-extproc-server",
        "--test", "gateway_benchmark")
BUILD = (*TEST, "--no-run", "--message-format=json")
# The self-checks of the harness run with the measurements, one at a time:
# two measurements at once would time each other.
RUN = (*TEST, "--", "--include-ignored", "--test-threads=1")
DIRECTORY = "TATARUS_GATEWAY_BENCHMARK_DIR"
REPORTS = ("latency", "revocation", "receipt_log", "false_denies")
RELEASED = "released"
UNRECORDED = "released, marked unrecorded"

# The ports of the enforcement point, in the order a call reaches them.
PORTS = (
    "call_setup", "gate2_verify_token", "gate2_revocation", "gate3_admission",
    "gate3_route_rules", "gates4to7_engine", "gate7_dispatch_revocation",
    "gate7_token_exchange_stub", "gate8_backend_result", "gate8_response_reply",
)
PHASES = ("check_gates_1_to_3", "request_gates_4_to_7", "response_gate_8", "whole_call")
# Each receipt-log scenario, and whether two of the three replicas still
# acknowledge inside the client's deadline.
SCENARIOS = (
    ("all three acknowledge", True),
    ("one refuses", True),
    ("one is silent", True),
    ("one acknowledges after 5 ms", True),
    ("two acknowledge after 5 ms", True),
    ("two refuse", False),
    ("two are silent", False),
    ("two acknowledge after 60 ms", False),
    ("all three refuse", False),
)
# Ordered pairs of task length and permitted prefix for a controlled
# synthetic workload. A complete task requires every call to be released.
READ_PLANS = {
    "one_read_a_task": (1, 1),
    "five_reads_a_task": (5, 5),
    "ten_reads_a_task": (10, 5),
    "one_read_three_times": (3, 3),
    "one_read_five_times": (5, 3),
    "batch_ten_reads_a_task": (10, 10),
    "batch_one_read_five_times": (5, 5),
}
SHAPES = tuple(READ_PLANS)
LEGACY_SHAPES = SHAPES[:5]
TIMING = {"samples", "p50_ns", "p95_ns", "p99_ns", "max_ns", "samples_ns"}


def count(value):
    return type(value) is int and 0 <= value < 2**64


def timing(row, samples):
    """Check one set of samples and return its figures, worked out again."""
    require(isinstance(row, dict) and TIMING <= row.keys(), "expected a set of samples")
    raw = row["samples_ns"]
    require(isinstance(raw, list) and len(raw) == samples == row["samples"]
            and all(count(t) for t in raw), "wrong number of samples, or not nanoseconds")
    figures = {**percentiles(raw), "max_ns": max(raw)}
    require(all(row[name] == value for name, value in figures.items()),
            "the harness and the runner disagree about a percentile")
    return figures


def tally(endings, total):
    require(isinstance(endings, dict) and endings
            and all(isinstance(k, str) and count(v) and v > 0 for k, v in endings.items())
            and sum(endings.values()) == total, "endings do not add up to the calls made")
    return dict(sorted(endings.items()))


def latency(raw):
    calls = raw["calls"]
    require(count(calls) and calls >= 1000, "too few calls for a 99th percentile")
    ports = raw["ports"]
    require(isinstance(ports, list) and tuple(row.get("port") for row in ports) == PORTS,
            "expected each port once, in order")
    phases = raw["seen_by_the_client"]
    require(isinstance(phases, dict) and tuple(phases) == PHASES, "expected each phase once")
    return {
        "calls": calls,
        "ports": {row["port"]: timing(row, calls) for row in ports},
        "seen_by_the_client": {name: timing(phases[name], calls) for name in PHASES},
    }


def revocation(raw):
    rounds = raw["rounds"]
    require(count(rounds) and rounds >= 100, "too few revocations")
    before = tally(raw["revoked_before_check"], rounds)
    after = tally(raw["revoked_after_check_before_the_body"], rounds)
    # A revoked credential that got anything through is a failed run, not a
    # figure to report.
    require(all(name.startswith("refused at check: 401") for name in before),
            "a credential revoked before the call was not refused at Check")
    require(all(name.startswith("refused at request: 401") for name in after),
            "a credential revoked after Check was not refused before the forward")
    require(raw["an_unrevoked_credential_afterwards"] == RELEASED,
            "an unrevoked credential was refused")
    require(raw["intents_recorded_for_revoked_calls"] == 0,
            "a revoked call left a dispatch intent")
    return {
        "rounds": rounds,
        "sign_and_apply_to_the_copy": timing(raw["sign_and_apply_to_the_copy"], rounds),
        "from_the_kill_to_the_refused_call_returning":
            timing(raw["from_the_kill_to_the_refused_call_returning"], rounds),
        "revoked_before_check": before,
        "revoked_after_check_before_the_body": after,
    }


def receipt_log(raw):
    calls = raw["calls_per_scenario_and_phase"]
    require(count(calls) and calls > 0 and raw["replicas"] == 3 and raw["quorum"] == 2
            and count(raw["client_deadline_ms"]), "expected two of three replicas")
    rows = raw["scenarios"]
    require(isinstance(rows, list)
            and tuple(row.get("scenario") for row in rows) == tuple(n for n, _ in SCENARIOS),
            "expected each scenario once, in order")
    scenarios = []
    for row, (name, quorum) in zip(rows, SCENARIOS):
        before, after = row["failing_before_the_call"], row["failing_after_the_forward"]
        intent = tally(before["endings"], calls)
        outcome = tally(after["endings"], calls)
        forwarded = before["forwarded_to_the_backend"]
        require(row["quorum"] is quorum, f"{name}: the harness counts the quorum otherwise")
        if quorum:
            require(intent == {RELEASED: calls} == outcome and forwarded == calls,
                    f"{name}: a call failed with a quorum of the log there")
        else:
            # Without a quorum nothing may reach the backend. A result the
            # backend has already produced is released, because withholding
            # it invites a retry of an effect that happened, but never
            # without the mark that says the log does not hold its outcome.
            require(forwarded == 0
                    and all(k.startswith("refused at request: 503") for k in intent),
                    f"{name}: a call went on without a quorum of the log")
            require(outcome == {UNRECORDED: calls},
                    f"{name}: an unrecorded outcome was not marked as one")
        scenarios.append({
            "scenario": name,
            "quorum": quorum,
            "failing_before_the_call": {
                "endings": intent, "forwarded_to_the_backend": forwarded,
                "request_phase": timing(before["request_phase"], calls)},
            "failing_after_the_forward": {
                "endings": outcome,
                "response_phase": timing(after["response_phase"], calls)},
        })
    return {"calls_per_scenario_and_phase": calls,
            "client_deadline_ms": raw["client_deadline_ms"], "scenarios": scenarios}


def check_completion(row, endings):
    """Require the exact per-position outcomes, including both default limits."""
    width, allowed = READ_PLANS[row["shape"]]
    tasks = row["tasks"]
    require(count(tasks) and tasks == 2000 // width and row["calls"] == tasks * width
            and row["batched_reads"] is row["shape"].startswith("batch_"),
            "unexpected read plan")
    expected = {RELEASED: tasks * allowed}
    if allowed < width:
        expected["refused at request: 403 policy_denied/gate5"] = tasks * (width - allowed)
    positions = row["by_call_in_task"]
    require(endings == expected and len(positions) == width
            and all(count(c["call_in_task"]) and c["call_in_task"] == i
                    and c["calls"] == tasks and c["refused"] == (0 if i <= allowed else tasks)
                    for i, c in enumerate(positions, 1)),
            f"task completion or refusal boundary changed: {row['shape']}")
    return tasks if width == allowed else 0


def false_denies(raw, *, legacy=False):
    rows = raw["shapes"]
    names = LEGACY_SHAPES if legacy else SHAPES
    require(isinstance(rows, list) and tuple(row.get("shape") for row in rows) == names,
            "expected each shape of traffic once, in order")
    shapes = []
    for row in rows:
        calls, refused = row["calls"], row["refused"]
        require(count(calls) and calls >= 1000 and count(refused), "too few benign calls")
        endings = tally(row["endings"], calls)
        require(calls - endings.get(RELEASED, 0) == refused, "refusals do not add up")
        for table, key in (("by_call_in_task", "call_in_task"),
                           ("by_kind_of_identifier", "kind")):
            cells = row[table]
            require(isinstance(cells, list) and cells
                    and all(isinstance(c, dict) and c.keys() == {key, "calls", "refused"}
                            and count(c["calls"]) and count(c["refused"])
                            and c["refused"] <= c["calls"] for c in cells)
                    and sum(c["calls"] for c in cells) == calls
                    and sum(c["refused"] for c in cells) == refused,
                    f"{table} does not add up")
        completion = {} if legacy else {"completed_tasks": check_completion(row, endings)}
        shapes.append({
            **completion,
            "shape": row["shape"], "tasks": row["tasks"], "calls": calls, "refused": refused,
            "endings": endings,
            "by_call_in_task": [[c["call_in_task"], c["calls"], c["refused"]]
                                for c in row["by_call_in_task"]],
        })
    return {"shapes": shapes}


SUMMARIES = {"latency": latency, "revocation": revocation,
             "receipt_log": receipt_log, "false_denies": false_denies}


def summarize(raw, *, legacy=False):
    require(isinstance(raw, dict) and tuple(sorted(raw)) == tuple(sorted(REPORTS)),
            "expected the four reports of the harness")
    try:
        require(all(raw[name]["build_profile"] == "release" for name in REPORTS),
                "not a release build")
        return {name: (false_denies(raw[name], legacy=legacy) if name == "false_denies"
                       else SUMMARIES[name](raw[name])) for name in REPORTS}
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"invalid harness report ({error!r})") from error


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def command(*args, env=None):
    return subprocess.check_output(args, cwd=ROOT, env=env, text=True).strip()


def source(revision):
    require(hex_value(revision, 40) and command("git", "rev-parse", "HEAD") == revision,
            "check out the requested commit")
    require(not command("git", "status", "--porcelain", "--ignored", "--untracked-files=all"),
            "use a clean checkout without build products")
    return {"revision": revision, "tree": command("git", "rev-parse", "HEAD^{tree}"),
            "lock_sha256": digest(ROOT / "Cargo.lock")}


def runtime(env):
    cpu = Path("/proc/cpuinfo").read_text().splitlines()
    model = next((line.partition(":")[2].strip() for line in cpu if line.startswith("model name")),
                 platform.machine())
    return {"rustc": command("rustc", "-Vv", env=env), "cargo": command("cargo", "-V", env=env),
            "cpu_model": model, "logical_cpus": len(os.sched_getaffinity(0)),
            "arch": platform.machine(), "kernel": platform.release(),
            "start_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def validate(report, expected):
    require(isinstance(report, dict) and report.keys() == {
        "schema", "release_authorized", "source", "binary_sha256", "build", "run",
        "runtime", "raw", "summary",
    } and report["schema"] in (SCHEMA, LEGACY_SCHEMA)
            and report["release_authorized"] is False,
            "expected an engineering report")
    require(report["source"] == expected and report["build"] == list(BUILD)
            and report["run"] == list(RUN) and hex_value(report["binary_sha256"], 64),
            "source, build or run mismatch")
    rig = report["runtime"]
    fields = {"rustc", "cargo", "cpu_model", "arch", "kernel", "start_utc"}
    require(isinstance(rig, dict) and rig.keys() == fields | {"logical_cpus"}
            and all(isinstance(rig[k], str) and 0 < len(rig[k].strip()) <= 1024 for k in fields)
            and type(rig["logical_cpus"]) is int and rig["logical_cpus"] > 0,
            "incomplete runtime")
    require(
        re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", rig["start_utc"]),
        "invalid UTC timestamp",
    )
    datetime.strptime(rig["start_utc"], "%Y-%m-%dT%H:%M:%SZ")
    summary = summarize(report["raw"], legacy=report["schema"] == LEGACY_SCHEMA)
    require(report["summary"] == summary, "summary disagrees with raw measurements")
    return summary


def test_binary(messages):
    """The one test executable among Cargo's build messages."""
    found = []
    for line in messages.splitlines():
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if (message.get("reason") == "compiler-artifact" and message.get("executable")
                and message.get("target", {}).get("name") == "gateway_benchmark"
                and message.get("profile", {}).get("test") is True):
            found.append(Path(message["executable"]))
    require(len(found) == 1, "expected one benchmark executable")
    return found[0]


def capture(revision):
    before = source(revision)
    # Keep local flags, wrappers, alternate profiles and cached targets out of the run.
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME") if k in os.environ}
    with tempfile.TemporaryDirectory() as target, tempfile.TemporaryDirectory() as out:
        where = ("--target-dir", target)
        built = subprocess.run([*BUILD, *where], cwd=ROOT, env=env, check=True,
                               stdout=subprocess.PIPE, text=True).stdout
        binary = test_binary(built)
        binary_hash = digest(binary)
        rig = runtime(env)
        subprocess.run([*RUN[:len(TEST)], *where, *RUN[len(TEST):]], cwd=ROOT,
                       env={**env, DIRECTORY: out}, check=True, stdout=sys.stderr)
        raw = {name: read_measurement(Path(out) / f"{name}.json", None)[0] for name in REPORTS}
        require(digest(binary) == binary_hash and source(revision) == before,
                "binary or source changed during the run")
    report = {"schema": SCHEMA, "release_authorized": False, "source": before,
              "binary_sha256": binary_hash, "build": list(BUILD), "run": list(RUN),
              "runtime": rig, "raw": raw, "summary": summarize(raw)}
    validate(report, before)
    return report


def save(report, path):
    # One line a member at the top and the samples on one line each: the
    # file is read by this script, and a line a sample would be 30,000 lines.
    data = (json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode()
    # Make the complete report visible in one operation and never replace an earlier run.
    with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, path)
    return hashlib.sha256(data).hexdigest()


def micros(ns):
    """Nanoseconds as microseconds, to one decimal place, by integer arithmetic."""
    tenths = (ns + 50) // 100
    return f"{tenths // 10:,}.{tenths % 10}"


def percent(part, whole):
    """A share to two decimal places, by integer arithmetic."""
    hundredths = (part * 10_000 * 2 + whole) // (whole * 2)
    return f"{hundredths // 100}.{hundredths % 100:02} %"


def table(head, rows):
    lines = ["| " + " | ".join(head) + " |", "|" + "|".join(" --- " for _ in head) + "|"]
    lines += ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join(lines)


def figures(row):
    return [micros(row[name]) for name in ("p50_ns", "p95_ns", "p99_ns", "max_ns")]


def endings(counts):
    # A retained report has its members sorted; say so here too, so that a
    # report renders the same before it is saved and after.
    return "; ".join(f"{n:,} {name}" for name, n in sorted(counts.items()))


PORT_NAMES = {
    "call_setup": "Call set-up (before gate 2)",
    "gate2_verify_token": "Gate 2: credential",
    "gate2_revocation": "Gate 2: revocation",
    "gate3_admission": "Gate 3: admission",
    "gate3_route_rules": "Gate 3: route rules",
    "gates4to7_engine": "Gates 4 to 7: the Engine",
    "gate7_dispatch_revocation": "Gate 7: revocation at dispatch",
    "gate7_token_exchange_stub": "Gate 7: token exchange (a stub)",
    "gate8_backend_result": "Gate 8: reading the result",
    "gate8_response_reply": "Gate 8: outcome and reply",
}
PHASE_NAMES = {
    "check_gates_1_to_3": "Check (gates 1 to 3)",
    "request_gates_4_to_7": "Request headers and body (gates 4 to 7)",
    "response_gate_8": "Response headers and body (gate 8)",
    "whole_call": "The three together",
}
TIMES = ["p50 (µs)", "p95 (µs)", "p99 (µs)", "max (µs)"]


def render(report):
    """The tables of the results page, from a report already validated."""
    summary, rig, src = report["summary"], report["runtime"], report["source"]
    lat, rev, log, fd = (summary[name] for name in REPORTS)
    parts = [
        f"Commit `{src['revision']}`, tree `{src['tree']}`, `Cargo.lock` SHA-256 "
        f"`{src['lock_sha256']}`. Test executable SHA-256 `{report['binary_sha256']}`.\n\n"
        f"Machine: {rig['cpu_model']}, {rig['logical_cpus']} logical CPUs, {rig['arch']}, "
        f"Linux {rig['kernel']}. Toolchain: {rig['cargo']}. Started {rig['start_utc']}.",
        f"### Added latency, {lat['calls']:,} released reads\n\n"
        "Inside the gateway, by port of the enforcement point:\n\n"
        + table(["Port", *TIMES],
                [[PORT_NAMES[name], *figures(lat["ports"][name])] for name in PORTS])
        + "\n\nAs the client saw it, over loopback with mutual TLS:\n\n"
        + table(["Phase", *TIMES],
                [[PHASE_NAMES[name], *figures(lat["seen_by_the_client"][name])]
                 for name in PHASES]),
        f"### Revocation, {rev['rounds']} delegation trees\n\n"
        + table(["Interval", *TIMES], [
            ["Sign the entry and a heartbeat, apply both to the node's copy",
             *figures(rev["sign_and_apply_to_the_copy"])],
            ["From the kill to the refusal of the next call returning",
             *figures(rev["from_the_kill_to_the_refused_call_returning"])]])
        + "\n\n"
        + table(["When the tree was revoked", "How the calls ended"], [
            ["Before the call", endings(rev["revoked_before_check"])],
            ["After Check, before the body", endings(rev["revoked_after_check_before_the_body"])]]),
        f"### Receipt log failures, {log['calls_per_scenario_and_phase']} calls a cell\n\n"
        "The log fails before the call (the dispatch intent):\n\n"
        + table(["Replicas", "Quorum", "How the calls ended", "Forwarded",
                 "Request phase p50 (µs)", "p99 (µs)"],
                [[s["scenario"], "yes" if s["quorum"] else "no",
                  endings(s["failing_before_the_call"]["endings"]),
                  s["failing_before_the_call"]["forwarded_to_the_backend"],
                  micros(s["failing_before_the_call"]["request_phase"]["p50_ns"]),
                  micros(s["failing_before_the_call"]["request_phase"]["p99_ns"])]
                 for s in log["scenarios"]])
        + "\n\nThe log fails with the call already forwarded (the outcome):\n\n"
        + table(["Replicas", "Quorum", "How the calls ended",
                 "Response phase p50 (µs)", "p99 (µs)"],
                [[s["scenario"], "yes" if s["quorum"] else "no",
                  endings(s["failing_after_the_forward"]["endings"]),
                  micros(s["failing_after_the_forward"]["response_phase"]["p50_ns"]),
                  micros(s["failing_after_the_forward"]["response_phase"]["p99_ns"])]
                 for s in log["scenarios"]]),
        "### Refusals of benign reads\n\n"
        + table(["Shape of traffic", "Tasks", "Calls", "Refused", "Rate", "How the calls ended"],
                [[f"`{s['shape']}`", f"{s['tasks']:,}", f"{s['calls']:,}", f"{s['refused']:,}",
                  percent(s["refused"], s["calls"]), endings(s["endings"])]
                 for s in fd["shapes"]])
        + "\n\nRefused, by the position of the call in its task:\n\n"
        + table(["Shape of traffic", "Refused at each position, first call first"],
                [[f"`{s['shape']}`",
                  ", ".join(f"{refused}/{calls}" for _, calls, refused in s["by_call_in_task"])]
                 for s in fd["shapes"]]),
    ]
    if report["schema"] == SCHEMA:
        parts.append("### Tasks with every read released\n\n"
                     + table(["Shape of traffic", "Complete tasks", "Completion rate"],
                             [[f"`{s['shape']}`", f"{s['completed_tasks']:,}/{s['tasks']:,}",
                               percent(s["completed_tasks"], s["tasks"])] for s in fd["shapes"]]))
    return "\n\n".join(parts) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("run", "verify", "render"):
        cmd = modes.add_parser(mode)
        cmd.add_argument("report", type=Path)
        cmd.add_argument("--revision", required=True)
        if mode != "run":
            cmd.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.mode == "run":
            require(not args.report.resolve().is_relative_to(ROOT), "write outside the checkout")
            require(args.report.parent.is_dir(), "report parent directory does not exist")
            require(
                not args.report.exists() and not args.report.is_symlink(),
                "refusing to replace a previous report",
            )
            report = capture(args.revision)
            sha = save(report, args.report)
        else:
            report, sha = read_measurement(args.report, args.sha256)
            # A retained report is of an earlier commit: its source is taken
            # from the report, and the caller names the revision it expects.
            require(isinstance(report, dict) and isinstance(report.get("source"), dict)
                    and report["source"].get("revision") == args.revision,
                    "the report is of another revision")
            validate(report, report["source"])
        if args.mode == "render":
            sys.stdout.write(render(report))
        else:
            print(json.dumps({"sha256": sha, "revision": args.revision,
                              "release_authorized": False}, sort_keys=True))
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError) as error:
        print(f"Benchmark failed ({error})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
