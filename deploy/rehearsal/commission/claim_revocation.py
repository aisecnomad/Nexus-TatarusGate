"""Exercise operator acknowledgements on the disposable commissioned kind cluster.

These are acknowledgements only. They measure neither revocation propagation
nor gateway latency and cannot establish RC-6 or authorize a release.
"""

import hashlib
import json
import re
import subprocess
import time

from qualify_kind import cluster_kube, commission, namespaced
from read_smoke import TXN


MINUTE_NS = 60_000_000_000
MAX_DRIFT_NS = 1_000_000_000
MAX_ENTRIES = 63_200  # tatarus_revocation_state::revocation::MAX_ENTRIES
CLUSTER = "local-drill"
REFUSED = "transaction revocation acknowledgement refused"
TIMING_REFUSED = "revocation drill timing is missing or invalid"
LOG_LIMIT = 64 * 1024


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate member")
    return obj


def _head(raw, txn):
    # tatarusctl kill verifies the challenge, pinned key, signed response and
    # journal record before printing Record<Kill>. Require the exact operator
    # statement too, since a pre-existing kill can cover a different request.
    if not isinstance(raw, bytes) or len(raw) > 8192:
        raise ValueError("invalid record size")
    record = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    body = record["body"]
    sequence = body["sequence"]
    previous = body["previous_hash"]
    if (type(sequence) is not int or not 1 <= sequence <= MAX_ENTRIES
            or (sequence == 1 and previous is not None)
            or (sequence > 1 and not re.fullmatch("[0-9a-f]{64}", previous))
            or set(record) != {"body", "hash", "signature"}
            or not re.fullmatch("[0-9a-f]{128}", record["signature"])):
        raise ValueError("invalid record envelope")
    if body != {
        "domain": "nexus-tatarusgate/revocation-entry/v1",
        "stream": CLUSTER,
        "sequence": sequence,
        "previous_hash": previous,
        "payload": {
            "selector": {"tenant": "finance", "kind": "transaction", "value": txn},
            "owner": "qualify",
            "reason_code": "drill",
        },
    }:
        raise ValueError("unexpected record")
    # For this fixed ASCII schema and interoperable integer, this is RFC 8785.
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
    if hashlib.sha256(canonical).hexdigest() != record["hash"]:
        raise ValueError("invalid record digest")
    return sequence, record["hash"]


def _kill(kube, txn):
    """Submit one transaction from a successful read, never retry an ambiguous commit."""
    if (type(txn) is not str or not TXN.fullmatch(txn)
            or not isinstance(kube, list) or len(kube) != 7
            or not all(type(arg) is str for arg in kube)
            or not kube[2] or not re.fullmatch("kind-tg-read-[0-9a-f]{16}", kube[4])
            or kube != cluster_kube(kube[2], kube[4])):
        raise RuntimeError(REFUSED)
    try:
        result = subprocess.run(
            [*namespaced(kube), "exec", commission.stateful_pod_name("revocation"),
             "--container", "revocation", "--", "/usr/local/bin/tatarusctl", "kill",
             "--dir", "/var/lib/tatarus/private/operator", "--cluster", CLUSTER,
             "--key", "/run/tatarus/config/entry.pub", "--tenant", "finance",
             "--kind", "transaction", "--value", txn, "--owner", "qualify", "--reason-code", "drill"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=30, check=False,
        )
        if result.returncode == 0:
            return _head(result.stdout, txn)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RecursionError):
        # Never include command arguments, transaction IDs or output in diagnostics.
        pass
    raise RuntimeError(REFUSED)


def kill_transaction(kube, txn):
    """Return only the acknowledged sequence."""
    sequence, _ = _kill(kube, txn)
    return sequence


def _timing_sample(raw, sequence, digest):
    """Match a single authority-local CommitTiming against the authenticated head."""
    if not isinstance(raw, bytes) or len(raw) >= LOG_LIMIT or (raw and not raw.endswith(b"\n")):
        raise ValueError("truncated authority log")
    previous_sequence = previous_tick = 0
    for line in raw.decode("utf-8").splitlines():
        # kubectl merges plain-text server diagnostics and JSON commit lines.
        if not line.lstrip().startswith("{") and "monotonic_ns" not in line:
            continue
        row = json.loads(line, object_pairs_hook=_unique)
        head, tick = row["head"], row["monotonic_ns"]
        number = head["sequence"]
        if (set(row) != {"head", "monotonic_ns"} or set(head) != {"sequence", "hash"}
                or type(number) is not int or not previous_sequence < number <= sequence
                or type(tick) is not int or not previous_tick < tick < 2**64
                or not re.fullmatch("[0-9a-f]{64}", head["hash"])
                or (number == sequence) != (head["hash"] == digest)):
            raise ValueError("unexpected timing record")
        previous_sequence, previous_tick = number, tick
    return previous_tick if previous_sequence == sequence else None


def _read_timing(kube, sequence, digest):
    # serve --drill-timing prints *after* writing the signed acknowledgement.
    # Retry the bounded log read only, never resubmit a revocation. Read the
    # entire small fixture log so a duplicate cannot be hidden by tailing it.
    try:
        for attempt in range(4):
            if attempt:
                time.sleep(0.25)
            logs = subprocess.run(
                [*namespaced(kube), "logs", commission.stateful_pod_name("revocation"),
                 "--container", "revocation", f"--limit-bytes={LOG_LIMIT}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )
            if logs.returncode != 0:
                break
            sample = _timing_sample(logs.stdout, sequence, digest)
            if sample is not None:
                return sample
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, RecursionError):
        pass
    raise RuntimeError(TIMING_REFUSED)


def run_window(kube, read_transaction, minutes, *, timing=False, after_ack=None):
    """Acknowledge one fresh governed read per UTC minute, including the final full slot."""
    if type(minutes) is not int or not 1 <= minutes <= 60:
        raise ValueError("expected 1 to 60 whole minutes")
    if type(timing) is not bool:
        raise ValueError("expected a boolean timing option")
    origin = time.time_ns()
    baseline = time.monotonic_ns()
    start = (origin // MINUTE_NS + 1) * MINUTE_NS
    last_wall, last_tick = origin, baseline

    def now():
        nonlocal last_wall, last_tick
        wall, tick = time.time_ns(), time.monotonic_ns()
        drift = (wall - origin) - (tick - baseline)
        if wall < last_wall or tick < last_tick or abs(drift) > MAX_DRIFT_NS:
            raise RuntimeError("revocation diagnostic clock changed")
        last_wall, last_tick = wall, tick
        return wall, tick

    def wait_until(target, minimum_tick=baseline):
        while True:
            wall, tick = now()
            if wall >= target + MINUTE_NS:
                raise RuntimeError("missed revocation diagnostic slot")
            remaining = max(target - wall, minimum_tick - tick)
            if remaining <= 0:
                return tick
            time.sleep(remaining / 1_000_000_000)

    def check_slot(end):
        if now()[0] >= end:
            raise RuntimeError("revocation diagnostic slot overran")

    seen = set()
    sequences = []
    last_authority_tick = 0
    started = wait_until(start)
    for index in range(minutes):
        slot = start + index * MINUTE_NS
        if index:
            wait_until(slot)
        try:
            txn = read_transaction()
        except Exception:
            raise RuntimeError("governed read failed") from None
        if type(txn) is not str or not TXN.fullmatch(txn) or txn in seen:
            raise RuntimeError("expected a fresh governed read transaction")
        seen.add(txn)
        check_slot(slot + MINUTE_NS)
        if timing:
            sequence, digest = _kill(kube, txn)
            check_slot(slot + MINUTE_NS)
            tick = _read_timing(kube, sequence, digest)
            if tick <= last_authority_tick:
                raise RuntimeError(TIMING_REFUSED)
            last_authority_tick = tick
        else:
            sequence = kill_transaction(kube, txn)
        check_slot(slot + MINUTE_NS)
        if sequences and sequence <= sequences[-1]:
            raise RuntimeError("revocation sequence did not advance")
        sequences.append(sequence)
        if after_ack is not None:
            after_ack(txn)
            check_slot(slot + MINUTE_NS)
    duration = minutes * MINUTE_NS
    ended = wait_until(start + duration, started + duration)
    report = {
        "scope": "acknowledgements-only",
        "minutes": minutes,
        "elapsed_ns": ended - started,
        "acknowledgements": len(sequences),
        "sequences": sequences,
    }
    if timing:
        # Unsigned monotonic ticks belong to the authority's clock. They
        # provide neither UTC commit times nor gateway dispatch measurements.
        report["timing_samples"] = len(sequences)
    return report
