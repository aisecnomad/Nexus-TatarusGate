"""Exercise live revocation, subscriber recovery, and receipt verification."""

import argparse
import contextlib
import json
import os
import pathlib
import queue
import socket
import subprocess
import tempfile
import threading
import time


def run_cli(binary, *args):
    return subprocess.run(
        [binary, *map(str, args)], check=True, text=True, capture_output=True, timeout=8
    ).stdout


@contextlib.contextmanager
def child_process(binary, *args, env=None):
    with subprocess.Popen([binary, *map(str, args)], stdout=subprocess.PIPE, text=True,
                          env=env) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)


def wait_for_sockets(directory, child):
    sockets = [directory / name for name in ("subscribe.sock", "pull.sock", "operator.sock")]
    deadline = time.monotonic() + 5
    while not all(path.is_socket() for path in sockets):
        if child.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("revocation authority did not start")
        time.sleep(0.02)
    return sockets


def json_events(child):
    events = queue.Queue()

    def collect():
        try:
            for line in child.stdout:
                events.put((time.monotonic_ns(), json.loads(line)))
        except (OSError, ValueError) as error:
            events.put((time.monotonic_ns(), error))
        finally:
            events.put((time.monotonic_ns(), None))

    threading.Thread(target=collect, daemon=True).start()
    return events


DRILL_TXN = "del-00000000-0000-4000-8000-000000000001"
NEXT_DRILL_TXN = "del-00000000-0000-4000-8000-000000000002"


def run_drill(binary, directory):
    directory = pathlib.Path(directory)
    journal = directory / "revocations.jsonl"
    secret = directory / "revocation.key"
    public = directory / "revocation.pub"
    freshness_secret = directory / "freshness.key"
    freshness_public = directory / "freshness.pub"
    # The authority admits a kill that names a real identifier of its kind.
    target = ["--tenant", "drill", "--kind", "transaction", "--value", DRILL_TXN]
    next_target = [*target[:-1], NEXT_DRILL_TXN]
    socket_dir = ["--dir", str(directory)]
    authority_pin = ["--cluster", "local", "--key", str(public)]
    subscriber_pins = [*authority_pin, "--freshness-key", str(freshness_public)]
    checkpoint = directory / "revocation-checkpoint.json"

    def run(*args):
        return run_cli(binary, *args)

    @contextlib.contextmanager
    def authority(*options, journal_path=journal, unavailable=None):
        with child_process(binary, "serve", *socket_dir, "--journal", journal_path, "--key",
                           secret, "--freshness-key", freshness_secret, "--cluster", "local",
                           *options) as child:
            sockets = wait_for_sockets(directory, child)
            if unavailable is not None:
                (directory / unavailable).unlink()
            yield
        for path in sockets:
            path.unlink(missing_ok=True)

    @contextlib.contextmanager
    def watch(*options, watched=target):
        with child_process(binary, "watch", *socket_dir, *subscriber_pins,
                           *watched, *options) as child:
            yield json_events(child)

    def expect(events, status, timeout=5):
        try:
            observed, event = events.get(timeout=timeout)
        except queue.Empty as error:
            raise RuntimeError(f"subscriber did not report {status}") from error
        if not isinstance(event, dict) or event["status"] != status:
            raise AssertionError(f"expected {status}, received {event}")
        return observed / 1_000_000_000, event["head"]

    def first_frame(endpoint, request):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(3)
            client.connect(str(directory / endpoint))
            client.sendall((json.dumps(request) + "\n").encode())
            with client.makefile() as frames:
                return json.loads(frames.readline())

    run("init-key", "--secret", secret, "--public", public)
    run("init-key", "--secret", freshness_secret, "--public", freshness_public)
    run("init-journal", "--journal", journal)
    with authority(), watch() as first, watch() as second:
        expect(first, "clear")
        expect(second, "clear")
        wrong_cluster = subprocess.run([
            binary, "kill", *socket_dir, "--cluster", "wrong", "--key", str(public),
            *target, "--owner", "local-drill", "--reason-code", "drill",
        ], capture_output=True, text=True, timeout=5)
        assert wrong_cluster.returncode != 0 and not wrong_cluster.stdout
        assert journal.read_bytes() == b""
        started = time.monotonic()
        committed = json.loads(run(
            "kill", *socket_dir, *authority_pin, *target,
            "--owner", "local-drill", "--reason-code", "drill"
        ))
        observations = [expect(events, "revoked") for events in (first, second)]
        expected = {"sequence": committed["body"]["sequence"], "hash": committed["hash"]}
        assert all(head == expected for _, head in observations)
        elapsed = (max(moment for moment, _ in observations) - started) * 1000
        print(f"Two subscribers denied the transaction in {elapsed:.1f} ms (local sample).")

        reused_pin = subprocess.run([
            binary, "revocation-checkpoint", *socket_dir, *authority_pin,
            "--freshness-key", str(public),
        ], capture_output=True, text=True, timeout=5)
        assert reused_pin.returncode != 0 and "keys must be distinct" in reused_pin.stderr
        assert not reused_pin.stdout
        verified_head = run("revocation-checkpoint", *socket_dir, *subscriber_pins)
        assert json.loads(verified_head) == expected
        checkpoint.write_text(verified_head)

    # Recover an incomplete final append while keeping the independently verified head.
    complete = journal.read_bytes()
    torn = b'{"body":'
    with journal.open("ab") as output:
        output.write(torn)
    repaired = json.loads(run(
        "repair-journal", "--journal", journal, *authority_pin, "--checkpoint", checkpoint,
    ))
    assert repaired == {"head": expected, "removed_bytes": len(torn)}
    assert journal.read_bytes() == complete

    with authority("--checkpoint", checkpoint), watch("--checkpoint", checkpoint) as restarted:
        _, head = expect(restarted, "revoked")
        assert head == expected
        refreshed = run("revocation-checkpoint", *socket_dir, *subscriber_pins, "--checkpoint", checkpoint)
        assert json.loads(refreshed) == expected

    # An older journal can still be internally valid and use the same signing key.
    rolled_back = directory / "old-revocations.jsonl"
    run("init-journal", "--journal", rolled_back)
    failed = subprocess.run([
        binary, "serve", *socket_dir, "--journal", str(rolled_back), "--key", str(secret),
        "--freshness-key", str(freshness_secret), "--cluster", "local", "--checkpoint", str(checkpoint),
    ], capture_output=True, text=True, timeout=5)
    assert failed.returncode != 0 and "retained revocation checkpoint" in failed.stderr
    assert not (directory / "subscribe.sock").exists()

    # Keep the same watcher through push-only service, rollback, and pull-only recovery.
    with contextlib.ExitStack() as subscribers:
        with authority("--checkpoint", checkpoint, unavailable="pull.sock"):
            observer = subscribers.enter_context(watch(watched=next_target))
            expect(observer, "unavailable")
            _, head = expect(observer, "clear")
            assert head == expected
        _, head = expect(observer, "unavailable", timeout=8)
        assert head == expected

        with authority(journal_path=rolled_back):
            resume = {"after": expected["sequence"], "after_hash": expected["hash"]}
            assert first_frame("subscribe.sock", resume)["type"] == "rejected"
            assert first_frame("pull.sock", {
                "head": expected, "challenge": list(range(32)),
            })["type"] == "rejected"
            try:
                _, event = observer.get(timeout=2.25)
            except queue.Empty:
                pass
            else:
                raise AssertionError(f"subscriber changed status after rollback: {event}")

        with authority("--checkpoint", checkpoint, unavailable="subscribe.sock"):
            _, head = expect(observer, "clear")
            assert head == expected
            started = time.monotonic()
            second_kill = json.loads(run(
                "kill", *socket_dir, *authority_pin, *next_target,
                "--owner", "local-drill", "--reason-code", "drill"
            ))
            denied, head = expect(observer, "revoked")
            assert head == {"sequence": expected["sequence"] + 1, "hash": second_kill["hash"]}
            print(f"Pull-only recovery and kill passed in {(denied - started) * 1_000:.1f} ms from submission.")

    audit_secret = directory / "audit.key"
    audit_public = directory / "audit.pub"
    run("init-key", "--secret", audit_secret, "--public", audit_public)
    spool = directory / "receipts.jsonl"
    receipt = directory / "decision.json"
    receipt.write_text(json.dumps({
        "time_unix_ms": time.time_ns() // 1_000_000,
        "trace_id": "a" * 32,
        "txn": "txn-1",
        "target": "fixture",
        "decision": "deny",
        "reason_code": "revoked",
        "arguments_hmac": None,
    }))
    head_path = directory / "receipt-head.json"
    head_path.write_text(run("receipt-append", "--spool", spool, "--node", "node-1",
                             "--key", audit_secret, "--input", receipt))
    verified = run("receipt-verify", "--spool", spool, "--node", "node-1",
                   "--key", audit_public, "--expected-head", head_path)
    assert json.loads(verified) == json.loads(head_path.read_text())

    restored = directory / "old-receipts.jsonl"
    restored.touch()
    failed = subprocess.run([
        binary, "receipt-append", "--spool", str(restored), "--node", "node-1",
        "--key", str(audit_secret), "--input", str(receipt), "--checkpoint", str(head_path),
    ], capture_output=True, text=True, timeout=5)
    assert failed.returncode != 0 and "retained checkpoint" in failed.stderr
    assert restored.read_bytes() == b""
    extended = json.loads(run("receipt-append", "--spool", spool, "--node", "node-1",
                              "--key", audit_secret, "--input", receipt,
                              "--checkpoint", head_path))
    assert extended["sequence"] == 2
    verified = run("receipt-verify", "--spool", spool, "--node", "node-1", "--key", audit_public)
    assert json.loads(verified) == extended

    fifo = directory / "artifact.fifo"
    os.mkfifo(fifo)
    for args in [
        ["receipt-verify", "--spool", fifo, "--node", "node-1", "--key", audit_public],
        ["receipt-verify", "--spool", spool, "--node", "node-1", "--key", fifo],
        ["receipt-verify", "--spool", spool, "--node", "node-1", "--key", audit_public,
         "--expected-head", fifo],
        ["receipt-append", "--spool", spool, "--node", "node-1", "--key", fifo,
         "--input", receipt],
    ]:
        refusal = subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=3)
        assert refusal.returncode != 0 and "expected a regular file" in refusal.stderr
        assert not refusal.stdout
    key_link = directory / "audit-key-alias"
    os.link(audit_secret, key_link)
    refusal = subprocess.run(
        [binary, "receipt-append", "--spool", str(spool), "--node", "node-1",
         "--key", str(key_link), "--input", str(receipt)],
        capture_output=True, text=True, timeout=3,
    )
    assert refusal.returncode != 0 and "one filesystem link" in refusal.stderr
    after = run("receipt-verify", "--spool", spool, "--node", "node-1", "--key", audit_public)
    assert json.loads(after) == extended
    print("Push-only service, rollback refusal, restart replay, and receipt verification passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", nargs="?", default="target/debug/tatarusctl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="tatarus-drill-") as directory:
        run_drill(str(pathlib.Path(args.binary).resolve()), directory)
