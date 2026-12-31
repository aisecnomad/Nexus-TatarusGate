"""Sample the gateway once per operator acknowledgement on the commissioned kind cluster.

The checker retains the original root credential. Only the transaction ID and
a bounded HTTP observation cross the pipe. A 401 does not establish its cause
or a revocation propagation bound.
"""

import os
import re
import secrets
import select
import stat
import subprocess
import time

from qualify_kind import HERE, cluster_kube, commission, namespaced, read_bounded
from read_smoke import TXN


REFUSED = "interactive gateway diagnostic failed"
WINDOW = 45
LIMIT = 256


def _require(condition):
    if not condition:
        raise RuntimeError(REFUSED)


def _command(kube, fixture, uids, digest):
    parent = fixture.parent
    private = parent.parent if parent.name == "read" else parent
    prefix = "tatarus-kind-read-" if private != parent else "tatarus-kind-diagnostic-"
    _require(fixture.is_absolute() and fixture.resolve() == fixture and fixture.name == "fixture"
             and re.fullmatch(prefix + "[a-z0-9_]{8}", private.name))
    for path in {private, parent, fixture, parent / "kubeconfig"}:
        info = path.lstat()
        _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        _require(stat.S_ISREG(info.st_mode) if path.name == "kubeconfig" else stat.S_ISDIR(info.st_mode))
    _require(isinstance(kube, list) and len(kube) == 7 and type(kube[4]) is str
             and re.fullmatch("kind-tg-read-[0-9a-f]{16}", kube[4])
             and kube == cluster_kube(fixture.parent / "kubeconfig", kube[4]))
    issued = commission.strict_json(read_bounded(fixture / "pod-uids.json", 1 << 20))
    uid = uids[commission.CHECKER]
    _require(type(uid) is str and re.fullmatch("[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uid)
             and issued[commission.CHECKER] == uid and commission.HEX64.fullmatch(digest))
    # Pass the fixed public script as a single argument, leaving stdin solely
    # for the post-ack challenge. All keys and tokens remain in the checker.
    script = read_bounded(HERE / "read_smoke.py", 32 << 10).decode("utf-8")
    return [
        *commission.observer_kube(namespaced(kube)), "exec", "-i", commission.CHECKER,
        "--container", "client", "--", "python3", "-I", "-B", "-u", "-c", script,
        "--secrets", "/identities", "--token-host", commission.service_host("tokend"),
        "--gateway-host", commission.service_host("gateway"), "--pod-uid", uid,
        "--record", "sample-1", "--record-body-sha256", digest, "--report-transaction", "--after-ack",
    ]


def _receive(stream, deadline):
    """One small, strict response, without buffering a premature second frame."""
    raw = b""
    while b"\n" not in raw:
        remaining = deadline - time.monotonic()
        _require(remaining > 0 and select.select([stream], [], [], remaining)[0])
        chunk = os.read(stream.fileno(), LIMIT + 1 - len(raw))
        _require(chunk and len(raw) + len(chunk) <= LIMIT)
        raw += chunk
    _require(raw.endswith(b"\n") and raw.count(b"\n") == 1)
    payload = commission.strict_json(raw)
    _require(type(payload) is dict)
    return payload


class LiveReads:
    """Pair one successful read with one challenge on the same checker process."""

    def __init__(self, kube, fixture, uids, digest):
        try:
            self._command = _command(kube, fixture, uids, digest)
        except Exception:
            raise RuntimeError(REFUSED) from None
        self._active = False
        self._child = None
        self._counts = {"unauthorized": 0, "allowed": 0, "other": 0}

    def __enter__(self):
        _require(not self._active)
        self._active = True
        return self

    def __exit__(self, *_):
        self._active = False
        self._close()

    def _close(self):
        child, self._child = self._child, None
        self._txn = None
        if child is None:
            return
        failed = False
        for stream in (child.stdin, child.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    failed = True
        try:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            failed = True
        if failed:
            raise RuntimeError(REFUSED) from None

    def read(self):
        try:
            _require(self._active and self._child is None)
            self._deadline = time.monotonic() + WINDOW
            self._child = subprocess.Popen(self._command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL, bufsize=0)
            result = _receive(self._child.stdout, self._deadline)
            _require(set(result) == {"txn"} and type(result["txn"]) is str and TXN.fullmatch(result["txn"]))
            self._txn = result["txn"]
            return self._txn
        except Exception:
            self._close()
            raise RuntimeError(REFUSED) from None

    def probe(self, txn):
        """The operator invokes this only after verifying the signed acknowledgement."""
        child = self._child
        try:
            _require(self._active and child is not None and type(txn) is str and txn == self._txn
                     and time.monotonic() < self._deadline)
            # A pre-generated response cannot anticipate this post-ack challenge.
            challenge = secrets.token_hex(16)
            token = (challenge + "\n").encode("ascii")
            _require(child.stdin.write(token) == len(token))
            child.stdin.close()
            result = _receive(child.stdout, self._deadline)
            _require(set(result) == {"challenge", "status", "allowed"} and result["challenge"] == challenge
                     and type(result["status"]) is int and 100 <= result["status"] <= 599
                     and type(result["allowed"]) is bool and (not result["allowed"] or result["status"] == 200))
            remaining = self._deadline - time.monotonic()
            _require(remaining > 0 and child.wait(timeout=remaining) == 0
                     and select.select([child.stdout], [], [], 0)[0] and not child.stdout.read(1))
            outcome = "unauthorized" if result["status"] == 401 else "allowed" if result["allowed"] else "other"
        except Exception:
            raise RuntimeError(REFUSED) from None
        finally:
            self._close()
        self._counts[outcome] += 1

    def summary(self):
        _require(self._child is None)
        return {"probes": sum(self._counts.values()), **self._counts}
