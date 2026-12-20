"""Single-node, transactional evidence and revocation store for the reference rig.

Limitation (TG-AUD-014): ``head.anchor.json`` is signed by the same node key
that signs receipts, and it sits next to the database. Export refuses to
trust that file alone and requires the head the operator retained elsewhere.
Startup still verifies the anchor with the node key, so an attacker who holds
``audit.key`` can re-sign what the process loads. A witness key whose private
half never sits on the node is an owner decision. The production Rust chain
(``tatarus-revocation``) roots integrity outside the database.
"""

import base64
import errno
import fcntl
import os
import re
import sqlite3
import stat
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path

import rfc8785

from .protocol import digest, parse
from .symbiote import envelope

GENESIS = "0" * 64
ANCHOR_FILENAME = "head.anchor.json"
ANCHOR_DOMAIN = b"nexus-tatarusgate/evidence-anchor/v1\x00"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ANCHOR_LOCK = threading.Lock()


def initialize(path):
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript("""
            CREATE TABLE receipt(seq INTEGER PRIMARY KEY, body BLOB NOT NULL, signature BLOB NOT NULL,
                                 wire BLOB NOT NULL);
            CREATE TABLE active(singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                                generation INTEGER NOT NULL, id TEXT NOT NULL);
            CREATE TABLE revoked(txn TEXT PRIMARY KEY NOT NULL);
        """)


@contextmanager
def transaction(path, write=False):
    resolved = path.resolve()
    query = "?mode=rw" if write else "?mode=ro"
    if not write and not os.access(resolved.parent, os.W_OK):
        wal_path = Path(f"{resolved}-wal")
        if not wal_path.exists() or wal_path.stat().st_size == 0:
            query = "?mode=ro&immutable=1"
    with closing(sqlite3.connect(resolved.as_uri() + query, uri=True, timeout=1)) as conn:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        with conn:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn


def _state_seal_payload(conn, count, head):
    active_row = conn.execute("SELECT generation,id FROM active WHERE singleton=1").fetchone()
    active = None if active_row is None else [active_row[0], active_row[1]]
    revoked = [row[0] for row in conn.execute("SELECT txn FROM revoked ORDER BY txn")]
    return {
        "seq": count,
        "head": head,
        "active": active,
        "revoked_digest": digest(revoked),
    }


def write_anchor(anchor_path, key, payload):
    """Atomically persist a signed external evidence and state anchor outside SQLite (TG-AUD-014)."""
    anchor_path = Path(anchor_path)
    canonical = rfc8785.dumps(payload)
    sig = base64.b64encode(key.sign(ANCHOR_DOMAIN + canonical)).decode("ascii")
    doc = rfc8785.dumps({"payload": payload, "signature": sig})
    fd, tmp_name = tempfile.mkstemp(dir=anchor_path.parent, prefix=".anchor-", suffix=".tmp")
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(doc)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, anchor_path)
        dir_fd = os.open(anchor_path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_anchor(anchor_path, public_key):
    """Verify and return the signed external evidence and state anchor payload (TG-AUD-014)."""
    doc = parse(Path(anchor_path).read_bytes())
    if not isinstance(doc, dict) or set(doc) != {"payload", "signature"}:
        raise ValueError("invalid evidence anchor format")
    payload = doc["payload"]
    sig_b64 = doc["signature"]
    if not isinstance(payload, dict) or set(payload) != {"seq", "head", "active", "revoked_digest"}:
        raise ValueError("invalid evidence anchor payload")
    seq = payload["seq"]
    head = payload["head"]
    active = payload["active"]
    revoked_digest = payload["revoked_digest"]
    if (type(seq) is not int or seq < 0
            or not isinstance(head, str) or _HEX64.fullmatch(head) is None
            or not isinstance(revoked_digest, str) or _HEX64.fullmatch(revoked_digest) is None):
        raise ValueError("invalid evidence anchor fields")
    if active is not None and (
        not isinstance(active, list) or len(active) != 2
        or type(active[0]) is not int or active[0] < 1
        or not isinstance(active[1], str) or not active[1]
    ):
        raise ValueError("invalid evidence anchor active snapshot")
    if not isinstance(sig_b64, str):
        raise ValueError("invalid evidence anchor signature")
    sig = base64.b64decode(sig_b64, validate=True)
    if len(sig) != 64:
        raise ValueError("invalid evidence anchor signature")
    if base64.b64encode(sig).decode("ascii") != sig_b64:
        raise ValueError("non-canonical evidence anchor signature")
    public_key.verify(sig, ANCHOR_DOMAIN + rfc8785.dumps(payload))
    return payload


REVOCATION_REASONS = frozenset({"local_revocation", "idp_revocation"})


def _lock_open_flags():
    return os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _verify_lock_fd(fd, lock_path):
    meta = os.fstat(fd)
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        raise ValueError(f"unsafe evidence anchor lock file: {lock_path}")


def _prior_anchor(target, public_key, require_existing):
    if target.exists():
        return read_anchor(target, public_key)
    if require_existing:
        raise ValueError("missing external evidence anchor")
    return None


def _check_anchor_invariants(
    conn, prev, public_key, *, allow_active_change=False, allow_revoked_change=False
):
    tail = conn.execute("SELECT seq,body FROM receipt ORDER BY seq DESC LIMIT 1").fetchone()
    row_count, min_seq = conn.execute("SELECT COUNT(*), MIN(seq) FROM receipt").fetchone()
    if tail is None:
        if row_count != 0:
            raise ValueError("evidence receipt count mismatch")
        count, head = 0, GENESIS
    else:
        count, head = tail[0], digest(parse(tail[1]))
        if row_count != count or min_seq != 1:
            raise ValueError("evidence receipt chain has gaps or inconsistent row count")
    payload = _state_seal_payload(conn, count, head)
    if prev is not None:
        if count < prev["seq"]:
            raise ValueError("evidence receipt chain regressed below signed anchor")
        if prev["seq"] > 0:
            prev_row = conn.execute(
                "SELECT body FROM receipt WHERE seq=?", (prev["seq"],)
            ).fetchone()
            if prev_row is None or digest(parse(prev_row[0])) != prev["head"]:
                raise ValueError("evidence receipt chain diverged from signed anchor")
        if payload["active"] != prev["active"]:
            if not allow_active_change:
                raise ValueError("active route differs from signed external anchor")
            if prev["active"] is not None and (
                payload["active"] is None or payload["active"][0] <= prev["active"][0]
            ):
                raise ValueError("active route generation must strictly advance above signed anchor")
    # Reconcile both directions. Every revocation must remain enforced and
    # every entry in the table must have a signed receipt (CA-H3).
    signed_revs = set()
    for raw_body, raw_sig in conn.execute("SELECT body, signature FROM receipt"):
        record = parse(raw_body)
        if record.get("reason") in REVOCATION_REASONS and isinstance(record.get("txn"), str):
            public_key.verify(raw_sig, raw_body)
            signed_revs.add(record["txn"])
    present = {r[0] for r in conn.execute("SELECT txn FROM revoked")}
    if not signed_revs.issubset(present):
        raise ValueError("revoked table missing signed revocation entries")
    if (prev is not None and not allow_revoked_change
            and payload["revoked_digest"] != prev["revoked_digest"]):
        raise ValueError("revoked set differs from signed external anchor")
    if present != signed_revs:
        raise ValueError("revoked table contains unsigned revocation entries")
    return payload


def _sync_anchor_locked(
    db_path,
    key,
    target,
    *,
    allow_active_change=False,
    allow_revoked_change=False,
    require_existing=False,
):
    public_key = key.public_key()
    prev = _prior_anchor(target, public_key, require_existing)
    with transaction(Path(db_path)) as conn:
        payload = _check_anchor_invariants(
            conn, prev, public_key,
            allow_active_change=allow_active_change,
            allow_revoked_change=allow_revoked_change,
        )
    write_anchor(target, key, payload)
    return payload


@contextmanager
def _exclusive_anchor_lock(target):
    lock_path = Path(target).with_suffix(".lock")
    with _ANCHOR_LOCK:
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | _lock_open_flags(), 0o600)
        try:
            _verify_lock_fd(fd, lock_path)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


@contextmanager
def anchored_transaction(
    db_path,
    key,
    *,
    anchor_path=None,
    allow_active_change=False,
    allow_revoked_change=False,
    require_existing=True,
):
    """Run a SQLite write transaction and update head.anchor.json under one exclusive lock (D5-02).

    Readers holding the shared anchor lock (``verify`` / ``export_verified``) never observe a
    committed SQLite mutation ahead of its signed anchor. Invariants are verified on the
    uncommitted connection so invalid mutations roll back instead of committing stale state.
    Live transactions require a signed anchor by default (CA-H3).
    """
    target = Path(anchor_path) if anchor_path is not None else Path(db_path).parent / ANCHOR_FILENAME
    with _exclusive_anchor_lock(target):
        public_key = key.public_key()
        prev = _prior_anchor(target, public_key, require_existing)
        with transaction(Path(db_path), write=True) as conn:
            yield conn
            _check_anchor_invariants(
                conn, prev, public_key,
                allow_active_change=allow_active_change,
                allow_revoked_change=allow_revoked_change,
            )
        _sync_anchor_locked(
            db_path,
            key,
            target,
            allow_active_change=allow_active_change,
            allow_revoked_change=allow_revoked_change,
            require_existing=require_existing,
        )


def recover_anchor_if_forward(db_path, key, *, anchor_path=None):
    """Verify startup state, rolling head.anchor.json forward ONLY after an authenticated crash-commit gap.

    If a previous run crashed after committing a cryptographically signed receipt to SQLite
    but before atomically replacing ``head.anchor.json``, the full receipt chain is verified
    and the anchor is rolled forward. Any regression, divergence, or unauthenticated state
    mutation (including forging the unsigned ``active`` route row) fails closed.
    """
    target = Path(anchor_path) if anchor_path is not None else Path(db_path).parent / ANCHOR_FILENAME
    with _exclusive_anchor_lock(target):
        prev = read_anchor(target, key.public_key())
        with transaction(Path(db_path)) as conn:
            count, head = verify_snapshot(conn, key.public_key(), require_exact_revocations=True)
            current = _state_seal_payload(conn, count, head)
            if current == prev:
                return count, head
            if count < prev["seq"]:
                raise ValueError("evidence receipt chain regressed below signed anchor")
            if prev["seq"] > 0:
                prev_row = conn.execute(
                    "SELECT body FROM receipt WHERE seq=?", (prev["seq"],)
                ).fetchone()
                if prev_row is None or digest(parse(prev_row[0])) != prev["head"]:
                    raise ValueError("evidence receipt chain diverged from signed anchor")
            if current["active"] != prev["active"]:
                raise ValueError("active route differs from signed external anchor")
            if count <= prev["seq"]:
                raise ValueError("evidence database differs from signed external anchor")
            if current["revoked_digest"] != prev["revoked_digest"]:
                new_rows = conn.execute(
                    "SELECT body FROM receipt WHERE seq > ?", (prev["seq"],)
                ).fetchall()
                has_new_revocation = any(
                    parse(r[0]).get("reason") in REVOCATION_REASONS for r in new_rows
                )
                if not has_new_revocation:
                    raise ValueError("revoked set differs from signed external anchor")
            write_anchor(target, key, current)
            return count, head


def sync_anchor(
    db_path,
    key,
    anchor_path=None,
    *,
    allow_active_change=False,
    allow_revoked_change=False,
    require_existing=False,
):
    """Snapshot the committed receipt head, active route, and revocation set into the signed anchor.

    Enforces monotonicity against any existing signed anchor so a live SQLite
    truncation, history rewrite, active-route rollback, or unauthorized
    revocation-table mutation cannot be re-signed.
    Note: in the single-node reference rig, ``head.anchor.json`` sits alongside
    ``audit.key`` on disk, so it detects SQLite-only tampering rather than a
    full-filesystem attacker holding ``audit.key``.
    """
    target = Path(anchor_path) if anchor_path is not None else Path(db_path).parent / ANCHOR_FILENAME
    with _exclusive_anchor_lock(target):
        return _sync_anchor_locked(
            db_path,
            key,
            target,
            allow_active_change=allow_active_change,
            allow_revoked_change=allow_revoked_change,
            require_existing=require_existing,
        )


def append(conn, key, event):
    tail = conn.execute("SELECT seq,body,wire FROM receipt ORDER BY seq DESC LIMIT 1").fetchone()
    seq, previous = (1, GENESIS) if tail is None else (tail[0] + 1, digest(parse(tail[1])))
    wire_previous = "sha256:" + GENESIS if tail is None else parse(tail[2])["receipt_hash"]
    wire = envelope(event, seq - 1, wire_previous, key)
    record = dict(event, wire_digest=digest(wire), version="reference/v1", seq=seq, previous=previous, time_ns=str(time.time_ns()))
    body = rfc8785.dumps(record)
    conn.execute("INSERT INTO receipt VALUES (?, ?, ?, ?)", (seq, body, key.sign(body), rfc8785.dumps(wire)))
    return digest(record)


def verified_record(row, public_key, expected_seq, previous):
    """Authenticate a local receipt and its signed commitment to the wire projection."""
    seq, body, signature, wire = row
    public_key.verify(signature, body)
    record, projected = parse(body), parse(wire)
    if (seq != expected_seq or record["seq"] != seq or record["previous"] != previous
            or record["wire_digest"] != digest(projected) or wire != rfc8785.dumps(projected)
            or body != rfc8785.dumps(record)):
        raise ValueError("broken receipt chain")
    return record, projected


def verify_snapshot(conn, public_key, *, anchor_payload=None, require_exact_revocations=False):
    """Verify all receipts and, when anchored, state-table seals in the caller's read transaction."""
    previous = GENESIS
    count = 0
    signed_revocations = set()
    for row in conn.execute("SELECT seq,body,signature,wire FROM receipt ORDER BY seq"):
        count += 1
        record, _ = verified_record(row, public_key, count, previous)
        if record.get("reason") in REVOCATION_REASONS and isinstance(record.get("txn"), str):
            signed_revocations.add(record["txn"])
        previous = digest(record)

    # Every signed revocation receipt MUST still be enforced in `revoked` (TG-AUD-014, R2-H8).
    if signed_revocations or require_exact_revocations:
        present = {r[0] for r in conn.execute("SELECT txn FROM revoked")}
        if not signed_revocations.issubset(present):
            raise ValueError("revoked table missing signed revocation entries")
        # Startup can advance the signed anchor after a crash. Only seal
        # revocations accounted for by the authenticated receipt chain.
        if require_exact_revocations and signed_revocations != present:
            raise ValueError("revoked table contains unsigned revocation entries")

    if anchor_payload is not None:
        current_seal = _state_seal_payload(conn, count, previous)
        if current_seal != anchor_payload:
            raise ValueError("evidence database differs from signed external anchor")
    return count, previous


@contextmanager
def _shared_anchor_lock(anchor_path):
    if anchor_path is None:
        yield
        return
    lock_path = Path(anchor_path).with_suffix(".lock")
    flags = _lock_open_flags()
    with _ANCHOR_LOCK:
        fd = None
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | flags, 0o600)
        except OSError as exc:
            if exc.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise
            # Read-only evidence/backup directories cannot create a writable lock file (`R2-L7`).
            try:
                fd = os.open(lock_path, os.O_RDONLY | flags)
            except OSError as ro_exc:
                if ro_exc.errno != errno.ENOENT:
                    raise
                fd = None
        if fd is None:
            yield
            return
        try:
            _verify_lock_fd(fd, lock_path)
            fcntl.flock(fd, fcntl.LOCK_SH)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


def verify(path, public_key, *, anchor_path=None):
    with _shared_anchor_lock(anchor_path):
        anchor_payload = read_anchor(anchor_path, public_key) if anchor_path is not None else None
        with transaction(path) as conn:
            return verify_snapshot(conn, public_key, anchor_payload=anchor_payload)


def export_verified(path, public_key, output, *, expected_head=None, anchor_path=None,
                     allow_unanchored=False):
    """Authenticate the entire SQLite snapshot before writing its wire receipts.

    ``expected_head`` is required. It is the digest the operator retained
    outside this directory. A filesystem holder of the node key can delete
    ``head.anchor.json`` and sign a new one over a truncated chain; that
    re-signed file is not enough to export. ``allow_unanchored`` is the
    explicit drill opt-out (`TG-AUD-014`).
    """
    if expected_head is None and not allow_unanchored:
        raise ValueError("export requires an out-of-band expected head")
    with _shared_anchor_lock(anchor_path):
        anchor_payload = read_anchor(anchor_path, public_key) if anchor_path is not None else None
        with transaction(path) as conn:
            mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
            if mode != "wal":
                raise RuntimeError(f"expected WAL journal mode, got {mode!r}")
            count, head = verify_snapshot(conn, public_key, anchor_payload=anchor_payload)
            if expected_head is not None and head != expected_head:
                raise ValueError("receipt head differs from the expected head")
            # The read transaction keeps both scans on the same WAL snapshot.
            for wire, in conn.execute("SELECT wire FROM receipt ORDER BY seq"):
                output.write(wire + b"\n")
        return count, head
