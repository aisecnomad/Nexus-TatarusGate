"""Single-node, transactional evidence and revocation store for the reference rig."""

import sqlite3
import time
from contextlib import closing, contextmanager

import rfc8785

from .protocol import digest, parse
from .symbiote import envelope

GENESIS = "0" * 64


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
    mode = "rw" if write else "ro"
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode,
                                 uri=True, timeout=1)) as conn:
        if write:
            conn.execute("PRAGMA synchronous=FULL")
        with conn:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn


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


def verify(path, public_key):
    previous = GENESIS
    count = 0
    with transaction(path) as conn:
        for row in conn.execute("SELECT seq,body,signature,wire FROM receipt ORDER BY seq"):
            count += 1
            record, _ = verified_record(row, public_key, count, previous)
            previous = digest(record)
    return count, previous
