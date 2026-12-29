"""Summarize a private connector records.v1 snapshot supplied as bytes.

The checksum detects corruption. It cannot establish provenance or prove a claim.
Only aggregate counts leave the parser, including for retracted journal entries.
"""

import hashlib
import json
import re


# crates/tatarus-connector/src/backend/snapshot.rs includes the checksum in MAX_BYTES.
STORE_LIMIT = 16 * 1024 * 1024
OPERATION = re.compile(r"op-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def _require(condition):
    if not condition:
        raise ValueError("invalid backend snapshot")


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs))
    return obj


def _fields(value, *names):
    _require(isinstance(value, dict) and value.keys() == set(names))


def _token(value, limit):
    _require(isinstance(value, str) and 1 <= len(value) <= limit)
    _require(re.fullmatch(r"[A-Za-z0-9_.-]+", value))


def _note(note, next_note):
    _fields(note, "id", "text", "key")
    _require(type(note["id"]) is int and 0 <= note["id"] < next_note)
    _token(note["key"], 128)
    text = note["text"]
    _require(isinstance(text, str) and 1 <= len(text.encode()) <= 4096)
    # NoteText accepts newline and tab, but no other Unicode control characters.
    _require(not re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", text))


def _record(name, record, next_note):
    # Record::check_bounds limits both UTF-8 text and the encoded socket response.
    _token(name, 64)
    _fields(record, "id", "body", "notes")
    _require(record["id"] == name)
    _require(isinstance(record["body"], str) and len(record["body"].encode()) <= 8192)
    _require(isinstance(record["notes"], list) and len(record["notes"]) <= 4)
    for note in record["notes"]:
        _note(note, next_note)
    wire = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode()
    _require(len(wire) <= 64 * 1024)


def _evidence(evidence):
    _fields(evidence, "operation", "approval_h", "expected_preview", "request_digest", "expires_at")
    _require(isinstance(evidence["operation"], str) and OPERATION.fullmatch(evidence["operation"]))
    for field in ("approval_h", "expected_preview", "request_digest"):
        _require(isinstance(evidence[field], str) and DIGEST.fullmatch(evidence[field]))
    expires = evidence["expires_at"]
    _require(type(expires) is int and -(1 << 63) <= expires < (1 << 63))


def _summary(state):
    _fields(state, "records", "journal", "next_note")
    records, journal, next_note = state["records"], state["journal"], state["next_note"]
    _require(isinstance(records, dict) and isinstance(journal, list))
    _require(type(next_note) is int and 0 <= next_note < (1 << 64))
    for name, record in records.items():
        _record(name, record, next_note)

    # Seed notes need no journal entry. A committed write, even after retraction,
    # consumes its operation, approval and record-local idempotency key once.
    operations, approvals, keys = set(), set(), set()
    retracted = 0
    for entry in journal:
        _fields(entry, "record", "note", "evidence", "retracted")
        name, note, evidence = entry["record"], entry["note"], entry["evidence"]
        _require(isinstance(name, str) and name in records and type(entry["retracted"]) is bool)
        _note(note, next_note)
        _evidence(evidence)
        key = (name, note["key"])
        _require(evidence["operation"] not in operations)
        _require(evidence["approval_h"] not in approvals)
        _require(key not in keys)
        operations.add(evidence["operation"])
        approvals.add(evidence["approval_h"])
        keys.add(key)
        visible = [n for n in records[name]["notes"] if n["id"] == note["id"]]
        _require(visible == ([] if entry["retracted"] else [note]))
        retracted += entry["retracted"]
    return {"records": len(records), "journal_entries": len(journal), "retracted": retracted}


def parse_store(raw: bytes) -> dict[str, int]:
    """Read an offline snapshot without accessing a cluster or retaining private values."""
    if type(raw) is not bytes or not 32 < len(raw) <= STORE_LIMIT:
        raise ValueError("invalid backend snapshot size or type")
    payload = raw[32:]
    if hashlib.sha256(payload).digest() != raw[:32]:
        raise ValueError("backend snapshot checksum mismatch")
    try:
        return _summary(json.loads(payload.decode("utf-8"), object_pairs_hook=_unique))
    except (ValueError, RecursionError):
        # Decoding and validation errors can contain private input.
        raise ValueError("invalid backend snapshot") from None
