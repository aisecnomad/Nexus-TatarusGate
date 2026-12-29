"""Offline snapshot shape, bounds and privacy tests using synthetic records."""

from copy import deepcopy
import hashlib
import json
import traceback
import unittest

from claim_journal import STORE_LIMIT, parse_store


def snapshot(payload):
    return hashlib.sha256(payload).digest() + payload


def encode(state):
    return snapshot(json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode())


def store():
    name = "private-record"
    note = {"id": 1, "text": "private-note\n\té", "key": "private-key"}
    evidence = {
        "operation": "op-01234567-89ab-cdef-0123-456789abcdef",
        "approval_h": "a" * 64, "expected_preview": "b" * 64,
        "request_digest": "c" * 64, "expires_at": (1 << 63) - 1,
    }
    return {
        "records": {name: {"id": name, "body": "private-body", "notes": [note]}},
        "journal": [{"record": name, "note": note.copy(), "evidence": evidence, "retracted": False}],
        "next_note": 2,
    }


class JournalSummary(unittest.TestCase):
    def test_only_aggregate_counts_survive_a_commit_and_retraction(self):
        state = store()
        self.assertEqual(parse_store(encode(state)), {"records": 1, "journal_entries": 1, "retracted": 0})
        state["records"]["private-record"]["notes"].clear()
        state["journal"][0]["retracted"] = True
        self.assertEqual(parse_store(encode(state)), {"records": 1, "journal_entries": 1, "retracted": 1})

    def test_empty_store_and_seed_notes_need_no_journal_entries(self):
        empty = {"records": {}, "journal": [], "next_note": 0}
        self.assertEqual(parse_store(encode(empty)), {"records": 0, "journal_entries": 0, "retracted": 0})
        state = store()
        state["journal"].clear()
        self.assertEqual(parse_store(encode(state)), {"records": 1, "journal_entries": 0, "retracted": 0})

    def test_refuse_corrupt_and_unbounded_input(self):
        good = encode(store())
        for raw in (None, bytearray(good), b"", good[:32], good[:-1], good + b" ", bytes(STORE_LIMIT + 1)):
            with self.assertRaises(ValueError):
                parse_store(raw)

    def test_malformed_json_never_echoes_private_data(self):
        for payload in (b'{"private-key":\xff}', b'{"private-key":', b"[" * 2000,
                        b'{"records":{},"journal":[],"next_note":0,"next_note":0}',
                        encode(store())[32:].replace(b'"key":', b'"key":"private-key","key":'),
                        encode(store())[32:].replace(b'"private-body"', b'"\\ud800"')):
            with self.assertRaisesRegex(ValueError, "^invalid backend snapshot$") as error:
                parse_store(snapshot(payload))
            self.assertNotIn("private", "".join(traceback.format_exception(error.exception)))

    def test_reject_malformed_state_record_note_and_commit_fields(self):
        for path, invalid in (
            ((), {"records": [], "journal": {}, "next_note": True, "other": "private"}),
            ((), {"next_note": 1 << 64}),
            (("records", "private-record"), {"id": "other", "notes": {}, "body": "é" * 4097}),
            (("journal", 0), {"record": "absent", "retracted": 0, "note": "note", "evidence": None}),
            (("records", "private-record", "notes", 0), {"id": True, "key": "bad key", "text": "bad\rnote"}),
            (("journal", 0, "evidence"), {"operation": "op-1", "expires_at": 1 << 63, "approval_h": "A" * 64,
                                          "request_digest": "abc", "expected_preview": [], "other": "private"}),
        ):
            for key, value in invalid.items():
                state = store()
                obj = state
                for component in path:
                    obj = obj[component]
                obj[key] = value
                with self.subTest(path=path, key=key), self.assertRaises(ValueError):
                    parse_store(encode(state))

    def test_missing_fields_and_nonfinite_values_are_refused(self):
        for path, key in (
            ((), "journal"),
            (("records", "private-record"), "body"),
            (("journal", 0), "note"),
            (("journal", 0, "evidence"), "approval_h"),
        ):
            state = store()
            obj = state
            for component in path:
                obj = obj[component]
            del obj[key]
            with self.subTest(path=path), self.assertRaises(ValueError):
                parse_store(encode(state))
        state = store()
        state["journal"][0]["evidence"]["expires_at"] = float("nan")
        with self.assertRaises(ValueError):
            parse_store(encode(state))

    def test_rust_record_bounds_include_escaped_wire_size(self):
        state = store()
        state["journal"].clear()
        record = state["records"]["private-record"]
        record["notes"] = [dict(record["notes"][0], text="\t" * 4096)] * 4
        record["body"] = "é" * 4096
        self.assertEqual(parse_store(encode(state))["records"], 1)
        record["body"] = "\0" * 8192
        with self.assertRaises(ValueError):
            parse_store(encode(state))

    def test_reject_inconsistent_visibility_or_reused_commit(self):
        state = store()
        state["journal"][0]["retracted"] = True
        with self.assertRaises(ValueError):
            parse_store(encode(state))
        state["records"]["private-record"]["notes"].clear()
        state["journal"].append(deepcopy(state["journal"][0]))
        with self.assertRaises(ValueError):
            parse_store(encode(state))


if __name__ == "__main__":
    unittest.main()
