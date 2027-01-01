"""Synthetic clock intervals and request joins. No network or qualification claims."""

from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import drill_timestamps as adapter
import revocation_capture as capture

SLOT = 1_800_000_000_000
START = SLOT * adapter.NS_PER_MS
END = START + 60_000_000_000
KILL = START + 5_123_456_789
NOW = END + 10_000


def fixture():
    context = {"scope": "measured", "profile": "test-environment", "roster": "fleet",
               "candidate": {"commit": "a" * 40, "environment": "test", "deployment_sha256": "b" * 64}}
    roster = dict(context, schema="tatarus.drill-roster.v1", effective_ms=SLOT, gateways=["east", "west"])
    context.update(drill_id="drill-18", slot_ms=SLOT, deadline_ns=1000)
    requests = {"e0": "east", "e1": "east", "e2": "east", "w0": "west", "w1": "west"}
    manifest = dict(context, schema="tatarus.drill-timestamps.v1", requests=requests)
    bundle = {"manifest": manifest, "roster": roster}
    for role, error in zip(adapter.STREAMS, (2, 3, 5, 7), strict=True):
        bundle[role] = dict(context, schema="tatarus.drill-events.v1", role=role,
                            source=f"log-{role}", clock_error_ns=error, complete=True,
                            from_ns=START - 10, through_ns=END + 1100, events=[])
    bundle["authority"]["events"].append({"kind": "durable_kill", "at_ns": KILL})
    bundle["issuer"]["events"].append({"kind": "mint", "mint_id": "m", "at_ns": KILL - 900})
    for request, offset, arrival in (("e1", 100, 250), ("e2", 300, None), ("e0", -200, 600),
                                     ("w0", -300, -50), ("w1", 200, None)):
        identity = {"gateway": requests[request], "request_id": request}
        kind = "dispatch" if arrival is not None else "revoked_deny"
        bundle["gateways"]["events"].append(dict(identity, at_ns=KILL + offset, kind=kind, mint_id="m"))
        if arrival is not None:
            bundle["backend"]["events"].append(dict(identity, at_ns=KILL + arrival, kind="arrival"))
    return bundle


class Minute(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.output = self.root / "minute.json"
        self.bundle = fixture()

    def write(self, name, document):
        raw = capture.encode(document)
        (self.root / f"{name}.json").write_bytes(raw)
        return capture.digest(raw)

    def prepare(self, data):
        data["manifest"]["sha256"] = {name: self.write(name, obj)
                                      for name, obj in data.items() if name != "manifest"}
        return self.write("manifest", data["manifest"])

    def cli(self, pin, *, error=False):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), patch("time.time_ns", return_value=NOW):
            result = adapter.main([str(self.root), "--manifest-sha256", pin, "--output", str(self.output)])
        if error:
            self.assertEqual(result, 1)
            self.assertIn("refused", err.getvalue())
            self.assertEqual(out.getvalue(), "")
            return
        self.assertEqual(result, 0, err.getvalue())
        return json.loads(out.getvalue())

    def test_unordered_observations_and_clock_bounds_survive_capture_without_rounding_offsets(self):
        pin = self.prepare(self.bundle)
        report = self.cli(pin)
        raw = self.output.read_bytes()
        self.assertEqual(report, {"manifest_sha256": pin, "minute_sha256": capture.digest(raw),
                                  "release_authorized": False})
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        plan = adapter.checked_plan(self.bundle["manifest"])
        row = capture.observation(raw, plan)
        self.assertEqual(row["commit_ms"], SLOT + 5123)
        self.assertEqual(row["last_mint_ns"], -895)
        self.assertEqual(row["gateways"]["east"], {"state": "connected", "first_deny_ns": 307,
                                                   "last_dispatch_ns": 107, "last_arrival_ns": 609})
        self.assertEqual(row["gateways"]["west"]["last_dispatch_ns"], -293)
        self.assertEqual(adapter.drills.validate_minute(row, SLOT, {"fleet": {"east", "west"}},
                                                       1000, NOW // adapter.NS_PER_MS), {"east": 107, "west": 0})
        self.cli(pin, error=True)
        self.assertEqual(self.output.read_bytes(), raw)

    def test_production_streams_keep_their_profile_and_do_not_satisfy_the_short_plan(self):
        for obj in self.bundle.values():
            obj["profile"] = "production"
        self.cli(self.prepare(self.bundle))
        plan = adapter.checked_plan(self.bundle["manifest"])
        raw = self.output.read_bytes()
        self.assertEqual(plan.profile, "production")
        capture.observation(raw, plan)
        with self.assertRaises(ValueError):
            capture.observation(raw, plan._replace(profile="test-environment"))

    def test_manifest_and_every_stream_must_match_exact_pinned_bytes(self):
        for name in self.bundle:
            with self.subTest(name=name):
                pin = self.prepare(self.bundle)
                path = self.root / f"{name}.json"
                path.write_bytes(path.read_bytes() + b" ")
                self.cli(pin, error=True)
                path.unlink()
                self.cli(pin, error=True)
                self.assertFalse(self.output.exists())
        self.prepare(self.bundle)
        self.cli("f" * 64, error=True)
        self.assertFalse(self.output.exists())
        with self.assertRaises(ValueError):
            adapter.derive(self.root, None, NOW)

    def test_duplicate_json_members_are_refused_even_if_the_pins_match(self):
        self.prepare(self.bundle)
        path = self.root / "authority.json"
        raw = b'{"complete":true,' + path.read_bytes()[1:]
        path.write_bytes(raw)
        self.bundle["manifest"]["sha256"]["authority"] = capture.digest(raw)
        self.cli(self.write("manifest", self.bundle["manifest"]), error=True)
        self.assertFalse(self.output.exists())

    def test_invalid_or_incomplete_observations_never_publish_a_receipt(self):
        for name, mutate in (
            ("fixture", lambda d: [v.update(scope="fixture") for v in d.values()]),
            ("profile", lambda d: d["backend"].update(profile="production")),
            ("roster", lambda d: d["roster"]["gateways"].append("north")),
            ("candidate", lambda d: d["issuer"].update(candidate={})),
            ("wrong slot", lambda d: d["gateways"].update(slot_ms=SLOT + 60000)),
            ("wrong drill", lambda d: d["backend"].update(drill_id="other")),
            ("same source", lambda d: d["backend"].update(source="log-gateways")),
            ("unbounded", lambda d: d["issuer"].update(clock_error_ns=True)),
            ("clock ambiguity", lambda d: d["gateways"].update(clock_error_ns=150, from_ns=START - 200)),
            ("future", lambda d: d["backend"].update(through_ns=NOW)),
            ("deadline coverage", lambda d: d["backend"].update(through_ns=END + 1000)),
            ("gaps", lambda d: d["authority"].update(complete=False)),
            ("duplicate kill", lambda d: d["authority"]["events"].extend(d["authority"]["events"])),
            ("missing mint", lambda d: d["issuer"].update(events=[])),
            ("unmatched mint", lambda d: d["issuer"]["events"].append(
                {"kind": "mint", "mint_id": "extra", "at_ns": KILL - 800})),
            ("late mint", lambda d: d["issuer"]["events"][0].update(at_ns=KILL - 4)),
            ("wrong mint", lambda d: d["gateways"]["events"][0].update(mint_id="other")),
            ("wrong gate", lambda d: d["backend"]["events"][0].update(gateway="west")),
            ("denied arrived", lambda d: d["backend"]["events"][0].update(request_id="e2")),
            ("missing arrival", lambda d: d["backend"]["events"].pop()),
            ("duplicate arrival", lambda d: d["backend"]["events"].extend(d["backend"]["events"])),
            ("dispatch after denial", lambda d: d["gateways"]["events"][0].update(at_ns=KILL + 305)),
            ("missing gateway event", lambda d: d["gateways"]["events"].pop()),
            ("bad control", lambda d: d["gateways"]["events"][2].update(at_ns=KILL + 1)),
            ("unrelated denial", lambda d: d["gateways"]["events"][1].update(kind="deny")),
            ("precommit denial", lambda d: d["gateways"]["events"][1].update(at_ns=KILL + 4)),
            ("early arrival", lambda d: d["backend"]["events"][0].update(at_ns=KILL + 110)),
            # Only the deadline of the individual earlier dispatch is missed.
            ("late arrival", lambda d: d["backend"]["events"][1].update(at_ns=KILL + 789)),
            ("lost pair", lambda d: (d["gateways"]["events"].pop(0), d["backend"]["events"].pop(0))),
            ("unknown field", lambda d: d["gateways"].update(successes=3)),
        ):
            with self.subTest(name=name):
                data = copy.deepcopy(self.bundle)
                mutate(data)
                self.cli(self.prepare(data), error=True)
                self.assertFalse(self.output.exists())

    def test_signed_offset_checks_use_the_first_denial_and_last_arrival_independently(self):
        self.bundle["manifest"]["requests"]["e3"] = "east"
        denial = self.bundle["gateways"]["events"][1]
        self.bundle["gateways"]["events"].append(dict(denial, request_id="e3", at_ns=KILL + 180))
        result = adapter.derive(self.root, self.prepare(self.bundle), NOW)
        self.assertEqual(result["drill"]["gateways"]["east"]["first_deny_ns"], 187)
        self.bundle["backend"]["events"][1]["at_ns"] = KILL + 788
        self.cli(self.prepare(self.bundle))


if __name__ == "__main__":
    unittest.main()
