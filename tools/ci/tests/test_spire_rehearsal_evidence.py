"""Replay the exact native CLI rows before accepting a SPIRE rehearsal."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[3] / "examples" / "spire-workload-api" / "rehearse.py"
spec = importlib.util.spec_from_file_location("spire_rehearse", SCRIPT)
rehearse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearse)
latency = rehearse.latency

REFUSED = "invalid SPIRE revocation drill evidence"
SLOW = "incomplete or slow rehearsal"
DISAGREE = "revocation observations and summary disagree"
# Shaped like credentials and made here, so that no scanner reads one in this file.
HEX = hashlib.sha256(b"rehearsal").hexdigest()
JWT = ".".join(base64.urlsafe_b64encode(part).decode().rstrip("=") for part in (
    b'{"alg":"ES256"}', b'{"sub":"spiffe://example"}', b"signature-bytes-here"))


class DrillEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.programs = []
        self.pins = {}
        for name in ("tatarusctl", "revocation_fixture"):
            program = Path(directory.name) / name
            program.write_bytes(name.encode())
            program.chmod(0o500)
            self.pins[name] = hashlib.sha256(program.read_bytes()).hexdigest()
            self.programs.append(program)

    def collect(self, change, *, write=True, misreport=False, honest=False, reprint=lambda lines: None):
        # Only replace the external SPIRE / CLI processes. Exercise the actual
        # file parser, executable pinning, timing and population checks.
        def invoke(args, **options):
            if args[0] != sys.executable:
                return ""
            now = time.time_ns() // 1_000_000
            observations = []
            for i in range(3):
                start = time.monotonic_ns()
                watchers = [{"gateway": f"watcher-{n}", "outcome": "denied",
                             "denied_monotonic_ns": start + n, "latency_ns": n} for n in (1, 2)]
                observations.append({
                    "run": f"{i:032x}", "schema": "tatarusgate-local-mtls-kill-drill-v1",
                    "unix_ms": now, "head": {"sequence": 1, "hash": f"{i:064x}"},
                    "binaries": dict(self.pins), "committed_monotonic_ns": start,
                    "gateways": watchers, "slowest": dict(watchers[-1]),
                })
            change(observations)
            if "--evidence" in args and write:
                self.assertEqual(args[args.index("--binary-sha256") + 1], self.pins["tatarusctl"])
                self.assertEqual(args[args.index("--fixture-sha256") + 1], self.pins["revocation_fixture"])
                path = Path(args[args.index("--evidence") + 1])
                # Unescaped, so that a row can hold a character of more than one byte.
                path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in observations),
                                encoding="utf-8")
                path.chmod(0o600)
            output = []
            for i, row in enumerate(observations, 1):
                counts = dict.fromkeys(("disconnected", "unavailable", "missed", "invalid",
                                        "no_commit_evidence"), 0)
                counts["denied"] = 2 * i
                summary = {"rounds": i, "window_days": 30, "outcomes": counts,
                           "meets_local_target": True, "p99_ns": 1 if misreport and i == 1 else 2}
                if honest:
                    # What the collector itself prints after each round, pass or fail.
                    summary = latency.summarize(observations[:i])
                output.append(json.dumps({"sample": row, "rolling": summary}))
            reprint(output)
            return "\n".join(output)

        with patch.object(rehearse, "run", invoke), patch.object(rehearse, "wait_for_identities"):
            return rehearse.rehearse_revocation("server", "agent", "private", "api", "parent",
                                                 *self.programs)

    def refused(self, cause, reason, change=lambda rows: None, **options):
        # The rehearsal is refused by the one check that is meant to refuse it, and says which.
        with self.assertRaises(RuntimeError) as caught:
            self.collect(change, **options)
        error = caught.exception
        self.assertIs(type(error), RuntimeError)
        self.assertIs(type(error.__cause__), cause)
        self.assertEqual(str(error.__cause__), reason)
        self.assertEqual(str(error), f"{REFUSED} ({cause.__name__}: {reason})")

    def after(self, *latencies):
        # Rounds whose watchers deny that long after the commit, and the clock they ran on.
        # No test waits for those seconds. The rehearsal reads its clock before and after the
        # collector, so the clock moves forward by as long as the rounds say they took.
        waited = 0
        real = time.monotonic_ns

        def change(rows):
            nonlocal waited
            spent = 0
            for row in rows:
                row["committed_monotonic_ns"] += spent
                for gateway, elapsed in zip(row["gateways"], latencies, strict=True):
                    gateway.update(latency_ns=elapsed,
                                   denied_monotonic_ns=row["committed_monotonic_ns"] + elapsed)
                row["slowest"] = dict(max(row["gateways"], key=lambda gateway: gateway["latency_ns"]))
                spent += max(latencies)
            waited += spent

        return change, patch.object(time, "monotonic_ns", lambda: real() + waited)

    def test_summary_without_closed_evidence_cannot_pass(self):
        with self.assertRaises(RuntimeError) as caught:
            self.collect(lambda rows: None, write=False)
        error = caught.exception
        self.assertIs(type(error), RuntimeError)
        self.assertIs(type(error.__cause__), FileNotFoundError)
        self.assertEqual(Path(error.__cause__.filename).name, "rounds.jsonl")
        # The path is the rehearsal's own temporary directory, which is safe to print.
        self.assertRegex(str(error), rf"^{REFUSED} \(FileNotFoundError: \[Errno 2\] "
                                     r"No such file or directory: '/.*/rounds\.jsonl'\)$")

    def test_first_round_summary_must_also_match(self):
        self.refused(ValueError, DISAGREE, misreport=True)

    def test_only_exact_population_pins_and_timings_pass(self):
        count = "unexpected rehearsal record count"
        commit = "invalid or repeated commit evidence"
        pins = "wrong number of rounds or different executable"
        old = latency.WINDOW_MS + 2 * latency.MINUTE_MS
        for reason, change in (
            (count, lambda rows: rows.pop()),
            (count, lambda rows: rows.append(dict(rows[-1]))),
            (commit, lambda rows: rows[1].update(head=rows[0]["head"])),
            ("evidence watcher population differs from --gateways",
             lambda rows: rows[0]["gateways"][0].update(gateway="other")),
            ("evidence contains invalid denial timing",
             lambda rows: rows[1]["gateways"][0].update(latency_ns=2)),
            (SLOW, lambda rows: rows[1]["gateways"][0].update(outcome="missed")),
            (pins, lambda rows: [r["binaries"].update(revocation_fixture="a" * 64) for r in rows]),
            (pins, lambda rows: [r["binaries"].update(tatarusctl="b" * 64) for r in rows]),
            # A round from before the window is a line of the file and is not counted.
            (pins, lambda rows: rows[0].update(unix_ms=rows[0]["unix_ms"] - old)),
            (commit, lambda rows: rows[-1].update(error="failed")),
        ):
            with self.subTest(reason=reason, change=change):
                self.refused(ValueError, reason, change)

    def test_a_line_that_is_not_one_of_the_rounds_cannot_pass(self):
        # A round from before the window ahead of three rounds that pass, each of those printed
        # as it was recorded. The parser leaves the old round out, so every later check sees
        # three good rounds and only the count of the lines refuses the file.
        old = latency.WINDOW_MS + 2 * latency.MINUTE_MS

        def stale(rows):
            rows.insert(0, {**rows[0], "unix_ms": rows[0]["unix_ms"] - old})

        def recent(lines):
            rows = [json.loads(line)["sample"] for line in lines[1:]]
            lines[:] = [json.dumps({"sample": row, "rolling": latency.summarize(rows[:i])})
                        for i, row in enumerate(rows, 1)]

        self.refused(ValueError, "unexpected rehearsal record count", stale, reprint=recent)

    def test_observations_must_belong_to_this_sequential_rehearsal(self):
        def move(row, start):
            row["committed_monotonic_ns"] = start
            for gateway in row["gateways"]:
                gateway["denied_monotonic_ns"] = start + gateway["latency_ns"]
            row["slowest"] = dict(row["gateways"][-1])

        # Each file is internally consistent and agrees with every printed row.
        for name, change in (
            ("old history", lambda rows: rows[0].update(unix_ms=rows[0]["unix_ms"] - 86_400_000)),
            ("old commit", lambda rows: move(rows[0], 1)),
            ("overlap", lambda rows: move(rows[1], rows[0]["committed_monotonic_ns"])),
            ("future denial", lambda rows: move(rows[-1], time.monotonic_ns() + 60_000_000_000)),
        ):
            with self.subTest(name=name):
                self.refused(ValueError, "observation outside live rehearsal or overlapping rounds", change)

    def test_publish_only_verified_measurements(self):
        report = self.collect(lambda rows: None)
        self.assertEqual(report["binaries"], self.pins)
        self.assertEqual(report["signed_denials"], 6)
        self.assertEqual(report["p99_ns"], 2)
        self.assertEqual(report["latencies_ns"], [[1, 2], [1, 2], [1, 2]])
        self.assertNotIn("workload", json.dumps(report))

    def test_denials_slower_than_the_local_target_cannot_pass(self):
        # A hosted run where every watcher denies, but only after one to five seconds. The
        # collector counts each as a denial and exits 0. Its own summary says that the target
        # is missed and the replay agrees with it, so only the target check refuses the run.
        second = latency.NS
        for latencies in ((second, second), (second, 5 * second), (2 * second, 3 * second),
                          (5 * second, 5 * second), (1, second)):
            change, clock = self.after(*latencies)

            def slow(rows, change=change):
                change(rows)
                summary = latency.summarize(rows)
                self.assertEqual(summary["outcomes"]["denied"], 6)
                self.assertFalse(summary["meets_local_target"])

            with self.subTest(latencies=latencies), clock:
                self.refused(ValueError, SLOW, slow, honest=True)

    def test_denials_just_inside_the_local_target_pass(self):
        change, clock = self.after(latency.NS - 2, latency.NS - 1)
        with clock:
            report = self.collect(change, honest=True)
        self.assertEqual(report["signed_denials"], 6)
        self.assertEqual(report["p99_ns"], latency.NS - 1)
        self.assertEqual(report["latencies_ns"], [[latency.NS - 2, latency.NS - 1]] * 3)

    def test_a_watcher_that_did_not_deny_cannot_pass(self):
        # The collector's own summary counts the watcher, so the replay agrees with it.
        def instead(outcome):
            # As the collector writes it: a watcher that did not deny has no timing.
            return lambda rows: rows[1]["gateways"].__setitem__(
                0, {"gateway": "watcher-1", "outcome": outcome})

        def nobody(rows):
            rows[2]["gateways"] = [{"gateway": f"watcher-{n}", "outcome": "missed"} for n in (1, 2)]
            rows[2]["slowest"] = None

        changes = [(outcome, instead(outcome)) for outcome in latency.OUTCOMES if outcome != "denied"]
        self.assertEqual(len(changes), 5)
        for name, change in (
            *changes,
            ("a round that nobody denied", nobody),
            # With its timing left in place, no later check stumbles over the watcher either.
            ("missed after a denial", lambda rows: rows[1]["gateways"][0].update(outcome="missed")),
        ):
            with self.subTest(name=name):
                self.refused(ValueError, SLOW, change, honest=True)

    def test_every_round_must_be_printed_exactly_once(self):
        for name, reprint in (
            ("nothing", lambda lines: lines.clear()),
            ("a round short", lambda lines: lines.pop()),
            ("a round over", lambda lines: lines.append(lines[-1])),
        ):
            with self.subTest(name=name):
                self.refused(ValueError, SLOW, honest=True, reprint=reprint)

    def test_each_printed_round_must_be_the_recorded_round(self):
        for name, reprint in (
            ("the first round twice", lambda lines: lines.__setitem__(1, lines[0])),
            ("rounds out of order", lambda lines: lines.reverse()),
            # Only the sample differs, so the summary cannot stand in for it.
            ("another round under the right summary", lambda lines: lines.__setitem__(1, json.dumps(
                {**json.loads(lines[1]), "sample": json.loads(lines[0])["sample"]}))),
        ):
            with self.subTest(name=name):
                self.refused(ValueError, DISAGREE, honest=True, reprint=reprint)

    def test_a_missing_executable_stops_the_rehearsal_before_the_collector_runs(self):
        def stopped():
            with self.assertRaises(RuntimeError) as caught:
                self.collect(lambda rows: self.fail("the collector ran"))
            self.assertIs(type(caught.exception), RuntimeError)
            self.assertEqual(str(caught.exception), "missing revocation executable")
            self.assertIsNone(caught.exception.__cause__)

        staged = self.programs
        for index, program in enumerate(staged):
            self.programs = [*staged[:index], program.with_name("absent"), *staged[index + 1:]]
            with self.subTest(missing=program.name):
                stopped()
        self.programs = staged
        with self.subTest(missing="nothing staged"), patch.object(latency, "stage_programs", return_value={}):
            stopped()

    def test_history_is_bounded_before_it_is_read(self):
        limit = 3 * latency.MAX_EVIDENCE_LINE
        self.refused(ValueError, "oversized rehearsal history",
                     lambda rows: rows[0].update(padding="x" * limit))

        # Three rows of the greatest length that the parser reads, which it counts in
        # characters: the file is exactly at the limit. One character of two bytes puts it
        # over and makes no row longer, so only the size check can refuse that file.
        def full(first):
            def change(rows):
                for row in rows:
                    row["padding"] = ""
                    row["padding"] = "x" * (latency.MAX_EVIDENCE_LINE - len(json.dumps(row)) - 1)
                rows[0]["padding"] = first + rows[0]["padding"][1:]
            return change

        self.assertEqual(self.collect(full("x"))["signed_denials"], 6)
        self.refused(ValueError, "oversized rehearsal history", full("\u00e9"))

    def test_a_refusal_names_the_check_that_failed(self):
        # That one line is all that is left of a failed run: the history is deleted with its
        # directory.
        for cause, reason, options in (
            (KeyError, "'schema'", {"change": lambda rows: rows[0].pop("schema")}),
            (KeyError, "'sample'", {"reprint": lambda lines: lines.__setitem__(0, '{"rolling": {}}')}),
            (json.JSONDecodeError, "Expecting value: line 1 column 1 (char 0)",
             {"reprint": lambda lines: lines.__setitem__(1, "not JSON")}),
            (ValueError, "duplicate evidence field",
             {"reprint": lambda lines: lines.__setitem__(2, '{"sample": 1, "sample": 2}')}),
        ):
            with self.subTest(cause=cause.__name__, reason=reason):
                self.refused(cause, reason, **options)

    def test_a_refusal_is_printed_as_one_masked_bounded_line(self):
        # A collector that cannot be started stands for every cause whose text is not a
        # literal of the rehearsal.
        for name, cause, printed in (
            ("line breaks and control characters",
             OSError("first\r\n::error::second\x00third\x1b[31m\x85fourth\u2028fifth\u202esixth\n"),
             "OSError: first  ::error::second third [31m fourth fifth sixth"),
            ("the runner's older command form", ValueError("x ##[error]y ###[add-mask]z"),
             "ValueError: x ## [error]y ### [add-mask]z"),
            ("the older form around a control character", ValueError("x #\x00##\x00[error]y"),
             "ValueError: x # ## [error]y"),
            ("the older form at the limit", ValueError("x" * 198 + "##[error]"),
             "ValueError: " + "x" * 198 + "## [truncated]"),
            ("the older form over and over", ValueError("##[" * 100),
             "ValueError: " + "## [" * 50 + " [truncated]"),
            ("credentials", ValueError(f"svid {JWT} for /run/{HEX}/key and {HEX.upper()}"),
             "ValueError: svid <redacted> for /run/<redacted>/key and <redacted>"),
            ("too long", ValueError("round " * 100), "ValueError: " + "round " * 33 + "ro [truncated]"),
            ("a credential at the limit", ValueError("x" * 195 + " " + HEX),
             "ValueError: " + "x" * 195 + " <red [truncated]"),
            ("nothing to say", TypeError(), "TypeError"),
            ("only a line break", TypeError("\n"), "TypeError"),
        ):
            def fails(rows, cause=cause):
                raise cause

            with self.subTest(name=name):
                with self.assertRaises(RuntimeError) as caught:
                    self.collect(fails)
                self.assertIs(caught.exception.__cause__, cause)
                line = str(caught.exception)
                self.assertEqual(line, f"{REFUSED} ({printed})")
                self.assertTrue(line.isprintable())
                self.assertEqual(line.splitlines(), [line])
                self.assertNotIn("##[", line)
                self.assertNotIn(HEX[:16], line.lower())
                self.assertNotIn(JWT[:16], line)
