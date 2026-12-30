"""Offline checks for commissioned revocation acknowledgements and their UTC slots."""

import hashlib
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

import claim_revocation as diagnostic


KUBE = diagnostic.cluster_kube("/private/kubeconfig", "kind-tg-read-0123456789abcdef")
TXN = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44"
MINUTE = 60_000_000_000


def signed_output(sequence=1, **changes):
    # The stub represents the CLI *after* signature verification, not a signed fixture.
    body = {
        "domain": "nexus-tatarusgate/revocation-entry/v1",
        "stream": "local-drill",
        "sequence": sequence,
        "previous_hash": None if sequence == 1 else "a" * 64,
        "payload": {
            "selector": {"kind": "transaction", "value": TXN, "tenant": "finance"},
            "owner": "qualify", "reason_code": "drill",
        },
    }
    body.update(changes)
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return json.dumps({
        "body": body, "hash": hashlib.sha256(canonical).hexdigest(), "signature": "b" * 128,
    }).encode() + b"\n"


def timing_line(sequence, digest, tick):
    return json.dumps({
        "head": {"sequence": sequence, "hash": digest}, "monotonic_ns": tick,
    }).encode() + b"\n"


class Acknowledgements(unittest.TestCase):
    def setUp(self):
        self.run = self.enterContext(patch.object(diagnostic.subprocess, "run"))

    def test_pinned_operator_command_returns_only_a_sequence(self):
        for number in (1, 2, 10_001, 43_200, 63_200):
            self.run.return_value = subprocess.CompletedProcess([], 0, signed_output(number))
            self.assertEqual(diagnostic.kill_transaction(KUBE, TXN), number)
        command = self.run.call_args.args[0]
        self.assertEqual(command, [
            *KUBE, "--namespace", "commissioned-read", "exec", "r1a-revocation-0",
            "--container", "revocation", "--", "/usr/local/bin/tatarusctl", "kill",
            "--dir", "/var/lib/tatarus/private/operator", "--cluster", "local-drill",
            "--key", "/run/tatarus/config/entry.pub", "--tenant", "finance",
            "--kind", "transaction", "--value", TXN, "--owner", "qualify", "--reason-code", "drill",
        ])
        self.assertFalse(self.run.call_args.kwargs.get("shell", False))
        self.assertEqual(self.run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(self.run.call_args.kwargs["timeout"], 30)

    def test_rejects_uncommissioned_context_and_noncanonical_selector_before_exec(self):
        for txn in (None, TXN.upper(), TXN + "\n", TXN[4:], "--all", TXN.replace("-", "")):
            with self.subTest(txn=txn), self.assertRaises(RuntimeError):
                diagnostic.kill_transaction(KUBE, txn)
        for kube in (["kubectl"], KUBE + ["--context", "other"],
                     diagnostic.cluster_kube("/private/kubeconfig", "other")):
            with self.subTest(kube=kube), self.assertRaises(RuntimeError):
                diagnostic.kill_transaction(kube, TXN)
        self.run.assert_not_called()

    def test_wrong_record_or_unverified_cli_result_never_exports_details(self):
        valid = signed_output()
        payload = json.loads(valid)["body"]["payload"]
        invalid = [
            b"", b"[]", b"not-json", valid + valid, valid + b" " * 8192,
            valid.replace(b'"sequence": 1', b'"sequence": 1, "sequence": 1'),
            valid.replace(b'"hash": "', b'"hash": "0'),
            valid.replace(b"b" * 128, b"bad"),
            signed_output(domain="other"), signed_output(stream="other"),
            signed_output(previous_hash="a" * 64), signed_output(2, previous_hash=None),
            signed_output(payload=dict(payload, owner="other")),
            signed_output(payload=dict(payload, origin="automated")),
            signed_output(payload=dict(payload, selector=dict(payload["selector"], value=TXN[:-1] + "9"))),
            *[signed_output(n) for n in (0, -1, 63_201, True, "1", 1.0)],
        ]
        for code, raw in [(0, raw) for raw in invalid] + [(1, valid)]:
            self.run.return_value = subprocess.CompletedProcess([], code, raw)
            with self.assertRaisesRegex(RuntimeError, "^transaction revocation acknowledgement refused$"):
                diagnostic.kill_transaction(KUBE, TXN)
        self.run.side_effect = subprocess.TimeoutExpired([TXN], 30, output=valid)
        self.run.reset_mock()
        with self.assertRaises(RuntimeError) as caught:
            diagnostic.kill_transaction(KUBE, TXN)
        self.assertNotIn(TXN, str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.run.assert_called_once()


class Window(unittest.TestCase):
    def setUp(self):
        self.wall = MINUTE // 3
        self.tick = 0
        self.clock = self.enterContext(patch.object(diagnostic, "time"))
        self.clock.time_ns.side_effect = lambda: self.wall
        self.clock.monotonic_ns.side_effect = lambda: self.tick
        self.clock.sleep.side_effect = lambda seconds: self.advance(round(seconds * 1e9))
        self.kill = self.enterContext(patch.object(diagnostic, "kill_transaction"))
        self.kill.side_effect = range(1, 61)

    def advance(self, ns):
        self.wall += ns
        self.tick += ns

    def test_one_and_sixty_minutes_cover_all_slots_including_final_minute(self):
        for minutes in (1, 60):
            slots = []

            def read():
                slots.append(self.wall)
                self.advance(500_000_000)
                return TXN[:-4] + f"{len(slots):04x}"

            self.kill.side_effect = range(1, minutes + 1)
            report = diagnostic.run_window(KUBE, read, minutes)
            self.assertEqual(slots[0] % MINUTE, 0)
            self.assertEqual(slots, [slots[0] + i * MINUTE for i in range(minutes)])
            self.assertEqual(self.wall, slots[0] + minutes * MINUTE)
            self.assertEqual(report, {
                "scope": "acknowledgements-only", "minutes": minutes,
                "elapsed_ns": minutes * MINUTE, "acknowledgements": minutes,
                "sequences": list(range(1, minutes + 1)),
            })
            self.assertNotIn("del-", json.dumps(report))

    def test_invalid_windows_and_failed_or_missing_reads_never_issue_a_kill(self):
        for minutes in (0, -1, 61, 1.0, True):
            with self.assertRaises(ValueError):
                diagnostic.run_window(KUBE, lambda: TXN, minutes)
        self.clock.sleep.assert_not_called()
        for read in (lambda: None, lambda: "bad", Mock(side_effect=ValueError(TXN))):
            with self.assertRaises(RuntimeError) as caught:
                diagnostic.run_window(KUBE, read, 1)
            self.assertNotIn(TXN, str(caught.exception))
        self.kill.assert_not_called()

    def test_duplicate_reads_and_repeated_or_regressive_acknowledgements_fail(self):
        with self.assertRaisesRegex(RuntimeError, "fresh"):
            diagnostic.run_window(KUBE, lambda: TXN, 2)
        self.kill.assert_called_once_with(KUBE, TXN)
        for numbers in ([1, 1], [3, 2]):
            self.kill.side_effect = numbers
            with self.assertRaisesRegex(RuntimeError, "did not advance"):
                diagnostic.run_window(KUBE, Mock(side_effect=[TXN, TXN[:-1] + "9"]), 2)

    def test_missed_slot_and_overshooting_read_never_issue_late_kill(self):
        read = Mock(return_value=TXN)
        with patch.object(self.clock, "sleep", side_effect=lambda _: self.advance(2 * MINUTE)):
            with self.assertRaisesRegex(RuntimeError, "missed"):
                diagnostic.run_window(KUBE, read, 1)
        read.assert_not_called()
        with self.assertRaisesRegex(RuntimeError, "overran"):
            diagnostic.run_window(KUBE, lambda: self.advance(MINUTE) or TXN, 2)
        self.kill.assert_not_called()

    def test_overrunning_acknowledgement_aborts_without_catching_up(self):
        read = Mock(return_value=TXN)
        self.kill.side_effect = lambda *_: self.advance(MINUTE) or 1
        with self.assertRaisesRegex(RuntimeError, "overran"):
            diagnostic.run_window(KUBE, read, 2)
        read.assert_called_once()
        self.kill.assert_called_once()

    def test_wall_clock_jump_and_monotonic_rollback_abort(self):
        for attr, delta in (("wall", 2_000_000_000), ("tick", -1)):
            def read():
                setattr(self, attr, getattr(self, attr) + delta)
                return TXN

            with self.assertRaisesRegex(RuntimeError, "clock changed"):
                diagnostic.run_window(KUBE, read, 1)
        self.kill.assert_not_called()

    def test_probe_requires_matching_ack_and_timing_and_must_finish_in_the_same_slot(self):
        probe = Mock()
        with patch.object(diagnostic, "_kill", return_value=(1, "a" * 64)), \
                patch.object(diagnostic, "_read_timing", side_effect=[0, 1, 2]):
            with self.assertRaisesRegex(RuntimeError, "timing"):
                diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True, after_ack=probe)
            probe.assert_not_called()
            diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True, after_ack=probe)
            probe.assert_called_once_with(TXN)
            probe.side_effect = lambda _: self.advance(MINUTE)
            with self.assertRaisesRegex(RuntimeError, "overran"):
                diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True, after_ack=probe)

    def test_each_timed_read_requires_its_own_verified_head_and_exports_only_the_count(self):
        second = TXN[:-1] + "9"
        first = signed_output()
        digest = json.loads(first)["hash"]
        payload = json.loads(first)["body"]["payload"]
        payload["selector"]["value"] = second
        following = signed_output(2, previous_hash=digest, payload=payload)
        line = timing_line(1, digest, 17300001)
        logs = line + timing_line(2, json.loads(following)["hash"], 72400002)
        outputs = [first, b"", line, following, b"private diagnostic\n" + logs]
        with patch.object(diagnostic.subprocess, "run") as run:
            run.side_effect = [subprocess.CompletedProcess([], 0, raw) for raw in outputs]
            report = diagnostic.run_window(KUBE, Mock(side_effect=[TXN, second]), 2, timing=True)
        self.assertEqual(report, {
            "scope": "acknowledgements-only", "minutes": 2, "elapsed_ns": 2 * MINUTE,
            "acknowledgements": 2, "sequences": [1, 2], "timing_samples": 2,
        })
        # A log may appear a little after the CLI returns. Never retry the kill.
        commands = [call.args[0] for call in run.call_args_list]
        prefix = [*KUBE, "--namespace", "commissioned-read"]
        self.assertEqual([command[len(prefix)] for command in commands], ["exec", "logs", "logs", "exec", "logs"])
        for command in (commands[1], commands[2], commands[4]):
            self.assertEqual(command, [
                *prefix, "logs", "r1a-revocation-0", "--container", "revocation",
                f"--limit-bytes={diagnostic.LOG_LIMIT}",
            ])

    def test_missing_conflicting_or_malformed_timings_do_not_count(self):
        digest = json.loads(signed_output())["hash"]
        line = timing_line(1, digest, 99)
        invalid = [
            line + line, line[:-1], line + b"\xff\n", b"{" + b" " * diagnostic.LOG_LIMIT + b"}\n",
            line.replace(b'"sequence": 1', b'"sequence": 1, "sequence": 1'),
            line.replace(b'"sequence": 1', b'"sequence": 1, "unknown": 1'),
            line.replace(b'"monotonic_ns": 99', b'"monotonic_ns": 99, "private": 1'),
            line.replace(b', "hash": "' + digest.encode() + b'"', b""),
            timing_line(1, "0" * 64, 99), timing_line(2, digest, 99),
            *[timing_line(1, digest, tick) for tick in (True, 99.0, "99", 0, -1, 2**64)],
            *[timing_line(number, digest, 99) for number in (True, 1.0, "1", 0)],
        ]
        with patch.object(diagnostic, "_kill", return_value=(1, digest)), \
                patch.object(diagnostic.subprocess, "run") as logs:
            for code, raw in [(0, raw) for raw in invalid] + [(1, line), (0, b"private error\n")]:
                logs.return_value = subprocess.CompletedProcess([], code, raw)
                with self.assertRaisesRegex(RuntimeError, "^revocation drill timing is missing or invalid$"):
                    diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True)
            logs.side_effect = subprocess.TimeoutExpired([TXN], 5, output=line)
            with self.assertRaises(RuntimeError) as caught:
                diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True)
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn(TXN, str(caught.exception))

    def test_late_or_regressive_timing_fails_the_window(self):
        with patch.object(diagnostic, "_kill", side_effect=[(1, "a"), (1, "a"), (2, "b")]), \
                patch.object(diagnostic, "_read_timing") as sample:
            sample.side_effect = lambda *_: self.advance(MINUTE) or 1
            with self.assertRaisesRegex(RuntimeError, "overran"):
                diagnostic.run_window(KUBE, lambda: TXN, 1, timing=True)
            sample.side_effect = [100, 99]
            with self.assertRaisesRegex(RuntimeError, "timing"):
                diagnostic.run_window(KUBE, Mock(side_effect=[TXN, TXN[:-1] + "9"]), 2, timing=True)


if __name__ == "__main__":
    unittest.main()
