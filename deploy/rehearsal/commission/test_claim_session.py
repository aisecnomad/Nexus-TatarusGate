"""Exercise both ends of the private, two-message checker protocol on local pipes."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_session as session


TXN = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44"
UID = "ee86146e-6058-4183-a83f-349846964f00"
SEED = hashlib.sha256(b"seed").hexdigest()
POPEN = subprocess.Popen

# Replace only the network and certificate reader in the local child. Preserve
# the real argument parser, read checks, framing, HTTP classification and alarm.
PEER = """
Path.read_text = lambda self: "fixture"
ssl.PEM_cert_to_DER_cert = lambda _: b"stub"
calls = []
def exchange(host, port, identity, peer, path, body=None, headers=None):
    calls.append((host, port, identity, peer, path, body, headers))
    if len(calls) == 1:
        assert path == "/v1/token/root" and body["agent_pod_uid"] == uid
        return 200, json.dumps({
            "access_token": "private.token", "txn": txn, "expires_in": ttl, "token_type": "Bearer",
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "https://refund-agent.internal/a2a", "scope": "a2a:invoke",
            "cnf": body["agent_cnf"], "hops_left": 2,
        }).encode(), {}
    assert peer == GATEWAY and path == "/mcp" and headers["authorization"] == "Bearer private.token"
    if len(calls) == 2:
        return 200, json.dumps({"jsonrpc":"2.0", "id":0, "result":{"protocolVersion":PROTOCOL}}).encode(), {
            "mcp-session-id":"private.session"}
    assert headers["mcp-session-id"] == "private.session"
    if len(calls) == 3:
        return 202, b"", {}
    record = {"structuredContent":{"id":"sample-1", "body":"seed", "notes":[]}}
    if len(calls) == 4:
        assert body["id"] == 1 and body["params"]["name"] == "get_record"
        if mode == "bad-seed":
            record["structuredContent"]["body"] = "private"
        return 200, json.dumps({"jsonrpc":"2.0", "id":1, "result":record}).encode(), {}
    assert len(calls) == 5 and calls[-1][:5] == calls[-2][:5]
    assert body == dict(calls[-2][5], id=2) and headers == calls[-2][6]
    if mode == "timeout":
        raise TimeoutError("private")
    if mode == "late":
        time.monotonic = lambda: float("inf")
    if mode == "bad-reply":
        return 200, b"private", {}
    if mode == "wrong-body":
        record["structuredContent"]["body"] = "private"
    raw = json.dumps({"jsonrpc":"2.0", "id":2, "result":record}).encode() if code == 200 else b"private"
    return code, raw, {}
"""


class Sessions(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="tatarus-kind-diagnostic-")))
        (root / "kubeconfig").touch(mode=0o600)
        self.fixture = root / "fixture"
        self.fixture.mkdir(mode=0o700)
        self.uids = {session.commission.CHECKER: UID}
        (self.fixture / "pod-uids.json").write_text(json.dumps(self.uids))
        self.kube = session.cluster_kube(root / "kubeconfig", "kind-tg-read-0123456789abcdef")
        self.children = []
        self.code, self.mode, self.ttl, self.program = 401, "", 60, None
        self.spawn = self.enterContext(patch.object(subprocess, "Popen", side_effect=self.local))

    def local(self, command, **kwargs):
        self.assertEqual(command[:9], [*self.kube, "--namespace", "commissioned-observers"])
        self.assertEqual(command[9:20], ["exec", "-i", "r1a-smoke-client", "--container", "client",
                                        "--", "python3", "-I", "-B", "-u", "-c"])
        self.assertIn("r1a-gateway.commissioned-read.svc.cluster.local", command)
        self.assertIn("r1a-tokend.commissioned-read.svc.cluster.local", command)
        self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
        script = command[20]
        self.assertEqual(script, (session.HERE / "read_smoke.py").read_text())
        self.assertNotIn("private.token", script)
        parameters = f"txn, uid, code, mode, ttl = {TXN!r}, {UID!r}, {self.code}, {self.mode!r}, {self.ttl!r}\n"
        program = self.program or script.partition('if __name__ == "__main__":')[0] + parameters + PEER + "\nmain()"
        child = POPEN([sys.executable, *command[16:20], program, *command[21:]], **kwargs)
        self.children.append(child)
        return child

    def monitor(self):
        return session.LiveReads(self.kube, self.fixture, self.uids, SEED)

    def tearDown(self):
        for child in self.children:
            self.assertIsNotNone(child.poll())
            self.assertTrue(child.stdout.closed and child.stdin.closed)

    def test_same_root_and_session_survive_until_the_challenge(self):
        with self.monitor() as monitor:
            for self.code, self.mode in [(401, ""), (403, ""), (503, ""), (200, ""),
                                         (200, "bad-reply"), (200, "wrong-body")]:
                txn = monitor.read()
                self.assertEqual(txn, TXN)
                self.assertIsNone(self.children[-1].poll())
                self.assertIsNone(monitor.probe(txn))
        self.assertEqual(monitor.summary(), {"probes": 6, "unauthorized": 1, "allowed": 1, "other": 4})

    def test_invalid_seed_and_expired_or_missing_credentials_do_not_start_a_probe(self):
        for self.mode, self.ttl in [("bad-seed", 60), ("", True), ("", 0), ("", 61), ("", None)]:
            with self.subTest(mode=self.mode, ttl=self.ttl), self.monitor() as monitor:
                with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
                    monitor.read()
                self.assertEqual(monitor.summary()["probes"], 0)

    def test_transport_errors_and_expiry_do_not_become_401(self):
        for self.mode in ("late", "timeout"):
            with self.monitor() as monitor:
                txn = monitor.read()
                with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
                    monitor.probe(txn)
                self.assertEqual(monitor.summary()["probes"], 0)

    def test_no_probe_without_matching_read_or_after_exit(self):
        with self.monitor() as monitor:
            with self.assertRaises(RuntimeError):
                monitor.probe(TXN)
            monitor.read()
            with self.assertRaises(RuntimeError):
                monitor.probe(TXN.upper())
            monitor.read()  # exit before acknowledgement
        with self.assertRaises(RuntimeError):
            monitor.probe(TXN)
        self.assertEqual(monitor.summary()["probes"], 0)

    def test_fail_closed_on_duplicate_or_premature_messages_and_wrong_challenge(self):
        first = f'print({json.dumps({"txn": TXN})!r})\n'
        for self.program in ['print(300 * "x")', 'print(\'{"txn":"private","txn":"' + TXN + '"}\')',
                             first + 'print(\'{"status":401,"allowed":false,"challenge":"early"}\')',
                             first + 'input()\nprint(\'{"status":401,"allowed":false,"challenge":"private"}\')',
                             first + 'import json\nprint(json.dumps(dict(status=401,allowed=True,challenge=input())))',
                             first + 'import json\nprint(json.dumps(dict(status=401,allowed=False,challenge=input())))'
                                     '\nraise SystemExit(1)']:
            with self.monitor() as monitor:
                with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
                    monitor.probe(monitor.read())
                self.assertEqual(monitor.summary()["probes"], 0)

    def test_silent_child_is_killed_and_reaped(self):
        self.program = "import time\ntime.sleep(60)"
        with patch.object(session, "WINDOW", 0.2), self.monitor() as monitor, self.assertRaises(RuntimeError):
            monitor.read()
        self.assertEqual(len(self.children), 1)

    def test_no_other_identity_or_cluster(self):
        self.uids[session.commission.CHECKER] = TXN[4:]
        with self.assertRaises(RuntimeError):
            self.monitor()
        self.uids[session.commission.CHECKER] = UID
        self.kube[4] = "other"
        with self.assertRaises(RuntimeError):
            self.monitor()
        self.spawn.assert_not_called()

    def test_close_kills_and_reaps_child_even_when_stdin_close_fails(self):
        self.program = (
            "import json, time\n"
            f"print(json.dumps({{'txn': {TXN!r}}}), flush=True)\n"
            "time.sleep(60)\n"
        )
        monitor = self.monitor()
        monitor.__enter__()
        monitor.read()
        child = self.children[-1]
        real_stdin_close = child.stdin.close

        def broken_stdin_close():
            real_stdin_close()
            raise OSError("broken pipe")

        child.stdin.close = broken_stdin_close
        with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
            monitor.__exit__(None, None, None)
        self.assertIsNotNone(child.poll())
        self.assertTrue(child.stdout.closed and child.stdin.closed)

    def test_world_readable_or_symlinked_config_is_refused(self):
        kubeconfig = self.fixture.parent / "kubeconfig"
        kubeconfig.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
            self.monitor()
        kubeconfig.unlink()
        other = self.fixture.parent / "real-kubeconfig"
        other.touch(mode=0o600)
        kubeconfig.symlink_to(other)
        with self.assertRaisesRegex(RuntimeError, "^" + session.REFUSED + "$"):
            self.monitor()
        self.spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main()

