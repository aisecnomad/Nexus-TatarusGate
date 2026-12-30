"""Pinned HTTPS collection, including refusal, queueing and retention boundaries."""

import base64
from copy import deepcopy
from datetime import datetime, timezone
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_route_latency as collector
from route_latency import BUDGETED_PLAN
from test_route_latency import fixture


def write_json(path, value):
    data = json.dumps(value).encode()
    path.write_bytes(data)
    return collector.sha(data)


def case(name="get_record", rpc_id=7, **changes):
    """One complete synthetic `tools/call` request of the collector's revision."""
    meta = {collector.META_REVISION: collector.REVISION, collector.META_CAPABILITIES: {}}
    params = {"name": name, "arguments": {"record_id": "sample-1"}, "_meta": meta}
    params.update(changes)
    return json.dumps({"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": params},
                      separators=(",", ":")).encode()


BODY = case()


class InputsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plan, self.capture = fixture()
        self.plan["collector_sha256"] = collector.sha(Path(collector.__file__).read_bytes())

    def test_per_attempt_series_is_private_complete_and_bound_to_one_run(self):
        path = self.root / "private.json"
        known = {"schema": "tatarus.route-authorization.v1", "plan_sha256": "a" * 64,
                 "arm": "gateway", "condition": "normal", "endpoint_sha256": "b" * 64,
                 "server_leaf_sha256": "c" * 64, "bearers": ["test-one", "test-two", "test-three"]}

        def read(pin):
            return collector.authorization_series(path, pin, self.plan, "a" * 64, "gateway", "normal",
                                                  "b" * 64, "c" * 64)

        pin = write_json(path, known)
        path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private input"):
            read(pin)
        path.chmod(0o600)
        self.assertEqual(read(pin), tuple(known["bearers"]))
        with self.assertRaisesRegex(ValueError, "digest"):
            read("0" * 64)
        self.plan["warmup_ms"] = 1
        with self.assertRaisesRegex(ValueError, "warmup"):
            read(pin)
        self.plan["warmup_ms"] = 0
        for change in ({"plan_sha256": "1" * 64}, {"arm": "baseline"}, {"condition": "wal-1"},
                       {"server_leaf_sha256": "d" * 64}, {"endpoint_sha256": "e" * 64},
                       {"bearers": ["a", "b"]}, {"bearers": ["a", "b", "a"]},
                       {"bearers": ["a", "b", "c\r\n"]}, {"bearers": ["a", "b", {}]},
                       {"bearers": ["a", "b", "x" * 16_385]}, {"unknown": "x"}):
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                read(write_json(path, {**known, **change}))

    def test_concurrent_attempts_use_schedule_order_even_when_workers_start_late(self):
        rows = [{"attempt": i, "offset_ns": 0, "case_sha256": str(i)} for i in range(1, 4)]
        cases = {str(i): str(i).encode() for i in range(1, 4)}
        observed = {}
        ready = threading.Barrier(3)

        def call(body, *, bearer):
            ready.wait(timeout=5)
            observed[body] = bearer
            return "ok"

        samples, warmups = collector.collect(self.plan, rows, cases, call, bearers=("A", "B", "C"))
        self.assertEqual((len(samples), warmups), (3, 0))
        self.assertEqual(observed, {b"1": "A", b"2": "B", b"3": "C"})

    def test_collector_pin_and_load_limits(self):
        path = self.root / "plan.json"
        pin = write_json(path, self.plan)
        self.assertEqual(collector.load_plan(path, pin)[0], self.plan)
        for change in ({"collector_sha256": "1" * 64}, {"concurrency": 33},
                       {"attempts": 10001}, {"window_ms": 60001}, {"warmup_ms": 10001}):
            with self.subTest(change=change):
                pin = write_json(path, {**self.plan, **change})
                with self.assertRaises(ValueError):
                    collector.load_plan(path, pin)

    def test_schedule_binds_exact_bytes_and_order(self):
        body = BODY
        pin = collector.sha(body)
        (self.root / (pin + ".json")).write_bytes(body)
        rows = [{"attempt": i, "offset_ns": n, "case_sha256": pin}
                for i, n in enumerate((0, 2_000_000, 6_000_000), 1)]
        self.plan["workload_sha256"] = collector.sha("".join(
            f'{r["attempt"]} {r["offset_ns"]} {r["case_sha256"]}\n' for r in rows).encode())
        schedule = self.root / "schedule.json"
        schedule_pin = write_json(schedule, {"schema": "tatarus.route-schedule.v1", "samples": rows})
        actual, cases = collector.load_schedule(schedule, schedule_pin, self.plan, self.root)
        self.assertEqual(actual, rows)
        self.assertEqual(cases, {pin: body})
        (self.root / (pin + ".json")).write_bytes(body + b" ")
        with self.assertRaisesRegex(ValueError, "digest"):
            collector.load_schedule(schedule, schedule_pin, self.plan, self.root)
        (self.root / (pin + ".json")).write_bytes(body)
        rows.reverse()
        schedule_pin = write_json(schedule, {"schema": "tatarus.route-schedule.v1", "samples": rows})
        with self.assertRaises(ValueError):
            collector.load_schedule(schedule, schedule_pin, self.plan, self.root)

    def schedule_of(self, body):
        pin = collector.sha(body)
        (self.root / (pin + ".json")).write_bytes(body)
        rows = [{"attempt": i, "offset_ns": n, "case_sha256": pin}
                for i, n in enumerate((0, 2_000_000, 6_000_000), 1)]
        self.plan["workload_sha256"] = collector.sha("".join(
            f'{r["attempt"]} {r["offset_ns"]} {r["case_sha256"]}\n' for r in rows).encode())
        schedule = self.root / "schedule.json"
        return schedule, write_json(schedule, {"schema": "tatarus.route-schedule.v1", "samples": rows})

    def test_case_budget_counts_distinct_bodies_only(self):
        schedule = self.schedule_of(BODY)
        with patch.object(collector, "MAX_CASE_BYTES", len(BODY)):
            collector.load_schedule(*schedule, self.plan, self.root)
            with self.assertRaisesRegex(ValueError, "combined request cases"):
                collector.load_schedule(*self.schedule_of(case("another_tool_name")), self.plan, self.root)

    def test_case_that_a_gateway_would_refuse_unread_is_refused_before_collection(self):
        # The gateway compares the revision header with the body and requires the
        # client capabilities; a case without them can only ever record a refusal.
        meta = {collector.META_REVISION: collector.REVISION, collector.META_CAPABILITIES: {}}
        accepted = self.schedule_of(BODY)
        collector.load_schedule(*accepted, self.plan, self.root)
        for label, body in (
            ("non-UTF-8 JSON", BODY.decode().encode("utf-16")),
            ("non-finite number", case(arguments={"units": float("nan")})),
            ("no metadata", b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_record"}}'),
            ("metadata is not an object", case(_meta="2026-07-28")),
            ("another revision", case(_meta={**meta, collector.META_REVISION: "2025-11-25"})),
            ("revision is not text", case(_meta={**meta, collector.META_REVISION: 20260728})),
            ("no capabilities", case(_meta={collector.META_REVISION: collector.REVISION})),
            ("capabilities are not an object", case(_meta={**meta, collector.META_CAPABILITIES: []})),
            ("no tool name", b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"_meta":{}}}'),
            ("empty tool name", case(name="")),
            ("tool name is not text", case(name=7)),
            ("no parameters", b'{"jsonrpc":"2.0","id":7,"method":"tools/call"}'),
            ("tool name longer than the gateway accepts", case(name="n" * 129)),
            ("tool name in another alphabet", case(name="caf\u00e9")),
            ("tool name with a space", case(name="get record")),
            ("tool name with a final line break", case(name="get_record\n")),
            ("tool name with a colon", case(name="records:get")),
        ):
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    collector.load_schedule(*self.schedule_of(body), self.plan, self.root)

    def test_mirrored_value_is_what_the_gateway_decodes(self):
        # Visible ASCII is sent as it is; everything else, and anything that
        # would change under trimming or look encoded, is sent as base64.
        for text in ("get_record", "a b", "x" * collector.MAX_HEADER_VALUE):
            self.assertEqual(collector.mirrored(text), text)
        for text in ("caf\u00e9", " lead", "trail ", "tab\tinside", "line\r\nInjected: yes",
                     "=?base64?eA==?=", "\x7f"):
            with self.subTest(text=text):
                value = collector.mirrored(text)
                self.assertTrue(value.startswith("=?base64?") and value.endswith("?="))
                self.assertTrue(all(0x21 <= ord(c) <= 0x7E for c in value))
                self.assertEqual(base64.b64decode(value[9:-2], validate=True).decode(), text)
        for text in ("x" * (collector.MAX_HEADER_VALUE + 1), "\u00e9" * collector.MAX_HEADER_VALUE,
                     "\ud800"):
            with self.subTest(text=text[:8]), self.assertRaises(ValueError):
                collector.mirrored(text)

    def test_authority_is_part_of_the_recorded_endpoint(self):
        url = "https://gateway.example:8443/mcp"
        # A collection without an authority keeps the digest it always had.
        self.assertEqual(collector.endpoint_pin(url), collector.sha(url.encode()))
        self.assertEqual(collector.endpoint_pin(url, None), collector.sha(url.encode()))
        named = collector.endpoint_pin(url, "records.internal")
        self.assertNotEqual(named, collector.endpoint_pin(url))
        self.assertNotEqual(named, collector.endpoint_pin(url, "records.internal:8443"))
        self.assertEqual(named, collector.sha((url + "\nrecords.internal").encode()))

    def test_private_file_symlink_fifo_permissions_and_size(self):
        path = self.root / "private"
        path.write_bytes(b"secret")
        path.chmod(0o600)
        self.assertEqual(collector.bounded_file(path, 6, private=True), b"secret")
        with self.assertRaises(ValueError):
            collector.bounded_file(path, 5)
        path.chmod(0o640)
        with self.assertRaises(ValueError):
            collector.bounded_file(path, 6, private=True)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            collector.bounded_file(link, 6)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            collector.bounded_file(fifo, 6)

    def test_endpoint_cannot_send_credentials_or_follow_another_protocol(self):
        self.assertEqual(collector.endpoint("https://localhost:9443/mcp"), ("localhost", 9443, "/mcp"))
        for url in ("http://localhost/mcp", "https://user:secret@localhost/mcp",
                    "https://localhost/mcp?token=secret", "https://localhost/mcp#x",
                    "https://@localhost/mcp", "https://localhost:0/mcp", "https://localhost:/mcp",
                    "https://localhost", "https://localhost/mcp\nInjected: yes"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                collector.endpoint(url)

    def test_output_never_overwrites_observations(self):
        path = self.root / "capture.json"
        pin = collector.write_new(path, {"result": 1})
        self.assertEqual(pin, collector.sha(path.read_bytes()))
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            collector.write_new(path, {"result": 2})
        # The size limit of a plan counts on this compact form.
        self.assertEqual(path.read_bytes(), b'{"result":1}\n')

    def arms(self):
        pin = "a" * 64
        entries = []
        for condition, pair in self.capture["runs"].items():
            for side, observation in pair.items():
                arm = {"schema": collector.ARM_SCHEMA, "plan_sha256": pin,
                       "condition": condition, "arm": side, "observation": observation,
                       "collection": {"started_at": "2026-12-17T00:00:00+00:00",
                                      "finished_at": "2026-12-17T00:00:01+00:00",
                                      "warmup_attempts": 0, "endpoint_sha256": "e" * 64,
                                      "server_leaf_sha256": "d" * 64,
                                      "fault_evidence_sha256": None if condition == "normal" else "f" * 64,
                                      "protocol": "https-mtls-http1.1-fresh-connection",
                                      "python_version": "3.12.0", "release_authorized": False}}
                name = f"{condition}-{side}.json"
                entries.append({"file": name, "sha256": write_json(self.root / name, arm)})
        manifest = self.root / "arms.json"
        manifest_pin = write_json(manifest, {"schema": "tatarus.route-arms.v1", "arms": entries})
        return pin, entries, manifest, manifest_pin

    def test_assembly_requires_complete_distinct_pinned_arms(self):
        pin, entries, manifest, manifest_pin = self.arms()
        result = collector.assemble(self.plan, pin, manifest, manifest_pin)
        self.assertEqual(result["runs"], self.capture["runs"])
        for changed in (entries[:-1], entries + [entries[0]],
                        [{**entries[0], "file": "../arm.json"}, *entries[1:]],
                        [{**entries[0], "sha256": None}, *entries[1:]],
                        [{**entries[0], "sha256": "0" * 64}, *entries[1:]]):
            manifest_pin = write_json(manifest, {"schema": "tatarus.route-arms.v1", "arms": changed})
            with self.subTest(changed=changed), self.assertRaises((ValueError, OSError)):
                collector.assemble(self.plan, pin, manifest, manifest_pin)

    def test_witnessed_assembly_requires_healthy_and_outage_coverage_for_both_arms(self):
        pin, entries, manifest, legacy_pin = self.arms()
        qualification_plan = {**self.plan, "scope": "measured", "profile": "test-environment",
                              "schema": BUDGETED_PLAN}
        with self.assertRaisesRegex(ValueError, "observed windows"):
            collector.assemble(qualification_plan, pin, manifest, legacy_pin)
        for entry in entries:
            arm = json.loads((self.root / entry["file"]).read_bytes())
            condition, side = arm["condition"], arm["arm"]
            name = f"{condition}-{side}.monitor"
            raw = f"Synthetic monitor for {condition} on {side}\n".encode()
            (self.root / name).write_bytes(raw)
            entry["window"] = {"arm": side, "condition": condition,
                               "unavailable": [] if condition == "normal" else [condition],
                               "from_utc": "2026-12-16T23:59:30Z", "through_utc": "2026-12-17T00:00:01Z",
                               "evidence_file": name, "evidence_sha256": collector.sha(raw)}
            # The observer records the completed outage after collection.
            arm["collection"]["fault_evidence_sha256"] = None
            entry["sha256"] = write_json(self.root / entry["file"], arm)

        def assemble(rows):
            manifest_pin = write_json(manifest, {"schema": "tatarus.route-arms.v2", "arms": rows})
            return collector.assemble(self.plan, pin, manifest, manifest_pin)

        self.assertEqual(assemble(entries)["runs"], self.capture["runs"])
        for change in ({"from_utc": "2026-12-17T00:00:00.001Z"},
                       {"through_utc": "2026-12-17T00:00:00.999Z"}, {"from_utc": "2026-12-17"},
                       {"evidence_file": "../monitor"}, {"evidence_sha256": "a" * 64},
                       {"arm": "baseline"}, {"condition": "normal"}, {"unavailable": []},
                       {"unavailable": ["mint", "wal"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                altered = deepcopy(entries)
                altered[-1]["window"].update(change)
                assemble(altered)
        with self.assertRaises(ValueError):
            assemble([{**entries[0], "window": entries[-1]["window"]}, *entries[1:]])

        # Even with external coverage, the timestamps must fit the observed
        # drain and cannot be replaced with a short interval after the fact.
        entry = next(row for row in entries if row["file"] == "mint-gateway.json")
        arm = json.loads((self.root / entry["file"]).read_bytes())
        arm["collection"]["finished_at"] = "2026-12-17T00:00:00.010Z"
        entry["sha256"] = write_json(self.root / entry["file"], arm)
        with self.assertRaisesRegex(ValueError, "measured duration"):
            assemble(entries)

    def test_observer_must_cover_cache_expiry_before_a_revocation_or_openfga_outage(self):
        raw = self.root / "monitor"
        raw.write_bytes(b"test monitor")
        start = collector.utc_stamp("2026-12-17T00:00:10Z")
        end = collector.utc_stamp("2026-12-17T00:01:10Z")
        for condition in ("revocation", "openfga"):
            arm = {"arm": "baseline", "condition": condition}
            window = {**arm, "unavailable": [condition], "from_utc": "2026-12-17T00:00:05Z",
                      "through_utc": end.isoformat(), "evidence_file": raw.name,
                      "evidence_sha256": collector.sha(raw.read_bytes())}
            with self.subTest(condition=condition), self.assertRaisesRegex(ValueError, "cache expiry"):
                collector.check_window(window, self.root, arm, start, end)
            collector.check_window({**window, "from_utc": "2026-12-17T00:00:04.999999Z"},
                                   self.root, arm, start, end)

    def test_collection_observes_the_full_offered_window_with_an_early_final_offer(self):
        plan = {**self.plan, "window_ms": 40, "warmup_ms": 0}
        rows = [{"attempt": 1, "offset_ns": 0, "case_sha256": "case"}]
        start = time.monotonic_ns()
        samples, _ = collector.collect(plan, rows, {"case": BODY}, lambda _: "ok")
        self.assertGreaterEqual(time.monotonic_ns() - start, plan["window_ms"] * 1_000_000)
        self.assertEqual(samples[0]["outcome"], "ok")

    def test_queueing_and_all_failures_are_measured(self):
        plan = {**self.plan, "concurrency": 1, "warmup_ms": 0}
        rows = [{"attempt": i, "offset_ns": 0, "case_sha256": "b" * 64} for i in range(1, 4)]
        outcomes = iter(("denied", "timeout", "error"))

        def call(_):
            time.sleep(0.01)
            return next(outcomes)

        samples, warmups = collector.collect(plan, rows, {"b" * 64: b"body"}, call)
        self.assertEqual(warmups, 0)
        self.assertEqual([r["outcome"] for r in samples], ["denied", "timeout", "error"])
        self.assertGreaterEqual(samples[-1]["elapsed_ns"], 30_000_000)


class HttpsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.root, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Collector Test CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-days", "1")
        for role in ("server", "client"):
            openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-nodes", "-keyout", role + ".key", "-out", role + ".csr", "-subj", "/CN=" + role)
            (cls.root / (role + ".ext")).write_text("extendedKeyUsage=" + role + "Auth\n")
            openssl("x509", "-req", "-in", role + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-out", role + ".pem", "-days", "1", "-extfile", role + ".ext")
            (cls.root / (role + ".key")).chmod(0o600)
        cls.peer_pin = collector.sha(ssl.PEM_cert_to_DER_cert((cls.root / "server.pem").read_text()))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def server(self, status=200, answer=None, delay=0, chunk_delay=0, *, tls12_only=False,
               resource=None):
        """Serve one fixed answer. With `resource`, first apply a gateway's header rules.

        The rules are the ones the gateway's classifier and the connector apply
        to a `tools/call` of the modern revision: one revision header equal to
        the body's, the method and the tool name mirrored and equal to the body,
        and the authority of the resource this listener serves.
        """
        response_body = json.dumps(answer if answer is not None else
                                   {"jsonrpc": "2.0", "id": 7, "result": {"content": []}}).encode()
        self.arrivals = []
        arrivals = self.arrivals
        self.negotiated_versions = []
        negotiated_versions = self.negotiated_versions
        self.seen = []
        seen = self.seen

        def decoded(value):
            value = value.strip(" \t")
            if value.startswith("=?base64?") and value.endswith("?="):
                return base64.b64decode(value[9:-2], validate=True).decode()
            return value

        def refusal(headers, body):
            def one(name):
                values = headers.get_all(name) or []
                return values[0] if len(values) == 1 else None
            try:
                request = json.loads(body)
                params = request["params"]
                if (one("MCP-Protocol-Version") != params["_meta"][collector.META_REVISION]
                        or not isinstance(params["_meta"][collector.META_CAPABILITIES], dict)
                        or one("Mcp-Method") != request["method"]
                        or one("Mcp-Name") is None or decoded(one("Mcp-Name")) != params["name"]):
                    return 400
            except (KeyError, TypeError, ValueError):
                return 400
            return None if one("Host") == resource else 404

        class Handler(BaseHTTPRequestHandler):
            def handle(self):
                try:
                    super().handle()
                except (BrokenPipeError, ConnectionResetError):
                    # A rejected certificate pin closes before an HTTP request.
                    pass

            def do_POST(self):
                negotiated_versions.append(self.connection.version())
                arrivals.append(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append({name.lower(): self.headers.get_all(name) for name in self.headers.keys()})
                refused = refusal(self.headers, arrivals[-1]) if resource is not None else None
                time.sleep(delay)
                try:
                    self.send_response(refused or (status() if callable(status) else status))
                    self.send_header("Content-Length", str(len(response_body)))
                    self.end_headers()
                    if chunk_delay:
                        for byte in response_body:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(chunk_delay)
                    else:
                        self.wfile.write(response_body)
                except OSError:
                    pass

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if tls12_only:
            # A correctly authenticated peer with an older TLS version must
            # still receive no application request from the collector. The
            # floor stays at TLS 1.2 so this fixture never offers TLS 1.0 or 1.1.
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        else:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(self.root / "server.pem", self.root / "server.key")
        context.load_verify_locations(self.root / "ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return f"https://127.0.0.1:{server.server_port}/mcp"

    def caller(self, url, pin=None, timeout=1000, authority=None):
        return collector.HttpsCaller(url, self.root / "ca.pem", self.root / "client.pem",
                                     self.root / "client.key", pin or self.peer_pin, timeout,
                                     authority=authority)

    def test_cli_pairs_a_healthy_and_failed_dependency_after_observation(self):
        # This is an HTTPS fixture, with a switchable gateway response. Exercise
        # actual requests and the p99 floor without recording deployment evidence.
        condition = "normal"
        urls = {"baseline": self.server(), "gateway": self.server(
            status=lambda: 403 if condition == "connector" else 200)}
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        case_pin = collector.sha(BODY)
        (root / f"{case_pin}.json").write_bytes(BODY)
        rows = [{"attempt": i + 1, "offset_ns": i * 1_000_000, "case_sha256": case_pin}
                for i in range(100)]
        workload = "".join(f'{r["attempt"]} {r["offset_ns"]} {case_pin}\n' for r in rows)
        schedule_pin = write_json(root / "schedule", {"schema": "tatarus.route-schedule.v1", "samples": rows})
        for side in urls:
            (root / side).write_bytes(side.encode())
        limits = {"max_gateway_p99_ns": 10**10, "max_p99_difference_ns": 10**10,
                  "max_paired_delta_p99_ns": 10**10, "max_baseline_errors": 0,
                  "max_gateway_errors": 0, "min_paired_successes": 100}
        plan, _ = fixture()
        plan.update(schema=BUDGETED_PLAN, profile="test-environment", attempts=100,
                    window_ms=100, concurrency=2, dependencies=["connector"],
                    baseline_sha256=collector.sha(b"baseline"), workload_sha256=collector.sha(workload.encode()),
                    collector_sha256=collector.sha(Path(collector.__file__).read_bytes()),
                    budgets={"normal": limits, "connector": {**limits, "min_paired_successes": 0}})
        plan["candidate"]["deployment_sha256"] = collector.sha(b"gateway")
        plan_pin = write_json(root / "plan", plan)

        def cli(output, *args):
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(collector.main(["--plan", str(root / "plan"), "--plan-sha256", plan_pin,
                                                 "--output", str(root / output), *args]), 0)

        entries = []
        for condition in ("normal", "connector"):
            unavailable = [] if condition == "normal" else [condition]
            for side, url in urls.items():
                name = f"{condition}-{side}.json"
                start = datetime.now(timezone.utc).isoformat()
                cli(name, "collect", "--schedule", str(root / "schedule"), "--schedule-sha256", schedule_pin,
                    "--case-dir", str(root), "--arm", side, "--condition", condition,
                    "--deployment-manifest", str(root / side), "--endpoint", url,
                    "--ca", str(self.root / "ca.pem"), "--certificate", str(self.root / "client.pem"),
                    "--key", str(self.root / "client.key"), "--server-leaf-sha256", self.peer_pin,
                    "--timeout-ms", "3000")
                end = datetime.now(timezone.utc).isoformat()
                raw_name = name + ".monitor"
                evidence_pin = write_json(root / raw_name, {"fixture_state": unavailable,
                                                             "from_utc": start, "through_utc": end})
                entries.append({"file": name, "sha256": collector.sha((root / name).read_bytes()),
                                "window": {"arm": side, "condition": condition, "unavailable": unavailable,
                                           "from_utc": start, "through_utc": end, "evidence_file": raw_name,
                                           "evidence_sha256": evidence_pin}})
        manifest_pin = write_json(root / "manifest", {"schema": "tatarus.route-arms.v2", "arms": entries})
        cli("capture", "assemble", "--arms", str(root / "manifest"), "--arms-sha256", manifest_pin)
        report = collector.compare(plan, json.loads((root / "capture").read_bytes()), plan_pin)
        self.assertEqual(report["runs"]["normal"]["paired_successes"], 100)
        self.assertEqual(report["runs"]["connector"]["gateway"]["denied"], 100)
        self.assertEqual(report["runs"]["connector"]["baseline"]["successes"], 100)
        self.assertFalse(report["release_authorized"])

    def test_headers_agree_with_the_body_as_a_gateway_requires(self):
        url = self.server(resource="records.internal")
        caller = self.caller(url, authority="records.internal")
        self.assertEqual(caller(BODY), "ok")
        self.assertEqual(self.arrivals, [BODY])
        sent = self.seen[0]
        self.assertEqual(sent["mcp-protocol-version"], [collector.REVISION])
        self.assertEqual(sent["mcp-method"], ["tools/call"])
        self.assertEqual(sent["mcp-name"], ["get_record"])
        self.assertEqual(sent["host"], ["records.internal"])
        # The longest name a gateway accepts, in every character it accepts.
        name = ("aZ09_.-" * 19)[:128]
        self.assertEqual(caller(case(name=name)), "ok")
        self.assertEqual(self.seen[-1]["mcp-name"], [name])
        # Without the authority of the resource the same request is not served,
        # and the collector records that answer; it does not retry another name.
        self.assertEqual(self.caller(url)(BODY), "error")
        self.assertEqual(self.seen[-1]["host"], [url.split("/")[2]])

    def test_host_header_leaves_out_the_default_port_of_the_scheme(self):
        listener = self.caller(self.server())
        for url in ("https://127.0.0.1/mcp", "https://127.0.0.1:443/mcp"):
            with self.subTest(url=url):
                caller = self.caller(url)
                # The test cannot listen on port 443, so only the socket address is another.
                caller.address = listener.address
                self.assertEqual(caller(BODY), "ok")
                self.assertEqual(self.seen[-1]["host"], ["127.0.0.1"])

    def test_body_without_a_valid_mirror_is_never_sent(self):
        caller = self.caller(self.server(resource="records.internal"), authority="records.internal")
        for body in (b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_record"}}',
                     b'{"id":7}', b"not json", case(name=""), case(name="x\r\nInjected: yes"),
                     b'{"jsonrpc":"2.0","id":7,"id":8,"method":"tools/call"}'):
            with self.subTest(body=body):
                self.assertEqual(caller(body), "error")
        self.assertEqual(self.arrivals, [])
        self.assertEqual(self.negotiated_versions, [])

    def test_authority_cannot_carry_another_header_or_an_address_form_it_does_not_name(self):
        url = self.server()
        for authority in ("", " ", "records.internal ", "records.internal\r\nInjected: yes",
                          "records.internal:", "records.internal:0", "records.internal:65536",
                          "records.internal:8443:1", "user@records.internal", "records.internal/mcp",
                          "records..internal", "a.-bad", "bad-.internal", "r" * 64 + ".internal",
                          "-records.internal", "r" * 254, "caf\u00e9.internal", b"records.internal", 7):
            with self.subTest(authority=authority), self.assertRaises(ValueError):
                self.caller(url, authority=authority)
        for authority in ("records.internal", "records.internal:8443", "10.0.0.7:65535", "R"):
            with self.subTest(authority=authority):
                self.assertEqual(self.caller(url, authority=authority).headers["Host"], authority)
        self.assertEqual(self.arrivals, [])

    def test_command_binds_the_authority_it_sent_into_the_arm(self):
        url = self.server(resource="records.internal")
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        plan, _ = fixture()
        pin = collector.sha(BODY)
        (root / (pin + ".json")).write_bytes(BODY)
        rows = [{"attempt": i, "offset_ns": n, "case_sha256": pin}
                for i, n in enumerate((0, 2_000_000, 6_000_000), 1)]
        (root / "deployment.yaml").write_bytes(b"synthetic gateway manifest\n")
        plan.update(
            collector_sha256=collector.sha(Path(collector.__file__).read_bytes()),
            workload_sha256=collector.sha("".join(
                f'{r["attempt"]} {r["offset_ns"]} {r["case_sha256"]}\n' for r in rows).encode()),
            candidate={**plan["candidate"],
                       "deployment_sha256": collector.sha(b"synthetic gateway manifest\n")})
        plan_pin = write_json(root / "plan.json", plan)
        schedule_pin = write_json(root / "schedule.json",
                                  {"schema": "tatarus.route-schedule.v1", "samples": rows})

        def collect(name, *extra):
            status = collector.main([
                "--plan", str(root / "plan.json"), "--plan-sha256", plan_pin,
                "--output", str(root / name), "collect",
                "--schedule", str(root / "schedule.json"), "--schedule-sha256", schedule_pin,
                "--case-dir", str(root), "--arm", "gateway", "--condition", "normal",
                "--deployment-manifest", str(root / "deployment.yaml"), "--endpoint", url,
                "--ca", str(self.root / "ca.pem"), "--certificate", str(self.root / "client.pem"),
                "--key", str(self.root / "client.key"), "--server-leaf-sha256", self.peer_pin,
                "--timeout-ms", "1000", *extra])
            return status, (json.loads((root / name).read_bytes()) if (root / name).exists() else None)

        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            status, arm = collect("named.json", "--authority", "records.internal")
            self.assertEqual(status, 0)
            self.assertEqual([s["outcome"] for s in arm["observation"]["samples"]], ["ok"] * 3)
            self.assertEqual(arm["collection"]["endpoint_sha256"],
                             collector.endpoint_pin(url, "records.internal"))
            self.assertIs(arm["collection"]["release_authorized"], False)
            self.assertEqual({tuple(sent["host"]) for sent in self.seen}, {("records.internal",)})
            # The same collection without the authority is answered, recorded as
            # it was answered, and carries the digest of the URL alone.
            status, arm = collect("unnamed.json")
            self.assertEqual(status, 0)
            self.assertEqual([s["outcome"] for s in arm["observation"]["samples"]], ["error"] * 3)
            self.assertEqual(arm["collection"]["endpoint_sha256"], collector.sha(url.encode()))
            # An authority that could add a header refuses the collection whole.
            before = len(self.arrivals)
            status, arm = collect("refused.json", "--authority", "records.internal\r\nInjected: yes")
            self.assertEqual((status, arm, len(self.arrivals)), (1, None, before))

        series = root / "series.json"
        tokens = ["private-test-1", "private-test-2", "private-test-3"]
        series_pin = write_json(series, {
            "schema": "tatarus.route-authorization.v1", "plan_sha256": plan_pin,
            "arm": "gateway", "condition": "normal", "bearers": tokens,
            "endpoint_sha256": collector.endpoint_pin(url, "records.internal"),
            "server_leaf_sha256": self.peer_pin,
        })
        series.chmod(0o600)
        options = ["--authorization-series", str(series), "--authorization-series-sha256", series_pin]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            before = len(self.arrivals)
            self.assertEqual(collect("wrong-target.json", *options), (1, None))
            self.assertEqual(collect("missing-pin.json", *options[:2]), (1, None))
            self.assertEqual(len(self.arrivals), before)
            status, measured = collect("series-arm.json", "--authority", "records.internal", *options)
            self.assertEqual(status, 0)
            self.assertCountEqual([headers["authorization"] for headers in self.seen[before:]],
                                  [["Bearer " + token] for token in tokens])
        for secret in (*tokens, series_pin):
            self.assertNotIn(secret, json.dumps(measured) + out.getvalue() + err.getvalue())

    def test_real_mutual_tls_and_exact_request_bytes(self):
        body = BODY
        caller = self.caller(self.server())
        self.assertEqual(caller.context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(caller.context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(caller.context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(caller(body), "ok")
        self.assertEqual(self.arrivals, [body])
        self.assertEqual(self.negotiated_versions, ["TLSv1.3"])

    def test_tls12_only_peer_receives_no_request(self):
        self.assertEqual(self.caller(self.server(tls12_only=True))(BODY), "error")
        self.assertEqual(self.arrivals, [])
        self.assertEqual(self.negotiated_versions, [])

    def test_wrong_leaf_pin_sends_no_request(self):
        self.assertEqual(self.caller(self.server(), pin="0" * 64)(BODY), "error")
        self.assertEqual(self.arrivals, [])

    def test_leaf_pin_does_not_replace_chain_validation(self):
        caller = collector.HttpsCaller(self.server(), self.root / "client.pem",
                                       self.root / "client.pem", self.root / "client.key",
                                       self.peer_pin, 1000)
        self.assertEqual(caller(BODY), "error")
        self.assertEqual(self.arrivals, [])

    def test_response_trickle_cannot_extend_the_total_deadline(self):
        self.assertEqual(self.caller(self.server(chunk_delay=0.005), timeout=30)(BODY),
                         "timeout")

    def test_oversized_response_is_not_a_success(self):
        answer = {"jsonrpc": "2.0", "id": 7,
                  "result": {"content": [{"type": "text", "text": "x" * collector.MAX_RESPONSE}]}}
        self.assertEqual(self.caller(self.server(answer=answer))(BODY), "error")

    def test_denials_redirects_transport_errors_and_timeouts_are_retained(self):
        for status, expected in ((403, "denied"), (401, "denied"), (302, "error"), (503, "error")):
            with self.subTest(status=status):
                self.assertEqual(self.caller(self.server(status))(BODY), expected)
        self.assertEqual(self.caller(self.server(delay=0.1), timeout=30)(BODY), "timeout")

    def test_http_success_does_not_hide_protocol_failure(self):
        for answer in ({"jsonrpc": "2.0", "id": 8, "result": {"content": []}},
                       {"jsonrpc": "2.0", "id": 7, "error": {"code": -32600}},
                       {"jsonrpc": "2.0", "id": 7, "result": {"content": [], "isError": True}},
                       {"jsonrpc": "2.0", "id": 7, "result": {}}):
            with self.subTest(answer=answer):
                self.assertEqual(self.caller(self.server(answer=answer))(BODY), "error")


if __name__ == "__main__":
    unittest.main()
