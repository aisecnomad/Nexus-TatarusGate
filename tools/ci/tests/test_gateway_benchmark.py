"""Check the gateway benchmark's report contract, its retained run and its page."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import gateway_benchmark as bench

SOURCE = {"revision": "a" * 40, "tree": "b" * 40, "lock_sha256": "c" * 64}
PAGE = bench.ROOT / "docs/benchmark-results-gateway.md"
RETAINED = bench.ROOT / "docs/benchmark-results"
BEGIN = "<!-- gateway-benchmark:begin {revision} {sha256} -->\n"
END = "<!-- gateway-benchmark:end -->\n"


def timing(samples):
    ordered = sorted(samples)
    rank = lambda p: ordered[(len(ordered) * p + 99) // 100 - 1]
    return {"samples": len(samples), "p50_ns": rank(50), "p95_ns": rank(95),
            "p99_ns": rank(99), "max_ns": ordered[-1], "samples_ns": list(samples)}


def raw_fixture():
    calls, rounds, cell = 1000, 100, 4
    series = list(range(calls, 0, -1))
    scenarios = []
    for name, quorum in bench.SCENARIOS:
        scenarios.append({
            "scenario": name, "quorum": quorum,
            "failing_before_the_call": {
                "endings": ({bench.RELEASED: cell} if quorum
                            else {"refused at request: 503 record_unavailable/gate7": cell}),
                "forwarded_to_the_backend": cell if quorum else 0,
                "request_phase": timing([7, 5, 6, 8])},
            "failing_after_the_forward": {
                "endings": {bench.RELEASED if quorum else bench.UNRECORDED: cell},
                "response_phase": timing([3, 1, 2, 4])},
        })
    shapes = []
    for name, (width, allowed) in bench.READ_PLANS.items():
        tasks = 2000 // width
        reads = tasks * width
        refused = tasks * (width - allowed)
        endings = {bench.RELEASED: reads - refused}
        if refused:
            endings["refused at request: 403 policy_denied/gate5"] = refused
        shapes.append({
            "shape": name, "what": "fixture", "tasks": tasks, "calls": reads, "refused": refused,
            "endings": endings, "batched_reads": name.startswith("batch_"),
            "by_call_in_task": [{"call_in_task": i, "calls": tasks,
                                 "refused": tasks if i > allowed else 0}
                                for i in range(1, width + 1)],
            "by_kind_of_identifier": [{"kind": "uuid", "calls": reads, "refused": refused}],
            "first_refusals": [],
        })
    return {
        "latency": {
            "build_profile": "release", "calls": calls, "warm_up_calls": 10,
            "calls_per_credential": 4, "call": "fixture",
            "ports": [{"port": name, "what": "fixture", **timing(series)} for name in bench.PORTS],
            "seen_by_the_client": {name: timing(series) for name in bench.PHASES},
        },
        "revocation": {
            "build_profile": "release", "rounds": rounds, "selector": "fixture",
            "sign_and_apply_to_the_copy": timing(list(range(1, rounds + 1))),
            "from_the_kill_to_the_refused_call_returning": timing(list(range(1, rounds + 1))),
            "revoked_before_check": {"refused at check: 401": rounds},
            "revoked_after_check_before_the_body": {"refused at request: 401 revoked/gate7": rounds},
            "an_unrevoked_credential_afterwards": bench.RELEASED,
            "intents_recorded_for_revoked_calls": 0,
        },
        "receipt_log": {
            "build_profile": "release", "replicas": 3, "quorum": 2, "client_deadline_ms": 15,
            "calls_per_scenario_and_phase": cell, "scenarios": scenarios,
        },
        "false_denies": {
            "build_profile": "release", "seed": 1, "tool": "get_record",
            "kinds_of_identifier": ["uuid"], "shapes": shapes,
        },
    }


def fixture():
    raw = raw_fixture()
    return {"schema": bench.SCHEMA, "release_authorized": False, "source": dict(SOURCE),
            "binary_sha256": "d" * 64, "build": list(bench.BUILD), "run": list(bench.RUN),
            "runtime": {"rustc": "fixture", "cargo": "fixture", "cpu_model": "fixture",
                        "logical_cpus": 1, "arch": "fixture", "kernel": "fixture",
                        "start_utc": "2026-12-19T12:00:00Z"},
            "raw": raw, "summary": bench.summarize(raw)}


def retained():
    """The retained reports, by name."""
    return sorted(RETAINED.glob("gateway-*.json"))


class ContractTests(unittest.TestCase):
    def refused(self, report, message):
        with self.assertRaisesRegex(ValueError, message):
            bench.validate(report, SOURCE)

    def test_a_whole_report_is_accepted_and_its_percentiles_are_by_nearest_rank(self):
        summary = bench.validate(fixture(), SOURCE)
        self.assertEqual(summary["latency"]["ports"]["gates4to7_engine"],
                         {"p50_ns": 500, "p95_ns": 950, "p99_ns": 990, "max_ns": 1000})
        self.assertEqual(list(summary["latency"]["ports"]), list(bench.PORTS))

    def test_a_percentile_the_samples_do_not_give_is_refused(self):
        report = fixture()
        report["raw"]["latency"]["ports"][5]["p99_ns"] -= 1
        self.refused(report, "disagree about a percentile")
        report = fixture()
        report["raw"]["latency"]["ports"][5]["samples_ns"][0] = 1
        self.refused(report, "disagree about a percentile")
        report = fixture()
        report["summary"]["latency"]["ports"]["gates4to7_engine"]["p50_ns"] = 1
        self.refused(report, "summary disagrees")

    def test_missing_extra_or_malformed_samples_are_refused(self):
        for change, message in (
            (lambda row: row["samples_ns"].pop(), "wrong number of samples"),
            (lambda row: row["samples_ns"].__setitem__(0, 1.5), "wrong number of samples"),
            (lambda row: row["samples_ns"].__setitem__(0, True), "wrong number of samples"),
            (lambda row: row["samples_ns"].__setitem__(0, -1), "wrong number of samples"),
            (lambda row: row.pop("samples_ns"), "expected a set of samples"),
        ):
            report = fixture()
            change(report["raw"]["latency"]["ports"][0])
            self.refused(report, message)

    def test_a_port_missing_repeated_or_out_of_order_is_refused(self):
        for change in (lambda ports: ports.pop(),
                       lambda ports: ports.reverse(),
                       lambda ports: ports.append(deepcopy(ports[0]))):
            report = fixture()
            change(report["raw"]["latency"]["ports"])
            self.refused(report, "each port once")

    def test_a_debug_build_is_refused(self):
        for name in bench.REPORTS:
            report = fixture()
            report["raw"][name]["build_profile"] = "debug"
            self.refused(report, "not a release build")

    def test_a_revoked_credential_that_got_through_is_refused(self):
        report = fixture()
        report["raw"]["revocation"]["revoked_before_check"] = {
            "refused at check: 401": 99, bench.RELEASED: 1}
        self.refused(report, "not refused at Check")
        report = fixture()
        report["raw"]["revocation"]["revoked_after_check_before_the_body"] = {
            "refused at request: 401 revoked/gate7": 99, bench.RELEASED: 1}
        self.refused(report, "not refused before the forward")
        report = fixture()
        report["raw"]["revocation"]["revoked_after_check_before_the_body"] = {
            "withheld at response: 401 revoked/gate8": 100}
        self.refused(report, "not refused before the forward")
        report = fixture()
        report["raw"]["revocation"]["intents_recorded_for_revoked_calls"] = 1
        self.refused(report, "left a dispatch intent")
        report = fixture()
        report["raw"]["revocation"]["an_unrevoked_credential_afterwards"] = "refused at check: 401"
        self.refused(report, "unrevoked credential was refused")

    def test_a_call_that_went_on_without_a_quorum_is_refused(self):
        lost = next(i for i, (_, quorum) in enumerate(bench.SCENARIOS) if not quorum)
        report = fixture()
        row = report["raw"]["receipt_log"]["scenarios"][lost]["failing_before_the_call"]
        row["forwarded_to_the_backend"] = 1
        self.refused(report, "went on without a quorum")
        report = fixture()
        row = report["raw"]["receipt_log"]["scenarios"][lost]["failing_before_the_call"]
        row["endings"] = {bench.RELEASED: 4}
        self.refused(report, "went on without a quorum")
        report = fixture()
        row = report["raw"]["receipt_log"]["scenarios"][lost]["failing_after_the_forward"]
        row["endings"] = {bench.RELEASED: 4}
        self.refused(report, "not marked as one")
        report = fixture()
        report["raw"]["receipt_log"]["scenarios"][lost]["quorum"] = True
        self.refused(report, "counts the quorum otherwise")

    def test_a_failure_with_a_quorum_there_is_refused(self):
        report = fixture()
        row = report["raw"]["receipt_log"]["scenarios"][1]["failing_before_the_call"]
        row["endings"] = {bench.RELEASED: 3, "refused at request: 503 record_unavailable/gate7": 1}
        self.refused(report, "failed with a quorum")

    def test_tallies_that_do_not_add_up_are_refused(self):
        report = fixture()
        report["raw"]["false_denies"]["shapes"][2]["refused"] = 499
        self.refused(report, "refusals do not add up")
        report = fixture()
        report["raw"]["false_denies"]["shapes"][2]["by_call_in_task"][1]["refused"] = 499
        self.refused(report, "by_call_in_task does not add up")
        report = fixture()
        report["raw"]["false_denies"]["shapes"][0]["endings"] = {bench.RELEASED: 999}
        self.refused(report, "do not add up to the calls made")
        report = fixture()
        report["raw"]["false_denies"]["shapes"].pop()
        self.refused(report, "each shape of traffic once")

    def test_completion_requires_every_position_on_the_signed_profile(self):
        report = fixture()
        shapes = bench.validate(report, SOURCE)["false_denies"]["shapes"]
        self.assertEqual([s["completed_tasks"] for s in shapes], [2000, 400, 0, 666, 0, 200, 400])
        self.assertIn("Tasks with every read released", bench.render(report))
        report["raw"]["false_denies"]["shapes"][-1]["batched_reads"] = False
        self.refused(report, "unexpected read plan")
        report = fixture()
        positions = report["raw"]["false_denies"]["shapes"][2]["by_call_in_task"]
        positions[4]["refused"], positions[5]["refused"] = 200, 0
        self.refused(report, "refusal boundary changed")
        report = fixture()
        row = report["raw"]["false_denies"]["shapes"][-1]
        row["refused"] = 1
        row["by_call_in_task"][-1]["refused"] = 1
        row["by_kind_of_identifier"][0]["refused"] = 1
        row["endings"] = {bench.RELEASED: 1999, "refused at request: 403 policy_denied/gate5": 1}
        self.refused(report, "task completion")

    def test_the_source_build_and_authority_are_part_of_the_contract(self):
        for change, message in (
            (lambda r: r.__setitem__("release_authorized", True), "engineering report"),
            (lambda r: r.__setitem__("schema", "other"), "engineering report"),
            (lambda r: r["source"].__setitem__("tree", "0" * 40), "source, build or run"),
            (lambda r: r["build"].remove("--locked"), "source, build or run"),
            (lambda r: r["run"].remove("--test-threads=1"), "source, build or run"),
            (lambda r: r.__setitem__("binary_sha256", "D" * 64), "source, build or run"),
            (lambda r: r["runtime"].__setitem__("start_utc", "yesterday"), "invalid UTC"),
            (lambda r: r["runtime"].pop("kernel"), "incomplete runtime"),
            (lambda r: r["raw"].pop("latency"), "four reports"),
            (lambda r: r["raw"]["latency"].pop("ports"), "invalid harness report"),
        ):
            report = fixture()
            change(report)
            self.refused(report, message)

    def test_the_test_executable_is_the_one_cargo_names(self):
        artifact = {"reason": "compiler-artifact", "executable": "/t/gateway_benchmark-1",
                    "target": {"name": "gateway_benchmark"}, "profile": {"test": True}}
        other = {**artifact, "target": {"name": "server_path"}, "executable": "/t/server_path-1"}
        library = {**artifact, "executable": None}
        lines = "\n".join(json.dumps(m) for m in (other, library, artifact)) + "\nnot json\n"
        self.assertEqual(bench.test_binary(lines), Path("/t/gateway_benchmark-1"))
        with self.assertRaisesRegex(ValueError, "one benchmark executable"):
            bench.test_binary(json.dumps(other))
        with self.assertRaisesRegex(ValueError, "one benchmark executable"):
            bench.test_binary(lines + json.dumps(artifact))

    def test_figures_are_rounded_without_floating_point(self):
        self.assertEqual(bench.micros(0), "0.0")
        self.assertEqual(bench.micros(49), "0.0")
        self.assertEqual(bench.micros(50), "0.1")
        self.assertEqual(bench.micros(1_234_567), "1,234.6")
        self.assertEqual(bench.percent(0, 2000), "0.00 %")
        self.assertEqual(bench.percent(1, 3), "33.33 %")
        self.assertEqual(bench.percent(2, 3), "66.67 %")
        self.assertEqual(bench.percent(1000, 2000), "50.00 %")

    def test_a_report_renders_the_same_before_it_is_saved_and_after(self):
        report = fixture()
        saved = json.loads(json.dumps(report, sort_keys=True))
        page = bench.render(report)
        self.assertEqual(bench.render(saved), page)
        rows = [line for line in page.splitlines() if line.startswith("| ")]
        names = [bench.PORT_NAMES[name] for name in bench.PORTS]
        self.assertEqual([row.split(" | ")[0][2:] for row in rows[2:12]], names)
        self.assertIn("| `ten_reads_a_task` | 200 | 2,000 | 1,000 | 50.00 % |", page)
        self.assertIn("| two refuse | no | 4 refused at request: 503 record_unavailable/gate7 | 0 |",
                      page)

    def test_a_saved_report_reads_back_and_is_never_replaced(self):
        report = fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            sha = bench.save(report, path)
            read, digest = bench.read_measurement(path, sha)
            self.assertEqual((read, digest), (report, sha))
            with self.assertRaises(FileExistsError):
                bench.save(report, path)
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()):
                self.assertEqual(bench.main(["verify", str(path), "--revision", "a" * 40,
                                             "--sha256", sha]), 0)
            self.assertEqual(json.loads(out.getvalue())["release_authorized"], False)
            for wrong in (["--revision", "e" * 40, "--sha256", sha],
                          ["--revision", "a" * 40, "--sha256", "0" * 64]):
                with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
                    self.assertEqual(bench.main(["verify", str(path), *wrong]), 1)
                self.assertIn("Benchmark failed", err.getvalue())
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
                self.assertEqual(bench.main(["run", str(path), "--revision", "a" * 40]), 1)
            self.assertIn("refusing to replace", err.getvalue())

    def test_a_run_writes_outside_the_checkout(self):
        inside = bench.ROOT / "docs/benchmark-results/never-written.json"
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as err:
            self.assertEqual(bench.main(["run", str(inside), "--revision", "a" * 40]), 1)
        self.assertIn("write outside the checkout", err.getvalue())
        self.assertFalse(inside.exists())


class HarnessTests(unittest.TestCase):
    def test_the_workflow_measures_on_both_events_whatever_the_gateway_is_built_from(self):
        workflow = (bench.ROOT / ".github/workflows/gateway-benchmark.yml").read_text()
        events = workflow.split("    paths:\n")
        self.assertEqual(len(events), 3)
        for event in events[1:]:
            paths = set(event.partition("\n  push:")[0].partition("\n\n")[0].splitlines())
            for pattern in ("crates/**", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                            ".cargo/**", "tools/ci/gateway_benchmark.py"):
                self.assertIn(f"      - '{pattern}'", paths)
        # It verifies what it measured: `render` validates the report again
        # against the digest of the bytes `run` wrote.
        self.assertIn('gateway_benchmark.py run "$report" --revision "$GITHUB_SHA"', workflow)
        self.assertIn('gateway_benchmark.py render "$report"', workflow)
        self.assertIn('--sha256 "${digest%% *}"', workflow)

    def test_the_harness_and_the_runner_name_the_same_ports_and_scenarios(self):
        harness = (bench.ROOT / "crates/tatarus-extproc-server/tests/gateway_benchmark.rs"
                   ).read_text(encoding="utf-8")
        for name in (*bench.PORTS, *bench.PHASES, *bench.SHAPES, bench.DIRECTORY,
                     bench.UNRECORDED, *(scenario for scenario, _ in bench.SCENARIOS)):
            self.assertIn(f'"{name}"', harness, name)


class PublishedRunTests(unittest.TestCase):
    """The page shows a retained run, and shows it as the runner renders it."""

    def blocks(self):
        text = PAGE.read_text(encoding="utf-8")
        found = re.findall(
            r"<!-- gateway-benchmark:begin ([0-9a-f]{40}) ([0-9a-f]{64}) -->\n(.*?)"
            + re.escape(END), text, flags=re.DOTALL)
        self.assertEqual(text.count("gateway-benchmark:begin"), len(found))
        self.assertEqual(text.count("gateway-benchmark:end"), len(found))
        return found

    def test_every_retained_run_is_on_the_page_and_the_other_way_round(self):
        blocks = self.blocks()
        self.assertTrue(blocks, "the page shows no run")
        self.assertEqual(sorted(f"gateway-{revision}.json" for revision, _, _ in blocks),
                         [path.name for path in retained()])

    def test_the_tables_are_the_ones_the_runner_renders_from_the_retained_run(self):
        for revision, sha256, shown in self.blocks():
            report, _ = bench.read_measurement(RETAINED / f"gateway-{revision}.json", sha256)
            self.assertEqual(report["source"]["revision"], revision)
            bench.validate(report, report["source"])
            self.assertEqual(shown, bench.render(report))


if __name__ == "__main__":
    unittest.main()
