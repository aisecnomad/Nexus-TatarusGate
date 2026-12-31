"""The capability pack cannot pass by filtering out or skipping a required case."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import capability_pack as pack

MEDIA_CASE = ("tatarus-inspection", "media", "inspected_media_uses_the_real_conversion_executable")
MEDIA_DIGESTS = {
    name: hashlib.sha256(name.encode()).hexdigest()
    for name in (
        "recorded.png", "recorded.jpg", "recorded.wav", "recorded.mp4",
        "injected.png", "injected.jpg", "injected.wav", "injected.mp4",
    )
}


class CapabilityPackTests(unittest.TestCase):
    def test_connector_must_be_the_unique_service_from_this_workspace(self):
        root = Path("/workspace")
        server = {
            "reason": "compiler-artifact", "profile": {"test": False},
            "manifest_path": str(root / "crates/tatarus-connector/Cargo.toml"),
            "target": {"kind": ["bin"], "name": "tatarus-connector"},
            "executable": "/target/tatarus-connector",
        }
        harness = dict(server, profile={"test": True})
        self.assertEqual(pack.connector_server([server, harness], root), Path(server["executable"]))
        for invalid in [[harness], [server, server], [dict(server, executable=None)],
                        [dict(server, manifest_path="/other/Cargo.toml")]]:
            with self.assertRaisesRegex(ValueError, "staged connector"):
                pack.connector_server(invalid, root)

    def test_1a_fixtures_need_more_than_a_harness_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test = root / "fixture"
            test.write_bytes(b"test binary")
            with (
                patch.object(pack, "prerequisites", return_value={}),
                patch.object(pack, "check_controller", return_value=[]),
                patch.object(pack, "select") as select,
                patch.object(pack.subprocess, "check_output", return_value=""),
                patch.object(pack.subprocess, "run") as run,
            ):
                for case in [pack.BACKEND_CASE, pack.LOOPBACK_CASE]:
                    self.assertIn(case, pack.REQUIRED)
                    select.return_value = {case: test}
                    run.return_value = subprocess.CompletedProcess([], 0, f"{case[2]}: test")
                    self.assertEqual(pack.inspect_pack(root, ["cargo"], {}, execute=False)[0]["result"],
                                     "listed")
                    reason = "staged connector" if case == pack.BACKEND_CASE else "timing report"
                    with self.assertRaisesRegex(ValueError, reason):
                        pack.inspect_pack(root, ["cargo"], {}, execute=True)

    def test_panic_location_does_not_echo_fixture_output_or_untrusted_paths(self):
        path = "crates/tatarus-tokend/src/replay/replicated.rs:384:5"
        output = f"thread 'replay' panicked at {path}:\nprivate fixture details"
        self.assertEqual(pack.panic_location(output, "tatarus-tokend"), f" at {path}")
        self.assertEqual(pack.panic_location(output, "other"), "")
        for invalid in ("", "/tmp/input.rs:1:2", path + "::warning::", path.replace("replay", "..")):
            self.assertEqual(pack.panic_location(f"panicked at {invalid}:", "tatarus-tokend"), "")

    def test_failed_live_case_reports_the_location_and_still_fails_the_pack(self):
        case = ("tatarus-tokend", None, "replay::replicated::example")
        location = "crates/tatarus-tokend/src/replay/replicated.rs:384:5"
        output = f"thread 'replay' panicked at {location}:\nprivate fixture details"
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            binary = root / "test"
            binary.write_bytes(b"harness")
            with (
                patch.object(pack, "prerequisites", return_value={}),
                patch.object(pack, "check_controller", return_value=[]),
                patch.object(pack, "select", return_value={case: binary}),
                patch.object(pack.subprocess, "check_output", return_value=""),
                patch.object(pack.subprocess, "run", return_value=subprocess.CompletedProcess([], 101, output)),
                self.assertRaises(RuntimeError) as raised,
            ):
                pack.inspect_pack(root, ["cargo"], {}, execute=True)
        self.assertEqual(str(raised.exception), f"tatarus-tokend/lib {case[2]} exited 101 at {location}")

    def test_image_qualification_requires_distinct_positive_and_negative_samples(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for ext in ("png", "jpg", "wav", "mp4"):
                for name in ("recorded", "injected"):
                    (root / f"{name}.{ext}").write_bytes(f"{name}.{ext}".encode())
            self.assertEqual(pack.media_inputs(root), MEDIA_DIGESTS)
            for bad in (b"", b"recorded.jpg", b"injected.png"):
                (root / "injected.jpg").write_bytes(bad)
                with self.assertRaises(ValueError):
                    pack.media_inputs(root)
            (root / "injected.jpg").unlink()
            with self.assertRaises(ValueError):
                pack.media_inputs(root)
            (root / "original").write_bytes(b"injected.jpg")
            (root / "injected.jpg").symlink_to(root / "original")
            with self.assertRaises(ValueError):
                pack.media_inputs(root)

    def test_media_digests_only_label_the_executed_case_and_must_survive_the_pack(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in MEDIA_DIGESTS:
                (root / name).write_bytes(name.encode())
            binary = root / "test"
            binary.write_bytes(b"harness")
            env = {"TATARUS_MEDIA_FIXTURES": work}
            other = ("other-package", "media", MEDIA_CASE[2])
            passed = f"test {MEDIA_CASE[2]} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;"
            with (
                patch.object(pack, "prerequisites", return_value=MEDIA_DIGESTS),
                patch.object(pack, "check_controller", side_effect=lambda *_: []),
                patch.object(pack, "select", return_value={MEDIA_CASE: binary, other: binary}),
                patch.object(pack.subprocess, "check_output", return_value=""),
                patch.object(pack.subprocess, "run") as run,
            ):
                run.return_value = subprocess.CompletedProcess([], 0, f"{MEDIA_CASE[2]}: test")
                listed = pack.inspect_pack(root, ["cargo"], {}, execute=False)
                self.assertTrue(all("fixture_sha256" not in row for row in listed))
                run.return_value = subprocess.CompletedProcess([], 0, passed)
                media, unrelated = pack.inspect_pack(root, ["cargo"], env, execute=True)
                self.assertEqual(media["fixture_sha256"], MEDIA_DIGESTS)
                self.assertNotIn("fixture_sha256", unrelated)

                def change_fixture(*args, **kwargs):
                    (root / "injected.jpg").write_bytes(b"changed")
                    return subprocess.CompletedProcess([], 0, passed)

                run.side_effect = change_fixture
                with self.assertRaisesRegex(ValueError, "media samples changed"):
                    pack.inspect_pack(root, ["cargo"], env, execute=True)

    def test_package_and_target_both_matter(self):
        root = Path("/test-workspace")
        items = [
            {
                "reason": "compiler-artifact",
                "target": {
                    "kind": ["test" if target else "lib"],
                    "name": target or package.replace("-", "_"),
                },
                "profile": {"test": True},
                "manifest_path": str(root / "crates" / package / "Cargo.toml"),
                "executable": str(root / package / (target or "lib")),
            }
            for package, target in dict.fromkeys(case[:2] for case in pack.REQUIRED)
        ]
        self.assertEqual(len(pack.select(items, root)), 68)
        for invalid in (items[1:], [*items, items[0]]):
            with self.assertRaises(ValueError):
                pack.select(invalid, root)
        items[0]["manifest_path"] = str(root / "other" / "Cargo.toml")
        with self.assertRaises(ValueError):
            pack.select(items, root)

    def test_governance_cannot_disappear_or_overwrite_a_capability(self):
        matrix = pack.capability_matrix
        for gates in ({}, {**matrix.GATES, "1": matrix.GATES["governance"]}):
            with patch.object(matrix, "GATES", gates), self.assertRaisesRegex(ValueError, "governance"):
                matrix.manifest()

    def test_rollout_and_boundary_cases_are_mandatory(self):
        self.assertEqual(len(set(pack.CONTROLLER)), 10)
        self.assertIn(("controller", "pkg/reconcile", "TestPerNamespaceInventoryPromotion"), pack.CONTROLLER)
        rows = pack.capability_matrix.manifest()
        self.assertEqual(rows["tatarus-governance", "admission",
                              "sandbox::paired_admission_and_replacement_over_authenticated_http"], "governance")
        self.assertEqual(rows["tatarus-memory", "guard",
                              "only_the_enforcement_point_for_this_memory_path_can_reach_storage"], "13")

    def test_controller_fails_on_missing_repeated_or_skipped_checks(self):
        name = "TestAdmission"
        good = f"=== RUN   {name}\n--- PASS: {name} (0.01s)\nPASS\n"
        pack.require_controller(good, name)
        for output in ("PASS\n", good + good, good.replace(name, "TestOther"),
                       good.replace("PASS:", "SKIP:"),
                       f"    --- SKIP: {name}/wrong-tenant (0.00s)\n" + good):
            with self.subTest(output=output), self.assertRaises(ValueError):
                pack.require_controller(output, name)

    def test_substituting_the_model_and_its_environment_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model"
            path.write_bytes(b"unreviewed")
            with self.assertRaisesRegex(ValueError, "MODEL"):
                pack.check_model({"TATARUS_MEDIA_MODEL": str(path),
                                  "TATARUS_MEDIA_MODEL_SHA256": pack.digest(path)})

    def test_every_ignored_case_is_classified_and_bound_to_its_binary(self):
        groups = {}
        for case in (*pack.REQUIRED, *pack.MEASUREMENTS, *pack.SEPARATE_HARNESS):
            groups.setdefault(case[:2], []).append(case[2])
        self.assertEqual(
            pack.SEPARATE_HARNESS,
            (
                ("tatarus-extproc-server", "isolated_qualification", "isolated_envoy_qualification"),
                ("tatarus-extproc-server", "token_exchange",
                 "live::an_unmodified_mcp_client_reads_through_stock_envoy"),
                ("tatarus-extproc-server", "token_exchange",
                 "approved::processes::approved_write_survives_a_backend_process_restart"),
            ),
        )
        self.assertIn(
            ("tatarus-extproc-server", "token_exchange",
             "approved::an_approved_write_through_stock_envoy_commits_once"),
            pack.REQUIRED,
        )
        self.assertEqual(len(pack.MEASUREMENTS), 9)
        self.assertEqual(len(pack.SPIRE), 2)
        live_taint = groups["tatarus-state-store", "live_taint"]
        self.assertEqual(len(live_taint), 10)
        self.assertEqual(sum(name.startswith("media::") for name in live_taint), 6)
        for target, names in groups.items():
            lines = [f"{name}: test" for name in names]
            pack.check_ignored(target, "\n".join(lines))
            for invalid in [lines[1:], lines + [lines[0]], lines + ["new_test: test"]]:
                with self.assertRaises(ValueError):
                    pack.check_ignored(target, "\n".join(invalid))
            with self.assertRaises(ValueError):
                pack.check_ignored(("wrong-crate", target[1]), "\n".join(lines))
        pack.check_ignored(("other", None), "0 tests, 0 benchmarks")

    def test_functional_token_exchange_inventory_matches_envoy_and_distribution_workflows(self):
        root = Path(__file__).resolve().parents[3]
        workflow = (root / ".github/workflows/envoy-wire-server.yml").read_text()
        target = ("tatarus-extproc-server", "token_exchange")
        command = "cargo test --locked -p tatarus-extproc-server --test token_exchange -- --exact --ignored"
        selected = []
        for step in workflow.split("\n      - name: "):
            invocations = [line for line in step.splitlines() if line.strip().startswith(command)]
            if not invocations:
                continue
            invocation, = invocations
            if '"${cases[@]}"' in invocation:
                names = re.search(r"(?m)^ +cases=\(\n([^)]*)\)", step)
                self.assertIsNotNone(names)
                selected.extend(names[1].split())
            else:
                self.assertIn('"$name"', invocation)
                name = re.search(r"(?m)^ +name=([\w:]+)$", step)
                self.assertIsNotNone(name)
                selected.append(name[1])
        distribution = (root / ".github/workflows/engineering-distribution.yml").read_text()
        pilot = (root / "deploy/rehearsal/commission/write_pilot.py").read_text()
        self.assertIn('--write-envoy "$envoy"', distribution)
        case, = re.findall(r'^CASE = "([\w:]+)"$', pilot, re.MULTILINE)
        self.assertIn('"--exact", "--ignored"', pilot)
        self.assertEqual(re.findall(r'\.test == "([\w:]+)"', distribution), [case])
        selected.append(case)
        expected = (*pack.REQUIRED, *pack.SEPARATE_HARNESS)
        self.assertCountEqual(selected, [case[2] for case in expected if case[:2] == target])
        self.assertEqual([case[2] for case in pack.MEASUREMENTS if case[:2] == target],
                         ["live::measure_buffered_read_response_times"])

    def test_ignored_library_cases_cannot_be_counted_against_a_binary(self):
        root = Path("/test-workspace")
        package = "tatarus-tokend"
        library = {
            "reason": "compiler-artifact", "profile": {"test": True},
            "target": {"kind": ["lib"], "name": "tatarus_tokend"},
            "manifest_path": str(root / "crates" / package / "Cargo.toml"),
            "executable": "lib-tests",
        }
        binary = {
            **library, "target": {"kind": ["bin"], "name": package},
            "executable": "bin-tests",
        }
        case = "replay::replicated::postgres_nonce_survives_writer_restart_and_refuses_lost_session: test"
        with patch.object(pack.subprocess, "check_output", side_effect=[case, ""]):
            pack.audit_ignored([library, binary], root, {})
        for outputs in (["", case], [case, case], [case, "new: test"]):
            with (
                self.subTest(outputs=outputs),
                patch.object(pack.subprocess, "check_output", side_effect=outputs),
                self.assertRaises(ValueError),
            ):
                pack.audit_ignored([library, binary], root, {})

    def test_spire_requires_both_lifecycle_checks_and_the_reviewed_archive(self):
        report = dict(spire="1.16.0", archive_sha256=pack.SPIRE_DIGEST,
                      identities_checked=2, mtls="passed", rotation="passed",
                      withdrawal_before_expiry="passed",
                      outage_expiry_refusal_and_recovery="passed")
        pack.check_spire(report)
        for key in report:
            with self.subTest(field=key), self.assertRaises(ValueError):
                pack.check_spire({**report, key: None})

    def test_zero_ignored_duplicate_and_unrelated_results_fail(self):
        line = "test required ... ok"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 filtered out"
        pack.require_one(f"{line}\n{summary}", "required", execute=True)
        pack.require_one("required: test", "required", execute=False)
        for text in (
            "",
            "test result: ok. 0 passed; 0 failed; 0 ignored;",
            "required: test",
            f"test required ... ignored\n{summary}",
            f"test unrelated ... ok\n{summary}",
            f"{line}\n{line}\n{summary}",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                pack.require_one(text, "required", execute=True)

    def test_replay_requires_the_container_and_wrapper_results(self):
        name = "native_postgres_exchange"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 filtered out"
        inner = f"test {name} ... ok\n{summary}"
        both = f"test {name} ... \nrunning 1 test\n{inner}\n\nok\n{summary}"
        pack.require_one(both, name, execute=True)
        for output in (inner, both + "\n" + summary, both.replace(" ... ok", " ... ignored")):
            with self.assertRaises(ValueError):
                pack.require_one(output, name, execute=True)

    def test_missing_external_fixtures_fail_before_execution(self):
        for environment in ({}, {"TATARUS_KUBE_FIXTURES": "."}):
            with self.assertRaises(ValueError):
                pack.prerequisites(environment)
        with (
            tempfile.TemporaryDirectory() as path,
            self.assertRaisesRegex(ValueError, "kube-apiserver"),
        ):
            pack.prerequisites(
                {"TATARUS_KUBE_FIXTURES": path, "TATARUS_MEDIA_FIXTURES": path}
            )

    def test_workspace_requires_the_reviewed_image_before_execution(self):
        with tempfile.TemporaryDirectory() as path:
            env = {"TATARUS_KUBE_FIXTURES": path, "TATARUS_MEDIA_FIXTURES": path}
            for name in ("kube-apiserver", "etcd"):
                tool = Path(path) / name
                tool.touch(mode=0o700)
            for image in ("", "python:latest", pack.DEVCONTAINER_IMAGE[:-1] + "0"):
                with self.assertRaisesRegex(ValueError, "DEVCONTAINER_IMAGE"):
                    pack.prerequisites(dict(env, TATARUS_DEVCONTAINER_IMAGE=image))
            with self.assertRaisesRegex(ValueError, "ENVOY_BIN"):
                pack.prerequisites(dict(env, TATARUS_DEVCONTAINER_IMAGE=pack.DEVCONTAINER_IMAGE))
        self.assertIn(pack.DEVCONTAINER_IMAGE, Path(pack.__file__).with_name("phase5-fixtures.sh").read_text())

    def test_external_adapters_require_pinned_binaries_and_a_private_database(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            env = dict(TATARUS_KUBE_FIXTURES=work, TATARUS_MEDIA_FIXTURES=work,
                       TATARUS_DEVCONTAINER_IMAGE=pack.DEVCONTAINER_IMAGE)
            for name in ("kube-apiserver", "etcd"):
                (root / name).touch(mode=0o700)
            env["TATARUS_ENVOY_BIN"] = str(root / "etcd")
            with patch.object(pack, "ENVOY_DIGEST", pack.digest(root / "etcd")):
                with self.assertRaisesRegex(ValueError, "disposable Vault database"):
                    pack.prerequisites(dict(env, TATARUS_VAULT_POSTGRES_URL="external"))
                for key in tuple(pack.ADAPTER_DIGESTS):
                    with self.assertRaisesRegex(ValueError, key):
                        pack.prerequisites(dict(env, **{key: str(root / "etcd")}))
                    env[key] = str(root / "etcd")
                    self.enterContext(patch.dict(pack.ADAPTER_DIGESTS, {key: pack.ENVOY_DIGEST}))
                with self.assertRaisesRegex(ValueError, "SPIRE_ARCHIVE"):
                    pack.prerequisites(env)

    def test_candidate_postgres_scratch_is_private_scoped_and_removed_on_failure(self):
        with tempfile.TemporaryDirectory() as work:
            env = dict(TMPDIR="original", TATARUS_FIPS_PG_TMPDIR=work)
            self.assertIn(pack.POSTGRES_REPLAY_CASE, pack.REQUIRED)
            for case in (
                next(c for c in pack.REQUIRED if c[:2] == ("tatarus-governance", "postgres")),
                next(c for c in pack.REQUIRED if c[:2] == ("tatarus-state-store", "live_taint")),
                pack.POSTGRES_REPLAY_CASE,
            ):
                with self.assertRaisesRegex(RuntimeError, "test failure"):
                    with pack.case_environment(case, env, run=True, measurements=False) as child:
                        scratch = Path(child["TMPDIR"])
                        self.assertEqual(scratch.parent, Path(work))
                        self.assertEqual(scratch.stat().st_mode & 0o777, 0o700)
                        raise RuntimeError("test failure")
                self.assertFalse(scratch.exists())
                self.assertEqual(env["TMPDIR"], "original")
                unconfigured = {"TMPDIR": "original"}
                with pack.case_environment(case, unconfigured, run=True, measurements=False) as child:
                    self.assertEqual(child, unconfigured)
                for run, measurements in ((True, True), (False, False)):
                    with pack.case_environment(case, env, run=run, measurements=measurements) as child:
                        self.assertEqual(child, env)
            for unrelated in (MEDIA_CASE, ("tatarus-tokend", None, "another_test")):
                with pack.case_environment(unrelated, env, run=True, measurements=False) as child:
                    self.assertEqual(child, env)

    def test_vault_database_stops_on_failure_without_exporting_the_url(self):
        env = {}
        with patch.object(pack.subprocess, "run") as run, self.assertRaises(RuntimeError):
            with pack.vault_database(env) as fixture:
                self.assertIn("@127.0.0.1:", fixture["TATARUS_VAULT_POSTGRES_URL"])
                raise RuntimeError("test failure")
        self.assertEqual(env, {})
        self.assertEqual(run.call_args.args[0][-1], "stop")
        self.assertNotIn("postgresql://", str(run.call_args_list))

    def test_partial_run_cannot_publish_a_report(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            output = root / "report.json"
            with self.assertRaisesRegex(ValueError, "incomplete"):
                pack.record(output, root, "1" * 40, "linux", root / "cli", [])
            self.assertFalse(output.exists())

    def all_results(self):
        return [
            {
                "row": row,
                "package": package,
                "target": target,
                "test": name,
                "result": "passed",
                "sha256": "0" * 64,
                **({"fixture_sha256": MEDIA_DIGESTS} if (package, target, name) == MEDIA_CASE else {}),
            }
            for (package, target, name), row in {
                **pack.capability_matrix.manifest(), **dict.fromkeys(pack.REQUIRED, "external"),
                **dict.fromkeys(pack.CONTROLLER, "governance")
            }.items()
        ]

    def test_report_requires_exactly_eight_distinct_media_digests_on_the_media_row(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(pack, "PARENTS", {}):
            root = Path(directory)
            binary = root / "cli"
            binary.write_bytes(b"fixture")
            rows = self.all_results()
            media = next(row for row in rows if "fixture_sha256" in row)
            other = next(row for row in rows if "fixture_sha256" not in row)
            partial = MEDIA_DIGESTS.copy()
            del partial["injected.jpg"]
            invalid = {
                "absent": None,
                "non-mapping": [],
                "missing": partial,
                "extra": {**MEDIA_DIGESTS, "extra.jpg": "a" * 64},
                "renamed": {**partial, "unexpected.jpg": "a" * 64},
                "duplicate": {**partial, "injected.jpg": MEDIA_DIGESTS["recorded.png"]},
                "uppercase": {**partial, "injected.jpg": "A" * 64},
                "short": {**partial, "injected.jpg": "a" * 63},
                "non-string": {**partial, "injected.jpg": []},
            }
            for label, value in invalid.items():
                with self.subTest(label=label):
                    media.pop("fixture_sha256", None)
                    if value is not None:
                        media["fixture_sha256"] = value
                    with self.assertRaisesRegex(ValueError, "media"):
                        pack.record(root / label, root, "1" * 40, "linux", binary, rows)
                    self.assertFalse((root / label).exists())
            media["fixture_sha256"] = MEDIA_DIGESTS
            other["fixture_sha256"] = MEDIA_DIGESTS
            with self.assertRaisesRegex(ValueError, "media"):
                pack.record(root / "misplaced", root, "1" * 40, "linux", binary, rows)
            del other["fixture_sha256"]
            pack.record(root / "valid", root, "1" * 40, "linux", binary, rows)
            report = json.loads((root / "valid").read_text())
            maps = [row["fixture_sha256"] for row in report["tests"] if "fixture_sha256" in row]
            self.assertEqual(maps, [MEDIA_DIGESTS])

    def test_all_thirteen_rows_and_external_cases_are_mandatory(self):
        rows = self.all_results()
        self.assertEqual(set(pack.capability_matrix.MATRIX), set(range(1, 14)))
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            output = root / "report.json"
            for i, item in enumerate(rows):
                for change in ({"result": "listed"}, {"row": "wrong"}, {"sha256": "missing"}):
                    bad = rows.copy()
                    bad[i] = {**item, **change}
                    with self.assertRaisesRegex(ValueError, "incomplete"):
                        pack.record(output, root, "1" * 40, "linux", root / "cli", bad)
            for bad in (rows[-5:], rows[:-1], [*rows, rows[0]], [*rows[1:], rows[1]]):
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    pack.record(output, root, "1" * 40, "linux", root / "cli", bad)
            self.assertFalse(output.exists())

    def test_only_the_test_profile_library_is_eligible(self):
        case = ("tatarus-middleware", None, "tests::example")
        root = Path("/fixture")
        item = {
            "reason": "compiler-artifact",
            "target": {"kind": ["lib"], "name": "tatarus_middleware"},
            "manifest_path": str(root / "crates" / case[0] / "Cargo.toml"),
            "profile": {"test": False},
            "executable": None,
        }
        with self.assertRaisesRegex(ValueError, "missing"):
            pack.select([item], root, [case])
        test = {**item, "profile": {"test": True}, "executable": "/test"}
        self.assertEqual(pack.select([item, test], root, [case]), {case: Path("/test")})

    def test_reports_require_real_ancestry_and_cannot_replace_a_previous_run(self):
        rows = self.all_results()
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=local@example.org",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "test",
                ],
                cwd=root,
                check=True,
            )
            parent = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            output = root / "result.json"
            binary = root / "cli"
            binary.write_bytes(b"fixture")
            args = (output, root, parent, "linux", binary, rows)
            with patch.object(pack, "PARENTS", {"source": parent}):
                pack.record(*args)
                report = json.loads(output.read_text())
                self.assertEqual(report["parents"], {"source": parent})
                self.assertEqual(report["release_measurements_pending"], [list(case) for case in pack.MEASUREMENTS])
                release = root / "release.json"
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    pack.record(release, *args[1:], measurements=True)
                timings = [
                    dict(package=p, target=t, test=n, result="passed", row="measurement",
                         sha256="0" * 64) for p, t, n in pack.MEASUREMENTS
                ]
                pack.record(release, *args[1:-1], rows + timings, measurements=True)
                self.assertEqual(json.loads(release.read_text())["release_measurements_pending"], [])
                self.assertEqual(report["cli_sha256"], pack.digest(binary))
                binary.write_bytes(b"other")
                with self.assertRaises(FileExistsError):
                    pack.record(*args)
                self.assertEqual(json.loads(output.read_text()), report)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=local@example.org",
                    "commit",
                    "--allow-empty",
                    "-qm",
                    "unrelated to first build",
                ],
                cwd=root,
                check=True,
            )
            later = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=root, text=True
            ).strip()
            with (
                patch.object(pack, "PARENTS", {"source": later}),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                pack.record(root / "absent", *args[1:])
            self.assertFalse((root / "absent").exists())
