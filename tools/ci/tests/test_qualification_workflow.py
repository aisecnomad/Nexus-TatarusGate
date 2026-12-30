"""Read window input is a bounded decimal string at both workflow boundaries."""

import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[3] / ".github/workflows"
CALLER = (WORKFLOWS / "test-environment-qualification.yml").read_text()
BUILDER = (WORKFLOWS / "engineering-distribution.yml").read_text()


class ReadDiagnostics(unittest.TestCase):
    def test_owner_preflight_uses_runner_identity_and_rejects_untrusted_dispatches(self):
        preflight, diagnostics = CALLER.split("\n  diagnostics:\n", 1)
        self.assertIn("    needs: preflight\n", diagnostics)
        self.assertNotIn("uses:", preflight)
        script = textwrap.dedent(preflight.split("        run: |\n", 1)[1])
        owner = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REPOSITORY": "aisecnomad/Nexus-TatarusGate",
            "GITHUB_REPOSITORY_ID": "1481738990",
            "GITHUB_REPOSITORY_OWNER": "aisecnomad",
            "GITHUB_REPOSITORY_OWNER_ID": "193167434",
            "GITHUB_ACTOR": "aisecnomad",
            "GITHUB_ACTOR_ID": "193167434",
            "GITHUB_TRIGGERING_ACTOR": "aisecnomad",
        }

        def accepted(env):
            result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                    env=env, capture_output=True, timeout=5, check=False)
            return result.returncode == 0

        self.assertTrue(accepted(owner))
        self.assertTrue(accepted(dict(owner, GITHUB_REF="refs/heads/test-environment/candidate")))
        self.assertTrue(accepted(dict(owner, GITHUB_TRIGGERING_ACTOR_ID="193167434")))
        for key in owner:
            with self.subTest(missing=key):
                self.assertFalse(accepted({k: v for k, v in owner.items() if k != key}))
        for key, value in (
            ("GITHUB_ACTOR_ID", "1"), ("GITHUB_ACTOR", "another-user"),
            ("GITHUB_TRIGGERING_ACTOR", "another-user"), ("GITHUB_TRIGGERING_ACTOR_ID", "1"),
            ("GITHUB_TRIGGERING_ACTOR_ID", ""), ("GITHUB_REF_PROTECTED", "false"),
            ("GITHUB_REF", "refs/heads/feature"), ("GITHUB_REF", "refs/tags/test-environment/candidate"),
            ("GITHUB_REPOSITORY_ID", "1"), ("GITHUB_REPOSITORY_OWNER_ID", "1"),
            ("GITHUB_REPOSITORY", "elsewhere/Nexus-TatarusGate"), ("GITHUB_EVENT_NAME", "pull_request"),
        ):
            with self.subTest(changed=key, value=value):
                self.assertFalse(accepted({**owner, key: value}))

    def test_string_input_is_preserved_until_argparse(self):
        for source in (CALLER, BUILDER):
            declaration = source.split("      sample_minutes:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("type: string", declaration)
            self.assertIn("default: '0'", declaration)
        self.assertIn("sample_minutes: ${{ inputs.sample_minutes }}", CALLER)
        self.assertIn('--sample-minutes "$SAMPLE_MINUTES"', BUILDER)
        self.assertNotIn("10#$SAMPLE_MINUTES", BUILDER)

    def test_reusable_workflow_checks_the_window_before_building(self):
        first = BUILDER.split("    steps:\n", 1)[1].split("      - uses: actions/checkout", 1)[0]
        self.assertIn("if: inputs.read_diagnostics", first)
        self.assertIn("SAMPLE_MINUTES: ${{ inputs.sample_minutes }}", first)
        self.assertIn("CLAIM_DIAGNOSTICS: ${{ inputs.claim_diagnostics }}", first)
        script = textwrap.dedent(first.split("        run: |\n", 1)[1])
        valid = ("0", "2", "59", "60", *(f"0{n}" for n in range(10)))
        for value in (*valid, "61", "90", "-1", "+0", "1.5", "1e1", "0\n",
                      " 1", "", "000", "18446744073709551616", "9" * 4096):
            for other in ("true", "false"):
                with self.subTest(value=value[:24], other=other):
                    result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                            env={"SAMPLE_MINUTES": value, "CLAIM_DIAGNOSTICS": other},
                                            capture_output=True, timeout=5, check=False)
                    self.assertEqual(result.returncode == 0, other == "false" and value in valid)

    def test_only_validated_successful_diagnostics_are_retained(self):
        for mode in ("read", "claim"):
            part = BUILDER.split(f"      - name: Retain only public {mode} diagnostics", 1)[1]
            step = part.split("\n      - ", 1)[0]
            self.assertIn("success() && inputs." + mode + "_diagnostics", step)
            self.assertIn("if-no-files-found: error", step)
            self.assertEqual([line.strip() for line in step.splitlines() if "/qualification/" in line],
                             ["${{ runner.temp }}/qualification/" + name
                              for name in ("commissioned-read.json", "run-report.json")])

    def test_report_matches_the_requested_window_and_build_before_upload(self):
        validation = "      - name: Match the diagnostic window and build"
        for mode in ("read", "claim"):
            self.assertLess(BUILDER.index(validation), BUILDER.index(f"      - name: Retain only public {mode} diagnostics"))
        step = BUILDER.split(validation, 1)[1].split("\n      - name:", 1)[0]
        self.assertIn("if: inputs.read_diagnostics || inputs.claim_diagnostics", step)
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = root / "qualification"
            reports.mkdir()
            sha = "f" * 40
            build = {"success": True, "source_commit": sha, "release_authorized": False,
                     "distribution_sha256": "d" * 64, "chart_sha256": "c" * 64}
            (root / "commissioned-read.json").write_text(json.dumps(dict(build, run_id="123")))
            receipt = dict(build, audit_export_confirmed=True, scope="diagnostic", profile="test-environment")
            sample = {"root_status": 200, "gateway_status": 200, "record_id_matched": True, "record_content_matched": True}
            report = {"candidate": {"commit": sha}, "scope": "diagnostic", "profile": "test-environment",
                      "release_authorized": False, "accepted_claims": 0, "cluster_inventory_checked": True,
                      "connector_isolation_checked": True,
                      "claims": {f"RC-{n}": {"status": "open"} for n in range(1, 11)}}

            def check(minutes, *, claims=False, expected=True):
                (reports / "commissioned-read.json").write_text(json.dumps(receipt))
                (reports / "run-report.json").write_text(json.dumps(report))
                env = {"GITHUB_SHA": sha, "GITHUB_RUN_ID": "123", "RUNNER_TEMP": tmp,
                       "GITHUB_STEP_SUMMARY": str(root / "summary"), "CLAIM_DIAGNOSTICS": str(claims).lower(),
                       "SAMPLE_MINUTES": minutes}
                result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script],
                                        env=env, capture_output=True, timeout=5, check=False)
                self.assertEqual(result.returncode == 0, expected, result.stderr)

            for minutes in ("60", "08", "2", "0"):
                report["read_samples"] = [{"offset_ns": n * 60_000_000_000, "read": sample}
                                          for n in range(int(minutes) + 1)]
                check(minutes)
            check("2", expected=False)
            check("0", claims=True, expected=False)
            drill = {"scope": "acknowledgements-only", "minutes": 60, "timing_samples": 60,
                     "acknowledgements": 60, "elapsed_ns": 3_600_000_000_000, "sequences": list(range(1, 61))}
            policy = {"floor_sha256": "1" * 64}
            denied = {"success": True, "installed_policy": policy, "audit_export": {"root_mint_only": True},
                      "read": {"reason": "policy_denied", "stage": "gate5", "gateway_status": 403}}
            publication = dict(policy, corpus="synthetic", results={
                "unchanged": "signed", "weaker_probe": "probe", "weaker_corpus": "recorded_input",
                "weaker_structure": "subsumption"})
            build.update(service_image="test-image", installed_policy=policy, evaluation_error_refused=True, floor_denial_control=denied,
                         publication=publication, run_id="123")
            (root / "commissioned-read.json").write_text(json.dumps(build))
            receipt.update(policy)
            authority = {"grant_refused": True, "unknown_ticket_refused": True}
            receipt["write_authority"] = authority.copy()
            for name, item in report["claims"].items():
                item["evidence_check"] = "receipt-adapters-disabled" if name == "RC-9" else "missing-index"
            inventory = {"profile": "test-environment", "nodes": 3, "log_replica_nodes": 3, "workloads": 8,
                         "containers": 18, "deployment_sha256": "2" * 64}
            report["candidate"]["deployment_sha256"] = inventory["deployment_sha256"]
            report["installation"] = inventory
            candidate = report["candidate"]
            pins = {"record_sha256": "7" * 64}
            cases = []
            for claim in ("RC-2", "RC-3"):
                report["claims"][claim]["evidence_check"] = "missing-index"
                proposal = {"schema": "tatarus.machine-proposal.v1", "claim": claim,
                            "producer": "ci-collector", "status": "proposed",
                            "profile": "test-environment", "candidate": candidate,
                            "capture_sha256": "3" * 64, "release_authorized": False}
                cases.append({"claim": claim, "candidate": candidate, "profile": "test-environment",
                              "proposal": proposal, "capture_sha256": proposal["capture_sha256"],
                              "proposal_sha256": "4" * 64,
                              "observations": policy, "cluster": pins, "release_authorized": False})
            rehearsal = {"claim": "RC-8", "accepted": False, "scope": "rehearsal", "custody": "same-host",
                         "release_authorized": False, "review": policy}
            report["policy_review"] = {"schema": "tatarus.test-environment-review.v1", "profile": "test-environment",
                                       "release_authorized": False, "candidate": candidate, "installation": inventory,
                                       "conformance": {"commit": sha, "image": "test-image"}, "checks": cases,
                                       "publication_rehearsal": rehearsal}
            probes = {"probes": 60, "unauthorized": 58, "allowed": 1, "other": 1}
            wal = {"scope": "single-wal-pause", "replicas_exercised": 3, "reads_during_pause": 2,
                   "reads_after_resume": 3}
            report["claim_diagnostics"] = {"annotation_refused": True, "revocation": drill,
                                           "write_authority": authority,
                                           "gateway_after_ack": probes, "wal_failover": wal}
            check("0", claims=True)
            check("0", expected=False)
            for data, key, value in ((drill, "timing_samples", 59), (drill, "sequences", [1] * 60),
                                     (receipt, "chart_sha256", "a" * 64), (receipt, "audit_export_confirmed", False),
                                     (receipt, "profile", "production"), (receipt, "release_authorized", True),
                                     (inventory, "containers", 17), (inventory, "deployment_sha256", "3" * 64),
                                     (authority, "grant_refused", 1), (authority, "unknown_ticket_refused", False),
                                     (receipt, "write_authority", {}), (probes, "unauthorized", 60), (probes, "allowed", True),
                                     (wal, "replicas_exercised", 2), (wal, "reads_during_pause", 4),
                                     (receipt, "floor_sha256", "e" * 64),
                                     (cases[0], "cluster", {}), (cases[1], "capture_sha256", "e" * 64),
                                     (cases[0], "proposal_sha256", "not-a-sha256"),
                                     (cases[0]["proposal"], "status", "pass"),
                                     (cases[0]["proposal"], "profile", "production"),
                                     (cases[0]["proposal"], "release_authorized", True),
                                     (cases[1], "candidate", {}), (rehearsal, "accepted", True),
                                     (report["claims"]["RC-2"], "evidence_check", "receipt-adapters-disabled"),
                                     (report, "claims", {}), (report, "accepted_claims", 1),
                                     (report, "release_authorized", True), (sample, "gateway_status", 403),
                                     (report["read_samples"][0], "offset_ns", 60_000_000_000)):
                with self.subTest(field=key):
                    previous, data[key] = data[key], value
                    check("0", claims=True, expected=False)
                    data[key] = previous
