"""Keep the independent runtime argv model aligned with the rendered chart."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

import yaml

import chart_runtime_args


ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "tatarusgate"
HELM = os.environ.get("HELM") or shutil.which("helm")


def merge(left: dict, right: dict) -> dict:
    result = copy.deepcopy(left)
    for key, value in right.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class ExpectedRuntimeArgs(unittest.TestCase):
    def setUp(self):
        self.base = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
        self.fixture = yaml.safe_load((CHART / "ci" / "render-values.yaml").read_text(encoding="utf-8"))

    def render(self, overrides: dict) -> tuple[dict, dict[str, dict[str, list[str]]]]:
        if not HELM:
            self.skipTest("helm is required for chart argument comparison")
        supplied = merge(self.fixture, overrides)
        values = merge(self.base, supplied)
        run = subprocess.run(
            [HELM, "template", "r1a", str(CHART), "--namespace", "tatarus-system",
             "--kube-version", "1.35.0", "-f", "-"],
            input=json.dumps(supplied), capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        rendered = {}
        for item in yaml.safe_load_all(run.stdout):
            if not item or item.get("kind") not in ("Deployment", "StatefulSet"):
                continue
            name = item["metadata"]["name"]
            role = name.removeprefix("r1a-")
            if role not in ("gateway", "processor", "connector", "tokend", "revocation",
                            "wal-0", "wal-1", "wal-2"):
                continue
            spec = item["spec"]["template"]["spec"]
            rendered[role] = {part["name"]: part["args"]
                              for field in ("initContainers", "containers")
                              for part in spec.get(field, [])}
        self.assertEqual(set(rendered), {"gateway", "processor", "connector", "tokend",
                                         "revocation", "wal-0", "wal-1", "wal-2"})
        return values, rendered

    def test_every_qualified_container_matches_chart_render(self):
        variants = (
            {},
            {"evaluationAdapters": False, "securityAdaptersConfig": "adapters.json",
             "revocationJournalBudget": "history.json",
             "securitySidecars": {"enabled": True, "opaImage": self.base["images"]["opa"],
                                  "opaConfigMap": "opa-config", "ledgerConfigMap": "ledger-config",
                                  "ledgerSecret": "ledger-keys", "ledgerDataClaim": "ledger-data",
                                  "ledgerHeadClaim": "ledger-head"}},
            {"bootstrap": {"backend": True, "revocation": True, "notAfter": 4102444800000}},
            {"grantCounter": {"mode": "dir"}, "refreshWorkingCertificates": True,
             "processorWalPkcs11Config": "wal-signer.json", "revocationDrillTiming": True,
             "testEnvironmentPublicationCheck": True,
             "testEnvironmentDelegationCheck": True,
             "tokend": {"approvalDesk": {"enabled": True, "allowProcessorIntake": True,
                                         "ceremonyCallers": {
                                             "namespaceLabels": {"kubernetes.io/metadata.name": "desk-ceremony"},
                                             "podLabels": {"app": "ceremony"}}}},
             "externalDependencies": {"notifier": {
                 "namespaceLabels": {"kubernetes.io/metadata.name": "notifications"},
                 "podLabels": {"app": "notifier"}, "port": 8443}}},
            {"grantCounter": {"mode": "postgres", "postgresConfig": "counter.json"}},
            {"processor": {"writeAuthority": {
                "enabled": True, "port": 9444,
                "approvalOrigin": "https://approve.example.org",
                "approvalRpId": "approve.example.org",
                "taskGrantSpiffeIds": [
                    "spiffe://tatarus.example/ns/grants/sa/issuer",
                    "spiffe://tatarus.example/ns/grants/sa/other",
                ],
                "writeCeremonySpiffeIds": ["spiffe://tatarus.example/ns/agents/sa/agent"],
                "taskGrantCallers": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"},
                    "podLabels": {"app": "task-grant-issuer"},
                },
                "writeCeremonyCallers": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                    "podLabels": {"app": "agent"},
                },
            }},
             "tokend": {"approvalDesk": {
                 "enabled": True, "port": 8444, "allowProcessorIntake": True,
                 "ceremonyCallers": {
                     "namespaceLabels": {"kubernetes.io/metadata.name": "desk-ceremony"},
                     "podLabels": {"app": "ceremony"},
                 },
             }},
             "externalDependencies": {"notifier": {
                 "namespaceLabels": {"kubernetes.io/metadata.name": "notifications"},
                 "podLabels": {"app": "notifier"}, "port": 8443,
             }}},
            {"securityAdaptersConfig": "adapters.json", "evaluationAdapters": False},
        )
        for variant in variants:
            with self.subTest(variant=variant):
                values, rendered = self.render(variant)
                for role, containers in rendered.items():
                    for container, actual in containers.items():
                        self.assertEqual(chart_runtime_args.expected(role, container, values, "r1a"),
                                         actual, f"{role}/{container}")

    def test_processor_wal_and_backend_bootstrap_mutations_do_not_match(self):
        values, rendered = self.render({})
        processor = rendered["processor"]["processor"]
        mutated = processor.copy()
        del mutated[-4:]
        self.assertNotEqual(mutated, chart_runtime_args.expected("processor", "processor", values, "r1a"))
        self.assertIn(["--wal-replica", "r1a-wal-2:8443=" + values["identities"]["wal"][2]],
                      [processor[index:index + 2] for index in range(len(processor) - 1)])

        backend = rendered["connector"]["backend"]
        mutated = backend + ["--bootstrap-seed", "/seed/records.json",
                             "--bootstrap-not-after", "4102444800000"]
        self.assertNotEqual(mutated, chart_runtime_args.expected("connector", "backend", values, "r1a"))
        self.assertNotIn("--bootstrap-seed", backend)

    def test_unknown_roles_and_containers_fail_closed(self):
        values = merge(self.base, self.fixture)
        for role, container in (("unknown", "processor"), ("processor", "backend"),
                                ("connector", "stage-opa-socket")):
            with self.subTest(role=role, container=container), self.assertRaises(ValueError):
                chart_runtime_args.expected(role, container, values, "r1a")
        bad_grant = copy.deepcopy(values)
        bad_grant["grantCounter"] = {"mode": "sqlite"}
        for container in ("stage-inputs", "processor"):
            with self.subTest(grant_container=container), self.assertRaisesRegex(ValueError, "grantCounter.mode"):
                chart_runtime_args.expected("processor", container, bad_grant, "r1a")
        bad_adapters = copy.deepcopy(values)
        bad_adapters["securityAdaptersConfig"] = ["unexpected"]
        with self.assertRaisesRegex(ValueError, "securityAdaptersConfig"):
            chart_runtime_args.expected("processor", "processor", bad_adapters, "r1a")
        bad_version = copy.deepcopy(values)
        bad_version["walAccess"]["version"] = 0
        with self.assertRaisesRegex(ValueError, "positive integer"):
            chart_runtime_args.expected("processor", "processor", bad_version, "r1a")


if __name__ == "__main__":
    unittest.main()
