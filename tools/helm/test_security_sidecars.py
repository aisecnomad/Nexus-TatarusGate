"""Render opt-in security services and pin their UID, storage and socket boundaries."""

from __future__ import annotations

import argparse
import sys
import unittest

import test_chart as chart


OPA_IMAGE = "registry.invalid/verified/opa@sha256:" + "a6" * 32


def armed() -> dict:
    return {
        "images": {"opa": OPA_IMAGE},
        "evaluationAdapters": False,
        "securityAdaptersConfig": "security-adapters.json",
        "securitySidecars": {
            "enabled": True,
            "opaImage": OPA_IMAGE,
            "opaConfigMap": "r1a-opa-config",
            "ledgerConfigMap": "r1a-ledger-config",
            "ledgerSecret": "r1a-ledger-keys",
            "ledgerDataClaim": "r1a-ledger-data",
            "ledgerHeadClaim": "r1a-ledger-head",
        },
    }


def processor(documents: list[dict]) -> dict:
    workload, = (item for item in documents if item["kind"] == "StatefulSet"
                 and item["metadata"]["name"] == "r1a-processor")
    return workload["spec"]["template"]["spec"]


def named(items: list[dict]) -> dict[str, dict]:
    return {item["name"]: item for item in items}


class SecuritySidecars(unittest.TestCase):
    def test_default_chart_does_not_add_security_processes_or_mounts(self):
        pod = processor(chart.render())
        self.assertEqual(pod["securityContext"]["fsGroup"], 10011)
        self.assertEqual(set(named(pod["containers"])), {"processor"})
        self.assertEqual(set(named(pod["initContainers"])), {"stage-inputs"})
        self.assertFalse({"opa-socket", "ledger-socket", "ledger-data", "ledger-head"}
                         & named(pod["volumes"]).keys())
        runtime = named(named(pod["containers"])["processor"]["volumeMounts"])["state"]
        self.assertEqual(runtime, {"name": "state", "mountPath": "/var/lib/tatarus/private",
                                   "subPath": "private"})
        staged = named(named(pod["initContainers"])["stage-inputs"]["volumeMounts"])["state"]
        self.assertEqual(staged, {"name": "state", "mountPath": "/var/lib/tatarus"})

    def test_armed_processor_resumes_accounting_without_automatic_reinitialization(self):
        pod = processor(chart.render({"evaluationAdapters": False,
                                      "securityAdaptersConfig": "security-adapters.json"}))
        args = named(pod["containers"])["processor"]["args"]
        self.assertEqual(args[args.index("--accounting-dir") + 1],
                         "/var/lib/tatarus/private/accounting")
        self.assertNotIn("--initialize-accounting", args)
        self.assertNotIn("--evaluation-adapters", args)
        self.assertEqual(pod["securityContext"]["fsGroup"], 12001)
        state = named(named(pod["containers"])["processor"]["volumeMounts"])["state"]
        self.assertEqual((state["mountPath"], state["subPath"]),
                         ("/var/lib/tatarus/private", "private"))
        staging = named(pod["initContainers"])["stage-inputs"]["args"]
        self.assertIn("0700:/var/lib/tatarus/private/accounting", staging)
        # Budget configuration must not accidentally control unrelated role
        # arguments, such as the complete WAL membership or task grant store.
        self.assertEqual(args.count("--wal-replica"), 3)

    def test_processor_opa_and_ledger_use_distinct_uids_and_lockdown(self):
        pod = processor(chart.render(armed()))
        containers = named(pod["containers"])
        self.assertEqual(set(containers), {"processor", "opa", "ledger"})
        uids = {name: value.get("securityContext", {}).get(
            "runAsUser", pod["securityContext"]["runAsUser"])
            for name, value in containers.items()}
        self.assertEqual(uids, {"processor": 10011, "opa": 10018, "ledger": 10019})
        # Kubelet applies this group and setgid to each volume root before
        # staging. The private socket children inherit the shared group.
        self.assertEqual(pod["securityContext"]["fsGroup"], 12001)
        self.assertEqual(pod["securityContext"]["supplementalGroups"], [12001])
        self.assertFalse(pod["automountServiceAccountToken"])
        for name in ("opa", "ledger"):
            context = containers[name]["securityContext"]
            self.assertEqual(context["runAsGroup"], 12001)
            self.assertFalse(context["allowPrivilegeEscalation"])
            self.assertTrue(context["readOnlyRootFilesystem"])
            self.assertEqual(context["capabilities"]["drop"], ["ALL"])
        init = named(pod["initContainers"])
        self.assertEqual(init["stage-opa"]["securityContext"]["runAsUser"], 10018)
        self.assertEqual(init["stage-ledger"]["securityContext"]["runAsUser"], 10019)
        for name in ("stage-opa", "stage-ledger"):
            self.assertEqual(init[name]["securityContext"]["runAsGroup"], 12001)

    def test_processor_can_connect_but_cannot_replace_sidecar_sockets_or_read_keys(self):
        containers = named(processor(chart.render(armed()))["containers"])
        mounts = {name: named(value["volumeMounts"]) for name, value in containers.items()}
        for volume, destination in (("opa-socket", "/run/opa/private"),
                                    ("ledger-socket", "/run/ledger/private")):
            self.assertTrue(mounts["processor"][volume]["readOnly"])
            self.assertEqual(mounts["processor"][volume]["mountPath"], destination)
            self.assertEqual(mounts["processor"][volume]["subPath"], "private")
        self.assertFalse({"opa-private", "opa-source", "ledger-private", "ledger-source",
                          "ledger-secret", "ledger-data", "ledger-head"}
                         & mounts["processor"].keys())
        self.assertEqual(set(mounts["opa"]), {"opa-private", "opa-socket"})
        self.assertEqual(set(mounts["ledger"]),
                         {"ledger-private", "ledger-socket", "ledger-data", "ledger-head"})
        self.assertFalse(mounts["opa"]["opa-socket"].get("readOnly", False))
        self.assertFalse(mounts["ledger"]["ledger-socket"].get("readOnly", False))
        for role, volume, destination in (
            ("opa", "opa-socket", "/run/opa/private"),
            ("ledger", "ledger-socket", "/run/ledger/private"),
            ("ledger", "ledger-data", "/var/lib/ledger/data/private"),
            ("ledger", "ledger-head", "/var/lib/ledger/head/private"),
        ):
            self.assertEqual(mounts[role][volume], {"name": volume,
                "mountPath": destination, "subPath": "private"})

    def test_sidecar_inputs_are_staged_private_and_state_heads_are_independent(self):
        pod = processor(chart.render(armed()))
        volumes = named(pod["volumes"])
        for name, kind in (("opa-source", "configMap"), ("ledger-source", "configMap"),
                           ("ledger-secret", "secret")):
            self.assertEqual(volumes[name][kind]["defaultMode"], 0o400)
        self.assertEqual(volumes["ledger-data"]["persistentVolumeClaim"]["claimName"], "r1a-ledger-data")
        self.assertEqual(volumes["ledger-head"]["persistentVolumeClaim"]["claimName"], "r1a-ledger-head")
        init = named(pod["initContainers"])
        for name in ("stage-opa", "stage-ledger"):
            self.assertEqual(init[name]["command"], ["/usr/local/bin/tatarusctl"])
            self.assertEqual(init[name]["args"][0], "stage-runtime")
            self.assertIn("/source/config:/work/config", init[name]["args"])
            self.assertIn("--copy-dir", init[name]["args"])
        ledger = init["stage-ledger"]
        self.assertIn("/source/secrets:/work/secrets", ledger["args"])
        self.assertIn("0700:/var/lib/ledger/data/private", ledger["args"])
        self.assertIn("0700:/var/lib/ledger/head/private", ledger["args"])
        self.assertIn("0750:/run/ledger/private", ledger["args"])
        self.assertIn("0750:/run/opa/private", init["stage-opa"]["args"])
        for role, volume, destination in (
            ("stage-opa", "opa-socket", "/run/opa"),
            ("stage-ledger", "ledger-socket", "/run/ledger"),
            ("stage-ledger", "ledger-data", "/var/lib/ledger/data"),
            ("stage-ledger", "ledger-head", "/var/lib/ledger/head"),
        ):
            mount = named(init[role]["volumeMounts"])[volume]
            self.assertEqual(mount, {"name": volume, "mountPath": destination})
        for container in (named(pod["containers"])["opa"], named(pod["containers"])["ledger"]):
            inputs = next(mount for mount in container["volumeMounts"] if mount["mountPath"] == "/run/tatarus")
            self.assertTrue(inputs["readOnly"])

    def test_opa_has_only_its_unix_listener_and_a_digest_pinned_image(self):
        pod = processor(chart.render(armed()))
        containers = named(pod["containers"])
        opa = containers["opa"]
        self.assertEqual(opa["image"], OPA_IMAGE)
        self.assertIn("--addr=unix:///run/opa/private/opa.sock", opa["args"])
        self.assertIn("--unix-socket-perm=660", opa["args"])
        self.assertIn("--skip-version-check", opa["args"])
        self.assertNotIn("ports", opa)
        self.assertNotIn("ports", containers["ledger"])
        self.assertEqual(containers["ledger"]["args"],
                         ["audit-ledger", "serve", "--config", "/run/tatarus/config/ledger.json"])

    def test_incomplete_unarmed_or_placeholder_sidecars_fail_closed(self):
        for patch in (
            {"evaluationAdapters": True}, {"securityAdaptersConfig": ""},
            {"securitySidecars": {"opaImage": ""}},
            {"securitySidecars": {"opaImage": "registry.invalid/opa:latest"}},
            {"securitySidecars": {"opaImage": "registry.invalid/opa@sha256:" + "0" * 64}},
            {"securitySidecars": {"opaConfigMap": "../config"}},
            {"securitySidecars": {"ledgerConfigMap": "/etc/ledger"}},
            {"securitySidecars": {"ledgerSecret": ""}},
            {"securitySidecars": {"ledgerDataClaim": "../data"}},
            {"securitySidecars": {"ledgerHeadClaim": ""}},
        ):
            with self.subTest(patch=patch):
                chart.refusal(chart.deep_merge(armed(), patch))

    def _assert_optional_custody_is_separate(self):
        reconciler = chart.deep_merge(armed(), {"reconciler": {
            "enabled": True,
            "spiffeId": "spiffe://tatarus.example/ns/audit/sa/reconciler",
            "witnessClaim": "reconciler-witness", "checkpointStoreClaim": "reconciler-checkpoints",
            "outputClaim": "reconciler-output", "receiptStreamClaim": "reconciler-receipts",
        }})
        # Both services remain usable together when each has separate custody.
        chart.render(reconciler)
        for claim in ("witnessClaim", "checkpointStoreClaim", "outputClaim", "receiptStreamClaim"):
            for ledger_claim in ("ledgerDataClaim", "ledgerHeadClaim"):
                patch = {"securitySidecars": {ledger_claim: reconciler["reconciler"][claim]}}
                with self.subTest(reconciler_claim=claim, ledger_claim=ledger_claim):
                    chart.refusal(chart.deep_merge(reconciler, patch))
        for option, default in (("identitySecret", "r1a-reconciler-identity"),
                                ("checkpointKeySecret", "r1a-reconciler-checkpoint-key")):
            for actual in (default, "custom-reconciler-custody"):
                patch = {"securitySidecars": {"ledgerSecret": actual}}
                if actual != default:
                    patch["reconciler"] = {option: actual}
                with self.subTest(reconciler_secret=option, actual=actual):
                    chart.refusal(chart.deep_merge(reconciler, patch))
        for config in ("opaConfigMap", "ledgerConfigMap"):
            with self.subTest(reconciler_config=config):
                chart.refusal(chart.deep_merge(reconciler, {
                    "securitySidecars": {config: "r1a-reconciler-config"}}))

        verifier = chart.deep_merge(armed(), {
            "approvalVerifier": {"enabled": True,
                "image": "registry.invalid/approval-verifier@sha256:" + "b7" * 32,
                "spiffeId": "spiffe://tatarus.example/ns/approval/sa/verifier",
                "origin": "https://approve.example.org", "deskService": "tickets",
                "deskSpiffeId": "spiffe://tatarus.example/ns/desk/sa/tickets"},
            "externalDependencies": {"approvalDesk": {
                "namespaceLabels": {"kubernetes.io/metadata.name": "approval-desk"},
                "podLabels": {"app": "tickets"}, "port": 8443}},
        })
        chart.render(verifier)
        for option, default in (("identitySecret", "r1a-approval-verifier-identity"),
                                ("originSecret", "r1a-approval-verifier-origin")):
            for actual in (default, "custom-approval-custody"):
                patch = {"securitySidecars": {"ledgerSecret": actual}}
                if actual != default:
                    patch["approvalVerifier"] = {option: actual}
                with self.subTest(verifier_secret=option, actual=actual):
                    chart.refusal(chart.deep_merge(verifier, patch))

        desk = chart.deep_merge(armed(), {
            "tokend": {"approvalDesk": {"enabled": True, "allowProcessorIntake": True,
                "ceremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "ceremonies"},
                                    "podLabels": {"app": "verifier"}}}},
            "externalDependencies": {"notifier": {
                "namespaceLabels": {"kubernetes.io/metadata.name": "notifiers"},
                "podLabels": {"app": "notifier"}, "port": 8443}},
        })
        chart.render(desk)
        for actual in ("r1a-tokend-approval-code-master", "custom-approval-master"):
            patch = {"securitySidecars": {"ledgerSecret": actual}}
            if actual.startswith("custom-"):
                patch["tokend"] = {"approvalDesk": {"codeMasterSecret": actual}}
            with self.subTest(code_master=actual):
                chart.refusal(chart.deep_merge(desk, patch))

    def test_shared_claims_configmaps_or_identity_secrets_fail_closed(self):
        for patch in (
            {"securitySidecars": {"ledgerHeadClaim": "r1a-ledger-data"}},
            {"securitySidecars": {"ledgerHeadClaim": "receipt-ledger-state-r1a-processor-0"}},
            {"securitySidecars": {"opaConfigMap": "r1a-opa-policy"}},
            {"securitySidecars": {"ledgerConfigMap": "r1a-gateway-bootstrap"}},
            {"securitySidecars": {"opaImage": "registry.invalid/other@sha256:" + "f" * 64}},
            {"existingClaims": {"receipt-ledger": "old-receiver"}},
            {"existingClaims": {"processor": "shared-state"},
             "securitySidecars": {"ledgerDataClaim": "shared-state"}},
            {"securitySidecars": {"ledgerHeadClaim": "state-r1a-processor-0"}},
            {"existingClaims": {"processor": "current-processor-state"},
             "securitySidecars": {"ledgerHeadClaim": "state-r1a-processor-0"}},
            {"securitySidecars": {"ledgerSecret": "r1a-processor-identity"}},
            {"securitySidecars": {"ledgerSecret": "r1a-gateway-identity"}},
            {"securitySidecars": {"ledgerSecret": "r1a-envoy-client-identity"}},
            {"securitySidecars": {"ledgerSecret": "r1a-backend-credential"}},
            {"securitySidecars": {"ledgerSecret": "r1a-tokend-keystore"}},
            {"securitySidecars": {"opaConfigMap": "r1a-processor-config"}},
            {"securitySidecars": {"ledgerConfigMap": "r1a-opa-config"}},
        ):
            with self.subTest(patch=patch):
                chart.refusal(chart.deep_merge(armed(), patch))
        self._assert_optional_custody_is_separate()

    def test_optional_sidecars_are_in_the_exact_deployment_container_inventory(self):
        documents = chart.render(armed())
        values = chart.deep_merge(chart.yaml.safe_load((chart.CHART / "values.yaml").read_text()),
                                  chart.yaml.safe_load(chart.FIXTURE.read_text()))
        values = chart.deep_merge(values, armed())
        listed = chart.build_record.containers(values["images"]["services"],
                                                values["images"]["envoy"])
        listed["processor"].update(chart.build_record.audit_adapter_containers(
            values["images"]["services"], OPA_IMAGE))
        observed = {}
        for document in documents:
            if document["kind"] not in ("Deployment", "StatefulSet"):
                continue
            name = document["metadata"]["name"].removeprefix("r1a-")
            pod = document["spec"]["template"]["spec"]
            observed[name] = {entry["name"]: entry["image"]
                              for group in ("initContainers", "containers") for entry in pod.get(group, [])}
        self.assertEqual(observed, listed)
        legacy = chart.build_record.containers("services", "envoy")
        self.assertEqual(set(legacy["processor"]), {"stage-inputs", "processor"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm")
    args, remaining = parser.parse_known_args()
    if args.helm:
        chart.HELM = args.helm
    unittest.main(argv=[sys.argv[0], *remaining])
