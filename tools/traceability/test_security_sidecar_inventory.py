"""Independent image and command checks for the optional same-Pod security services."""

import copy
import json
import unittest

import cluster_record as cluster
import deployment_manifest as manifest
from test_qualify_1a import ENVOY, OPA, SERVICES, distribution, inventory, values


OPA_ARGS = ["run", "--server", "--skip-version-check",
            "--addr=unix:///run/opa/private/opa.sock", "--unix-socket-perm=660",
            "--config-file=/run/tatarus/config/opa.yaml", "/run/tatarus/config/policy.rego"]
LEDGER_ARGS = ["audit-ledger", "serve", "--config", "/run/tatarus/config/ledger.json"]


def build():
    image = copy.deepcopy(distribution())
    image["audit_adapter_containers"] = manifest.build_record.audit_adapter_containers(SERVICES, OPA)
    return image


def settings():
    configured = values(armed=True)
    configured["securitySidecars"] = {
        "enabled": True, "opaImage": OPA, "opaConfigMap": "opa-config",
        "ledgerConfigMap": "ledger-config", "ledgerSecret": "ledger-keys",
        "ledgerDataClaim": "ledger-data", "ledgerHeadClaim": "ledger-head",
    }
    return configured


def encoded(image):
    return json.dumps(image).encode()


def deployment(image=None, configured=None):
    image = encoded(build() if image is None else image)
    record = manifest.describe(image, settings() if configured is None else configured,
                               inventory()[0], "gateway", "gateway")
    return manifest.check(record, image)


def observed():
    nodes, pods = inventory(armed=True)
    pod = pods["items"][3]
    for group in ("initContainer", "container"):
        for key, member in (("spec", group + "s"), ("status", group + "Statuses")):
            pod[key][member] = [item for item in pod[key][member]
                                if item["name"] in ("stage-inputs", "processor")]
    for name, image, command, args, group in (
        ("stage-opa", SERVICES, "/usr/local/bin/tatarusctl", ["stage-runtime"], "initContainer"),
        ("stage-ledger", SERVICES, "/usr/local/bin/tatarusctl", ["stage-runtime"], "initContainer"),
        ("opa", OPA, "/opa", OPA_ARGS, "container"),
        ("ledger", SERVICES, "/usr/local/bin/tatarus-extproc-server", LEDGER_ARGS, "container"),
    ):
        pod["spec"][group + "s"].append({"name": name, "image": image,
                                         "command": [command], "args": list(args)})
        state = {"terminated": {"exitCode": 0}} if group == "initContainer" else {"running": {}}
        pod["status"][group + "Statuses"].append({"name": name, "imageID": image,
                                                   "state": state, "ready": True})
    return nodes, pods


class SecuritySidecarInventory(unittest.TestCase):
    def test_complete_optional_inventory_matches_the_observed_commands_and_images(self):
        expected = deployment()
        nodes, pods = observed()
        checked = cluster.check(nodes, pods, deployment=expected)
        self.assertEqual(set(checked["containers"]["processor"]),
                         {"stage-inputs", "processor", "stage-opa", "stage-ledger", "opa", "ledger"})
        self.assertEqual(checked["containers"]["processor"]["opa"], OPA.partition("@")[2])

    def test_values_and_inventory_must_agree_on_opa_and_armed_mode(self):
        for change in (
            {"securitySidecars": {"enabled": "true", "opaImage": OPA}},
            {"securitySidecars": {"enabled": True, "opaImage": SERVICES}},
            {"securitySidecars": {"enabled": True, "opaImage": "registry.invalid/opa@sha256:" + "d4" * 32}},
            {"securityAdaptersConfig": "", "evaluationAdapters": True},
        ):
            configured = settings() | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                deployment(configured=configured)

    def test_encrypted_receiver_refuses_missing_or_reused_claims(self):
        for value in (None, "", 3, "ledger-data", "state-gateway-processor-0",
                      "receipt-ledger-state-gateway-processor-0", "processor-disk"):
            configured = settings()
            configured["existingClaims"] = {"processor": "processor-disk"}
            configured["securitySidecars"]["ledgerHeadClaim"] = value
            with self.subTest(claim=value), self.assertRaisesRegex(ValueError, "dedicated claims"):
                deployment(configured=configured)
        configured = settings()
        configured["securitySidecars"]["enabled"] = False
        expected = deployment(configured=configured)
        self.assertIn("receipt-ledger", expected.containers["processor"])
        self.assertNotIn("ledger", expected.containers["processor"])

    def test_inventory_cannot_omit_or_add_security_containers(self):
        for name in ("stage-opa", "stage-ledger", "opa", "ledger"):
            image = build()
            del image["audit_adapter_containers"][name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                deployment(image=image)
        image = build()
        image["audit_adapter_containers"]["debugger"] = SERVICES
        with self.assertRaises(ValueError):
            deployment(image=image)

    def test_opa_requires_its_own_nonplaceholder_immutable_image(self):
        for image_name in (SERVICES, ENVOY, "registry.invalid/opa:latest",
                           "registry.invalid/opa@sha256:" + "0" * 64):
            image, configured = build(), settings()
            image["audit_adapter_containers"]["opa"] = image_name
            configured["securitySidecars"]["opaImage"] = image_name
            with self.subTest(image=image_name), self.assertRaises(ValueError):
                deployment(image, configured)

    def test_opa_command_refuses_tcp_listeners_extra_flags_or_another_binary(self):
        expected = deployment()
        accepted = {"command": ["/opa"], "args": OPA_ARGS}
        self.assertEqual(cluster.check_command("processor", "opa", accepted, expected, "production"), [])
        changed_addr = ["--addr=0.0.0.0:8181" if arg.startswith("--addr=") else arg for arg in OPA_ARGS]
        for command, args in ((["/opa"], changed_addr), (["/opa"], [*OPA_ARGS, "--help"]),
                               (["/bin/sh"], OPA_ARGS), (["/opa"], ["version"])):
            with self.subTest(command=command, args=args):
                self.assertTrue(cluster.check_command("processor", "opa", {"command": command, "args": args},
                                                      expected, "production"))

    def test_ledger_command_pins_serve_mode_configuration_and_exact_arguments(self):
        expected = deployment()
        command = ["/usr/local/bin/tatarus-extproc-server"]
        self.assertEqual(cluster.check_command("processor", "ledger", {"command": command, "args": LEDGER_ARGS},
                                              expected, "production"), [])
        for args in (["audit-ledger", "initialize", *LEDGER_ARGS[2:]],
                     [*LEDGER_ARGS, "--help"], [*LEDGER_ARGS, "serve"],
                     [*LEDGER_ARGS[:3], "/other/ledger.json"]):
            with self.subTest(args=args):
                self.assertTrue(cluster.check_command("processor", "ledger", {"command": command, "args": args},
                                                      expected, "production"))

    def test_armed_accounting_path_is_required_once_and_initialization_is_never_evidence(self):
        expected = deployment()
        image = observed()[1]["items"][3]["spec"]["containers"][0]
        self.assertEqual(cluster.check_command("processor", "processor", image, expected, "production"), [])
        at = image["args"].index("--accounting-dir")
        for args in (image["args"][:at] + image["args"][at + 2:],
                     image["args"][:at + 1] + ["/another/accounting"] + image["args"][at + 2:],
                     image["args"] + ["--accounting-dir", "/var/lib/tatarus/private/accounting"],
                     image["args"] + ["--initialize-accounting"],
                     image["args"] + ["--initialize-accounting=true"]):
            with self.subTest(args=args):
                self.assertTrue(cluster.check_command("processor", "processor", {**image, "args": args},
                                                      expected, "production"))

    def test_requested_and_running_sidecar_images_both_have_to_match(self):
        expected = deployment()
        for group in ("spec", "status"):
            nodes, pods = observed()
            pod = pods["items"][3]
            field = "containers" if group == "spec" else "containerStatuses"
            image = next(item for item in pod[group][field] if item["name"] == "opa")
            image["image" if group == "spec" else "imageID"] = SERVICES
            with self.subTest(group=group), self.assertRaisesRegex(ValueError, "opa.*another image"):
                cluster.check(nodes, pods, deployment=expected)


if __name__ == "__main__":
    unittest.main()
