"""Independent image and command checks for the optional same-Pod security services."""

import copy
import json
import unittest

import cluster_record as cluster
import deployment_manifest as manifest
import renewal_evidence
from test_qualify_1a import ENVOY, OPA, SERVICES, distribution, inventory, set_sources, values


OPA_ARGS = ["run", "--server", "--addr=unix:///run/opa/private/opa.sock",
            "--unix-socket-perm=660", "--skip-version-check", "/run/opa/policy"]
LEDGER_ARGS = ["audit-ledger", "serve", "--config", "/run/tatarus/config/ledger.json"]


def build():
    return copy.deepcopy(distribution())


def settings():
    configured = values(armed=True)
    configured["securitySidecars"] = {
        "enabled": True, "ledgerConfigMap": "ledger-config", "ledgerSecret": "ledger-keys",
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
    set_sources(pods, settings())
    spec = pods["items"][3]["spec"]
    ledger = next(c for c in spec["containers"] if c["name"] == "receipt-ledger")
    stage = next(c for c in spec["initContainers"] if c["name"] == "stage-receipt-ledger")
    ledger["command"] = ["/usr/local/bin/tatarus-extproc-server"]
    for name in ("data", "head"):
        volume = "ledger-" + name
        path = "/var/lib/ledger/" + name
        spec["volumes"].append({"name": volume, "persistentVolumeClaim": {"claimName": volume}})
        stage["volumeMounts"].append({"name": volume, "mountPath": path})
        ledger["volumeMounts"].append({"name": volume, "mountPath": path + "/private", "subPath": "private"})
    return nodes, pods


class SecuritySidecarInventory(unittest.TestCase):
    def test_encrypted_receiver_inputs_cannot_reuse_other_roles_objects(self):
        configured = settings()
        refs = renewal_evidence.effective_references(configured, "gateway")
        for field, source in (("ledgerSecret", "identitySecrets.processor"),
                              ("ledgerConfigMap", "opaPolicyConfigMap")):
            changed = settings()
            changed["securitySidecars"][field] = refs[source]
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "distinct objects"):
                renewal_evidence.pod_sources(renewal_evidence.effective_references(changed, "gateway"))
        configured["securitySidecars"]["ledgerSecret"] = refs["securitySidecars.ledgerConfigMap"]
        sources = renewal_evidence.pod_sources(renewal_evidence.effective_references(configured, "gateway"))
        self.assertEqual(len(sources["envoyClientSecret"]), 2)

    def test_complete_optional_inventory_matches_the_observed_commands_and_images(self):
        expected = deployment()
        nodes, pods = observed()
        checked = cluster.check(nodes, pods, deployment=expected)
        self.assertEqual(set(checked["containers"]["processor"]),
                         {"stage-inputs", "processor", "stage-opa", "stage-receipt-ledger", "opa", "receipt-ledger"})
        self.assertEqual(checked["containers"]["processor"]["opa"], OPA.partition("@")[2])

    def test_values_and_inventory_must_agree_on_opa_and_armed_mode(self):
        for change in (
            {"securitySidecars": {"enabled": "true"}},
            {"securitySidecars": {"enabled": True}},
            {"securitySidecars": settings()["securitySidecars"] | {"ledgerDataClaim": "ledger-head"}},
            {"images": settings()["images"] | {"opa": SERVICES}},
            {"images": settings()["images"] | {"opa": "registry.invalid/opa@sha256:" + "d4" * 32}},
            {"securityAdaptersConfig": "", "evaluationAdapters": True},
        ):
            configured = settings() | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                deployment(configured=configured)

    def test_inventory_cannot_omit_or_add_security_containers(self):
        for name in ("stage-opa", "stage-receipt-ledger", "opa", "receipt-ledger"):
            image = build()
            del image["security_adapter_containers"][name]
            with self.subTest(name=name), self.assertRaises(ValueError):
                deployment(image=image)
        image = build()
        image["containers"]["processor"]["debugger"] = SERVICES
        with self.assertRaises(ValueError):
            deployment(image=image)

    def test_opa_requires_its_own_nonplaceholder_immutable_image(self):
        for image_name in (SERVICES, ENVOY, "registry.invalid/opa:latest",
                           "registry.invalid/opa@sha256:" + "0" * 64):
            image, configured = build(), settings()
            image["security_adapter_containers"]["opa"] = image["opa_image"] = image_name
            configured["images"]["opa"] = image_name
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
        self.assertEqual(cluster.check_command("processor", "receipt-ledger", {"command": command, "args": LEDGER_ARGS},
                                              expected, "production"), [])
        for args in (["audit-ledger", "initialize", *LEDGER_ARGS[2:]],
                     [*LEDGER_ARGS, "--help"], [*LEDGER_ARGS, "serve"],
                     [*LEDGER_ARGS[:3], "/other/ledger.json"]):
            with self.subTest(args=args):
                self.assertTrue(cluster.check_command("processor", "receipt-ledger", {"command": command, "args": args},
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

    def test_renewal_binds_accounting_to_the_reviewed_processor_claim(self):
        for configured, claim in (
            (values(armed=True), "state-gateway-processor-0"),
            (settings() | {"existingClaims": {"processor": "retained-processor"}}, "retained-processor"),
        ):
            expected = deployment(configured=configured)
            sources = renewal_evidence.pod_sources(renewal_evidence.effective_references(configured, "gateway"))
            _, pods = observed() if expected.encrypted_ledger else inventory(armed=True)
            spec = pods["items"][3]["spec"]
            state = next(v for v in spec["volumes"] if v["name"] == "state")
            state["persistentVolumeClaim"]["claimName"] = claim
            renewal_evidence.installed_sources(pods, expected, sources, configured)
            changed = copy.deepcopy(pods)
            changed["items"][3]["spec"]["volumes"].remove(state)
            with self.subTest(claim=claim), self.assertRaisesRegex(ValueError, "state"):
                renewal_evidence.installed_sources(changed, expected, sources, configured)
            for replacement in ({"emptyDir": {}}, {"persistentVolumeClaim": {"claimName": "wrong"}},
                                {"persistentVolumeClaim": {"claimName": claim, "readOnly": True}}):
                changed = copy.deepcopy(pods)
                volumes = changed["items"][3]["spec"]["volumes"]
                volumes[volumes.index(state)] = {"name": "state", **replacement}
                with self.subTest(claim=claim, replacement=replacement), self.assertRaisesRegex(ValueError, "state"):
                    renewal_evidence.installed_sources(changed, expected, sources, configured)
            for owner, field, change in (
                ("stage-inputs", "initContainers", {"name": "other"}),
                ("processor", "containers", {"subPath": "another"}),
                ("processor", "containers", {"readOnly": True}),
            ):
                changed = copy.deepcopy(pods)
                container = next(c for c in changed["items"][3]["spec"][field] if c["name"] == owner)
                next(m for m in container["volumeMounts"] if m["name"] == "state").update(change)
                with self.subTest(claim=claim, owner=owner, change=change), self.assertRaises(ValueError):
                    renewal_evidence.installed_sources(changed, expected, sources, configured)
            processor = next(c for c in spec["containers"] if c["name"] == "processor")
            processor["volumeMounts"].append({"name": "other", "mountPath": "/var/lib/tatarus/private/accounting"})
            with self.subTest(claim=claim), self.assertRaisesRegex(ValueError, "overlays"):
                renewal_evidence.installed_sources(pods, expected, sources, configured)

    def test_encrypted_receiver_refuses_retained_or_reused_claims_before_installation(self):
        for claim in ("state-gateway-processor-0", "receipt-ledger-state-gateway-processor-0", "existing"):
            configured = settings()
            configured["existingClaims"] = {"processor": "existing"}
            configured["securitySidecars"]["ledgerHeadClaim"] = claim
            with self.subTest(claim=claim), self.assertRaisesRegex(ValueError, "dedicated claims"):
                deployment(configured=configured)
        with self.assertRaisesRegex(ValueError, "dedicated claims"):
            deployment(configured=settings() | {"existingClaims": {"receipt-ledger": "prior"}})

    def test_encrypted_receiver_cannot_reuse_the_accounting_claim(self):
        configured = settings() | {"existingClaims": {"processor": "ledger-head"}}
        sources = renewal_evidence.pod_sources(renewal_evidence.effective_references(configured, "gateway"))
        _, pods = observed()
        state = next(v for v in pods["items"][3]["spec"]["volumes"] if v["name"] == "state")
        state["persistentVolumeClaim"]["claimName"] = "ledger-head"
        with self.assertRaisesRegex(ValueError, "shares the processor state claim"):
            renewal_evidence.installed_sources(pods, deployment(), sources, configured)

    def test_renewal_requires_private_socket_and_ledger_mounts(self):
        expected = deployment()
        sources = renewal_evidence.pod_sources(renewal_evidence.effective_references(settings(), "gateway"))
        _, pods = observed()
        renewal_evidence.installed_sources(pods, expected, sources, settings())
        for name in ("ledger-data", "ledger-head", "receipt-ledger-socket"):
            _, pods = observed()
            live = pods["items"][3]["spec"]["containers"]
            ledger = next(c for c in live if c["name"] == "receipt-ledger")
            next(m for m in ledger["volumeMounts"] if m["name"] == name).pop("subPath")
            with self.subTest(name=name), self.assertRaises(ValueError):
                renewal_evidence.installed_sources(pods, expected, sources, settings())
        _, pods = observed()
        volumes = pods["items"][3]["spec"]["volumes"]
        next(v for v in volumes if v["name"] == "ledger-secret")["secret"]["secretName"] = "other"
        with self.assertRaisesRegex(ValueError, "another staged source"):
            renewal_evidence.installed_sources(pods, expected, sources, settings())

    def test_modes_cannot_substitute_for_one_another(self):
        for expected, source in ((deployment(), inventory(armed=True)),
                                 (deployment(configured=values(armed=True)), observed())):
            with self.assertRaisesRegex(ValueError, "receipt-ledger"):
                cluster.check(*source, deployment=expected)

    def test_revocation_capacity_must_match_both_roles(self):
        expected = deployment(configured=settings() | {"revocationJournalBudget": "budget.json"})
        nodes, pods = observed()
        with self.assertRaisesRegex(ValueError, "journal-budget"):
            cluster.check(nodes, pods, deployment=expected)
        for index, option in ((3, "--revocation-journal-budget"), (7, "--journal-budget")):
            pod = pods["items"][index]
            pod["spec"]["containers"][0]["args"] += [option, "/run/tatarus/config/budget.json"]
        cluster.check(nodes, pods, deployment=expected)
        with self.assertRaisesRegex(ValueError, "journal-budget"):
            cluster.check(nodes, pods, deployment=deployment())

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
