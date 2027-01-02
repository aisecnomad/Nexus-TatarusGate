"""One deployment gives one manifest. A renewal does not change it and any other change does."""

import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import tracemalloc
import unittest

import cluster_record as cluster
import deployment_manifest as manifest
from test_qualify_1a import (ACCESS, ENVOY, ENVOY_INDEX, ROOTS, SERVICES, distribution, inventory, pilot,
                             set_sources, values, write)


def encoded(record):
    return json.dumps(record).encode()


def describe(build=None, **changes):
    """The manifest of the fixture deployment, with other values where `changes` names them."""
    return manifest.describe(encoded(build or distribution()), values() | changes,
                             inventory()[0], "gateway", "gateway")


def at(path, value):
    """Nest a value under the dotted path that Helm uses for it."""
    for name in reversed(path.split(".")):
        value = {name: value}
    return value


class Identity(unittest.TestCase):
    def test_the_manifest_names_the_build_the_values_and_kubernetes(self):
        images = encoded(distribution())
        record = json.loads(describe())
        self.assertEqual(record, {
            "schema": "tatarus.deployment-manifest.v1", "release": "gateway", "namespace": "gateway",
            "kubernetes_version": "v1.37.0", "chart_sha256": "9" * 64,
            "image_inventory_sha256": hashlib.sha256(images).hexdigest(),
            "values": {
                "tokend": values()["tokend"],
                "images": values()["images"], "trustRootsSha256": ROOTS,
                "trustDomain": "drill.example", "issuer": values()["issuer"],
                "resource": values()["resource"], "revocationCluster": values()["revocationCluster"],
                "identities": values()["identities"],
                "walAccess": {"version": 3, "sha256": ACCESS}, "securityAdaptersConfig": "",
                "evaluationAdapters": True, "storage": {"size": "1Gi"},
                "bootstrap": {"backend": False, "revocation": False},
            }})
        self.assertEqual(manifest.check(describe(), images).commit, "b" * 40)

    def test_a_deep_value_costs_no_memory_for_its_path(self):
        deep = {"n" * 2000: 1}
        for _ in range(200):
            deep = {"n" * 2000: deep}
        tracemalloc.start()
        try:
            manifest.lasting(deep)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 4_000_000)

    def test_a_renewal_gives_the_same_bytes(self):
        renewed = dict(reversed(list(values().items()))) | {
            "inputRevision": "2", "identitySecrets": {"processor": "processor-2", "tokend": "tokend-2"},
            "configMaps": {}, "backendCredentialSecret": "credential-2", "backendSeedConfigMap": "seed-2",
            "tokenKeyStoreSecret": "store-2", "envoyClientSecret": "envoy-2", "existingClaims": None,
            "bootstrap": {"revocation": False, "backend": False},
        }
        nodes = inventory(("west", "north", "south"))[0]
        self.assertEqual(manifest.describe(encoded(distribution()), renewed, nodes, "gateway", "gateway"), describe())
        for path in manifest.RENEWED:
            with self.subTest(path=path):
                self.assertEqual(describe(**at(path, "one")), describe(**at(path, "two")))
        key = "tokend.approvalDesk.codeMasterSecret"
        self.assertNotEqual(describe(**{key: "one"}), describe(**{key: "two"}))
        self.assertNotEqual(describe(labels=at(key, "one")), describe(labels=at(key, "two")))

    def test_token_and_approval_listeners_must_match_the_deployment(self):
        images = encoded(distribution())
        off = manifest.check(describe(), images)
        on = manifest.check(describe(tokend={"approvalDesk": {"enabled": True, "port": 9000}}), images)
        args = ["serve", "--config", "/run/tatarus/config/tokend.json", "--expected-token-port", "8443"]
        desk = ["--expected-desk-port", "9000"]

        def refused(deployment, command):
            image = {"command": ["/usr/local/bin/tatarus-tokend"], "args": command}
            return cluster.check_command("tokend", "tokend", image, deployment, "production")

        self.assertEqual(refused(off, args), [])
        self.assertEqual(refused(on, args + desk), [])
        for altered in (args + desk, args + ["--expected-desk-port=9000"], args[:-1] + ["9000"], ["serve"]):
            self.assertTrue(refused(off, altered))
        for altered in (args, args + desk + desk, args + desk + ["--expected-desk-port=9001"],
                        args + desk[:-1] + ["9001"], args + desk + ["--expected-token-port=9000"]):
            self.assertTrue(refused(on, altered))
        for desk in ({}, {"enabled": "false", "port": 8444},
                     *({"enabled": True, "port": port} for port in (8443, 1023, 65536, 1.5, "9000", True))):
            with self.subTest(desk=desk), self.assertRaises(ValueError):
                manifest.check(describe(tokend={"approvalDesk": desk}), images)

    def test_any_other_change_gives_another_manifest(self):
        seen = {describe()}
        for change in ({"trustRootsSha256": "0" * 64}, {"walAccess": {"version": 4, "sha256": ACCESS}},
                       {"evaluationAdapters": False, "securityAdaptersConfig": "a.json"},
                       {"storage": {"size": "2Gi"}}, {"images": {"services": SERVICES}}):
            seen.add(describe(**change))
        seen.add(describe(distribution("a" * 40)))
        nodes = inventory()[0]
        images = encoded(distribution())
        seen.add(manifest.describe(images, values(), nodes, "other", "gateway"))
        seen.add(manifest.describe(images, values(), nodes, "gateway", "other"))
        for node in nodes["items"]:
            node["status"]["nodeInfo"]["kubeletVersion"] = "v1.37.1"
        seen.add(manifest.describe(images, values(), nodes, "gateway", "gateway"))
        self.assertEqual(len(seen), 10)

    def test_a_pod_label_named_like_a_renewed_value_is_part_of_the_manifest(self):
        seen = {describe(client={"namespaceLabels": {}, "podLabels": labels})
                for labels in ({}, {"inputRevision": "a"}, {"inputRevision": "b"})}
        seen |= {describe(approvalVerifier={"ingress": {"podLabels": {"identitySecret": label}}}) for label in "ab"}
        self.assertEqual(len(seen), 5)
        for data in seen:
            manifest.check(data, encoded(distribution()))

    def test_nodes_of_two_kubernetes_versions_are_refused(self):
        nodes = inventory()[0]
        nodes["items"][2]["status"]["nodeInfo"]["kubeletVersion"] = "v1.36.0"
        with self.assertRaisesRegex(ValueError, "do not all run one Kubernetes version"):
            manifest.describe(encoded(distribution()), values(), nodes, "gateway", "gateway")


class Check(unittest.TestCase):
    def refused(self, data, build=None):
        with self.assertRaises(ValueError) as caught:
            manifest.check(data, encoded(build or distribution()))
        return str(caught.exception)

    def test_only_the_exact_file_the_writer_produces_is_accepted(self):
        good = describe()
        record = json.loads(good)
        exact = "expected the exact file that deployment_manifest.py writes"
        for data in (json.dumps(record).encode(), json.dumps(record, indent=1).encode(), good.rstrip(), good + b"\n",
                     b"null\n", b"[]\n", *(manifest.encode(change) for change in (
                         record | {"schema": "tatarus.deployment-manifest.v2"}, record | {"note": "x"},
                         {key: value for key, value in record.items() if key != "chart_sha256"},
                         record | {"release": ""}, record | {"namespace": 1}, record | {"kubernetes_version": None}))):
            with self.subTest(data=data[:60]):
                self.assertEqual(self.refused(data), exact)
        for data in (b"", b"manifest", good[:-2], b'{"schema":1,' + good[1:]):
            with self.subTest(data=data[:60]):
                self.refused(data)
        for name in sorted(manifest.RENEWED):
            with self.subTest(name=name):
                changed = manifest.encode(record | {"values": record["values"] | at(name, "x")})
                self.assertEqual(self.refused(changed), "the values hold a null or a name that a renewal replaces")
        nested = record["values"] | {"storage": {"className": None}}
        self.assertEqual(self.refused(manifest.encode(record | {"values": nested})),
                         "the values hold a null or a name that a renewal replaces")

    def test_the_manifest_belongs_to_one_build(self):
        self.assertEqual(self.refused(describe(), distribution("a" * 40)),
                         "the manifest names another image inventory")
        record = json.loads(describe()) | {"chart_sha256": "0" * 64}
        self.assertEqual(self.refused(manifest.encode(record)),
                         "the manifest names another chart than the image inventory")
        for images in ({"services": SERVICES}, {"services": SERVICES, "envoy": SERVICES},
                       {"services": ENVOY, "envoy": SERVICES}, values()["images"] | {"extra": SERVICES},
                       values()["images"] | {"envoy": ENVOY_INDEX},
                       values()["images"] | {"envoy": "registry.invalid/envoy:v1"},
                       values()["images"] | {"extra": "registry.invalid/extra@sha256:" + "1" * 64}):
            with self.subTest(images=images):
                self.assertEqual(self.refused(describe(images=images)),
                                 "the values name other images than the image inventory")

    def test_a_mirror_can_serve_the_same_platform_images_by_digest(self):
        mirrored = {name: image.replace("registry.invalid", "mirror.invalid") for name, image in values()["images"].items()}
        deployment = manifest.check(describe(images=mirrored), encoded(distribution()))
        nodes, pods = inventory()
        for pod in pods["items"]:
            for kind in ("container", "initContainer"):
                for container in pod["spec"][kind + "s"]:
                    container["image"] = container["image"].replace("registry.invalid", "mirror.invalid")
        cluster.check(nodes, pods, deployment=deployment)

    def test_the_image_inventory_covers_one_commit_the_chart_and_every_container(self):
        def changed(edit):
            images = copy.deepcopy(distribution())
            edit(images)
            data = encoded(images)
            record = json.loads(describe()) | {"image_inventory_sha256": hashlib.sha256(data).hexdigest()}
            with self.assertRaises(ValueError) as caught:
                manifest.check(manifest.encode(record), data)
            return str(caught.exception)

        for edit in (lambda d: d.update(packaging_source_commit="a" * 40),
                     lambda d: d.update(binary_source_commit="main", packaging_source_commit="main")):
            self.assertEqual(changed(edit), "the image inventory does not name one source commit")
        for edit in (lambda d: d["files"]["tatarusgate-1.tgz"].update(sha256="x"),
                     lambda d: d["programs"].update(tatarusctl="x"), lambda d: d["programs"].clear(),
                     lambda d: d["programs"].pop("tatarus-wald"),
                     lambda d: d["programs"].update(debugger="a" * 64),
                     lambda d: d.update(programs=["tatarusctl"])):
            self.assertEqual(changed(edit), "the image inventory has no digest for the chart or a program")
        for edit in (lambda d: d["files"].pop("bin/tatarus-wald"),
                     lambda d: d["files"]["bin/tatarusctl"].update(sha256="a" * 64)):
            self.assertEqual(changed(edit), "the programs in the image inventory differ from the build's binaries")
        for edit in (lambda d: d["containers"]["wal-1"].update(wal="registry.invalid/tatarusgate:0.1"),
                     lambda d: d["containers"]["wal-1"].clear(), lambda d: d["containers"].clear()):
            self.assertEqual(changed(edit), "the image inventory lists a container without an image digest")
        for edit in (lambda d: d["containers"].pop("processor"), lambda d: d["containers"]["connector"].pop("backend"),
                     lambda d: d["containers"]["processor"].update(debugger=SERVICES),
                     lambda d: d["containers"]["gateway"].update(gateway=SERVICES),
                     lambda d: d["containers"]["connector"].update(connector=ENVOY),
                     lambda d: d.update(oci_image=ENVOY)):
            self.assertEqual(changed(edit),
                             "the image inventory does not list the chart's exact containers and image roles")
        for index in (ENVOY, SERVICES, ENVOY_INDEX[:-1], ENVOY_INDEX.replace("/envoy", "/other"), None):
            self.assertIn("distinct Envoy index and platform image digests",
                          changed(lambda d: d.update(envoy_index=index)))
        for edit in (lambda d: d.pop("programs"), lambda d: d.pop("containers"), lambda d: d["files"].clear(),
                     lambda d: d.update(containers=[]), lambda d: d.update(containers={"wal-0": SERVICES}),
                     lambda d: d.update(binary_source_commit=[])):
            self.assertEqual(changed(edit), "the image inventory is not the distribution.json of a build")

    def test_the_workload_api_socket_covers_no_program_or_library(self):
        def socket(path, enabled=True):
            return describe(spiffeCsi={"enabled": enabled, "driver": "csi.spiffe.io", "mountPath": path})

        images = encoded(distribution())
        for path in ("/run/spire/sockets", "/run/workload", "/run/.spire", "/run/tatarusx"):
            manifest.check(socket(path), images)
        manifest.check(socket("/lib", enabled=False), images)
        for path in ("/lib", "/lib64", "/lib/x86_64-linux-gnu", "/bin", "/sbin", "/etc/ssl", "/usr/local/bin",
                     "/spiffe-workload-api", "/run", "/runner/spire", "/run/tatarus", "/run/opa/private",
                     "/run/receipt-ledger", "/run/backend", "/run/../lib", "/run/spire/..", "/run/spire/",
                     "run/spire", 7, None):
            with self.subTest(path=path):
                self.assertIn("spiffeCsi.mountPath", self.refused(socket(path)))

    def test_processor_signer_source_is_pinned_and_exclusive(self):
        images = encoded(distribution())
        for name, expected, other in (
            ("", ["--node-key", "/run/tatarus/identity/node.key"], "--node-pkcs11"),
            ("wal.json", ["--node-pkcs11", "/run/tatarus/config/wal.json"], "--node-key"),
        ):
            deployment = manifest.check(describe(processorWalPkcs11Config=name), images)
            self.assertIn(expected, deployment.options["processor"])
            self.assertTrue(manifest.cluster_record.given(expected, expected))
            self.assertFalse(manifest.cluster_record.given([*expected, other + "=other"], expected))
        for name in ("../wal", ".hidden", "dir/wal", "a" * 254, True):
            self.assertIn("invalid processor WAL", self.refused(describe(processorWalPkcs11Config=name)))

    def test_the_values_pin_the_signed_inputs_and_choose_one_adapter_mode(self):
        pins = "the values pin no trust roots or no WAL access document"
        for change in ({"trustRootsSha256": "0" * 63}, {"walAccess": {"version": 0, "sha256": ACCESS}},
                       {"trustRootsSha256": "0" * 64}, {"walAccess": {"version": 3, "sha256": "0" * 64}},
                       {"walAccess": {"version": "3", "sha256": ACCESS}},
                       {"walAccess": {"version": True, "sha256": ACCESS}},
                       {"walAccess": {"version": 3, "sha256": "A" * 64}}):
            with self.subTest(change=change):
                self.assertEqual(self.refused(describe(**change)), pins)
        modes = "the values must either arm the security adapters or state evaluation mode"
        for change in ({"evaluationAdapters": False}, {"securityAdaptersConfig": "a.json"},
                       {"securityAdaptersConfig": "../other", "evaluationAdapters": False},
                       {"evaluationAdapters": 1}, {"securityAdaptersConfig": []}):
            with self.subTest(change=change):
                self.assertEqual(self.refused(describe(**change)), modes)
        partial = "the values are incomplete; save them with helm get values --all"
        for name in ("images", "trustRootsSha256", "walAccess", "securityAdaptersConfig", "evaluationAdapters"):
            with self.subTest(name=name):
                self.assertEqual(self.refused(describe(**{name: None})), partial)
        for change, parts in (({"approvalVerifier": {"enabled": True}}, "approvalVerifier"),
                              ({"reconciler": {"enabled": True}}, "reconciler")):
            with self.subTest(parts=parts):
                self.assertEqual(self.refused(describe(**change)), f"a qualified deployment keeps {parts} off")
        images = encoded(distribution())
        manifest.check(describe(approvalVerifier={"enabled": False}, reconciler={"enabled": False}), images)
        # Without --all, Helm prints null for a release that was installed with the defaults.
        self.assertEqual(self.refused(manifest.describe(images, None, inventory()[0], "gateway", "gateway")), partial)

    def test_connector_probe_is_pinned_once_and_test_only(self):
        for changes in ({"testEnvironmentDelegationCheck": 1},
                        {"testEnvironmentDelegationCheck": True,
                         "evaluationAdapters": False, "securityAdaptersConfig": "a"}):
            self.assertIn("delegation check requires", self.refused(describe(**changes)))
        deployment = manifest.check(describe(testEnvironmentDelegationCheck=True), encoded(distribution()))
        nodes, pods = inventory()
        args = next(c["args"] for p in pods["items"] for c in p["spec"]["containers"]
                    if c["name"] == "connector")
        flag = "--test-environment-delegation-check"
        for supplied in ([], [flag + "=true"], [flag, flag], [flag]):
            trial = copy.deepcopy(args) + supplied
            call = {"args": trial, "command": ["/usr/local/bin/tatarus-connector"]}
            errors = cluster.check_command("connector", "connector", call, deployment, "test-environment")
            self.assertEqual(bool(errors), supplied != [flag], errors)
            self.assertTrue(cluster.check_command("connector", "connector", call, deployment, "production"))

    def test_processor_probe_is_pinned_once_and_test_only(self):
        for changes in ({"testEnvironmentPublicationCheck": 1},
                        {"testEnvironmentPublicationCheck": True,
                         "evaluationAdapters": False, "securityAdaptersConfig": "a"}):
            self.assertIn("publication check requires", self.refused(describe(**changes)))
        deployment = manifest.check(describe(testEnvironmentPublicationCheck=True), encoded(distribution()))
        nodes, pods = inventory()
        args = next(c["args"] for p in pods["items"] for c in p["spec"]["containers"]
                    if c["name"] == "processor")
        flag = "--test-environment-publication-check"
        at = args.index("--evaluation-adapters") + 1
        for supplied in ([], [flag + "=true"], [flag, flag], [flag]):
            trial = args[:at] + supplied + args[at:]
            call = {"args": trial, "command": ["/usr/local/bin/tatarus-extproc-server"]}
            errors = cluster.check_command("processor", "processor", call, deployment, "test-environment")
            self.assertEqual(bool(errors), supplied != [flag], errors)
            self.assertTrue(cluster.check_command("processor", "processor", call, deployment, "production"))

    def test_drill_timing_requires_an_explicit_evaluation_setting_and_the_corresponding_flag(self):
        for changes in ({"revocationDrillTiming": 1}, {"revocationDrillTiming": "false"},
                        {"revocationDrillTiming": True, "evaluationAdapters": False, "securityAdaptersConfig": "a"}):
            self.assertIn("drill timing requires", self.refused(describe(**changes)))
        deployment = manifest.check(describe(revocationDrillTiming=True), encoded(distribution()))
        nodes, pods = inventory()
        args = pods["items"][-1]["spec"]["containers"][0]["args"]
        with self.assertRaisesRegex(ValueError, "revocation drill timing differs"):
            cluster.check(nodes, pods, deployment=deployment)
        args.append("--drill-timing")
        cluster.check(nodes, pods, deployment=deployment)
        args.append("--drill-timing")
        with self.assertRaisesRegex(ValueError, "revocation drill timing differs"):
            cluster.check(nodes, pods, deployment=deployment)


class WriteAuthority(unittest.TestCase):
    def setUp(self):
        def selector(name):
            return {"namespaceLabels": {"kubernetes.io/metadata.name": name}, "podLabels": {"role": name}}

        prefix = "spiffe://drill.example/ns/drill/sa/"
        self.roles = {name: prefix + name for name in (
            "agent", "gateway", "processor", "envoyClient", "connector", "tokenService", "revocation")}
        self.roles["wal"] = [prefix + f"wal-{i}" for i in range(3)]
        self.issuers = [prefix + "grants", prefix + "grants-two"]
        self.agents = [self.roles["agent"], prefix + "agent-two"]
        self.control = {
            "enabled": True, "port": 9445, "approvalOrigin": "https://approve.drill.example:9448",
            "approvalRpId": "approve.drill.example", "taskGrantSpiffeIds": self.issuers,
            "writeCeremonySpiffeIds": self.agents, "taskGrantCallers": selector("issuers"),
            "writeCeremonyCallers": selector("agents"),
        }
        self.desk = {"enabled": True, "port": 8445, "allowProcessorIntake": True,
                     "ceremonyCallers": selector("verifier")}
        self.settings = {
            "processor": {"writeAuthority": self.control}, "tokend": {"approvalDesk": self.desk},
            "trustDomain": "drill.example", "identities": self.roles, "client": selector("agents"),
            "externalDependencies": {"notifier": dict(selector("notifier"), port=8443)},
        }
        self.extra = [
            "--write-authority-listen", "0.0.0.0:9445", "--approval-desk-address", "gateway-tokend:8445",
            "--approval-origin", "https://approve.drill.example:9448", "--approval-rp-id", "approve.drill.example",
            "--task-grant-caller", self.issuers[0], "--task-grant-caller", self.issuers[1],
            "--write-ceremony-caller", self.agents[0], "--write-ceremony-caller", self.agents[1],
        ]

    def configured(self, *, armed=False):
        extra = {"grantCounter": {"mode": "dir"}} if armed else {}
        return values(armed=armed) | self.settings | extra

    def deployment(self, *, armed=False):
        return manifest.check(describe(**self.configured(armed=armed)), encoded(distribution()))

    def test_processor_and_desk_must_bind_the_exact_ports_and_enrolled_callers(self):
        for armed in (True, False):
            installed = self.deployment(armed=armed)
            nodes, pods = inventory(armed=armed)
            set_sources(pods, self.configured(armed=armed))
            processor = pods["items"][3]["spec"]["containers"][0]
            desk = pods["items"][6]["spec"]["containers"][0]
            cluster.check(nodes, pods, "test-environment", installed)
            desk["args"][-1] = "8444"
            with self.assertRaisesRegex(ValueError, "expected-desk-port"):
                cluster.check(nodes, pods, "test-environment", installed)
            args = processor["args"]
            start = args.index("--write-authority-listen")
            self.assertEqual(args[start:start + len(self.extra)], self.extra)
            for i in range(start, start + len(self.extra), 2):
                flag, value = args[i:i + 2]
                for changed in (args[:i] + args[i+2:], args[:i+1] + ["wrong"] + args[i+2:],
                                args + [flag, value], args + [flag + "=other"],
                                args[:i] + [flag + "=" + value] + args[i+2:]):
                    with self.subTest(flag=flag):
                        self.assertTrue(cluster.check_command("processor", "processor", processor | {"args": changed},
                                                              installed, "test-environment"))
            for extra in (["--write-ceremony-caller", self.issuers[0]], ["--task-grant-caller", self.agents[0]],
                          ["--engineering-approval-pilot", "/private"], ["--annotation-authority=/private"], ["--"]):
                message = cluster.check_command("processor", "processor", processor | {"args": args + extra},
                                                installed, "test-environment")
                self.assertTrue(message)
                self.assertNotIn("spiffe://", str(message))

    def test_disabled_and_older_manifests_allow_no_hidden_control_plane(self):
        self.control["enabled"] = False
        for configured in (self.configured(), values()):
            deployed = manifest.check(describe(**configured), encoded(distribution()))
            pods = inventory()[1]
            set_sources(pods, configured)
            processor = pods["items"][3]["spec"]["containers"][0]
            self.assertFalse(cluster.check_command("processor", "processor", processor, deployed, "production"))
            for flag in cluster.WRITE_AUTHORITY_FLAGS | cluster.RELYING_PARTY_FLAGS:
                for extra in ([flag, "value"], [flag + "=value"]):
                    changed = processor | {"args": processor["args"] + extra}
                    self.assertTrue(cluster.check_command("processor", "processor", changed, deployed, "production"))

    def test_an_armed_legacy_pilot_can_use_the_relying_party_without_the_new_listener(self):
        deployed = manifest.check(describe(**values(armed=True)), encoded(distribution()))
        processor = inventory(armed=True)[1]["items"][3]["spec"]["containers"][0]
        pilot(processor)
        self.assertFalse(cluster.check_command("processor", "processor", processor, deployed, "test-environment"))
        processor["args"].append("--write-authority-listen=0.0.0.0:9444")
        self.assertTrue(cluster.check_command("processor", "processor", processor, deployed, "test-environment"))

    def test_bad_relying_party_desk_or_identity_is_refused_before_reading_pods(self):
        for field, invalid in (
            ("enabled", [1, "false"]), ("port", [True, 9443, 1023, 65536]),
            ("approvalOrigin", ["http://approve.drill.example", "https://approve.drill.example:65536",
                                "https://approve.drill.example/", "https://different.drill.example"]),
            ("approvalRpId", ["drill.example", "approve.drill.example:9448", ""]),
            ("taskGrantSpiffeIds", [[], [self.roles["agent"]], self.agents, self.issuers * 2, [None],
                                   ["spiffe://foreign.example/issuer"], ["spiffe://drill.example/a/../issuer"]]),
            ("writeCeremonySpiffeIds", [[], self.agents * 2, self.issuers, [self.roles["wal"][1]]]),
            ("taskGrantCallers", [{}]), ("writeCeremonyCallers", [{"podLabels": {"role": "caller"}}]),
        ):
            for value in invalid:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    self.settings["processor"] = {"writeAuthority": self.control | {field: value}}
                    self.deployment()
        self.settings["processor"] = {"writeAuthority": self.control}
        for change in ({"enabled": False}, {"allowProcessorIntake": False}, {"allowProcessorIntake": 1},
                       {"ceremonyCallers": {}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.settings["tokend"] = {"approvalDesk": self.desk | change}
                self.deployment()

    def test_only_evaluation_selectors_can_share_a_namespace(self):
        self.control["taskGrantCallers"] = self.control["writeCeremonyCallers"]
        self.deployment()
        self.settings["grantCounter"] = {"mode": "dir"}
        with self.assertRaisesRegex(ValueError, "distinct caller namespaces"):
            self.deployment(armed=True)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        nodes, pods = inventory()
        self.inputs = {"images": distribution(), "values": values(), "nodes": nodes, "pods": pods}

    def run_cli(self, *extra):
        for name, record in self.inputs.items():
            write(self.root / name, record)
        options = {"image-inventory": "images", "values": "values", "nodes": "nodes", "pods": "pods"}
        args = [item for option, name in options.items() for item in ("--" + option, str(self.root / name))]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = manifest.main([*args, "--release", "gateway", "--namespace", "gateway", *extra])
        return status, out.getvalue(), err.getvalue()

    def test_it_writes_the_manifest_of_a_cluster_that_runs_it(self):
        status, out, err = self.run_cli()
        self.assertEqual((status, err), (0, ""))
        (self.root / "deployment").write_text(out)
        deployment = manifest.load(self.root / "deployment", self.root / "images")
        self.assertEqual(deployment.sha256, hashlib.sha256(out.encode()).hexdigest())
        cluster.check(self.inputs["nodes"], self.inputs["pods"], deployment=deployment)

    def test_a_restaged_cluster_matches_the_pinned_candidate(self):
        initial, pinned, error = self.run_cli()
        self.assertEqual((initial, error), (0, ""))
        (self.root / "deployment").write_text(pinned)
        self.inputs["values"].update({
            "configMaps": {"processor": "processor-config-v2", "connector": "connector-config-v2"},
            "identitySecrets": {"processor": "processor-identity-v2", "tokend": "tokend-identity-v2"},
            "inputRevision": "2",
        })
        for item in self.inputs["pods"]["items"]:
            item["metadata"]["uid"] += "-replacement"
            if item["metadata"]["labels"]["app.kubernetes.io/component"] == "gateway":
                item["metadata"]["name"] += "-replacement"
        self.assertEqual(self.run_cli("--expected-manifest", str(self.root / "deployment")), (0, pinned, ""))

        self.inputs["values"]["trustRootsSha256"] = "a" * 64
        for item in self.inputs["pods"]["items"]:
            for container in item["spec"]["containers"]:
                if container["name"] in ("processor", "connector"):
                    container["args"] = ["a" * 64 if arg == ROOTS else arg for arg in container["args"]]
        status, out, error = self.run_cli("--expected-manifest", str(self.root / "deployment"))
        self.assertEqual((status, out), (1, ""))
        self.assertIn("deployment candidate changed since the pinned manifest", error)

    def test_it_describes_no_cluster_that_runs_something_else(self):
        self.inputs["values"]["walAccess"]["version"] = 4
        self.inputs["pods"]["items"].pop()
        self.assertEqual(self.run_cli(), (1, "", "Deployment manifest refused: processor is not started with the "
                                                 "manifest's --wal-access-version; revocation has no Pod\n"))

    def test_the_writer_requires_a_test_profile_to_describe_the_pilot(self):
        self.inputs.update(values=values(armed=True), pods=inventory(armed=True)[1])
        processor = self.inputs["pods"]["items"][3]["spec"]["containers"][0]
        pilot(processor, "--test-environment-evaluation-custody")
        self.assertEqual(self.run_cli()[0], 1)
        self.assertEqual(self.run_cli("--profile", "production")[0], 1)
        self.assertEqual(self.run_cli("--profile", "test-environment")[0], 0)

    def test_an_unreadable_input_is_refused(self):
        self.run_cli()
        (self.root / "link").symlink_to(self.root / "images")
        for path, reason in ((self.root / "absent", "missing or unreadable input"),
                             (self.root / "link", "missing or unreadable input")):
            with self.assertRaises(OSError):
                manifest.load(self.root / "values", path)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(manifest.main([
                    "--image-inventory", str(path), "--values", str(self.root / "values"),
                    "--nodes", str(self.root / "nodes"), "--pods", str(self.root / "pods"),
                    "--release", "gateway", "--namespace", "gateway"]), 1)
            self.assertEqual(err.getvalue(), f"Deployment manifest refused: {reason}\n")
        (self.root / "deep").write_bytes(b"[" * 100_000)
        with self.assertRaisesRegex(ValueError, "^deployment manifest refused: "):
            manifest.load(self.root / "deep", self.root / "images")

    def test_production_refuses_software_wal_signing_and_undeclared_write_authority(self):
        # Downgrading a manifest-pinned PKCS#11 WAL signer to software --node-key is refused.
        self.inputs.update(
            values={**values(armed=True), "processorWalPkcs11Config": "wal-hsm.json"},
            pods=inventory(armed=True)[1],
        )
        processor = self.inputs["pods"]["items"][3]["spec"]["containers"][0]
        node_key_idx = processor["args"].index("--node-key")
        code, _, err = self.run_cli("--profile", "production")
        self.assertEqual(code, 1)
        self.assertIn("--node-pkcs11", err)
        processor["args"][node_key_idx:node_key_idx + 2] = ["--node-pkcs11", "/run/tatarus/config/wal-hsm.json"]
        self.assertEqual(self.run_cli("--profile", "production")[0], 0)

        # Undeclared --write-authority-listen on a live processor pod is refused.
        self.inputs.update(values=values(armed=True), pods=inventory(armed=True)[1])
        processor = self.inputs["pods"]["items"][3]["spec"]["containers"][0]
        processor["args"] += ["--write-authority-listen", "0.0.0.0:9444"]
        code, _, err = self.run_cli("--profile", "production")
        self.assertEqual(code, 1)
        self.assertIn("outside the manifest", err)

        # Enabling processor.writeAuthority without armed adapters or durable grantCounter is refused.
        wa = {
            "enabled": True, "port": 9444,
            "approvalOrigin": "https://approve.example.com", "approvalRpId": "approve.example.com",
            "taskGrantSpiffeIds": ["spiffe://example.org/ns/orch/sa/orch"],
            "writeCeremonySpiffeIds": ["spiffe://example.org/ns/client/sa/client"],
        }
        bad_vals = {
            **values(armed=True),
            "tokend": {"approvalDesk": {"enabled": True, "port": 8444, "allowProcessorIntake": True}},
            "processor": {"writeAuthority": wa},
        }
        self.inputs.update(values=bad_vals, pods=inventory(armed=True)[1])
        code, _, err = self.run_cli("--profile", "production")
        self.assertEqual(code, 1)
        self.assertIn("durable grantCounter.mode", err)


if __name__ == "__main__":
    unittest.main()

