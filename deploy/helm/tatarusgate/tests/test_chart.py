"""Offline chart checks. Requires Helm 3 and the repository's pinned PyYAML."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

CHART = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CHART / "files"))
import stage  # noqa: E402

PREFIX = "tg-pilot-"
EXAMPLE = CHART / "examples/engineering.yaml"
ROLES = {"envoy", "processor", "token", "connector", "wal-0", "wal-1", "wal-2"}


def render(*args, example=True, success=True):
    cmd = ["helm", "template", "pilot", CHART, "--namespace", "gate"]
    if example:
        cmd.extend(["-f", EXAMPLE])
    result = subprocess.run([*cmd, *args], text=True, capture_output=True)
    if success:
        if result.returncode:
            raise AssertionError(result.stderr)
        return list(yaml.safe_load_all(result.stdout))
    if not result.returncode:
        raise AssertionError(f"unexpected success: {cmd!r}")
    return result.stderr


def objects(docs, kind):
    return {d["metadata"]["name"].removeprefix(PREFIX): d for d in docs if d["kind"] == kind}


def pods(docs, kind="Deployment"):
    return {key: obj["spec"]["template"]["spec"] for key, obj in objects(docs, kind).items()}


class Chart(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = render()
        cls.init = render("--set", "bootstrap=true")
        cls.pods = pods(cls.docs)
        cls.config = objects(cls.docs, "ConfigMap")["config"]["data"]

    def test_defaults_and_unsafe_values_fail_closed(self):
        render(example=False, success=False)
        for args in (
            ["--set", "bootstrap=true", "--is-upgrade"],
            ["--set", "bootstrap=true,storage.create=false"],
            ["--set", "image.repository=registry.example/gate:latest"],
            ["--set", "image.digest=latest"],
            ["--set", "trustRootsSha256=abc"],
            ["--set", "route=bad/path"],
            ["--set", "gateway.evaluationAdapters=false"],
            ["--set-string", "gateway.evaluationAdapters=true"],
            ["--set", "wal.accessVersion=1"],
            ["--set-string", "wal.accessVersion="],
            ["--set-string", "wal.accessVersion=18446744073709551616"],
            ["--set", "wal.accessSha256="],
            ["--set", "wal.accessSha256=wrong"],
            ["--set", "replay.port=5432"],
            ["--set", "agent.namespace="],
            ["--set", "extraArgs[0]=--unsafe"],
        ):
            with self.subTest(args=args):
                render(*args, success=False)

    def test_initialization_is_separate_from_serving(self):
        claims = objects(self.init, "PersistentVolumeClaim")
        self.assertEqual(set(claims), ROLES - {"envoy"})
        self.assertEqual(claims, objects(self.docs, "PersistentVolumeClaim"))
        for claim in claims.values():
            self.assertEqual(claim["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
        self.assertFalse(pods(self.init))
        jobs = pods(self.init, "Job")
        self.assertEqual(set(jobs), {f"{role}-init" for role in claims})
        seed = jobs["connector-init"]
        self.assertEqual(seed["volumes"][1]["secret"]["secretName"], PREFIX + "seed-v1")
        self.assertEqual(seed["containers"][0]["args"], [
            "init-store", "--state-dir", "/data/private/records", "--seed", "/seed/records.json",
        ])
        self.assertFalse(pods(self.docs, "Job"))
        self.assertNotIn("seed-v1", json.dumps(self.docs))
        self.assertNotIn("init-store", json.dumps(self.docs))
        self.assertFalse(objects(render("--set", "storage.create=false"), "PersistentVolumeClaim"))

    def test_token_is_stable_across_gateway_provisioning_and_key_rotation(self):
        authority = render("--is-upgrade", "--set", "gateway.enabled=false")
        rotated = render("--is-upgrade", "--set", "gateway.workingRevision=w2")
        authorities = pods(authority)
        self.assertEqual(set(authorities), {"token", "wal-0", "wal-1", "wal-2"})
        self.assertNotIn("working-w1", json.dumps(authority))
        self.assertEqual(set(objects(authority, "NetworkPolicy")), set(authorities) | {"deny"})
        for role, deploy in objects(authority, "Deployment").items():
            self.assertEqual(deploy, objects(self.docs, "Deployment")[role])
            self.assertEqual(deploy, objects(rotated, "Deployment")[role])
        changed = {role for role, pod in pods(rotated).items() if self.pods[role] != pod}
        self.assertEqual(changed, {"processor", "connector"})
        for role in changed:
            self.assertIn(PREFIX + "working-w2", json.dumps(pods(rotated)[role]))

    def test_gateway_identity_rotation_changes_both_egress_peers_and_not_authorities(self):
        updated = pods(render("--is-upgrade", "--set", "gateway.identityRevision=v2"))
        self.assertEqual({r for r in updated if self.pods[r] != updated[r]}, {"envoy", "processor", "connector"})
        for role in ["envoy", "processor"]:
            self.assertIn(PREFIX + "envoy-client-identity-v2", json.dumps(updated[role]))
        self.assertNotIn(PREFIX + "processor-identity-", json.dumps(updated["envoy"]))
        self.assertIn(PREFIX + "processor-identity-v2", json.dumps(updated["processor"]))
        args = updated["processor"]["containers"][0]["args"]
        self.assertIn("--envoy-client-certificate-chain=/etc/gate/egress.crt", args)
        self.assertIn("--envoy-client-private-key=/etc/gate/egress.key", args)
        self.assertTrue(any(a.startswith("--sender-identity=spiffe://") and a.endswith("/sa/" + PREFIX + "envoy-client") for a in args))

    def test_container_restrictions_and_references(self):
        self.assertEqual(set(self.pods), ROLES)
        self.assertEqual(set(objects(self.docs, "ServiceAccount")), ROLES)
        for pod in self.pods.values():
            self.assertNotIn("fsGroup", pod.get("securityContext", {}))
            self.assertNotIn("hostNetwork", pod)
            self.assertNotIn("shareProcessNamespace", pod)
        for pod in [*self.pods.values(), *pods(self.init, "Job").values()]:
            self.assertFalse(pod["automountServiceAccountToken"])
            volumes = {v["name"] for v in pod["volumes"]}
            for c in [*pod["containers"], *pod.get("initContainers", [])]:
                self.assertRegex(c["image"], "@sha256:[a-f0-9]{64}$")
                ctx = c["securityContext"]
                self.assertTrue(ctx["readOnlyRootFilesystem"] and ctx["runAsNonRoot"])
                self.assertGreater(ctx["runAsUser"], 0)
                self.assertFalse(ctx["allowPrivilegeEscalation"])
                self.assertEqual(ctx["capabilities"]["drop"], ["ALL"])
                self.assertEqual(ctx["seccompProfile"]["type"], "RuntimeDefault")
                self.assertTrue({v["name"] for v in c["volumeMounts"]} <= volumes)

    def test_backend_storage_and_peer_uids(self):
        workloads = {r for r, pod in self.pods.items() if PREFIX + "credential-" in json.dumps(pod)}
        self.assertEqual(workloads, {"connector"})
        connector, backend = self.pods["connector"]["containers"]
        self.assertNotIn("ports", backend)
        self.assertEqual(backend["securityContext"]["runAsUser"], 65531)
        self.assertEqual(connector["securityContext"]["runAsUser"], 65532)
        self.assertIn("--backend-uid=65531", connector["args"])
        self.assertIn("--connector-uid=65532", backend["args"])
        mounts = {m["name"]: m for m in connector["volumeMounts"]}
        self.assertTrue(mounts["socket"]["readOnly"])
        self.assertNotIn("data", mounts)
        self.assertEqual({m["name"] for m in backend["volumeMounts"]}, {"data", "runtime-backend", "socket"})
        for svc in objects(self.docs, "Service").values():
            self.assertEqual(svc["spec"]["type"], "ClusterIP")

    def test_ingress_graph_and_default_denial(self):
        self.assertEqual(set(objects(self.init, "NetworkPolicy")), {"deny"})
        policies = objects(self.docs, "NetworkPolicy")
        self.assertEqual(set(policies), ROLES | {"deny"})
        self.assertEqual(policies["deny"]["spec"]["ingress"], [])
        self.assertEqual(policies["deny"]["spec"]["egress"], [])
        for role in ROLES:
            spec = policies[role]["spec"]
            sources = spec["ingress"][0]["from"]
            self.assertTrue(sources)
            for peer in sources:
                self.assertTrue(peer["podSelector"]["matchLabels"])
            internal = {s["podSelector"]["matchLabels"]["app.kubernetes.io/component"]
                        for s in sources if "namespaceSelector" not in s}
            self.assertEqual(internal, {
                "envoy": set(), "processor": {"envoy"}, "connector": {"envoy", "processor"},
                "token": {"processor"},
            }.get(role, {"processor", "token"}))
            if role == "connector" or role.startswith("wal-"):
                self.assertEqual(spec["egress"], [])

    def test_only_the_evaluation_processor_receives_access_pins(self):
        version, digest = "18446744073709551615", "d" * 64
        docs = render("--set-string", f"wal.accessVersion={version},wal.accessSha256={digest}")
        flags = {"--evaluation-adapters", f"--wal-access-version={version}",
                 f"--wal-access-sha256={digest}"}
        for role, pod in pods(docs).items():
            for container in pod["containers"]:
                expected = flags if role == "processor" else set()
                self.assertEqual(flags.intersection(container.get("args", [])), expected)
        issuer = render("--set", "gateway.enabled=false,gateway.evaluationAdapters=false",
                        "--set-string", "wal.accessVersion=,wal.accessSha256=")
        self.assertNotIn("processor", pods(issuer))

    def test_routing_quorum_and_identity_agree(self):
        token = json.loads(self.config["token"])
        wal = token["receipt_wal"]
        self.assertEqual(wal["quorum"], 2)
        self.assertEqual(len(wal["replicas"]), 3)
        self.assertIn(token["intent_feed"]["replica"], wal["replicas"])
        args = self.pods["processor"]["containers"][0]["args"]
        for i, peer in enumerate(wal["replicas"]):
            self.assertIn("--wal-replica={host}:{port}={identity}".format(**peer), args)
            self.assertIn("podAntiAffinity", self.pods[f"wal-{i}"]["affinity"])
            cfg = json.loads(self.config[f"wal-{i}"])
            self.assertTrue(cfg["require_pod_uid"])
            self.assertEqual(cfg["trust_roots_sha256"], token["trust_roots_sha256"])
            self.assertEqual(cfg["deployment"], token["revocation"]["cluster"])
        self.assertIn("--wal-quorum=2", args)
        self.assertIn("--message-timeout-ms=5000", args)
        self.assertIn("--token-service-address=tg-pilot-token.gate.svc.cluster.local:8443", args)
        envoy = yaml.safe_load(self.config["envoy"])["static_resources"]
        filters = envoy["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]["http_filters"]
        self.assertEqual([f["name"] for f in filters], [
            "envoy.filters.http.ext_authz", "envoy.filters.http.ext_proc", "envoy.filters.http.router",
        ])
        for f in filters[:2]:
            self.assertFalse(f["typed_config"]["failure_mode_allow"])
        self.assertEqual(filters[1]["typed_config"]["message_timeout"], "5s")
        self.assertEqual(filters[1]["typed_config"]["processing_mode"]["request_body_mode"], "BUFFERED")
        self.assertEqual({c["name"] for c in envoy["clusters"]}, {"gate", "records"})

    def test_optional_replay_and_auditor_are_explicit(self):
        self.assertNotIn("replay", json.loads(self.config["token"]))
        docs = render("--set", "auditor.namespace=audit,auditor.serviceAccount=reader",
                      "--set", "replay.ip=192.0.2.10,replay.port=5432,replay.namespace=db,"
                               "replay.serviceAccount=primary,replay.database=tokens,replay.writer=writer")
        config = json.loads(objects(docs, "ConfigMap")["config"]["data"]["token"])
        self.assertEqual(config["replay"]["postgres"]["address"], "192.0.2.10:5432")
        rules = objects(docs, "NetworkPolicy")
        self.assertIn("192.0.2.10/32", json.dumps(rules["token"]))
        self.assertEqual({r for r, rule in rules.items() if '"reader"' in json.dumps(rule)},
                         {"wal-0", "wal-1", "wal-2"})

    @unittest.skipUnless(os.getenv("TATARUS_ENVOY_BIN"), "requires stock Envoy")
    def test_stock_envoy_validates_configuration(self):
        envoy = Path(os.environ["TATARUS_ENVOY_BIN"]).resolve()
        baseline = (CHART.parents[2] / "examples/envoy-baseline/main.go").read_text()
        pin = re.search(r'envoySHA\s*=\s*"([0-9a-f]{64})"', baseline)[1]
        with envoy.open("rb") as f:
            self.assertEqual(hashlib.file_digest(f, "sha256").hexdigest(), pin)
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=example.test",
                            "-days", "1", "-keyout", "tls.key", "-out", "tls.crt"],
                           cwd=tmp, check=True, capture_output=True)
            for name, file in [("ca.crt", "tls.crt"), ("egress.crt", "tls.crt"), ("egress.key", "tls.key")]:
                (Path(tmp) / name).symlink_to(file)
            path = Path(tmp) / "config.yaml"
            path.write_text(self.config["envoy"].replace("/etc/gate/", tmp + "/"))
            subprocess.run([envoy, "--mode", "validate", "--log-level", "warning", "-c", path], check=True)


class Staging(unittest.TestCase):
    def test_projected_files_become_private_and_refresh_on_init_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "runtime").mkdir()
            for name in ("inputs", "keys"):
                first = root / name / "version"
                first.mkdir(parents=True)
                (first / "test").write_bytes(b"first")
                (first.parent / "..data").symlink_to(first)
            previous = os.umask(0o077)
            try:
                stage.prepare("token", root)
                (root / "inputs/version/test").write_bytes(b"second")
                stage.prepare("token", root)
                self.assertEqual((root / "runtime/live/test").read_bytes(), b"second")
                key = root / "runtime/live/keys/test"
                self.assertEqual(key.read_bytes(), b"first")
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                self.assertEqual(key.parent.stat().st_mode & 0o777, 0o700)
                self.assertFalse(key.is_symlink())
            finally:
                os.umask(previous)


if __name__ == "__main__":
    unittest.main()
