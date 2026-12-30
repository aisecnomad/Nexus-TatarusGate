#!/usr/bin/env python3
"""Collect RC-2, RC-3 and RC-8 observations on a commissioned three-node cluster.

A kindnet run is a development check. It is not evidence and it is not written
to acceptance.json. The hosted workflow uses Calico and the test-environment
profile. Tokens, keys and record bodies stay out of the uploaded report.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(HERE), str(REPO / "tools" / "traceability")]
import claim_collect  # noqa: E402
import kind_read as commission  # noqa: E402
import qualify_1a  # noqa: E402

PROFILE = "test-environment"
ENVIRONMENT = "kind-test-environment"
CLAIMS = ("RC-2", "RC-3", "RC-8")
RESULT = "Shown in a test environment"


def run(command, **kwargs):
    return subprocess.run(command, check=False, timeout=kwargs.pop("timeout", 60), **kwargs)


def checked(command, **kwargs):
    result = run(command, **kwargs)
    if result.returncode:
        raise RuntimeError(f"command failed: {command[0]}")
    return result


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def fixture_command(fixture, service, client, mode):
    env = dict(
        os.environ,
        FIXTURE_OUTPUT=str(fixture),
        FIXTURE_RELEASE=commission.RELEASE,
        FIXTURE_NAMESPACE=commission.NAMESPACE,
        FIXTURE_SERVICE_IMAGE=service,
        FIXTURE_CLIENT_IMAGE_SHA256=client.split("@sha256:")[1],
        FIXTURE_POD_UIDS=str(fixture / "pod-uids.json"),
    )
    checked(
        ["cargo", "run", "--quiet", "--locked", "-p", "tatarus-extproc-server",
         "--example", "commission_fixture", "--", mode],
        cwd=REPO, env=env, timeout=1500,
    )


def client_script(kube, fixture, uid, *options):
    for name in ("read_smoke.py", "rc238_client.py"):
        checked([*kube, "cp", str(HERE / name), f"{commission.CHECKER}:/tmp/{name}"])
    command = [
        *kube, "exec", commission.CHECKER, "--",
        "python3", "-I", "-B", "/tmp/rc238_client.py",
        "--secrets", "/identities",
        "--token-host", commission.RELEASE + "-tokend",
        "--gateway-host", commission.RELEASE + "-gateway",
        "--pod-uid", uid,
        "--record", "sample-1",
        *options,
    ]
    result = checked(command, stdout=subprocess.PIPE, timeout=60)
    return json.loads(result.stdout)


def replace_config(kube, name, directory):
    rendered = checked(
        [*kube, "create", "configmap", name, "--from-file", str(directory),
         "--dry-run=client", "-o", "yaml"],
        stdout=subprocess.PIPE,
    )
    checked([*kube, "apply", "-f", "-"], input=rendered.stdout, stdout=subprocess.DEVNULL)


def restart(kube, pod):
    checked([*kube, "delete", "pod", pod, "--wait=true", "--timeout=120s"], timeout=150,
            stdout=subprocess.DEVNULL)
    checked([*kube, "wait", "--for=condition=Ready", f"pod/{pod}", "--timeout=180s"],
            timeout=200, stdout=subprocess.DEVNULL)


def install_restage(kube, fixture, case):
    source = fixture / "restage" / case
    processor = fixture / "inputs/configs/processor"
    for name in ("registry.json", "policy-bundle.json"):
        shutil.copyfile(source / name, processor / name)
    for role in ("tokend", "connector"):
        shutil.copyfile(source / "catalog.json", fixture / "inputs/configs" / role / "catalog.json")
    shutil.copyfile(source / "versions.json", fixture / "inputs/configs/connector/versions.json")
    replace_config(kube, commission.RELEASE + "-processor-config", processor)
    replace_config(kube, commission.RELEASE + "-tokend-config", fixture / "inputs/configs/tokend")
    replace_config(kube, commission.RELEASE + "-connector-config", fixture / "inputs/configs/connector")
    for role in ("processor", "tokend", "connector"):
        restart(kube, commission.stateful_pod_name(role))
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        health = run(
            [*kube, "exec", commission.CHECKER, "--", "python3", "-I", "-B", "/tmp/read_smoke.py",
             "--secrets", "/identities", "--token-host", commission.RELEASE + "-tokend", "--health"],
            stdout=subprocess.PIPE, timeout=30,
        )
        if health.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError("Token Service did not recover after the policy restage")


def policy_digest(tatarusctl, fixture):
    roots = fixture / "inputs/configs/processor/trust-roots.json"
    bundle = fixture / "inputs/configs/processor/policy-bundle.json"
    digest = (fixture / "trust-root-sha256.txt").read_text(encoding="utf-8").strip()
    result = checked(
        [str(tatarusctl), "policy", "verify", "--trust-roots", str(roots),
         "--trust-roots-digest", digest, "--bundle", str(bundle),
         "--as-of-ms", str(time.time_ns() // 1_000_000)],
        stdout=subprocess.PIPE,
    )
    summary = json.loads(result.stdout)
    floor = summary.get("floor_sha256")
    if not isinstance(floor, str) or len(floor) != 64:
        raise RuntimeError("policy verify did not print the installed floor digest")
    return floor


def export_mints(kube, fixture, images):
    """Ask the enrolled audit reader for a fresh listing. The listing stays local."""
    checked([*kube, "delete", "pod", commission.AUDITOR, "--ignore-not-found", "--wait=true"],
            stdout=subprocess.DEVNULL, timeout=90)
    commission.create_auditor(kube, images["services"], images["client"])
    commission.await_auditor(kube)
    pods = commission.snapshot(kube)
    uids = json.loads((fixture / "pod-uids.json").read_text(encoding="utf-8"))
    uids[commission.AUDITOR] = pods[commission.AUDITOR]["metadata"]["uid"]
    (fixture / "pod-uids.json").write_text(json.dumps(uids), encoding="utf-8")
    fixture_command(fixture, images["services"], images["client"], "issue")
    certificates = fixture / "identities" / "auditor"
    checked([*kube, "delete", "secret", commission.RELEASE + "-auditor-identity"],
            stdout=subprocess.DEVNULL)
    commission.create_files(
        kube, "secret", "auditor-identity",
        {name: certificates / name for name in ("ca.crt", "tls.crt", "tls.key")},
    )
    # The running auditor still holds the previous identity. Restart it onto the new secret.
    checked([*kube, "delete", "pod", commission.AUDITOR, "--wait=true"],
            stdout=subprocess.DEVNULL, timeout=90)
    spec = commission.auditor(images["services"], images["client"])
    commission.checked(
        *kube, "create", "-f", "-", input=json.dumps(spec).encode(), stdout=subprocess.DEVNULL
    )
    commission.release_auditor(kube)
    raw = commission.read_export(kube)
    listing = json.loads(raw)
    mints = []
    for entry in listing.get("verified") or []:
        if entry.get("kind") != "mint_record":
            continue
        statement = entry.get("statement") or {}
        mints.append({
            "digest": entry.get("digest"),
            "jti": statement.get("jti"),
            "audience": statement.get("audience"),
            "scope": statement.get("scope"),
            "actor": statement.get("actor"),
        })
    return mints


def capture(claim, candidate, observations):
    return {
        "schema": "tatarus.capture.v1",
        "claim": claim,
        "candidate": candidate,
        "scope": "measured",
        "profile": PROFILE,
        "observations": observations,
    }


def stage(proofs, claim, document):
    raw = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    path = proofs / f"{claim}.capture"
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    write_json(proofs / claim, {
        "schema": "tatarus.release-evidence.v1",
        "claim": claim,
        "result": RESULT,
        "capture_sha256": digest,
    })


def judge(proofs, candidate, deployment, inventory, claim=None):
    command = [
        sys.executable, "-I", "-B", str(REPO / "tools/traceability/qualify_1a.py"),
        "--commit", candidate["commit"],
        "--environment", candidate["environment"],
        "--deployment", str(deployment),
        "--image-inventory", str(inventory),
        "--proofs", str(proofs),
        "--profile", PROFILE,
    ]
    if claim:
        command.extend(["--claim", claim])
    result = run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    return {
        "claim": claim or "all",
        "exit": result.returncode,
        "stdout": result.stdout.decode()[:4000],
        "stderr": result.stderr.decode()[:2000],
    }


def collect(kube, fixture, images, proofs, candidate, deployment, inventory, tatarusctl, *, rehearsal):
    uids = json.loads((fixture / "pod-uids.json").read_text(encoding="utf-8"))
    uid = uids[commission.CHECKER]
    checked([*kube, "cp", str(HERE / "read_smoke.py"), f"{commission.CHECKER}:/tmp/read_smoke.py"])

    floor = policy_digest(tatarusctl, fixture)
    expected = qualify_1a.floor_sha256_for_commit(candidate["commit"])
    if floor != expected:
        raise RuntimeError("installed floor differs from the candidate commit")

    permitted = client_script(kube, fixture, uid, "--observe", "call", "--tool", "get_record")
    fixture_command(fixture, images["services"], images["client"], "publish-floor")
    publication = json.loads((fixture / "floor-publication.json").read_text(encoding="utf-8"))

    fixture_command(fixture, images["services"], images["client"], "restage-permissive")
    install_restage(kube, fixture, "permissive")
    if policy_digest(tatarusctl, fixture) != floor:
        raise RuntimeError("restage changed the installed floor")
    denied = client_script(
        kube, fixture, uid, "--observe", "call", "--tool", "run_script", "--argument", "record_id"
    )

    fixture_command(fixture, images["services"], images["client"], "restage-evaluation")
    install_restage(kube, fixture, "evaluation")
    if policy_digest(tatarusctl, fixture) != floor:
        raise RuntimeError("evaluation restage changed the installed floor")
    errored = client_script(kube, fixture, uid, "--observe", "call", "--tool", "get_record")

    chain = client_script(kube, fixture, uid, "--observe", "chain")
    mints = export_mints(kube, fixture, images)
    child = chain["child"]
    matched = [
        mint for mint in mints
        if mint.get("jti") == child["jti"]
        and mint.get("audience") == child["aud"]
        and set(mint.get("scope") or []) == set(child["scope"])
    ]
    if len(matched) != 1:
        raise RuntimeError("exchange claims were not confirmed by one WAL mint record")

    parent, granted = chain["parent"], chain["child"]
    hop = {
        "id": granted["jti"],
        "parent_audience": parent["aud"],
        "parent_scopes": parent["scope"],
        "audiences": [granted["aud"]],
        "expected_audience": granted["aud"],
        "caller_key_sha256": chain["caller_key_sha256"],
        "bound_key_sha256": granted["cnf_sha256"],
        "issued_ms": granted["iat"] * 1000,
        "expires_ms": granted["exp"] * 1000,
        "parent_expires_ms": parent["exp"] * 1000,
        "granted_scopes": granted["scope"],
        "permitted_scopes": ["records:read"],
    }
    if denied.get("reason") != "policy_denied" or errored.get("reason") != "policy_error":
        raise RuntimeError(
            "floor denial or evaluation error was not the gateway's refusal: "
            + json.dumps({"floor_denial": denied, "evaluation_error": errored}, sort_keys=True)
        )
    observations = {
        "RC-2": claim_collect.rc2(floor, {
            "permitted": [{"accepted": permitted["accepted"] is True and permitted.get("reason") is None}],
            "floor_denial": [{"accepted": denied["accepted"] is True}],
            "evaluation_error": [{"accepted": errored["accepted"] is True}],
        }),
        "RC-3": claim_collect.rc3(
            {parent["aud"]: parent["scope"], granted["aud"]: ["records:read"]},
            [hop],
            {name: [{"accepted": pair["accepted"] == 1}] for name, pair in chain["checks"].items()},
        ),
        "RC-8": claim_collect.rc8(floor, {
            name: [{"accepted": publication["checks"][name]["accepted"] == 1}]
            for name in ("unchanged", "weaker_probe", "weaker_corpus", "weaker_structure")
        }),
    }
    for claim in CLAIMS:
        stage(proofs, claim, capture(claim, candidate, observations[claim]))

    report = {
        "scope": "rehearsal" if rehearsal else "measured",
        "profile": PROFILE,
        "release_authorized": False,
        "floor_sha256": floor,
        "rc2": {"permitted": permitted, "floor_denial": denied, "evaluation_error": errored},
        "rc3": {
            "hop": hop,
            "checks": chain["checks"],
            "mint_digest": matched[0]["digest"],
            "token_sha256": granted["token_sha256"],
        },
        "rc8": {
            "signers": publication["signers"],
            "counterexamples": publication["counterexamples"],
            "checks": publication["checks"],
        },
        "checker": [judge(proofs, candidate, deployment, inventory, claim) for claim in CLAIMS]
        + [judge(proofs, candidate, deployment, inventory)],
    }
    write_json(proofs / "rc238-report.json", report)
    return report


def find_tatarusctl(distribution):
    for candidate in (
        distribution / "bin" / "tatarusctl",
        distribution / "tatarusctl",
    ):
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    matches = list(distribution.glob("**/tatarusctl"))
    files = [path for path in matches if path.is_file() and not path.is_symlink()]
    if len(files) != 1:
        raise RuntimeError("distribution does not contain one tatarusctl")
    return files[0]


def kubeconfig_for(name, private):
    path = private / "kubeconfig"
    checked(["kind", "get", "kubeconfig", "--name", name], stdout=path.open("w"), timeout=30)
    os.chmod(path, 0o600)
    return path


def development_cluster(private):
    name = "tg-dev-kindnet"
    if name not in commission.output("kind", "get", "clusters").decode().split():
        topology = private / "cluster.yaml"
        topology.write_text(
            "kind: Cluster\n"
            "apiVersion: kind.x-k8s.io/v1alpha4\n"
            "nodes:\n"
            "  - role: control-plane\n"
            "  - role: worker\n"
            "  - role: worker\n",
            encoding="utf-8",
        )
        commission.checked(
            "kind", "create", "cluster", "--name", name, "--image", commission.NODE,
            "--config", topology, "--kubeconfig", private / "kubeconfig", "--wait", "120s",
            timeout=300,
        )
    return name, kubeconfig_for(name, private), {"cni": "kindnet", "scope": "rehearsal"}


def install(kubeconfig, context, chart, settings, fixture, images, calico_lock, *, isolation):
    kube = [
        "kubectl", "--kubeconfig", str(kubeconfig), "--context", context,
        "--namespace", commission.NAMESPACE, "--request-timeout", "30s",
    ]
    commission.checked(*kube, "create", "namespace", commission.NAMESPACE)
    commission.checked(
        *kube, "create", "-f", "-",
        input=json.dumps(commission.checker(images["client"])).encode(),
    )
    commission.create_auditor(kube, images["services"], images["client"])
    commission.checked(
        os.environ.get("HELM", "helm"), "install", commission.RELEASE, chart,
        "--kubeconfig", kubeconfig, "--kube-context", context,
        "--namespace", commission.NAMESPACE, "-f", settings,
        "--wait=hookOnly", "--timeout=2m",
    )
    if isolation:
        receipt = commission.commission(kube, fixture, images, calico_lock)
        if not receipt.get("success"):
            raise RuntimeError("commissioned read failed")
    else:
        # Development only. kindnet does not enforce the Calico checks, so this
        # path commissions the chart and confirms one read without calling the
        # result evidence.
        commission.commission(kube, fixture, images, calico_lock, isolation=False)
    return kube


def write_deployment(kube, proofs, distribution, candidate_commit):
    values = proofs / "values.json"
    checked(
        [os.environ.get("HELM", "helm"), "get", "values", commission.RELEASE,
         "--namespace", commission.NAMESPACE, "--all", "-o", "json",
         "--kubeconfig", kube[2], "--kube-context", kube[4]],
        stdout=values.open("w"),
    )
    nodes = checked([*kube[:4], "get", "nodes", "-o", "json"], stdout=subprocess.PIPE)
    pods = checked([*kube, "get", "pods", "-o", "json"], stdout=subprocess.PIPE)
    (proofs / "cluster.nodes").write_bytes(nodes.stdout)
    (proofs / "cluster.pods").write_bytes(pods.stdout)
    deployment = proofs / "deployment.json"
    checked(
        [sys.executable, "-I", "-B", str(REPO / "tools/traceability/deployment_manifest.py"),
         "--image-inventory", str(distribution / "distribution.json"),
         "--values", str(values), "--nodes", str(proofs / "cluster.nodes"),
         "--pods", str(proofs / "cluster.pods"),
         "--release", commission.RELEASE, "--namespace", commission.NAMESPACE,
         "--profile", PROFILE],
        stdout=deployment.open("w"),
    )
    digest = hashlib.sha256(deployment.read_bytes()).hexdigest()
    candidate = {
        "commit": candidate_commit,
        "environment": ENVIRONMENT,
        "deployment_sha256": digest,
    }
    write_json(proofs / "cluster", {
        "schema": "tatarus.cluster-record.v1",
        "candidate": candidate,
        "scope": "measured",
        "profile": PROFILE,
        "nodes_sha256": hashlib.sha256(nodes.stdout).hexdigest(),
        "pods_sha256": hashlib.sha256(pods.stdout).hexdigest(),
    })
    return candidate, deployment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("distribution", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--development-kindnet", action="store_true",
                        help="Use the local kindnet cluster. The result is a rehearsal, never evidence.")
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit("output path already exists")
    os.umask(0o077)
    os.environ["KIND_EXPERIMENTAL_PROVIDER"] = "docker"
    revision = commission.output("git", "-C", str(REPO), "rev-parse", "--verify", "HEAD").decode().strip()
    dirty = commission.output("git", "-C", str(REPO), "status", "--porcelain")
    if dirty and not args.development_kindnet:
        raise SystemExit("commission from a clean source revision")
    distribution = args.distribution.resolve()
    proofs = args.output
    proofs.mkdir(mode=0o700)
    write_json(proofs / "rc238-report.json", {
        "scope": "incomplete",
        "profile": PROFILE,
        "release_authorized": False,
    })
    with tempfile.TemporaryDirectory(prefix="tatarus-rc238-") as temporary:
        private = Path(temporary)
        chart, archive, service, _manifest = commission.packaged(distribution, revision, stage=private)
        images = {
            "services": service,
            "envoy": commission.public_image(commission.ENVOY),
            "client": commission.public_image(commission.CLIENT),
        }
        fixture = private / "fixture"
        fixture.mkdir(mode=0o700)
        commission.fixtures("generate", fixture, service, images["client"])
        roots = (fixture / "trust-root-sha256.txt").read_text(encoding="utf-8").strip()
        wal_access = (fixture / "wal-access-sha256.txt").read_text(encoding="utf-8").strip()
        settings = private / "values.json"
        settings.write_text(
            json.dumps(commission.values(service, images["envoy"], roots, wal_access)),
            encoding="utf-8",
        )
        if args.development_kindnet:
            name, kubeconfig, calico_lock = development_cluster(private)
            commission.import_images(name, archive, images)
            kube = install(
                kubeconfig, "kind-" + name, chart, settings, fixture, images, calico_lock,
                isolation=False,
            )
        else:
            with commission.new_cluster(private) as (name, kubeconfig, calico_lock):
                commission.import_images(name, archive, images)
                kube = install(
                    kubeconfig, "kind-" + name, chart, settings, fixture, images, calico_lock,
                    isolation=True,
                )
                candidate, deployment = write_deployment(kube, proofs, distribution, revision)
                report = collect(
                    kube, fixture, images, proofs, candidate, deployment,
                    distribution / "distribution.json", find_tatarusctl(distribution),
                    rehearsal=False,
                )
                print(json.dumps({"checker": report["checker"]}, indent=2))
                return
        candidate, deployment = write_deployment(kube, proofs, distribution, revision)
        report = collect(
            kube, fixture, images, proofs, candidate, deployment,
            distribution / "distribution.json", find_tatarusctl(distribution),
            rehearsal=True,
        )
        print(json.dumps({"scope": "rehearsal", "checker": report["checker"]}, indent=2))


if __name__ == "__main__":
    main()
