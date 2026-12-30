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
        detail = b""
        if isinstance(result.stderr, bytes):
            detail = result.stderr[:500]
        elif isinstance(result.stdout, bytes):
            detail = result.stdout[:500]
        raise RuntimeError(f"command failed: {command[0]}: {detail.decode(errors='replace')}")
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


def client_source():
    smoke = (HERE / "read_smoke.py").read_text(encoding="utf-8").split('if __name__ == "__main__":', 1)[0]
    client = (HERE / "rc238_client.py").read_text(encoding="utf-8")
    client = client.replace("import read_smoke\n", "")
    client = client.replace("read_smoke.", "")
    client = client.replace("AGENT = read_smoke  # peer checks reuse the smoke client's TLS helper.\n", "")
    return (smoke + "\n" + client).encode()


def client_script(kube, fixture, uid, *options):
    command = [
        *kube, "exec", "-i", commission.CHECKER, "--",
        "python3", "-I", "-B", "-",
        "--secrets", "/identities",
        "--token-host", commission.RELEASE + "-tokend",
        "--gateway-host", commission.RELEASE + "-gateway",
        "--pod-uid", uid,
        "--record", "sample-1",
        *options,
    ]
    result = checked(command, input=client_source(), stdout=subprocess.PIPE, timeout=60)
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
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if health_current(kube):
            return
        time.sleep(2)
    raise RuntimeError("Token Service did not recover after the policy restage")


def health_current(kube):
    script = (HERE / "read_smoke.py").read_text(encoding="utf-8").split('if __name__ == "__main__":', 1)[0]
    script += """
status, response = request(%r, 8443, Path('/identities/edge'), TOKEN_SERVICE, '/v1/token/health')
ok = status == 200 and isinstance(response, dict) and response.get('revocation_current') is True
print('yes' if ok else 'no')
""" % (commission.RELEASE + "-tokend")
    result = run(
        [*kube, "exec", "-i", commission.CHECKER, "--", "python3", "-I", "-B", "-"],
        input=script.encode(), stdout=subprocess.PIPE, timeout=30,
    )
    return result.returncode == 0 and result.stdout.strip() == b"yes"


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


def export_mints(kube, fixture, tatarusctl):
    """Read the receipt log again as the enrolled audit reader. The listing stays local."""
    work = fixture / "export-again"
    work.mkdir(mode=0o700)
    identity = work / "identity"
    identity.mkdir(mode=0o700)
    source = fixture / "identities" / "auditor"
    for name in ("ca.crt", "tls.crt", "tls.key"):
        shutil.copyfile(source / name, identity / name)
        os.chmod(identity / name, 0o600)
    config_dir = fixture / "inputs/configs/auditor"
    forwards = []
    replicas = []
    try:
        for index, role in enumerate(commission.WALS):
            port = 18443 + index
            forwards.append(subprocess.Popen(
                [*kube, "port-forward", f"service/{commission.RELEASE}-{role}", f"{port}:8443"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ))
            replicas.append({
                "host": "127.0.0.1",
                "port": port,
                "identity": commission.WAL_IDENTITIES[index],
            })
        time.sleep(2)
        state = work / "state"
        state.mkdir(mode=0o700)
        output = work / "out"
        config = {
            "identity": {
                "certificate_chain": str(identity / "tls.crt"),
                "private_key": str(identity / "tls.key"),
                "trust_bundle": str(identity / "ca.crt"),
                "spiffe_id": "spiffe://drill.example/ns/audit/sa/wal-reader",
            },
            "trust_roots": str(config_dir / "trust-roots.json"),
            "trust_roots_sha256": (fixture / "trust-root-sha256.txt").read_text(encoding="utf-8").strip(),
            "access": str(config_dir / "access.json"),
            "deployment": "local-drill",
            "replicas": replicas,
            "state_dir": str(state),
            "max_copies": 1000,
            "deadline_ms": 20000,
        }
        config_path = work / "export.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        os.chmod(config_path, 0o600)
        checked(
            [str(tatarusctl), "export-wal", "--config", str(config_path), "--output", str(output)],
            timeout=60, stdout=subprocess.DEVNULL,
        )
        listing = json.loads((output / "records.json").read_text(encoding="utf-8"))
    finally:
        for process in forwards:
            process.terminate()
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


def stage(proofs, claim, document, *, rehearsal):
    raw = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    path = proofs / f"{claim}.capture"
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    run = os.environ.get("GITHUB_RUN_ID", "local-rehearsal")
    write_json(proofs / claim, {
        "schema": "tatarus.release-evidence.v1",
        "claim": claim,
        "result": {
            "candidate": document["candidate"],
            "level": "deployed",
            "conditions": (
                "kindnet development rehearsal; not evidence and not recorded in acceptance.json"
                if rehearsal
                else "three-node kind cluster with Calico under the test-environment profile"
            ),
            "outcome": "pass",
            "evidence": f"https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/{run}",
        },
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
    observed = observe(kube, fixture, images, candidate["commit"], tatarusctl)
    return finish(observed, proofs, candidate, deployment, inventory, rehearsal=rehearsal)


def observe(kube, fixture, images, commit, tatarusctl):
    uids = json.loads((fixture / "pod-uids.json").read_text(encoding="utf-8"))
    uid = uids[commission.CHECKER]
    floor = policy_digest(tatarusctl, fixture)
    expected = qualify_1a.floor_sha256_for_commit(commit)
    if floor != expected:
        raise RuntimeError("installed floor differs from the candidate commit")

    permitted = client_script(kube, fixture, uid, "--observe", "call", "--tool", "get_record")
    if permitted.get("accepted") is not True:
        raise RuntimeError("permitted read was refused: " + json.dumps(permitted, sort_keys=True))
    fixture_command(fixture, images["services"], images["client"], "publish-floor")
    publication = json.loads((fixture / "floor-publication.json").read_text(encoding="utf-8"))

    fixture_command(fixture, images["services"], images["client"], "restage-permissive")
    install_restage(kube, fixture, "permissive")
    if policy_digest(tatarusctl, fixture) != floor:
        raise RuntimeError("restage changed the installed floor")
    denied = client_script(
        kube, fixture, uid, "--observe", "call", "--tool", "get_record", "--argument", "record_id"
    )

    fixture_command(fixture, images["services"], images["client"], "restage-evaluation")
    install_restage(kube, fixture, "evaluation")
    if policy_digest(tatarusctl, fixture) != floor:
        raise RuntimeError("evaluation restage changed the installed floor")
    errored = client_script(kube, fixture, uid, "--observe", "call", "--tool", "get_record")

    chain = client_script(kube, fixture, uid, "--observe", "chain")
    mints = export_mints(kube, fixture, tatarusctl)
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
    # The checker names audiences with identifiers. The token and the mint
    # record carry the resource URI; the retained report keeps both.
    names = {
        "https://refund-agent.internal/a2a": "refund-agent",
        "https://records.internal/mcp": "records-connector",
    }
    if parent["aud"] not in names or granted["aud"] not in names:
        raise RuntimeError("exchange audience is not a reviewed registry name")
    hop = {
        "id": granted["jti"],
        "parent_audience": names[parent["aud"]],
        "parent_scopes": parent["scope"],
        "audiences": [names[granted["aud"]]],
        "expected_audience": names[granted["aud"]],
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
            {names[parent["aud"]]: parent["scope"], names[granted["aud"]]: ["records:read"]},
            [hop],
            {name: [{"accepted": pair["accepted"] == 1}] for name, pair in chain["checks"].items()},
        ),
        "RC-8": claim_collect.rc8(floor, {
            name: [{"accepted": publication["checks"][name]["accepted"] == 1}]
            for name in ("unchanged", "weaker_probe", "weaker_corpus", "weaker_structure")
        }),
    }
    return {
        "floor": floor,
        "observations": observations,
        "permitted": permitted,
        "denied": denied,
        "errored": errored,
        "hop": hop,
        "checks": chain["checks"],
        "mint_digest": matched[0]["digest"],
        "token_sha256": granted["token_sha256"],
        "publication": publication,
    }


def finish(observed, proofs, candidate, deployment, inventory, *, rehearsal):
    for claim in CLAIMS:
        stage(proofs, claim, capture(claim, candidate, observed["observations"][claim]), rehearsal=rehearsal)
    publication = observed["publication"]
    report = {
        "scope": "rehearsal" if rehearsal else "measured",
        "profile": PROFILE,
        "release_authorized": False,
        "floor_sha256": observed["floor"],
        "rc2": {
            "permitted": observed["permitted"],
            "floor_denial": observed["denied"],
            "evaluation_error": observed["errored"],
        },
        "rc3": {
            "hop": observed["hop"],
            "checks": observed["checks"],
            "mint_digest": observed["mint_digest"],
            "token_sha256": observed["token_sha256"],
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


def drop_fixture_pods(kube):
    """The cluster record refuses the rehearsal checker and auditor Pods."""
    checked(
        [*kube, "delete", "pod", commission.CHECKER, commission.AUDITOR,
         "--ignore-not-found", "--wait=true", "--timeout=120s"],
        timeout=150, stdout=subprocess.DEVNULL,
    )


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
    nodes = checked([*kube[:5], "get", "nodes", "-o", "json"], stdout=subprocess.PIPE)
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
                observed = observe(
                    kube, fixture, images, revision, find_tatarusctl(distribution)
                )
                drop_fixture_pods(kube)
                candidate, deployment = write_deployment(kube, proofs, distribution, revision)
                report = finish(
                    observed, proofs, candidate, deployment,
                    distribution / "distribution.json", rehearsal=False,
                )
                print(json.dumps({"checker": report["checker"]}, indent=2))
                return
        observed = observe(kube, fixture, images, revision, find_tatarusctl(distribution))
        drop_fixture_pods(kube)
        candidate, deployment = write_deployment(kube, proofs, distribution, revision)
        report = finish(
            observed, proofs, candidate, deployment,
            distribution / "distribution.json", rehearsal=True,
        )
        print(json.dumps({"scope": "rehearsal", "checker": report["checker"]}, indent=2))


if __name__ == "__main__":
    main()
