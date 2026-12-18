"""Check one acknowledged note and its commit across two backend instances on the same volume."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
PROBE = ["python3", "-I", "-B", "/opt/backend_probe.py"]


def run(*command, document=None, timeout=240):
    return subprocess.run(command, input=json.dumps(document) if document else None,
                          text=True, stdout=subprocess.PIPE, check=True, timeout=timeout).stdout.strip()


def observe(command, proposal):
    action = "append" if proposal is None else "recover"
    report = json.loads(run(*command, *PROBE, action, document=proposal))
    original = report.pop("proposal", None)
    return report, original


def docker_rehearsal(image):
    with ExitStack() as cleanup:
        volume = run("docker", "volume", "create")
        cleanup.callback(run, "docker", "volume", "rm", volume)
        observations = []
        proposal = None
        for mode in ("initialize", "reopen"):
            with ExitStack() as instance:
                container = run("docker", "run", "--detach", "--network", "none", "--read-only",
                                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                                "--mount", f"type=volume,src={volume},dst=/var/lib/rehearsal",
                                "--tmpfs", "/run/rehearsal:rw,noexec,nosuid,nodev,mode=1777,size=4m",
                                image, mode)
                instance.callback(run, "docker", "rm", "-f", container)
                deadline = time.monotonic() + 30
                while subprocess.run(["docker", "exec", container, "test", "-S",
                                      "/run/rehearsal/private/records.sock"], timeout=10).returncode:
                    alive = run("docker", "inspect", "-f", "{{.State.Running}}", container)
                    if alive != "true" or time.monotonic() >= deadline:
                        subprocess.run(["docker", "logs", container], stdout=sys.stderr, timeout=10)
                        raise RuntimeError("backend did not become ready")
                    time.sleep(0.2)
                readback, proposal = observe(["docker", "exec", "-i", container], proposal)
                observations.append({"instance_uid": container, **readback})
                run("docker", "stop", "--time", "10", container)
        return {"environment": "docker", "volume": volume, "reads": observations}


def kubernetes_rehearsal(args, image):
    if not re.fullmatch(r"kind-tatarus-review(?:-[0-9]+-[0-9]+)?", args.context):
        raise ValueError("expected the dedicated kind-tatarus-review context")
    client = ["kubectl", "--kubeconfig", str(args.kubeconfig), "--context", args.context]
    config = json.loads(run(*client, "config", "view", "--minify", "-o", "json"))
    cluster_url = config["clusters"][0]["cluster"]["server"]
    if urlsplit(cluster_url).hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("the rehearsal requires a loopback kind API endpoint")
    run(args.kind, "load", "docker-image", "--name", args.context.removeprefix("kind-"), image)
    namespace = "tatarus-backend-" + secrets.token_hex(8)
    labels = {"pod-security.kubernetes.io/enforce": "restricted"}
    ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace, "labels": labels}}
    # Only a successful create gives this run ownership of the namespace.
    namespace_uid = json.loads(run(*client, "create", "-f", "-", "-o", "json", document=ns))["metadata"]["uid"]
    scoped = [*client, "--namespace", namespace]
    try:
        run(*scoped, "create", "-f", "-", document={
            "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "deny-all"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}})
        claim = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {"name": "records"},
                 "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "32Mi"}}}}
        claim_uid = json.loads(run(*scoped, "create", "-f", "-", "-o", "json", document=claim))["metadata"]["uid"]
        run(*scoped, "wait", "--for=create", "serviceaccount/default", "--timeout=45s")
        pod = json.loads((HERE / "backend-pod.json").read_text())
        backend = pod["spec"]["containers"][0]
        backend["image"] = image
        observations = []
        proposal = None
        for mode in ("initialize", "reopen"):
            backend["args"] = [mode]
            run(*scoped, "create", "-f", "-", document=pod)
            try:
                run(*scoped, "wait", "--for=condition=Ready", "pod/record-backend", "--timeout=150s")
                readback, proposal = observe([*scoped, "exec", "-i", "record-backend", "--"], proposal)
            except subprocess.CalledProcessError:
                for diagnostic in (["describe", "pod", "record-backend"], ["logs", "record-backend"]):
                    subprocess.run([*scoped, *diagnostic], stdout=sys.stderr, timeout=20)
                raise
            live = json.loads(run(*scoped, "get", "pod/record-backend", "-o", "json"))
            claim = json.loads(run(*scoped, "get", "pvc/records", "-o", "json"))
            if claim["metadata"]["uid"] != claim_uid or claim["status"]["phase"] != "Bound":
                raise RuntimeError("record volume claim changed or was not bound")
            observations.append({"instance_uid": live["metadata"]["uid"],
                                 "image_id": live["status"]["containerStatuses"][0]["imageID"],
                                 "volume_name": claim["spec"]["volumeName"], **readback})
            run(*scoped, "delete", "pod/record-backend", "--wait=true", "--timeout=60s")
        if observations[0]["volume_name"] != observations[1]["volume_name"]:
            raise RuntimeError("pods used different persistent volumes")
        if observations[0]["image_id"] != observations[1]["image_id"]:
            raise RuntimeError("pods used different backend images")
        return {"environment": "kubernetes", "context": args.context,
                "namespace_uid": namespace_uid, "claim_uid": claim_uid, "reads": observations}
    finally:
        current = run(*client, "get", "namespace", namespace, "-o", "jsonpath={.metadata.uid}")
        if current != namespace_uid:
            raise RuntimeError("namespace identity changed during the rehearsal")
        run(*client, "delete", "namespace", namespace, "--wait=true", "--timeout=90s")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--docker", action="store_true")
    group.add_argument("--kind", type=Path)
    parser.add_argument("--kubeconfig", type=Path)
    parser.add_argument("--context")
    args = parser.parse_args()
    if args.kind and (not args.kubeconfig or not args.context):
        parser.error("--kind requires --kubeconfig and --context")
    image = "localhost/tatarus-backend-rehearsal:" + secrets.token_hex(12)
    with tempfile.TemporaryDirectory() as directory, ExitStack() as cleanup:
        binary = Path(directory, "tatarus-connector")
        shutil.copyfile(args.binary, binary)
        binary.chmod(0o555)
        for filename in ("Dockerfile", "backend_probe.py"):
            shutil.copyfile(HERE / filename, Path(directory, filename))
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        subprocess.run(["docker", "build", "--network=none", "--tag", image, directory], check=True,
                       stdout=sys.stderr, timeout=300)
        cleanup.callback(run, "docker", "image", "rm", image)
        report = docker_rehearsal(image) if args.docker else kubernetes_rehearsal(args, image)
        first, second = report["reads"]
        if (first["instance_uid"] == second["instance_uid"] or first["record_sha256"] != second["record_sha256"]
                or first["commit_sha256"] != second["commit_sha256"] or first["note_id"] != second["note_id"]):
            raise RuntimeError("record did not survive replacement of the backend")
    print(json.dumps({"exercise": "acknowledged-note-backend-replacement", "release_authorized": False,
                      "binary_sha256": digest, **report},
                     indent=2))


if __name__ == "__main__":
    main()
