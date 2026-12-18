"""Install private, ephemeral test fixtures into an explicitly selected kind cluster.

Never use this fixture authority in a production cluster. Existing namespaces
must carry the same disposable-fixture label; existing Secrets are never replaced.
The process never prints secret JSON or passes it on a command line.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import sys
import time

LABEL = "tatarusgate.io/disposable-fixture"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--context", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"kind-[a-z0-9][a-z0-9-]+", args.context):
        raise ValueError("fixture installation is restricted to an explicit kind context")
    root = args.fixture.resolve(strict=True)
    record = json.loads((root / "fixture.json").read_text())
    if (record.get("schema") != "tatarusgate/disposable-chart-fixture/v1"
            or record.get("status") != "test-trust-unqualified"
            or not isinstance(record.get("expires_at"), int)
            or record["expires_at"] <= int(time.time() * 1000)):
        raise ValueError("fixture is absent, expired or not explicitly disposable")
    namespace = record["namespace"]
    digest = record["trust_roots_sha256"]
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?", namespace):
        raise ValueError("invalid fixture namespace")
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid fixture roots digest")
    command = ["kubectl", "--kubeconfig", str(args.kubeconfig), "--context", args.context]

    def run(*arguments: str, document: dict | None = None) -> bytes:
        payload = None if document is None else json.dumps(document).encode()
        result = subprocess.run([*command, *arguments], input=payload, capture_output=True, timeout=60)
        if result.returncode:
            # kubectl validation errors can echo portions of submitted objects.
            raise ValueError("kubectl refused the fixture operation; no secret output is printed")
        return result.stdout

    # Namespace labels are checked before any secret authority is installed.
    for name in (namespace, namespace + "-agents"):
        current = run("get", "namespace", name, "--ignore-not-found", "-o", "json")
        if current.strip():
            metadata = json.loads(current)["metadata"]
            if metadata.get("labels", {}).get(LABEL) != digest[:32]:
                raise ValueError("refusing a namespace that is not owned by this disposable fixture")
        else:
            run("create", "-f", "-", document={
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": name, "labels": {LABEL: digest[:32],
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/enforce-version": "latest"}},
            })
    for secret in record["secrets"]:
        name, directory = secret["name"], root / secret["directory"]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]", name)
                or directory.is_symlink() or directory.parent != root or not directory.is_dir()):
            raise ValueError("invalid fixture secret directory")
        data = {}
        for path in directory.iterdir():
            if (path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077
                    or not re.fullmatch(r"[A-Za-z0-9_.-]+", path.name)
                    or path.stat().st_size > 1024 * 1024):
                raise ValueError("fixture secret files must be private, bounded and regular")
            data[path.name] = base64.b64encode(path.read_bytes()).decode("ascii")
        if not data or sum(map(len, data.values())) > 1024 * 1024:
            raise ValueError("fixture secret is empty or exceeds Kubernetes size limits")
        run("create", "-f", "-", document={
            "apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": True,
            "metadata": {"name": name, "namespace": namespace, "labels": {LABEL: digest[:32]}},
            "data": data,
        })
    print(f"Installed {len(record['secrets'])} private disposable Secrets in {namespace}.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"fixture installation refused: {error}", file=sys.stderr)
        sys.exit(1)
