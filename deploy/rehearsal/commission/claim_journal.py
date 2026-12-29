"""Collect independent backend journal metadata without retaining record bodies."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess

from qualify_kind import commission, read_bounded

STORE_LIMIT = 16 * 1024 * 1024
CLUSTER_RE = re.compile(r"tg-read-[0-9a-f]{16}\Z")


def parse_store(raw):
    if len(raw) < 33 or len(raw) > STORE_LIMIT:
        raise ValueError("backend snapshot size is outside the store bound")
    checksum, payload = raw[:32], raw[32:]
    if hashlib.sha256(payload).digest() != checksum:
        raise ValueError("backend snapshot checksum mismatch")
    state = json.loads(payload.decode("utf-8"))
    if set(state) != {"records", "journal", "next_note"}:
        raise ValueError("backend snapshot fields differ from the store schema")
    operations = []
    for entry in state["journal"]:
        if not isinstance(entry, dict) or "note" not in entry or "evidence" not in entry:
            raise ValueError("backend journal entry is incomplete")
        evidence = entry["evidence"]
        operations.append({
            "record": entry.get("record"),
            "retracted": entry.get("retracted") is True,
            "evidence_sha256": hashlib.sha256(
                json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        })
    return {
        "journal_entries": len(state["journal"]),
        "records": len(state["records"]),
        "operations": operations,
    }


def copy_backend_store(cluster, destination):
    if not isinstance(cluster, str) or not CLUSTER_RE.fullmatch(cluster):
        raise ValueError("expected a commissioned kind cluster name")
    nodes = commission.output("kind", "get", "nodes", "--name", cluster).decode().split()
    found = []
    for node in nodes:
        listing = subprocess.run(
            ["docker", "exec", node, "find", "/var/lib/kubelet/pods", "-name", "records.v1"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )
        if listing.returncode != 0:
            raise RuntimeError("could not list the backend snapshot")
        found.extend((node, line) for line in listing.stdout.decode().splitlines() if line.endswith("/records.v1"))
    if len(found) != 1:
        raise RuntimeError("expected one backend snapshot")
    node, remote = found[0]
    commission.checked("docker", "cp", f"{node}:{remote}", str(destination), stdout=subprocess.DEVNULL, timeout=30)
    return parse_store(read_bounded(Path(destination), STORE_LIMIT))
