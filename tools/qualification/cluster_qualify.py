"""Operator-runnable Release 1a live 3+ node Kubernetes qualification harness.

Talks to a real multi-machine Kubernetes cluster (refusing kind:// or single-host
container clusters via cluster_record.py), stages digest-pinned PROOFS captures,
runs session-aware MCP paired latency measurements (2025-11-25 and 2026-07-28),
drives per-minute RC-6 revocation drill ingestion into revocation_capture.py,
and validates collected proofs offline through qualify_1a.py.

Never fabricates observations, never modifies docs/traceability/acceptance.json,
and always emits release_authorized=false.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
for folder in (ROOT / "tools" / "traceability", ROOT / "tools" / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import cluster_record  # noqa: E402
import qualify_1a  # noqa: E402
import revocation_capture  # noqa: E402
import route_capture  # noqa: E402
import route_latency  # noqa: E402
from reference_rig import MAX_REPORT_BYTES, hex_value, require  # noqa: E402

SCHEMA_CAPTURE = "tatarus.capture.v1"
SCHEMA_INDEX = "tatarus.release-evidence.v1"
VALID_CLAIMS = tuple(f"RC-{i}" for i in range(1, 11))


def _canonical_bytes(obj: object) -> bytes:
    return (
        json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode("utf-8")


def _write_private(path: Path, data: bytes) -> str:
    """Atomically write a private 0600 regular file without following symlinks."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp.exists():
            tmp.unlink()
    return hashlib.sha256(data).hexdigest()


def _candidate(commit: str, deployment: Path, environment: str) -> dict[str, str]:
    require(hex_value(commit, 40), "commit must be a 40-char lowercase Git SHA")
    require(bool(environment.strip()), "environment must be non-empty")
    _, dep_sha = qualify_1a.read(deployment)
    return {
        "commit": commit,
        "deployment_sha256": dep_sha,
        "environment": environment,
    }


def _kubectl_cmd(kubeconfig: Path | None, context: str | None, *args: str) -> list[str]:
    cmd = ["kubectl"]
    if kubeconfig is not None:
        cmd.extend(["--kubeconfig", str(kubeconfig)])
    if context:
        cmd.extend(["--context", context])
    cmd.extend(args)
    return cmd


def _run_kubectl(
    kubeconfig: Path | None,
    context: str | None,
    *args: str,
    timeout: int = 30,
) -> bytes:
    proc = subprocess.run(
        _kubectl_cmd(kubeconfig, context, *args),
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"kubectl {' '.join(args[:2])} failed: {err or proc.returncode}")
    return proc.stdout


def preflight_cluster(
    *,
    commit: str,
    deployment: Path,
    environment: str,
    proofs: Path,
    namespace: str,
    kubeconfig: Path | None = None,
    context: str | None = None,
    nodes_bytes: bytes | None = None,
    pods_bytes: bytes | None = None,
) -> dict:
    """Export live Kubernetes Node & Pod inventories, validate via cluster_record.py, and write PROOFS/cluster."""
    cand = _candidate(commit, deployment, environment)
    raw_nodes = nodes_bytes if nodes_bytes is not None else _run_kubectl(
        kubeconfig, context, "get", "nodes", "-o", "json"
    )
    raw_pods = pods_bytes if pods_bytes is not None else _run_kubectl(
        kubeconfig, context, "get", "pods", "--namespace", namespace, "-o", "json"
    )
    require(len(raw_nodes) <= MAX_REPORT_BYTES, "cluster.nodes exceeds 32 MiB")
    require(len(raw_pods) <= MAX_REPORT_BYTES, "cluster.pods exceeds 32 MiB")
    nodes_doc = json.loads(raw_nodes.decode("utf-8"), object_pairs_hook=cluster_record.members)
    pods_doc = json.loads(raw_pods.decode("utf-8"), object_pairs_hook=cluster_record.members)

    # Fails closed on <3 nodes, kind://, shared bootID/machineID/systemUUID, or co-located WAL pods.
    summary = cluster_record.check(nodes_doc, pods_doc)

    proofs.mkdir(parents=True, exist_ok=True)
    os.chmod(proofs, 0o700)
    nodes_sha = _write_private(proofs / "cluster.nodes", raw_nodes)
    pods_sha = _write_private(proofs / "cluster.pods", raw_pods)
    record = {
        "schema": cluster_record.SCHEMA,
        "candidate": cand,
        "scope": "measured",
        "nodes_sha256": nodes_sha,
        "pods_sha256": pods_sha,
    }
    record_sha = _write_private(proofs / "cluster", _canonical_bytes(record))
    return {
        "candidate": cand,
        "cluster": {"record_sha256": record_sha, **summary},
        "nodes_sha256": nodes_sha,
        "pods_sha256": pods_sha,
        "release_authorized": False,
    }


def stage_claim_capture(
    *,
    claim: str,
    commit: str,
    deployment: Path,
    environment: str,
    proofs: Path,
    observations: dict,
    evidence_url: str | None = None,
    conditions: str | None = None,
    level: str = "deployed",
    write_index: bool = False,
) -> dict:
    """Validate live observations against qualify_1a.py and write PROOFS/RC-N.capture (+ optional index)."""
    require(claim in VALID_CLAIMS and claim != "RC-10", "use probe-rc10 for RC-10 captures")
    cand = _candidate(commit, deployment, environment)
    # Require an accepted cluster record first.
    cluster_info = cluster_record.inspect(proofs, cand, qualify_1a.document)

    capture_obj = {
        "schema": SCHEMA_CAPTURE,
        "claim": claim,
        "candidate": cand,
        "scope": "measured",
        "observations": observations,
    }
    capture_bytes = _canonical_bytes(capture_obj)
    capture_path = proofs / f"{claim}.capture"
    capture_sha = _write_private(capture_path, capture_bytes)

    # Validate immediately using qualify_1a's exact checker; remove capture on refusal.
    try:
        measured = qualify_1a.observations(claim, observations, cand, proofs, False)
    except Exception:
        if capture_path.exists():
            capture_path.unlink()
        raise

    index_sha = None
    if write_index:
        require(bool(evidence_url and conditions), "write_index requires --evidence-url and --conditions")
        index_obj = {
            "schema": SCHEMA_INDEX,
            "claim": claim,
            "result": {
                "candidate": cand,
                "level": level,
                "conditions": conditions,
                "outcome": "pass",
                "evidence": evidence_url,
            },
            "capture_sha256": capture_sha,
        }
        index_path = proofs / claim
        index_sha = _write_private(index_path, _canonical_bytes(index_obj))
        try:
            qualify_1a.collect(proofs, cand, selected=(claim,))
        except Exception:
            if index_path.exists():
                index_path.unlink()
            raise

    return {
        "claim": claim,
        "candidate": cand,
        "cluster": cluster_info,
        "capture_sha256": capture_sha,
        "index_sha256": index_sha,
        "measured": measured,
        "release_authorized": False,
    }


def record_rc6_minute(
    *,
    store: Path,
    commit_ms: int,
    roster: str,
    deadline_ns: int,
    last_mint_ns: int | None,
    gateways: dict[str, dict],
    telemetry_complete: bool,
    commit: str,
    deployment: Path,
    environment: str,
) -> dict:
    """Validate and record one live RC-6 revocation drill minute into revocation_capture SQLite store.

    Never translates missing telemetry into JSON null: if telemetry_complete is
    False or any gateway omits required keys, raises ValueError (inconclusive).
    """
    require(telemetry_complete is True, "missing telemetry is inconclusive; refusing to translate to null")
    require(bool(gateways), "gateway observation map cannot be empty")
    for gw, sample in gateways.items():
        require(isinstance(sample, dict) and "state" in sample, f"gateway {gw} missing telemetry state")
        state = sample["state"]
        if state == "connected":
            for key in ("first_deny_ns", "last_dispatch_ns", "last_arrival_ns"):
                require(key in sample, f"connected gateway {gw} missing {key}; refusing to invent null")
        elif state in ("stale", "unverified"):
            for key in ("age_ms", "writes", "high_impact", "delegations", "new_trees", "existing_reads"):
                require(key in sample, f"disconnected gateway {gw} missing {key}")
        else:
            raise ValueError(f"unknown gateway state {state!r}")

    cand = _candidate(commit, deployment, environment)
    minute_doc = {
        "schema": "tatarus.drill-minute.v1",
        "scope": "measured",
        "candidate": cand,
        "deadline_ns": deadline_ns,
        "drill": {
            "commit_ms": commit_ms,
            "roster": roster,
            "last_mint_ns": last_mint_ns,
            "gateways": gateways,
        },
    }
    minute_file = store.parent / f".minute-{commit_ms}-{os.getpid()}.json"
    _write_private(minute_file, _canonical_bytes(minute_doc))
    try:
        rc = revocation_capture.main([str(store), "record", str(minute_file)])
        require(rc == 0, "revocation_capture refused drill minute")
    finally:
        if minute_file.exists():
            minute_file.unlink()
    return {"recorded": True, "commit_ms": commit_ms, "roster": roster, "release_authorized": False}


class McpHttpsClient:
    """Bounded TLS 1.3 mTLS HTTP/1.1 MCP client supporting both 2025-11-25 sessions and 2026-07-28 stateless calls."""

    def __init__(
        self,
        *,
        endpoint: str,
        ca_file: Path,
        cert_file: Path | None = None,
        key_file: Path | None = None,
        server_leaf_sha256: str | None = None,
        protocol_version: str = "2025-11-25",
        authorization: str | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        parsed = urlparse(endpoint)
        require(parsed.scheme == "https" and bool(parsed.hostname), "endpoint must be an https:// URL")
        require(protocol_version in ("2025-11-25", "2026-07-28"), "unsupported MCP protocol version")
        if server_leaf_sha256 is not None:
            require(hex_value(server_leaf_sha256, 64), "server_leaf_sha256 must be 64 lowercase hex chars")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.path = parsed.path or "/mcp"
        self.server_leaf_sha256 = server_leaf_sha256
        self.protocol_version = protocol_version
        self.authorization = authorization
        self.timeout_s = timeout_s
        self.session_id: str | None = None

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(cafile=str(ca_file))
        if cert_file is not None and key_file is not None:
            ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        ctx.check_hostname = server_leaf_sha256 is None
        self.ctx = ctx

    def _post(self, body: bytes, extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s, context=self.ctx)
        try:
            conn.connect()
            if self.server_leaf_sha256 is not None:
                der = conn.sock.getpeercert(binary_form=True)
                require(der is not None, "peer presented no TLS leaf certificate")
                actual = hashlib.sha256(der).hexdigest()
                require(actual == self.server_leaf_sha256, "TLS server leaf SHA-256 mismatch")
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "MCP-Protocol-Version": self.protocol_version,
            }
            if self.authorization:
                headers["Authorization"] = f"Bearer {self.authorization}"
            if self.session_id:
                headers["mcp-session-id"] = self.session_id
            if extra_headers:
                headers.update(extra_headers)
            conn.request("POST", self.path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(1 << 20)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def ensure_session(self) -> None:
        """Perform MCP 2025-11-25 initialize + notifications/initialized handshake when needed."""
        if self.protocol_version != "2025-11-25" or self.session_id is not None:
            return
        init_req = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "tatarus-cluster-qualify", "version": "1.0"},
                },
            }
        ).encode("utf-8")
        status, headers, _ = self._post(init_req)
        require(status == 200, f"MCP initialize returned HTTP {status}")
        sid = headers.get("mcp-session-id")
        require(bool(sid), "MCP initialize response omitted mcp-session-id")
        self.session_id = sid
        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        n_status, _, _ = self._post(notif)
        require(n_status in (200, 202, 204), f"MCP notifications/initialized returned HTTP {n_status}")

    def invoke_case(self, attempt: int, case_bytes: bytes) -> str:
        """Execute one scheduled MCP tools/call case and classify as ok|denied|error|timeout."""
        try:
            self.ensure_session()
            status, _, raw = self._post(case_bytes)
        except TimeoutError:
            return "timeout"
        except (OSError, http.client.HTTPException, ValueError):
            return "error"
        if status in (401, 403):
            return "denied"
        if status != 200:
            return "error"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return "error"
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            code = payload["error"].get("code")
            return "denied" if code == -32080 else "error"
        if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
            return "ok"
        return "error"


def run_paired_latency_arm(
    *,
    plan_path: Path,
    arm: str,
    condition: str,
    case_payloads: dict[str, bytes],
    schedule: list[tuple[int, int, str]],
    invoke,
    output_trace: Path,
    deployment_sha256: str,
    run_id: str,
    concurrency: int = 1,
) -> dict:
    """Run one matched baseline or gateway latency arm via route_capture.record_arm()."""
    require(arm in ("baseline", "gateway"), "arm must be baseline or gateway")
    plan_doc, plan_sha = qualify_1a.document(plan_path)
    require(plan_doc.get("schema") == "tatarus.route-plan.v2", "plan must use tatarus.route-plan.v2")
    require(len(schedule) == plan_doc["attempts"], "schedule length must equal plan attempts")
    expected_workload = hashlib.sha256(
        "".join(f"{i} {off} {chash}\n" for i, off, chash in schedule).encode("ascii")
    ).hexdigest()
    require(expected_workload == plan_doc["workload_sha256"], "schedule disagrees with plan workload_sha256")

    def _call(attempt: int, case_hash: str) -> str:
        payload = case_payloads.get(case_hash)
        require(payload is not None, f"missing payload for case {case_hash}")
        return invoke(attempt, payload)

    trace = route_capture.record_arm(
        plan_sha256=plan_sha,
        arm=arm,
        condition=condition,
        deployment_sha256=deployment_sha256,
        run_id=run_id,
        schedule=schedule,
        invoke=_call,
        concurrency=concurrency,
    )
    trace_sha = _write_private(output_trace, _canonical_bytes(trace))
    return {"trace_sha256": trace_sha, "samples": len(trace["samples"]), "release_authorized": False}


def verify_proofs(
    *,
    commit: str,
    deployment: Path,
    environment: str,
    proofs: Path,
    claim: str | None = None,
    include_series: bool = False,
) -> dict:
    """Invoke qualify_1a.py offline over staged PROOFS without authorizing release."""
    cand = _candidate(commit, deployment, environment)
    selected = (claim,) if claim is not None else qualify_1a.acceptance.RELEASE_1A
    return qualify_1a.collect(
        proofs,
        cand,
        series=include_series,
        selected=selected,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pre = sub.add_parser("preflight", help="Export and validate real 3+ node cluster inventory")
    p_pre.add_argument("--commit", required=True)
    p_pre.add_argument("--deployment", type=Path, required=True)
    p_pre.add_argument("--environment", required=True)
    p_pre.add_argument("--proofs", type=Path, required=True)
    p_pre.add_argument("--namespace", default="tatarusgate")
    p_pre.add_argument("--kubeconfig", type=Path)
    p_pre.add_argument("--context")

    p_stage = sub.add_parser("stage-capture", help="Validate and stage RC-1..RC-9 observations into PROOFS")
    p_stage.add_argument("--claim", choices=VALID_CLAIMS[:-1], required=True)
    p_stage.add_argument("--commit", required=True)
    p_stage.add_argument("--deployment", type=Path, required=True)
    p_stage.add_argument("--environment", required=True)
    p_stage.add_argument("--proofs", type=Path, required=True)
    p_stage.add_argument("--observations", type=Path, required=True)
    p_stage.add_argument("--evidence-url")
    p_stage.add_argument("--conditions")
    p_stage.add_argument("--level", choices=("deployed", "independent"), default="deployed")
    p_stage.add_argument("--write-index", action="store_true")

    p_rc2 = sub.add_parser("verify-floor", help="Compare an installed Cedar floor file against commit release-1a.cedar")
    p_rc2.add_argument("--commit", required=True)
    p_rc2.add_argument("--installed-floor", type=Path, required=True)

    p_ver = sub.add_parser("verify", help="Run qualify_1a.py over staged PROOFS")
    p_ver.add_argument("--commit", required=True)
    p_ver.add_argument("--deployment", type=Path, required=True)
    p_ver.add_argument("--environment", required=True)
    p_ver.add_argument("--proofs", type=Path, required=True)
    p_ver.add_argument("--claim", choices=VALID_CLAIMS)
    p_ver.add_argument("--include-series", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "preflight":
            out = preflight_cluster(
                commit=args.commit,
                deployment=args.deployment,
                environment=args.environment,
                proofs=args.proofs,
                namespace=args.namespace,
                kubeconfig=args.kubeconfig,
                context=args.context,
            )
        elif args.cmd == "stage-capture":
            obs, _ = qualify_1a.document(args.observations)
            out = stage_claim_capture(
                claim=args.claim,
                commit=args.commit,
                deployment=args.deployment,
                environment=args.environment,
                proofs=args.proofs,
                observations=obs,
                evidence_url=args.evidence_url,
                conditions=args.conditions,
                level=args.level,
                write_index=args.write_index,
            )
        elif args.cmd == "verify-floor":
            expected = qualify_1a.floor_sha256_for_commit(args.commit, repo=ROOT)
            _, installed = qualify_1a.read(args.installed_floor)
            require(installed == expected, "installed floor SHA-256 differs from candidate commit release-1a.cedar")
            out = {"floor_sha256": installed, "matches_commit": True, "release_authorized": False}
        else:
            out = verify_proofs(
                commit=args.commit,
                deployment=args.deployment,
                environment=args.environment,
                proofs=args.proofs,
                claim=args.claim,
                include_series=args.include_series,
            )
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"qualification refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
