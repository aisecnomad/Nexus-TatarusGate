"""Production-only Release 1a qualification harness for a 3+ node Kubernetes cluster.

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
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
for folder in (ROOT / "tools" / "traceability", ROOT / "tools" / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import cluster_record  # noqa: E402
import collect_route_latency as collector  # noqa: E402
import qualify_1a  # noqa: E402
from qualification_profile import PRODUCTION  # noqa: E402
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


def _private_directory(path: Path) -> None:
    revocation_capture.private_location(path)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "use a private, owned directory outside the checkout")


def _write_private(path: Path, data: bytes) -> str:
    """Publish complete evidence without ever replacing another observation."""
    require(len(data) <= MAX_REPORT_BYTES, "evidence exceeds 32 MiB")
    digest = hashlib.sha256(data).hexdigest()
    with NamedTemporaryFile(dir=path.parent) as pending:
        pending.write(data)
        pending.flush()
        os.fsync(pending.fileno())
        try:
            os.link(pending.name, path)
        except FileExistsError:
            # An unchanged capture can subsequently be indexed. A different
            # observation, symlink or unsafe existing file is never accepted.
            require(collector.bounded_file(path, MAX_REPORT_BYTES, private=True) == data,
                    "evidence already exists with different contents")
    return digest


def _candidate(commit: str, deployment: Path, environment: str) -> dict[str, str]:
    require(hex_value(commit, 40), "commit must be a 40-char lowercase Git SHA")
    require(qualify_1a.acceptance.required_text(environment), "invalid environment")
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
        raise ValueError(f"kubectl {' '.join(args[:2])} failed with exit code {proc.returncode}")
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
    nodes_doc = _json(raw_nodes)
    pods_doc = _json(raw_pods)

    # Fails closed on <3 nodes, kind://, shared bootID/machineID/systemUUID, or co-located WAL pods.
    summary = cluster_record.check(nodes_doc, pods_doc, PRODUCTION)

    require(namespace and all(pod["metadata"]["namespace"] == namespace for pod in pods_doc["items"]),
            "inventory is not from the requested namespace")
    revocation_capture.private_location(proofs)
    proofs.mkdir(mode=0o700, exist_ok=True)
    _private_directory(proofs)
    nodes_sha = _write_private(proofs / "cluster.nodes", raw_nodes)
    pods_sha = _write_private(proofs / "cluster.pods", raw_pods)
    record = {
        "schema": cluster_record.SCHEMA,
        "candidate": cand,
        "scope": "measured",
        "profile": PRODUCTION,
        "nodes_sha256": nodes_sha,
        "pods_sha256": pods_sha,
    }
    record_sha = _write_private(proofs / "cluster", _canonical_bytes(record))
    return {
        "candidate": cand,
        "cluster": {"record_sha256": record_sha, **summary},
        "nodes_sha256": nodes_sha,
        "pods_sha256": pods_sha,
        "profile": PRODUCTION,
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
    require(claim in VALID_CLAIMS and claim != "RC-10", "use route_capture.py for RC-10 captures")
    cand = _candidate(commit, deployment, environment)
    _private_directory(proofs)
    # Require an accepted cluster record first.
    cluster_info = cluster_record.inspect(proofs, cand, qualify_1a.document, PRODUCTION)

    capture_obj = {
        "schema": SCHEMA_CAPTURE,
        "claim": claim,
        "candidate": cand,
        "scope": "measured",
        "profile": PRODUCTION,
        "observations": observations,
    }
    capture_bytes = _canonical_bytes(capture_obj)
    capture_sha = hashlib.sha256(capture_bytes).hexdigest()
    # Validate both inputs before publishing either file. A rejected rerun
    # must leave previously accepted evidence intact.
    measured = qualify_1a.observations(claim, observations, cand, proofs, False, PRODUCTION)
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
        matrix = {"candidate": cand, "results": {claim: index_obj["result"]}}
        require(qualify_1a.acceptance.verify_results(matrix, {claim}) == {claim}, "invalid deployed pass")
    _write_private(proofs / f"{claim}.capture", capture_bytes)
    if write_index:
        index_sha = _write_private(proofs / claim, _canonical_bytes(index_obj))
        qualify_1a.collect(proofs, cand, selected=(claim,), qualification=PRODUCTION)

    return {
        "claim": claim,
        "candidate": cand,
        "cluster": cluster_info,
        "capture_sha256": capture_sha,
        "index_sha256": index_sha,
        "measured": measured,
        "profile": PRODUCTION,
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
        "profile": PRODUCTION,
        "candidate": cand,
        "deadline_ns": deadline_ns,
        "drill": {
            "commit_ms": commit_ms,
            "roster": roster,
            "last_mint_ns": last_mint_ns,
            "gateways": gateways,
        },
    }
    _private_directory(store)
    with NamedTemporaryFile(dir=store) as minute:
        minute.write(_canonical_bytes(minute_doc))
        minute.flush()
        args = argparse.Namespace(store=store, action="record", input=Path(minute.name))
        result = revocation_capture.run(args)
    return {**result, "recorded": True, "commit_ms": commit_ms, "release_authorized": False}


def _json(raw: bytes):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=qualify_1a.acceptance.unique,
                      parse_constant=qualify_1a._reject_constant)


def _rpc_reply(raw: bytes, request_id):
    reply = _json(raw)
    require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0"
            and type(reply.get("id")) is type(request_id) and reply.get("id") == request_id
            and ("result" in reply) != ("error" in reply), "invalid or unrelated RPC reply")
    return reply


class McpHttpsClient:
    """Bounded TLS 1.3 mTLS HTTP/1.1 MCP client supporting both 2025-11-25 sessions and 2026-07-28 stateless calls."""

    def __init__(
        self,
        *,
        endpoint: str,
        ca_file: Path,
        cert_file: Path,
        key_file: Path,
        server_leaf_sha256: str,
        protocol_version: str = "2025-11-25",
        authorization: str | None = None,
        timeout_s: float = 5.0,
    ) -> None:
        self.host, self.port, self.path = collector.endpoint(endpoint)
        require(protocol_version in ("2025-11-25", "2026-07-28"), "unsupported MCP protocol version")
        require(hex_value(server_leaf_sha256, 64), "expected the reviewed TLS server leaf digest")
        require(type(timeout_s) in (int, float) and 0 < timeout_s <= 10, "invalid call timeout")
        collector.bounded_file(key_file, collector.MAX_BODY, private=True)
        if authorization is not None:
            require(0 < len(authorization) <= 16_384 and all(33 <= ord(c) <= 126 for c in authorization),
                    "invalid bearer token")
        self.server_leaf_sha256 = server_leaf_sha256
        self.protocol_version = protocol_version
        self.authorization = authorization
        self.timeout_s = timeout_s
        # Each concurrent caller owns its own initialized MCP session.
        self.session = threading.local()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.set_alpn_protocols(["http/1.1"])
        self.ctx.load_verify_locations(cafile=str(ca_file))
        self.ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        # URI-only SVIDs use the CA chain plus an independently reviewed leaf pin.
        self.ctx.check_hostname = False

    def _post(self, body: bytes, extra_headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_s, context=self.ctx)
        deadline = time.monotonic() + self.timeout_s
        try:
            conn.connect()
            tls = conn.sock
            der = tls.getpeercert(binary_form=True)
            require(der and hashlib.sha256(der).hexdigest() == self.server_leaf_sha256,
                    "TLS server leaf SHA-256 mismatch")
            headers = {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Connection": "close",
            }
            if self.authorization:
                headers["Authorization"] = f"Bearer {self.authorization}"
            if extra_headers is not None:
                headers["MCP-Protocol-Version"] = self.protocol_version
                headers.update(extra_headers)
            tls.settimeout(max(0.000001, deadline - time.monotonic()))
            conn.request("POST", self.path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = bytearray()
            while not resp.isclosed():
                if time.monotonic() >= deadline:
                    raise TimeoutError
                tls.settimeout(max(0.000001, deadline - time.monotonic()))
                chunk = resp.read1(65_536)
                if not chunk:
                    break
                raw.extend(chunk)
                require(len(raw) <= collector.MAX_RESPONSE, "oversized MCP response")
            require(resp.length in (None, 0), "truncated MCP response")
            if time.monotonic() >= deadline:
                raise TimeoutError
            require(len(resp.headers.get_all("mcp-session-id", [])) <= 1, "ambiguous session")
            if raw:
                require(resp.headers.get_content_type() == "application/json", "expected JSON")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, bytes(raw)
        finally:
            conn.close()

    def ensure_session(self) -> None:
        """Perform MCP 2025-11-25 initialize + notifications/initialized handshake when needed."""
        if self.protocol_version != "2025-11-25" or hasattr(self.session, "sid"):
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
        status, headers, body = self._post(init_req)
        result = _rpc_reply(body, 1).get("result")
        require(status == 200 and isinstance(result, dict)
                and result.get("protocolVersion") == self.protocol_version, "MCP initialization failed")
        sid = headers.get("mcp-session-id")
        require(sid and len(sid) <= 1024 and all(33 <= ord(c) <= 126 for c in sid),
                "invalid session identifier")
        notif = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode("utf-8")
        n_status, _, raw = self._post(notif, {"mcp-session-id": sid})
        require(n_status == 202 and not raw, "MCP initialization notification failed")
        self.session.sid = sid

    def invoke_case(self, attempt: int, case_bytes: bytes) -> str:
        """Send the exact reviewed case and require its own successful MCP tool reply."""
        try:
            require(len(case_bytes) <= collector.MAX_BODY, "oversized request")
            request = _json(case_bytes)
            require(isinstance(request, dict) and request.get("jsonrpc") == "2.0"
                    and request.get("method") == "tools/call" and type(request.get("id")) in (str, int)
                    and isinstance(request.get("params"), dict), "invalid tools/call case")
            params = request["params"]
            name = params.get("name")
            require(isinstance(name, str) and name and all(33 <= ord(c) <= 126 for c in name),
                    "invalid tool name")
            modern = self.protocol_version == "2026-07-28"
            if modern:
                meta = params.get("_meta")
                require(isinstance(meta, dict)
                        and meta.get("io.modelcontextprotocol/protocolVersion") == self.protocol_version
                        and isinstance(meta.get("io.modelcontextprotocol/clientCapabilities"), dict),
                        "missing stateless MCP metadata")
                headers = {"MCP-Method": "tools/call", "MCP-Name": name}
            else:
                self.ensure_session()
                headers = {"mcp-session-id": self.session.sid}
            status, _, raw = self._post(case_bytes, headers)
            if status in (401, 403):
                return "denied"
            if status != 200:
                return "error"
            payload = _rpc_reply(raw, request["id"])
            result = payload.get("result")
            if (isinstance(result, dict) and result.get("isError", False) is False
                    and isinstance(result.get("content"), list)
                    and (not modern or result.get("resultType") == "complete")):
                return "ok"
            return "error"
        except TimeoutError:
            return "timeout"
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            return "error"


def run_paired_latency_arm(
    *,
    plan_path: Path,
    plan_sha256: str,
    arm: str,
    condition: str,
    case_payloads: dict[str, bytes],
    schedule: list[tuple[int, int, str]],
    invoke,
    output_trace: Path,
    deployment_sha256: str,
    run_id: str,
) -> dict:
    """Offer only reviewed cases. The plan sets concurrency and the operator witnesses each run."""
    plan, pin = qualify_1a.document(plan_path, plan_sha256)
    route_latency.validate_plan(plan)
    require(plan.get("profile") == PRODUCTION, "expected a production route plan")
    require(hex_value(plan_sha256, 64) and plan["schema"] == route_latency.BUDGETED_PLAN
            and plan["scope"] == "measured", "expected a pinned, measured budgeted plan")
    require(plan["attempts"] <= collector.MAX_ATTEMPTS and plan["concurrency"] <= collector.MAX_CONCURRENCY
            and plan["window_ms"] <= 60_000, "collection exceeds bounded load limits")
    require(output_trace.name == f"{run_id}.trace", "trace filename must match run ID")
    _private_directory(output_trace.parent)
    require(len(schedule) == plan["attempts"], "schedule length must equal plan attempts")
    reviewed = []
    for expected, (index, offset, case_hash) in enumerate(schedule, 1):
        require(type(index) is int and index == expected and hex_value(case_hash, 64),
                "invalid attempt or case pin")
        payload = case_payloads.get(case_hash)
        require(isinstance(payload, bytes) and 0 < len(payload) <= collector.MAX_BODY
                and hashlib.sha256(payload).hexdigest() == case_hash, "case digest mismatch")
        reviewed.append((offset, payload))
    trace_sha = route_capture.record_arm(
        plan_path, pin, arm=arm, condition=condition, deployment_sha256=deployment_sha256,
        collector_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        run_id=run_id, schedule=reviewed, invoke=invoke, directory=output_trace.parent,
    )
    return {"trace_sha256": trace_sha, "samples": len(reviewed), "profile": PRODUCTION, "release_authorized": False}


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
    _private_directory(proofs)
    selected = (claim,) if claim is not None else qualify_1a.acceptance.RELEASE_1A
    return qualify_1a.collect(
        proofs,
        cand,
        series=include_series,
        selected=selected,
        qualification=PRODUCTION,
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

    for command in (p_pre, p_stage, p_rc2, p_ver):
        command.add_argument("--profile", required=True, choices=(PRODUCTION,))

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
            out = {"floor_sha256": installed, "matches_commit": True, "profile": PRODUCTION, "release_authorized": False}
        else:
            out = verify_proofs(
                commit=args.commit,
                deployment=args.deployment,
                environment=args.environment,
                proofs=args.proofs,
                claim=args.claim,
                include_series=args.include_series,
            )
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError, subprocess.SubprocessError) as error:
        print(f"qualification refused: {error}", file=sys.stderr)
        return 1
    print(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
