"""Nexus-TatarusGate Python Framework Middleware SDK.

Provides cooperative middleware adapters for LangGraph and OpenAI Agents SDK
connecting to the local TatarusGate Engine over a Unix domain socket (never
running policy inside the untrusted agent process):
  - Mandatory start-up handshake with the local Engine
  - Zone-lowering-only content labeling (middleware can lower Zone, NEVER raise it)
  - Fail-closed policy_error denial on Engine errors
  - Lower-assurance tagging for cooperative mode telemetry/receipts
"""

from __future__ import annotations

import http.client
import json
import socket
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable


class DataZone(IntEnum):
    ZONE_1 = 1
    ZONE_2 = 2
    ZONE_3 = 3


def lower_zone(current: DataZone, proposed: DataZone) -> DataZone:
    """Middleware adapters may ONLY lower trust (raise zone number), never raise it."""
    return DataZone(max(int(current), int(proposed)))


@dataclass(frozen=True)
class MiddlewareDecision:
    allowed: bool
    http_status: int
    reason: str
    stage: str
    assurance_level: str = "lower_assurance"
    approval_ticket_id: str | None = None
    canonical_body: bytes | None = None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 0.05) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


@dataclass
class TatarusMiddleware:
    """Cooperative framework middleware calling the local Engine over Unix socket."""

    engine_socket: str
    tenant_namespace: str
    actor_spiffe: str
    timeout_seconds: float = 0.05
    registered: bool = field(default=False, init=False)

    def startup_handshake(self) -> bool:
        """Verify local Engine availability before agent serves traffic."""
        try:
            conn = _UnixHTTPConnection(self.engine_socket, timeout=self.timeout_seconds)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            self.registered = resp.status == 200
            conn.close()
            return self.registered
        except OSError:
            self.registered = False
            return False

    def evaluate_tool_call(
        self,
        *,
        trace_id: str,
        sub: str,
        txn: str,
        target_backend_id: str,
        resource: str,
        tool_name: str,
        arguments: dict[str, Any],
        action_classes: list[str] | None = None,
        effect: str = "read_only",
        autonomy: int = 2,
        input_zone: DataZone = DataZone.ZONE_2,
    ) -> MiddlewareDecision:
        """Send tool call to local Engine over Unix socket; fails closed on any error."""
        raw_body = json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
            separators=(",", ":"),
        ).encode("utf-8")

        payload = {
            "trace_id": trace_id,
            "enforcement_mode": "middleware",
            "protocol": "mcp",
            "tenant_namespace": self.tenant_namespace,
            "sub": sub,
            "actor_spiffe": self.actor_spiffe,
            "txn": txn,
            "target_backend_id": target_backend_id,
            "resource": resource,
            "tool_name": tool_name,
            "raw_body": list(raw_body),
            "action_classes": action_classes or ["internal_record"],
            "effect": effect,
            "autonomy": autonomy,
            "input_zone": int(input_zone),
        }
        # Go json.Unmarshal expects base64 for []byte; encode cleanly.
        import base64

        payload["raw_body"] = base64.b64encode(raw_body).decode("ascii")

        try:
            conn = _UnixHTTPConnection(self.engine_socket, timeout=self.timeout_seconds)
            conn.request(
                "POST",
                "/v1/engine/evaluate",
                body=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            conn.close()
            return MiddlewareDecision(
                allowed=bool(data.get("allowed", False)),
                http_status=resp.status,
                reason=str(data.get("reason", "policy_error")),
                stage=str(data.get("stage", "gate5_authorize")),
                assurance_level="lower_assurance",
                approval_ticket_id=data.get("approval_ticket_id"),
            )
        except Exception:
            # Spec invariant: any error in any mode fails closed!
            return MiddlewareDecision(
                allowed=False,
                http_status=503,
                reason="engine_unavailable",
                stage="middleware_rpc",
                assurance_level="lower_assurance",
            )

    def wrap_langgraph_tool(
        self,
        tool_fn: Callable[..., Any],
        *,
        tool_name: str,
        target_backend_id: str,
        resource: str,
        action_classes: list[str] | None = None,
        effect: str = "read_only",
    ) -> Callable[..., Any]:
        """Wrap a LangGraph or OpenAI Agents SDK Python tool with before-call enforcement."""

        def _guarded(*args: Any, **kwargs: Any) -> Any:
            ctx = kwargs.pop("_tatarus_ctx", {})
            dec = self.evaluate_tool_call(
                trace_id=ctx.get("trace_id", "local-trace"),
                sub=ctx.get("sub", "usr_unknown"),
                txn=ctx.get("txn", ""),
                target_backend_id=target_backend_id,
                resource=resource,
                tool_name=tool_name,
                arguments=dict(kwargs),
                action_classes=action_classes,
                effect=effect,
            )
            if not dec.allowed:
                raise PermissionError(
                    f"TatarusGate denied {tool_name} ({dec.http_status}): {dec.reason}"
                )
            return tool_fn(*args, **kwargs)

        return _guarded
