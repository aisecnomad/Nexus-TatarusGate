"""Bounded, peer-authenticated local transport for cooperative middleware.

The daemon is the authority for identity, policy, taint, approvals and receipts.
Nothing sent by this client establishes those facts. In particular, a registered
adapter is not a boundary, and this client never mints a delegation token.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import socket
import struct
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any

MAX_FRAME = 1024 * 1024
MAX_DEPTH = 32
MAX_NODES = 20_000
MAX_REGISTRATION_MS = 15 * 60 * 1000
_RESERVED_KEY = "$serde_json::private::Number"
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_SESSION = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")


class MiddlewareDenied(Exception):
    """The Engine refused the check. No untrusted content is in the exception."""


class ApprovalRequired(MiddlewareDenied):
    """A signed approval is required; a framework prompt cannot satisfy it."""


class MiddlewareUnavailable(Exception):
    """The Engine could not complete a check. The operation must stop."""


class ProtocolError(MiddlewareUnavailable):
    """The peer or payload did not meet the local Engine protocol."""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key == _RESERVED_KEY:
            raise ProtocolError("reserved_json_key")
        if key in result:
            raise ProtocolError("duplicate_json_key")
        result[key] = value
    return result


def _bad_constant(_: str) -> None:
    raise ProtocolError("non_finite_json")


def _validate(value: Any, *, max_depth: int = MAX_DEPTH) -> None:
    """Accept plain JSON only, without invoking user serialization methods."""
    stack = [(value, 0)]
    nodes = 0
    characters = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES or depth > max_depth:
            raise ProtocolError("json_structure_limit")
        kind = type(current)
        if kind is dict:
            # Charge both object keys and values against MAX_NODES to match
            # tatarus-canon node accounting.
            if len(current) * 2 > MAX_NODES - nodes - len(stack):
                raise ProtocolError("json_structure_limit")
            for key in current:
                if type(key) is not str:
                    raise ProtocolError("non_string_json_key")
                if key == _RESERVED_KEY:
                    raise ProtocolError("reserved_json_key")
                if any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                    raise ProtocolError("invalid_unicode_scalar")
                characters += len(key)
            nodes += len(current)
            stack.extend((child, depth + 1) for child in current.values())
        elif kind is list:
            if len(current) > MAX_NODES - nodes - len(stack):
                raise ProtocolError("json_structure_limit")
            stack.extend((child, depth + 1) for child in current)
        elif kind is str:
            characters += len(current)
            if any(0xD800 <= ord(char) <= 0xDFFF for char in current):
                raise ProtocolError("invalid_unicode_scalar")
        elif kind is float:
            if not math.isfinite(current):
                raise ProtocolError("non_finite_json")
            if current == 0.0 and math.copysign(1.0, current) < 0:
                raise ProtocolError("json_negative_zero")
            if 2**53 <= abs(current) < 1e21:
                raise ProtocolError("json_number_precision")
        elif kind is int:
            if abs(current) > 2**53 - 1:
                raise ProtocolError("json_integer_precision")
        elif kind not in (bool, type(None)):
            raise ProtocolError("unsupported_json_type")
        if characters > MAX_FRAME:
            raise ProtocolError("json_size_limit")


def _encode(value: Any, *, max_depth: int = MAX_DEPTH, sort_keys: bool = False) -> bytes:
    _validate(value, max_depth=max_depth)
    try:
        payload = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=sort_keys,
        ).encode("utf-8")
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("invalid_json") from None
    if not 0 < len(payload) <= MAX_FRAME:
        raise ProtocolError("json_size_limit")
    return payload


def _encode_for_correlation(value: Any, *, max_depth: int = MAX_DEPTH) -> bytes:
    """Encode validated JSON with sorted keys, to compare two values in this process.

    This is not RFC 8785 and not the canonical wire profile: Python orders member
    names by code point and spells numbers its own way, where the profile orders
    by UTF-16 code unit and spells numbers as ECMAScript does. The bytes are
    compared only with other bytes this function made. Never hash them into
    evidence, sign them or send them where a kernel digest is expected.
    """
    return _encode(value, max_depth=max_depth, sort_keys=True)


def _parse_int(token: str) -> int:
    if token == "-0":
        raise ProtocolError("json_negative_zero")
    if len(token) > 20:
        raise ProtocolError("json_integer_precision")
    value = int(token)
    if abs(value) > 2**53 - 1:
        raise ProtocolError("json_integer_precision")
    return value


def _parse_float(token: str) -> float:
    if len(token) > 4096:
        raise ProtocolError("json_number_precision")
    value = float(token)
    if not math.isfinite(value):
        raise ProtocolError("non_finite_json")
    if value == 0.0:
        if math.copysign(1.0, value) < 0:
            raise ProtocolError("json_negative_zero")
        mantissa = token.split("e", 1)[0].split("E", 1)[0]
        if any(ch in "123456789" for ch in mantissa):
            raise ProtocolError("json_number_precision")
        return value
    if abs(value) >= 2**53:
        if abs(value) < 1e21 or len(token) > 64 or ("e" not in token and "E" not in token):
            raise ProtocolError("json_number_precision")
        # Require the canonical float spelling to denote the exact decimal value written.
        canonical = json.dumps(value, allow_nan=False)
        try:
            if Decimal(token) != Decimal(canonical):
                raise ProtocolError("json_number_precision")
        except InvalidOperation:
            raise ProtocolError("json_number_precision") from None
    return value


def decode(payload: bytes | str, *, max_depth: int = MAX_DEPTH) -> Any:
    """Strict JSON parsing shared by the native adapters (not RFC 8785 JCS)."""
    try:
        raw = payload.encode("utf-8") if type(payload) is str else payload
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_FRAME:
            raise ProtocolError("json_size_limit")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_bad_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
        _validate(value, max_depth=max_depth)
        return value
    except ProtocolError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("invalid_json") from None


def snapshot(value: Any, *, max_depth: int = MAX_DEPTH) -> Any:
    """Detach all mutable JSON values before waiting for a decision."""
    return decode(_encode(value, max_depth=max_depth), max_depth=max_depth)


def _text(value: Any, maximum: int = 256) -> bool:
    return (
        type(value) is str
        and 0 < len(value) <= maximum
        and all(ord(char) >= 0x20 and ord(char) != 0x7F for char in value)
    )


@dataclass(frozen=True)
class EngineClient:
    """Linux UDS transport. The configured daemon UID comes from trusted setup.

    A separate connection is used for each exchange. The deadline covers opening,
    peer authentication, writing, reading and parsing the complete bounded frame.
    There is no TCP fallback, automatic retry, or implicit allow on an error.
    """

    socket_path: str
    daemon_uid: int
    timeout_seconds: float = 1.0

    def __post_init__(self) -> None:
        if (
            type(self.socket_path) is not str
            or not os.path.isabs(self.socket_path)
            or "\0" in self.socket_path
            or len(os.fsencode(self.socket_path)) > 107
        ):
            raise ValueError("absolute_local_socket_path_required")
        if type(self.daemon_uid) is not int or not 0 <= self.daemon_uid <= 2**32 - 1:
            raise ValueError("invalid_daemon_uid")
        if (
            type(self.timeout_seconds) not in (int, float)
            or not math.isfinite(self.timeout_seconds)
            or not 0 < self.timeout_seconds <= 30
        ):
            raise ValueError("invalid_engine_deadline")

    async def _exchange(self, message: dict[str, Any]) -> dict[str, Any]:
        if not hasattr(socket, "SO_PEERCRED"):
            raise MiddlewareUnavailable("unsupported_peer_credentials")
        request_id = uuid.uuid4().hex
        payload = _encode({"v": 1, "request_id": request_id, **message})
        deadline = time.monotonic() + self.timeout_seconds
        writer = None
        try:
            async with asyncio.timeout(self.timeout_seconds):
                reader, writer = await asyncio.open_unix_connection(
                    self.socket_path, limit=MAX_FRAME + 4
                )
                sock = writer.get_extra_info("socket")
                if sock is None:
                    raise ProtocolError("missing_peer_credentials")
                _, uid, _ = struct.unpack(
                    "iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                )
                if uid != self.daemon_uid:
                    raise ProtocolError("wrong_engine_peer")
                writer.write(struct.pack("!I", len(payload)) + payload)
                await writer.drain()
                size = struct.unpack("!I", await reader.readexactly(4))[0]
                if not 0 < size <= MAX_FRAME:
                    raise ProtocolError("response_size_limit")
                response = decode(await reader.readexactly(size))
                if await reader.read(1):
                    raise ProtocolError("trailing_response_data")
                if time.monotonic() >= deadline:
                    raise MiddlewareUnavailable("engine_deadline")
                if (
                    type(response) is not dict
                    or type(response.get("v")) is not int
                    or response["v"] != 1
                    or response.get("request_id") != request_id
                    or response.get("assurance") != "cooperative"
                ):
                    raise ProtocolError("invalid_response_binding")
                return response
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            raise MiddlewareUnavailable("engine_unavailable") from None
        finally:
            if writer is not None:
                writer.close()

    async def register(self, *, framework: str, txn: str) -> EngineSession:
        """Register an existing gateway-issued transaction with the daemon.

        The daemon must authenticate this transaction and bind it to the socket's
        peer. An adapter-supplied transaction ID alone is never authorization.
        """
        if framework not in (
            "langgraph",
            "openai_agents",
            "pydantic_ai",
            "strands",
            "google_adk",
            "crewai",
            "vercel_ai",
            "claude_code",
            "codex_cli",
            "gemini_cli",
        ) or not _text(txn):
            raise ValueError("invalid_registration")
        started = time.monotonic()
        response = await self._exchange(
            {
                "op": "register",
                "framework": framework,
                "txn": txn,
                "adapter_version": "1",
            }
        )
        if set(response) != {
            "v",
            "request_id",
            "assurance",
            "outcome",
            "session",
            "expires_in_ms",
        }:
            raise ProtocolError("invalid_registration_response")
        token = response["session"]
        lifetime = response["expires_in_ms"]
        if (
            response["outcome"] != "registered"
            or type(token) is not str
            or not _SESSION.fullmatch(token)
            or type(lifetime) is not int
            or not 0 < lifetime <= MAX_REGISTRATION_MS
        ):
            raise ProtocolError("invalid_registration_response")
        return EngineSession(self, token, started + lifetime / 1000)


@dataclass(frozen=True)
class EngineSession:
    """One registered delegation session. Do not share across users or trees."""

    client: EngineClient
    token: str = field(repr=False)
    expires_at: float = field(repr=False)

    async def _check(self, message: dict[str, Any]) -> None:
        if time.monotonic() >= self.expires_at:
            raise MiddlewareUnavailable("registration_expired")
        response = await self.client._exchange(
            {
                "op": "check",
                "session": self.token,
                **message,
            }
        )
        if time.monotonic() >= self.expires_at:
            raise MiddlewareUnavailable("registration_expired")
        if (
            set(response) != {"v", "request_id", "assurance", "decision", "reason"}
            or type(response["reason"]) is not str
            or not _CODE.fullmatch(response["reason"])
        ):
            raise ProtocolError("invalid_decision_response")
        decision = response["decision"]
        if decision == "allow":
            return
        if decision == "deny":
            raise MiddlewareDenied(response["reason"])
        if decision == "require_approval":
            raise ApprovalRequired(response["reason"])
        if decision == "outage":
            raise MiddlewareUnavailable(response["reason"])
        raise ProtocolError("unknown_engine_decision")

    async def invoke(
        self,
        *,
        kind: str,
        name: str,
        arguments: Any,
        execute: Callable[[Any], Awaitable[Any]],
    ) -> Any:
        """Check, execute a detached JSON snapshot, then check its result.

        Exceptions stop the invocation. An after-check cannot undo an operation
        which already ran. Remote high-impact calls still require a boundary.
        """
        if kind not in ("tool", "model", "memory") or not _text(name):
            raise ValueError("invalid_operation")
        captured = snapshot(arguments, max_depth=MAX_DEPTH - 1)
        call = {"call_id": uuid.uuid4().hex, "kind": kind, "name": name}
        await self._check({**call, "phase": "before", "input": captured})
        # No external reference to captured survives the pre-check. Only execute
        # obtains it, after the Engine has allowed this invocation.
        result = snapshot(await execute(captured), max_depth=MAX_DEPTH - 1)
        await self._check({**call, "phase": "after", "output": result})
        return result
