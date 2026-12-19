"""Session-scoped pre/post translators for managed, cooperative coding clients."""

from __future__ import annotations

import asyncio
import uuid

from .client import (
    EngineClient,
    EngineSession,
    ProtocolError,
    _encode_for_correlation,
    _text,
    decode,
)

_EVENTS = {
    "claude_code": ("PreToolUse", "PostToolUse"),
    "codex_cli": ("PreToolUse", "PostToolUse"),
    "gemini_cli": ("BeforeTool", "AfterTool"),
}
_MAX_SESSION_CALLS = 200


class CodingHooks:
    """One instance per authenticated session, retained by the managed host.

    The host selects the dialect and session. Only an empty success response
    permits normal processing. Denials, asks and dependency failures must stop
    execution or withhold the result. No hook grants a signed approval.
    """

    def __init__(self, session: EngineSession, dialect: str, session_id: str):
        self._session = session
        self._dialect = dialect
        self._session_id = session_id
        self._pending: dict[str, tuple[str, str, bytes]] = {}
        self._used: set[str] = set()
        self._call_count = 0
        self._lock = asyncio.Lock()

    @classmethod
    async def register(cls, client: EngineClient, *, dialect: str, session_id: str, txn: str):
        if dialect not in _EVENTS or not _text(session_id):
            raise ProtocolError("invalid_coding_session")
        session = await client.register(framework=dialect, txn=txn)
        return cls(session, dialect, session_id)

    async def handle(self, payload: bytes) -> dict:
        event = decode(payload)
        if type(event) is not dict or event.get("session_id") != self._session_id:
            raise ProtocolError("wrong_coding_session")
        before, after = _EVENTS[self._dialect]
        phase = event.get("hook_event_name")
        name = event.get("tool_name")
        args = event.get("tool_input")
        if (
            phase not in (before, after)
            or not _text(name)
            or type(args) is not dict
            or (phase == after) != ("tool_response" in event)
        ):
            raise ProtocolError("invalid_tool_event")
        # Gemini has no portable per-call identifier. Admit only a single
        # outstanding call and correlate the original name and arguments.
        sequential = self._dialect == "gemini_cli"
        key = "single" if sequential else event.get("tool_use_id")
        if not _text(key):
            raise ProtocolError("missing_tool_id")
        sorted_args = _encode_for_correlation(args)
        async with self._lock:
            if phase == before:
                if key in self._pending or key in self._used:
                    raise ProtocolError("tool_id_reused")
                if self._call_count >= _MAX_SESSION_CALLS:
                    raise ProtocolError("session_call_limit")
                self._call_count += 1
                if not sequential:
                    self._used.add(key)
                call_id = uuid.uuid4().hex
                await self._session._check({
                    "call_id": call_id, "kind": "tool", "name": name,
                    "phase": "before", "input": args,
                })
                self._pending[key] = (call_id, name, sorted_args)
            else:
                pending = self._pending.pop(key, None)
                if not pending or pending[1:] != (name, sorted_args):
                    raise ProtocolError("unbound_tool_result")
                await self._session._check({
                    "call_id": pending[0], "kind": "tool", "name": name,
                    "phase": "after", "output": event["tool_response"],
                })
        return {}
