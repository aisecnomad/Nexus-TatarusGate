"""One bounded Unix exchange. The Node host supplies data on a private pipe."""

import asyncio
import math
from pathlib import Path
import sys

# Run with -I -S and import only from the administrator-installed SDK tree.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from tatarusgate_middleware.client import (
    MAX_FRAME,
    EngineClient,
    EngineSession,
    MiddlewareDenied,
    MiddlewareUnavailable,
    _SESSION,
    _encode,
    _text,
    decode,
)

_REGISTER_KEYS = frozenset({"op", "socketPath", "daemonUid", "txn"})
_CHECK_KEYS = frozenset(
    {"op", "socketPath", "daemonUid", "session", "expires", "callId", "name", "value"}
)


async def exchange(request):
    if type(request) is not dict:
        raise ValueError("invalid_request")
    op = request.get("op")
    if op == "register":
        if set(request) != _REGISTER_KEYS:
            raise ValueError("invalid_register_request")
        client = EngineClient(request["socketPath"], request["daemonUid"])
        session = await client.register(framework="vercel_ai", txn=request["txn"])
        return {"session": session.token, "expires": session.expires_at}
    if op in ("before", "after"):
        if set(request) != _CHECK_KEYS:
            raise ValueError("invalid_check_request")
        client = EngineClient(request["socketPath"], request["daemonUid"])
        token = request["session"]
        expires = request["expires"]
        call_id = request["callId"]
        name = request["name"]
        if (
            type(token) is not str
            or not _SESSION.fullmatch(token)
            or type(expires) not in (int, float)
            or not math.isfinite(expires)
            or not _text(call_id, 64)
            or not _text(name)
        ):
            raise ValueError("invalid_check_fields")
        session = EngineSession(client, token, expires)
        await session._check({
            "kind": "tool",
            "phase": op,
            "call_id": call_id,
            "name": name,
            "input" if op == "before" else "output": request["value"],
        })
        return {"allowed": True}
    raise ValueError("invalid_op")


if __name__ == "__main__":
    try:
        request = decode(sys.stdin.buffer.read(MAX_FRAME + 1))
        sys.stdout.buffer.write(_encode(asyncio.run(exchange(request))))
    except MiddlewareDenied:
        sys.exit(2)
    except (MiddlewareUnavailable, ValueError, OSError, KeyError, TypeError):
        sys.exit(1)
