"""One bounded Unix exchange. The Node host supplies data on a private pipe."""

import asyncio
from pathlib import Path
import sys

# Run with -I -S and import only from the administrator-installed SDK tree.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
from tatarusgate_middleware.client import (
    MAX_FRAME, EngineClient, EngineSession, MiddlewareDenied, MiddlewareUnavailable,
    _encode, decode,
)


async def exchange(request):
    client = EngineClient(request["socketPath"], request["daemonUid"])
    if request["op"] == "register":
        session = await client.register(framework="vercel_ai", txn=request["txn"])
        return {"session": session.token, "expires": session.expires_at}
    session = EngineSession(client, request["session"], request["expires"])
    phase = request["op"]
    if phase not in ("before", "after"):
        raise ValueError
    await session._check({
        "kind": "tool", "phase": phase, "call_id": request["callId"], "name": request["name"],
        "input" if phase == "before" else "output": request["value"],
    })
    return {"allowed": True}


if __name__ == "__main__":
    try:
        request = decode(sys.stdin.buffer.read(MAX_FRAME + 1))
        sys.stdout.buffer.write(_encode(asyncio.run(exchange(request))))
    except MiddlewareDenied:
        sys.exit(2)
    except (MiddlewareUnavailable, ValueError, OSError, KeyError, TypeError):
        sys.exit(1)
