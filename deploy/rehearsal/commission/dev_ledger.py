#!/usr/bin/env python3
"""Development receipt ledger for the kindnet loop.

This process is not an audit ledger and its acknowledgements are not evidence.
It checks the spool request shape, advances a durable head, and returns the
canonical acknowledgement the processor requires.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import sys


HEAD = Path(os.environ.get("LEDGER_HEAD", "/var/lib/ledger/head.json"))
SOCKET = os.environ.get("LEDGER_SOCKET", "/run/audit/ledger.sock")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def load_head():
    if not HEAD.exists():
        return {"receipts": 0, "checkpoints": 0}
    return json.loads(HEAD.read_text(encoding="utf-8"))


def save_head(head):
    HEAD.parent.mkdir(parents=True, exist_ok=True)
    temporary = HEAD.with_suffix(".tmp")
    temporary.write_bytes(canonical(head))
    temporary.replace(HEAD)


def handle(body):
    request = json.loads(body)
    if request.get("version") != 1 or request.get("operation") not in {
        "position",
        "deliver",
        "close_flushed",
    }:
        raise ValueError("ledger request refused")
    head = load_head()
    if request["operation"] == "deliver":
        previous = request.get("previous")
        if previous != head:
            raise ValueError("ledger position differs")
        for entry in request.get("entries") or []:
            if "receipt" in entry:
                head["receipts"] += 1
            elif "checkpoint" in entry:
                head["checkpoints"] += 1
            else:
                raise ValueError("ledger entry refused")
        save_head(head)
    ack = {
        "version": 1,
        "operation": request["operation"],
        "stream": request["stream"],
        "request_sha256": hashlib.sha256(body).hexdigest(),
        "durable": True,
        "position": head,
    }
    return canonical(ack)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.connection.recv(65536)
            if not chunk:
                return
            data += chunk
            if len(data) > 3 * 1024 * 1024:
                return
        header, rest = data.split(b"\r\n\r\n", 1)
        length = 0
        for line in header.split(b"\r\n")[1:]:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        while len(rest) < length:
            chunk = self.connection.recv(65536)
            if not chunk:
                return
            rest += chunk
        try:
            reply = handle(rest[:length])
            status = b"HTTP/1.1 200 OK\r\n"
        except (ValueError, KeyError, json.JSONDecodeError):
            reply = b'{"error":"refused"}'
            status = b"HTTP/1.1 400 Bad Request\r\n"
        self.connection.sendall(
            status
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(reply)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + reply
        )


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def main():
    path = Path(SOCKET)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    server = Server(str(path), Handler)
    os.chmod(path, 0o600)
    print("development ledger listening", file=sys.stderr)
    server.serve_forever()


if __name__ == "__main__":
    main()
