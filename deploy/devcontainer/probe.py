"""Read a single bounded MCP request from stdin in the disposable workbench."""

import http.client
import os
import socket
import sys
from pathlib import Path


class Local(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect("/run/tatarus.sock")


def main():
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("unexpected network device")
    if not Path("/workspace").is_mount():
        raise SystemExit("missing workspace mount")
    Path("/workspace/started").touch(exist_ok=False)
    if not os.statvfs("/").f_flag & os.ST_RDONLY:
        raise SystemExit("unexpected writable root filesystem")

    data = sys.stdin.buffer.read(4097)
    if len(data) > 4096:
        raise SystemExit("request too large")
    conn = Local("localhost")
    try:
        conn.putrequest("POST", "/mcp", skip_accept_encoding=True)
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"relay refused request ({response.status})")
        body = response.read(1024 * 1024 + 1)
        if len(body) > 1024 * 1024:
            raise SystemExit("response too large")
        sys.stdout.buffer.write(body)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
