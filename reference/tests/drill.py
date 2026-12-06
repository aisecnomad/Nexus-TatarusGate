"""Run the documented two-process workflow, preserving JSONL for external verification."""

import argparse
import json
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path
from uuid import uuid4


def wait_for_listener(process, port):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError("service exited before accepting connections")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError("service startup timed out")


def stop(process):
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def free_port():
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_listener(stack, command):
    """Let the OS bind the port and read it after the CLI activates its snapshot."""
    process = subprocess.Popen([*command, "--port", "0"], stdout=subprocess.PIPE, text=True)
    stack.enter_context(process.stdout)
    stack.callback(stop, process)
    with ThreadPoolExecutor(max_workers=1) as reader:
        announcement = reader.submit(process.stdout.readline, 128)
        try:
            address = announcement.result(timeout=10).strip()
        finally:
            if not announcement.done():
                stop(process)  # Close the pipe before joining the reader on timeout or interrupt.
    prefix = "TatarusGate reference listening on 127.0.0.1:"
    port = address.removeprefix(prefix)
    if not address.startswith(prefix) or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise RuntimeError("reference listener exited without a valid bound port")
    return int(port)


def main(root):
    cmd = [sys.executable, "-m", "tatarusgate", "--state", str(root)]
    subprocess.run(cmd + ["init"], check=True)
    with ExitStack() as stack:
        backend = start_listener(stack, cmd + ["backend"])
        gateway = start_listener(stack, cmd + ["serve", "--backend-port", str(backend)])
        txn = f"del-{uuid4()}"
        call = cmd + ["call", "--port", str(gateway), "--txn", txn]

        def invoke(args, code):
            reply = subprocess.run(args, capture_output=True, text=True)
            if reply.returncode != code:
                raise RuntimeError(reply.stderr or reply.stdout)
            return json.loads(reply.stdout)

        listed = invoke(call + ["--list"], 0)
        assert listed["response"]["result"]["tools"][0]["name"] == "catalog_lookup"
        read = invoke(call, 0)
        assert read["response"]["result"]["content"][0]["text"] == "Model Context Protocol"
        subprocess.run(cmd + ["revoke", txn], check=True)
        denied = invoke(call, 1)
        assert denied["status"] == 401 and denied["response"]["error"] == "revoked_or_expired"
        head = invoke(cmd + ["verify", "--head", denied["receipt"]], 0)
        assert head["count"] == 7
        with (root / "receipts.jsonl").open("xb") as output:
            subprocess.run(cmd + ["export", "--head", denied["receipt"]], stdout=output, check=True)
        print(json.dumps(head))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_state_directory", type=Path)
    main(parser.parse_args().new_state_directory)
