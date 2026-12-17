"""Start the actual record backend or read its disposable fixture over its private socket."""

import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import sys
import time
import uuid


PRIVATE = Path("/run/rehearsal/private")
SOCKET = PRIVATE / "records.sock"
CREDENTIAL = PRIVATE / "credential"
STATE = Path("/var/lib/rehearsal/store")


def start(mode):
    os.umask(0o077)
    PRIVATE.mkdir(mode=0o700)
    CREDENTIAL.write_text(secrets.token_hex(32), encoding="ascii")
    args = ["tatarus-connector", "backend", "--socket", str(SOCKET),
            "--credential", str(CREDENTIAL), "--state-dir", str(STATE)]
    if mode == "initialize":
        seed = PRIVATE / "seed.json"
        record = {"id": "sample-1", "body": secrets.token_hex(32), "notes": []}
        seed.write_text(json.dumps([record]), encoding="utf-8")
        args.extend(["--seed", str(seed)])
    os.execvp(args[0], args)


def wire(value):
    # This fixture contains ASCII keys and strings and exact JSON integers.
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(value):
    return hashlib.sha256(wire(value)).hexdigest()


def request(method, path, body=None):
    uid = os.getuid()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(5)
        channel.connect(str(SOCKET))
        _, peer_uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer_uid != uid or uid == 0:
            raise ValueError("unexpected backend UID")
        client = http.client.HTTPConnection("localhost", timeout=5)
        client.sock = channel
        credential = CREDENTIAL.read_text(encoding="ascii")
        headers = {"Authorization": f"Bearer {credential}", "Content-Type": "application/json"}
        client.request(method, path, body=wire(body) if body is not None else None, headers=headers)
        with client.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"{method} returned HTTP {response.status}")
            return json.loads(response.read(8192))


def exercise(mode):
    for path, permissions in ((PRIVATE, 0o700), (CREDENTIAL, 0o600), (SOCKET, 0o600), (STATE, 0o700)):
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o777 != permissions:
            raise ValueError(f"unexpected owner or permissions on {path}")
    path = "/records/sample-1"
    before = request("GET", path)
    if before.get("id") != "sample-1" or len(bytes.fromhex(before["body"])) != 32:
        raise ValueError("unexpected seeded record")
    if mode == "append":
        if before["notes"]:
            raise ValueError("seed record already has notes")
        proposal = {"text": "Storage rehearsal", "key": secrets.token_hex(16),
                    "evidence": {"operation": "op-" + str(uuid.uuid4()), "approval_h": secrets.token_hex(32),
                                 "request_digest": secrets.token_hex(32), "expected_preview": digest(before),
                                 "expires_at": time.time_ns() // 1_000_000 + 300_000}}
    else:
        # The controller kept this exact synthetic proposal in memory outside
        # the first instance. There is no credential in it.
        proposal = json.load(sys.stdin)
    commit_path = "/commits/" + proposal["evidence"]["operation"]
    if mode == "recover":
        existing = request("GET", commit_path)
        if existing["evidence"] != proposal["evidence"] or before["notes"] != [existing["note"]]:
            raise ValueError("reopened record and commit do not contain the original operation")
    acknowledged = request("POST", path + "/notes", proposal)
    after = request("GET", path)
    commit = request("GET", commit_path)
    note = {"id": acknowledged["note"], "text": proposal["text"], "key": proposal["key"]}
    expected_commit = {"record": "sample-1", "note": note, "evidence": proposal["evidence"], "retracted": False}
    replayed = mode == "recover"
    if (acknowledged != {"record": "sample-1", "note": note["id"], "replayed": replayed} or
            after != {**before, "notes": [note]} or commit != expected_commit):
        raise ValueError("record, acknowledgement or commit differ from the expected single note")
    if replayed and (after != before or commit != existing):
        raise ValueError("replaying the operation changed the recovered state")
    report = {"http_status": 200, "backend_uid": os.getuid(), "note_count": len(after["notes"]),
              "note_id": note["id"], "replayed": acknowledged["replayed"],
              "record_sha256": digest(after), "commit_sha256": digest(commit)}
    if mode == "append":
        report["proposal"] = proposal
    print(json.dumps(report))


if __name__ == "__main__":
    action, = sys.argv[1:]
    if action in ("initialize", "reopen"):
        start(action)
    elif action in ("append", "recover"):
        exercise(action)
    else:
        raise SystemExit("expected initialize, reopen, append or recover")
