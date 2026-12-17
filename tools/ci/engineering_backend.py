"""Exercise RC-1's authorized read on a private Docker socket across a store restart.

This observes only the connector and record store. It cannot certify an agent's
or proxy's deployment isolation. All synthetic data lives in anonymous volumes
owned by never-started fixture containers and removed with them.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from deterministic_benchmark import command, digest
from engineering_image import BASE, TAG
from reference_rig import hex_value, require

CONNECTOR = "/usr/local/bin/tatarus-connector"
TEST = "approved_read_over_private_socket"
BACKEND_UID, CLIENT_UID, GROUP = 65531, 65532, 65530
STATE = "/state/private/records"
SOCKET = "/socket/private/records.sock"
SEED = "/seed/private/value"
KEY = "/auth/private/value"
# Each role gets an exact mount allowlist. Only the socket is shared by the
# running peers. In particular the client's copy of the test key is separate.
MOUNTS = {
    "init": {"state": ("state", True), "seed": ("seed", False)},
    "backend": {"state": ("state", True), "socket": ("socket", True), "auth": ("server_key", False)},
    "client": {"socket": ("socket", False), "auth": ("client_key", False)},
}


def docker(*args, data=b""):
    env = {k: v for k, v in os.environ.items() if not k.startswith("DOCKER_")}
    return subprocess.check_output(
        ["docker", "--host=unix:///var/run/docker.sock", *args],
        input=data, env=env, timeout=90,
    ).decode().strip()


def fixture(uid, mode, value):
    """Send private files via Docker's archive stream with explicit numeric owners."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        directory = tarfile.TarInfo("private")
        directory.type = tarfile.DIRTYPE
        directory.uid, directory.gid, directory.mode = uid, GROUP, mode
        archive.addfile(directory)
        if value is not None:
            file = tarfile.TarInfo("private/value")
            file.uid, file.gid, file.mode, file.size = uid, GROUP, 0o400, len(value)
            archive.addfile(file, io.BytesIO(value))
    return stream.getvalue()


@contextmanager
def container(image, uid, flags, entrypoint=CONNECTOR, args=()):
    cid = docker("create", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--pids-limit=64", f"--user={uid}:{GROUP}",
                 f"--entrypoint={entrypoint}", *flags, image, *args)
    require(hex_value(cid, 64), "invalid local container ID")
    try:
        yield cid, json.loads(docker("container", "inspect", cid))[0]
    finally:
        docker("rm", "--force", "--volumes", cid)


@contextmanager
def volumes(image, body):
    key = secrets.token_hex(32).encode()
    seed = json.dumps([{"id": "inv-2026-001", "body": body, "notes": []}]).encode()
    inputs = {
        "state": (BACKEND_UID, 0o700, None), "socket": (BACKEND_UID, 0o750, None),
        "seed": (BACKEND_UID, 0o700, seed), "server_key": (BACKEND_UID, 0o700, key),
        "client_key": (CLIENT_UID, 0o700, key),
    }
    # Docker may map archive ownership to the container's configured user.
    # Give each UID its own volume holder. Neither holder is ever started.
    with ExitStack() as stack:
        names = {}
        for uid in (BACKEND_UID, CLIENT_UID):
            keys = {key for key, values in inputs.items() if values[0] == uid}
            holder = container(image, uid, [f"--volume=/{key}" for key in sorted(keys)])
            cid, info = stack.enter_context(holder)
            allocated = {m["Destination"].lstrip("/"): m["Name"] for m in info["Mounts"]}
            require(allocated.keys() == keys and all(hex_value(name, 64) for name in allocated.values()),
                    "expected fresh anonymous volumes")
            names.update(allocated)
            for key in sorted(keys):
                docker("cp", "--archive", "-", f"{cid}:/{key}/", data=fixture(*inputs[key]))
        require(len(set(names.values())) == len(inputs), "unexpected shared volume")
        yield names


def check_mounts(info, role, names, client, server_binary=None):
    """Check the daemon's resolved topology before the process starts."""
    expected = {f"/{path}": ("volume", names[key], write) for path, (key, write) in MOUNTS[role].items()}
    if role == "client":
        expected["/read-client"] = ("bind", str(client), False)
    elif server_binary is not None:
        expected[CONNECTOR] = ("bind", str(server_binary), False)
    mounts = info["Mounts"]
    actual = {m["Destination"]: (m["Type"], m.get("Name") or m["Source"], m["RW"]) for m in mounts}
    require(len(mounts) == len(expected) and actual == expected, f"unexpected {role} mounts")
    config = info["HostConfig"]
    uid = CLIENT_UID if role == "client" else BACKEND_UID
    require(info["Config"]["User"] == f"{uid}:{GROUP}" and config["NetworkMode"] == "none"
            and config["ReadonlyRootfs"] and not config["Privileged"] and not config["CapAdd"]
            and "ALL" in config["CapDrop"] and "no-new-privileges" in config["SecurityOpt"],
            f"unexpected {role} isolation")


@contextmanager
def workload(image, role, names, args, client=None, checksum=None, *, server_binary=None):
    flags = [f"--mount=type=volume,source={names[key]},target=/{path}" + ("" if write else ",readonly")
             for path, (key, write) in MOUNTS[role].items()]
    uid, entrypoint = BACKEND_UID, CONNECTOR
    if role == "client":
        uid, entrypoint = CLIENT_UID, "/read-client"
        flags += [f"--mount=type=bind,source={client},target={entrypoint},readonly",
                  "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
                  f"--env=TATARUS_RECORD_SHA256={checksum}"]
    elif server_binary is not None:
        flags.append(f"--mount=type=bind,source={server_binary},target={CONNECTOR},readonly")
    with container(image, uid, flags, entrypoint, args) as (cid, info):
        check_mounts(info, role, names, client, server_binary)
        yield cid


def run(image, client, *, server_binary=None):
    body = f"Invoice {secrets.token_hex(16)}"
    checksum = hashlib.sha256(body.encode()).hexdigest()
    with volumes(image, body) as names:
        init = ["init-store", "--state-dir", STATE, "--seed", SEED]
        with workload(image, "init", names, init, server_binary=server_binary) as cid:
            docker("start", "--attach", cid)
        serve = ["backend", "--state-dir", STATE, "--socket", SOCKET, "--credential", KEY,
                 "--connector-uid", str(CLIENT_UID), "--socket-group", str(GROUP)]
        test = ["--ignored", "--exact", "--color", "never", "--test-threads=1", TEST]
        for _ in range(2):
            with workload(image, "backend", names, serve, server_binary=server_binary) as server:
                docker("start", server)
                with workload(image, "client", names, test, client, checksum) as reader:
                    try:
                        lines = docker("start", "--attach", reader).splitlines()
                    except subprocess.CalledProcessError as error:
                        sys.stderr.buffer.write(error.output)
                        raise
                    require(lines.count(f"test {TEST} ... ok") == 1, "missing verified read")
                    require(sum("test result: ok. 1 passed; 0 failed; 0 ignored;" in line
                                for line in lines) == 1, "expected one successful read test")
                docker("stop", "--time=10", server)
                require(docker("wait", server) == "0", "backend did not shut down cleanly")
    return checksum


def run_staged(server, client):
    """Exercise the two Cargo artifacts from the capability run in a pinned runtime."""
    docker("pull", "--platform=linux/amd64", BASE)
    with TemporaryDirectory() as tmp:
        staged = []
        for name, source in (("server", server), ("client", client)):
            path = Path(tmp).resolve() / name
            shutil.copyfile(source, path)
            path.chmod(0o555)
            require(digest(source) == digest(path), f"staged {name} differs from Cargo output")
            staged.append(path)
        run(BASE, staged[1], server_binary=staged[0])


def build_client(destination):
    output = command("cargo", "test", "--locked", "-p", "tatarus-connector", "--test",
                     "engineering_backend", "--no-run", "--message-format=json-render-diagnostics")
    binaries = [m["executable"] for m in map(json.loads, output.splitlines())
                if m["reason"] == "compiler-artifact" and m["target"]["name"] == "engineering_backend"
                and m["target"]["kind"] == ["test"] and m["executable"]]
    require(len(binaries) == 1, "expected exactly one engineering client test binary")
    shutil.copyfile(binaries[0], destination)
    destination.chmod(0o555)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new JSON report file")
    parser.add_argument("--image", default=TAG, help="locally loaded engineering image")
    args = parser.parse_args()
    try:
        require(not args.output.exists() and not args.output.is_symlink(), "choose a new report path")
        require(args.image and not args.image.startswith("-"), "expected a local image reference")
        info, = json.loads(docker("image", "inspect", args.image))
        image = info["Id"]
        labels = info["Config"]["Labels"]
        revision = labels["org.opencontainers.image.revision"]
        require(image.startswith("sha256:") and hex_value(image[7:], 64) and hex_value(revision, 40)
                and labels["io.tatarusgate.release-authorized"] == "false", "expected an engineering image")
        with TemporaryDirectory() as tmp:
            client = Path(tmp).resolve() / "client"
            build_client(client)
            report = {
                "schema": "tatarus.engineering-backend.v1", "release_authorized": False,
                "scope": "local-connector-and-store", "image_id": image, "image_revision": revision,
                "client_sha256": digest(client), "record_sha256": run(image, client),
                "backend_uid": BACKEND_UID, "connector_uid": CLIENT_UID, "socket_gid": GROUP,
                "network": "none", "checked_mounts": MOUNTS, "reads": 2, "backend_restarts": 1,
            }
        with args.output.open("x", encoding="ascii") as out:
            print(json.dumps(report, sort_keys=True), file=out)
        print(f"Authorized reads before and after backend restart passed. Report SHA-256 {digest(args.output)}")
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"backend rehearsal failed: {error}\n")


if __name__ == "__main__":
    main()
