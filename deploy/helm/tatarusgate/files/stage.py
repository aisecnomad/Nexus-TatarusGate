"""Create private regular files from one workload's Kubernetes projections."""

import os
from pathlib import Path
import shutil
import sys


def stage(source, destination):
    # Resolve ..data once. Rotation during the copy fails or reads one
    # complete generation, never an overlay of two generations.
    src = (source / "..data").resolve(strict=True)
    for entry in src.iterdir():
        if not entry.is_file() or entry.is_symlink():
            raise ValueError("expected flat, regular files in the projection")
        with entry.open("rb") as reader, (destination / entry.name).open("xb") as writer:
            shutil.copyfileobj(reader, writer)


def prepare(role, root):
    target = root / "runtime/live"
    if target.exists():
        # The init container may be retried with a partial previous copy.
        shutil.rmtree(target)
    target.mkdir(mode=0o700)
    stage(root / "inputs", target)
    if role == "token":
        keys = target / "keys"
        keys.mkdir(mode=0o700)
        stage(root / "keys", keys)
    if role == "backend":
        # Only the backend may replace the socket. The connector mounts the
        # volume read-only and is in the socket's allowed group.
        socket_dir = root / "socket/private"
        socket_dir.mkdir(exist_ok=True)
        socket_dir.chmod(0o750)


if __name__ == "__main__":
    os.umask(0o077)
    prepare(sys.argv[1], Path("/"))
