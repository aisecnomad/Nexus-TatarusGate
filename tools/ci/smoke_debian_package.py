#!/usr/bin/env python3
"""Unpack a verified engineering Debian package and smoke its installed binaries.

Never configures a package or activates a service. An isolated installation root
and separate private diagnostics directory must both be new. --sudo elevates
only the fixed dpkg unpack command on a disposable runner.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "traceability"))
import package_candidate as packaging  # noqa: E402

SCHEMA = "tatarusgate/debian-package-smoke/v1"
LIBC_MINIMUM = "2.41-12+deb13u6"
ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def stop(process: subprocess.Popen) -> int:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return process.wait(timeout=5)


def execute(command: list[str], log: Path, *, timeout: float = 60, limit: int = 1 << 20) -> tuple[int, bytes]:
    """Bound both execution and captured output, including child processes."""
    content = bytearray()
    with log.open("xb") as output:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=ENVIRONMENT, start_new_session=True)
        try:
            if process.stdout is None:
                raise ValueError("missing process output pipe")
            deadline = time.monotonic() + timeout
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                eof = False
                while not eof:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("command exceeded time budget; inspect " + log.name)
                    for key, _ in selector.select(min(remaining, 0.2)):
                        chunk = os.read(key.fileobj.fileno(), 65536)
                        if not chunk:
                            eof = True
                            break
                        available = limit - len(content)
                        output.write(chunk[:available])
                        content.extend(chunk[:available])
                        if len(chunk) > available:
                            raise ValueError("command exceeded log budget; inspect " + log.name)
                # Observe exit without reaping: the PID still identifies our
                # process group until all descendants have been terminated.
                while os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("command exceeded time budget; inspect " + log.name)
                    time.sleep(min(remaining, 0.01))
        finally:
            code = stop(process)
            if process.stdout is not None:
                process.stdout.close()
    return code, bytes(content)


def host_dependencies(output: Path) -> dict:
    result = {}
    for package, minimum in (("libc6", LIBC_MINIMUM), ("libgcc-s1", None)):
        log = output / (package + "-query.log")
        code, raw = execute(["/usr/bin/dpkg-query", "--show",
                             "--showformat=${db:Status-Status}\t${Version}\n", package + ":amd64"],
                            log, timeout=10, limit=8192)
        version = None
        if code == 0:
            fields = raw.decode("ascii").strip().split("\t")
            if len(fields) != 2 or fields[0] != "installed" or not fields[1]:
                raise ValueError("unexpected host package state")
            version = fields[1]
        meets = version is not None
        if version is not None and minimum is not None:
            code, _ = execute(["/usr/bin/dpkg", "--compare-versions", version, "ge", minimum],
                              output / (package + "-version.log"), timeout=10, limit=8192)
            if code not in (0, 1):
                raise ValueError("host version comparison failed")
            meets = code == 0
        result[package] = {"installed_version": version, "required_minimum": minimum,
                           "satisfies_declared_dependency": meets, "query_log_sha256": digest(log)}
    return result


def new_directory(path: Path, forbidden: tuple[Path, ...]) -> Path:
    absolute = path.absolute()
    if absolute.exists() or absolute.is_symlink():
        raise ValueError("root and output must be new directories")
    absolute = absolute.resolve()
    if any(absolute == item or item in absolute.parents for item in forbidden):
        raise ValueError("root and output must be outside the source and distribution")
    return absolute


def run(args: argparse.Namespace) -> dict:
    distribution = args.distribution.resolve()
    forbidden = (packaging.ROOT, distribution)
    root, output = new_directory(args.root, forbidden), new_directory(args.output, forbidden)
    if root == output or root in output.parents or output in root.parents:
        raise ValueError("root and output must be disjoint")
    manifest = packaging.verify(distribution)
    root.parent.mkdir(parents=True, exist_ok=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    root.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    record = {"schema": SCHEMA, "status": "unsigned-unqualified", "configured": False,
              "release_authorized": False, "source_commit": manifest["commit"],
              "distribution_sha256": digest(distribution / "distribution.json"),
              "sudo_used_for_unpack": args.sudo, "unpacked": False, "passes": False,
              "started_at": datetime.now(timezone.utc).isoformat(), "binaries": {}}
    try:
        archive_name = "tatarusgate_" + manifest["version"] + "_amd64.deb"
        staged = root / "package.deb"
        packaging.builder.rebuild.snapshot(distribution / archive_name, staged, 2 << 30)
        record["package_sha256"] = digest(staged)
        if record["package_sha256"] != manifest["sha256"][archive_name]:
            raise ValueError("Debian package changed after distribution verification")
        staged.chmod(0o400)
        record["host_dependencies"] = host_dependencies(output)
        record["host_dependencies_satisfied"] = all(
            item["satisfies_declared_dependency"] for item in record["host_dependencies"].values())
        admin = root / "var/lib/dpkg"
        admin.mkdir(parents=True, mode=0o700)
        (admin / "status").write_bytes(b"")
        (admin / "status").chmod(0o644)
        command = ["/usr/bin/dpkg", "--root=" + str(root), "--admindir=" + str(admin),
                   "--log=/dev/null", "--unpack", str(staged)]
        if args.sudo:
            command = ["/usr/bin/sudo", "-n", "--", "/usr/bin/timeout", "--kill-after=5", "60", *command]
        code, _ = execute(command, output / "dpkg-unpack.log")
        if code:
            raise ValueError("dpkg unpack failed; inspect dpkg-unpack.log")
        record["unpacked"] = True
        if "Status: install ok unpacked\n" not in (admin / "status").read_text():
            raise ValueError("dpkg did not leave an unpacked package")
        # Check every installed executable before executing any of them.
        for service in packaging.candidate.BINARIES:
            executable = root / "usr/bin" / service
            mode = executable.lstat().st_mode
            if (not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o555
                    or digest(executable) != manifest["build"]["build"]["sha256"][service]):
                raise ValueError("installed executable differs from the verified candidate")
        for service in packaging.candidate.BINARIES:
            log = output / (service + ".log")
            code, _ = execute([str(root / "usr/bin" / service), "--help"], log, timeout=15, limit=65536)
            if code:
                raise ValueError("installed binary smoke failed; inspect " + log.name)
            record["binaries"][service] = {
                "sha256": manifest["build"]["build"]["sha256"][service],
                "help_exit_code": code, "log_sha256": digest(log),
            }
        record["passes"] = True
        return record
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        record["failure"] = str(error)
        raise
    finally:
        record["finished_at"] = datetime.now(timezone.utc).isoformat()
        (output / "result.json").write_text(json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--distribution", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sudo", action="store_true", help="elevate only the fixed dpkg unpack command")
    args = parser.parse_args()
    try:
        run(args)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print("Debian smoke refused; inspect the private result and bounded logs when present.", file=sys.stderr)
        return 1
    print("Debian package unpacked and all five installed binaries passed --help; package not configured.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
