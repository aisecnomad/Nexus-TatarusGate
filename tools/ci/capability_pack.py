"""Check thirteen engineering rows and five external cases on the same build."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import tempfile
from pathlib import Path

if __package__:
    from . import capability_matrix
else:
    import capability_matrix

PARENTS = {
    "promotion": "9f43b82704318d6cf0ee631c9e19c1b3d335a900",
    "controller": "2d806c084ba0343c4e74e7236d206f6d90d77b96",
    "fips": "4b2199430fbfa64409eadfd9e6560bb9963f5883",
    "capability_matrix": "611875bb809da43554ad9bd7bbb6299c8c57ee69",
    "admission": "20ccba80c97810530bbf0e9c33c76cffae07393f",
    "frameworks": "32ebbbf384dbb9d60f18d148d2693ccd974dd7d5",
}

# (crate directory, integration-test target, exact libtest name)
REQUIRED = (
    (
        "tatarus-memory",
        "postgres",
        "tls_store_persists_encrypted_records_and_preserves_tombstones",
    ),
    (
        "tatarus-governance",
        "postgres",
        "scope_budget_and_replay_state_survive_new_sessions",
    ),
    (
        "tatarus-governance",
        "admission",
        "signed_discovery_changes_admission_over_mtls_without_holding_incomplete_findings",
    ),
    (
        "tatarus-watch-store",
        "postgres",
        "watch_store_requires_two_people_audits_reads_and_fences_expiry",
    ),
    (
        "tatarus-inspection",
        "media",
        "inspected_media_uses_the_real_conversion_executable",
    ),
)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prerequisites(environment: dict[str, str]) -> None:
    # The regular PostgreSQL test can run without Kubernetes. That would
    # silently skip the API-server assertions in a qualification run.
    for key in ("TATARUS_KUBE_FIXTURES", "TATARUS_MEDIA_FIXTURES"):
        if not environment.get(key) or not Path(environment[key]).is_absolute():
            raise ValueError(f"require an absolute path for {key}")
    for name in ("kube-apiserver", "etcd"):
        path = Path(environment["TATARUS_KUBE_FIXTURES"]) / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"missing executable {name}")
    for key in ("PYTHON", "FFMPEG", "FFPROBE", "WHISPER", "TESSERACT"):
        path = Path(environment.get(f"TATARUS_MEDIA_{key}", ""))
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"require executable TATARUS_MEDIA_{key}")
    model = Path(environment.get("TATARUS_MEDIA_MODEL", ""))
    if (
        not model.is_absolute()
        or not model.is_file()
        or digest(model) != environment.get("TATARUS_MEDIA_MODEL_SHA256")
    ):
        raise ValueError("missing or unpinned TATARUS_MEDIA_MODEL")
    data = Path(environment.get("TATARUS_MEDIA_TESSDATA", ""))
    if not data.is_absolute() or not (data / "eng.traineddata").is_file():
        raise ValueError("require English data in TATARUS_MEDIA_TESSDATA")
    for name in ("recorded.png", "recorded.jpg", "recorded.wav", "recorded.mp4",
                 "injected.wav", "injected.mp4"):
        path = Path(environment["TATARUS_MEDIA_FIXTURES"]) / name
        if not path.is_file():
            raise ValueError(f"missing {path.name}")


def select(messages: list[dict], source: Path, required=REQUIRED) -> dict:
    selected = {}
    for message in messages:
        if message.get("reason") != "compiler-artifact":
            continue
        artifact = message["target"]
        for case in required:
            package, target, _ = case
            manifest = source / "crates" / package / "Cargo.toml"
            kind = "test" if target is not None else "lib"
            if (
                artifact["kind"] == [kind]
                and artifact["name"] == (target or package.replace("-", "_"))
                and Path(message["manifest_path"]) == manifest
                and (target is not None or message["profile"]["test"])
            ):
                if case in selected or not message["executable"]:
                    raise ValueError(f"ambiguous test artifact for {package}/{target}")
                selected[case] = Path(message["executable"])
    missing = set(required) - selected.keys()
    if missing:
        raise ValueError(f"missing test artifacts {sorted(missing, key=str)}")
    return selected


def require_one(output: str, name: str, *, execute: bool) -> None:
    expected = f"test {name} ... ok" if execute else f"{name}: test"
    if output.splitlines().count(expected) != 1:
        raise ValueError(f"missing, ignored or ambiguous test result for {name}")
    if execute and "test result: ok. 1 passed; 0 failed; 0 ignored;" not in output:
        raise ValueError(f"expected one executed test for {name}")


def inspect_pack(
    source: Path, cargo: list[str], environment: dict[str, str], *, execute: bool
) -> list[dict]:
    if execute:
        prerequisites(environment)
    raw = subprocess.check_output(
        [*cargo, "--no-run", "--message-format=json"],
        cwd=source,
        env=environment,
        text=True,
    )
    rows = capability_matrix.manifest()
    cases = select([json.loads(line) for line in raw.splitlines()], source, (*rows, *REQUIRED))
    results = []
    for (package, target, name), binary in cases.items():
        argv = [
            str(binary),
            "--exact",
            name,
            "--format",
            "pretty",
            "--color",
            "never",
        ]
        row = rows.get((package, target, name), "external")
        if row == "external":
            argv.append("--ignored")
            if not execute:
                argv.append("--list")
        run = row != "external" or execute
        checksum = digest(binary)
        print(f"[{row}] {package}/{target or 'lib'} {name}", flush=True)
        completed = subprocess.run(
            argv,
            text=True,
            stdout=subprocess.PIPE,
            env=environment,
            cwd=source / "crates" / package,
            timeout=300,
            check=False,
        )
        if completed.returncode:
            raise RuntimeError(
                f"{package}/{target} {name} exited {completed.returncode}"
            )
        require_one(completed.stdout, name, execute=run)
        if digest(binary) != checksum:
            raise ValueError(f"test binary changed during {name}")
        results.append(
            {
                "row": row,
                "package": package,
                "target": target,
                "test": name,
                "sha256": checksum,
                "result": "passed" if run else "listed",
            }
        )
    return results


def record(
    path: Path, root: Path, commit: str, target: str, binary: Path, results: list[dict]
) -> None:
    expected = {**capability_matrix.manifest(), **dict.fromkeys(REQUIRED, "external")}
    seen = set()
    binaries = {}
    for result in results:
        case = (result["package"], result["target"], result["test"])
        checksum = result["sha256"]
        if (
            case in seen
            or case not in expected
            or result.get("row") != expected[case]
            or result["result"] != "passed"
            or not re.fullmatch("[0-9a-f]{64}", checksum)
            or binaries.setdefault(case[:2], checksum) != checksum
        ):
            raise ValueError("cannot record an incomplete or inconsistent capability run")
        seen.add(case)
    if seen != expected.keys():
        raise ValueError("cannot record an incomplete capability run")
    for parent in PARENTS.values():
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", parent, commit], cwd=root, check=True
        )
    report = {
        "schema_version": 2,
        "scope": "engineering regressions and disposable integration fixtures",
        "capabilities": {str(k): v[0] for k, v in capability_matrix.MATRIX.items()},
        "commit": commit,
        "parents": PARENTS,
        "target": target,
        "kernel": platform.release(),
        "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "cli_sha256": digest(binary),
        "tests": results,
    }
    # Never replace a previous run or expose a partially written success.
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temporary = Path(directory) / "result"
        temporary.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.link(temporary, path)
