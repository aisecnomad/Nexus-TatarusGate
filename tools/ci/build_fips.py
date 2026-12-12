#!/usr/bin/env python3
"""Build and verify the Linux tatarusctl FIPS artifact from the checked-out commit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

if __package__:
    from . import capability_pack
else:
    import capability_pack


ROOT = Path(__file__).resolve().parents[2]
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
LOCK_PINS = {
    "aws-lc-rs": (
        "1.19.0",
        "048006790404103c488e6c5616b3e7e702a71292aadda08e8f7698a9e0d2eb53",
    ),
    "aws-lc-fips-sys": (
        "0.14.4",
        "b744eed18cd75d814effdf2aba2880f912abe0fe1c327b361341d31aba9a7005",
    ),
    "bindgen": (
        "0.73.2",
        "787ef8ef523575546b106a58213d6e6b06198a05c2f757258c68a74273670cfa",
    ),
    "prettyplease": (
        "0.2.37",
        "479ca8adacdd7ce8f1fb39ce9ecccbfe93a3f1344b3d0d97f20bc0196208f62b",
    ),
}
STARTUP_EVIDENCE = "AWS-LC FIPS 4.0.0 startup checks passed"
MODULE_REVISION = "1276fc7d9cd0f509000294e9657914c3a23e65d2"
# NIST CMVP certificate 5596, security policy section 11.1.
MODULE_ARCHIVE_SHA256 = "33b5443d2213bfca45071b300daeb45decf13e3b46f726890b48d6267968f049"


def verify_pins(source: Path) -> None:
    with (source / "Cargo.lock").open("rb") as lock_file:
        packages = tomllib.load(lock_file)["package"]
    for name, (version, checksum) in LOCK_PINS.items():
        resolved = [entry for entry in packages if entry["name"] == name]
        if len(resolved) != 1 or (
            resolved[0]["version"],
            resolved[0].get("checksum"),
            resolved[0].get("source"),
        ) != (version, checksum, CRATES_IO):
            raise SystemExit(f"FIPS requires the reviewed crates.io {name} {version} pin")


def prepare_workspace(directory: Path, commit: str = "HEAD") -> Path:
    source = directory / "source"
    source.mkdir()
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "archive", commit], cwd=ROOT, stdout=archive, check=True)
        archive.seek(0)
        with tarfile.open(fileobj=archive) as archived:
            archived.extractall(source, filter="data")
    subprocess.run(
        ["git", "apply", "--whitespace=error", "tools/ci/fips-workspace.patch"],
        cwd=source, check=True,
    )
    verify_pins(source)
    return source


def install_module(directory: Path, environment: dict[str, str]) -> Path:
    archive = directory / f"aws-lc-{MODULE_REVISION}.zip"
    subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "90",
         "--proto", "=https", "--proto-redir", "=https",
         f"https://codeload.github.com/aws/aws-lc/zip/{MODULE_REVISION}",
         "--output", str(archive)],
        check=True,
    )
    with archive.open("rb") as downloaded:
        if hashlib.file_digest(downloaded, "sha256").hexdigest() != MODULE_ARCHIVE_SHA256:
            raise SystemExit("The AWS-LC archive does not match certificate 5596")
    with zipfile.ZipFile(archive) as archived:
        archived.extractall(directory)
    build = directory / "aws-lc-build"
    install = directory / "aws-lc-install"
    subprocess.run(
        ["cmake", "-S", str(directory / f"aws-lc-{MODULE_REVISION}"), "-B", str(build),
         "-DFIPS=1", "-DCMAKE_BUILD_TYPE=RelWithDebInfo", "-DBUILD_SHARED_LIBS=OFF",
         f"-DCMAKE_INSTALL_PREFIX={install}"],
        env=environment, check=True,
    )
    subprocess.run(["cmake", "--build", str(build)], env=environment, check=True)
    subprocess.run(["cmake", "--install", str(build)], env=environment, check=True)
    mode = subprocess.check_output([str(build / "tool" / "bssl"), "isfips"], text=True)
    if mode.strip() != "1":
        raise SystemExit("The pinned AWS-LC module did not enter FIPS mode")
    return install


def generate_bindings(
    source: Path, install: Path, target: str, environment: dict[str, str]
) -> Path:
    version = subprocess.check_output(["bindgen", "--version"], text=True).strip()
    if version != "bindgen 0.73.2":
        raise SystemExit("The FIPS profile requires bindgen-cli 0.73.2")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
         "--features", "tatarusctl/fips"],
        cwd=source, env=environment,
    ))
    package = next(entry for entry in metadata["packages"] if entry["name"] == "aws-lc-fips-sys")
    wrapper = Path(package["manifest_path"]).parent / "include" / "rust_wrapper.h"
    bindings = install / "bindings.rs"
    subprocess.run(
        ["bindgen", "--allowlist-file", r".*/openssl/.*\.h", "--allowlist-file", r".*/rust_wrapper\.h",
         "--rustified-enum", "point_conversion_form_t", "--default-macro-constant-type", "signed",
         "--with-derive-default", "--with-derive-partialeq", "--with-derive-eq",
         "--rust-target", "1.70", "--formatter", "rustfmt", "--output", str(bindings),
         str(wrapper), "--", "-I", str(install / "include")],
        env=environment, check=True,
    )
    return bindings


def verify_artifact(binary: Path, environment: dict[str, str]) -> None:
    output = subprocess.check_output(["nm", "--defined-only", str(binary)], text=True)
    symbols = {line.rsplit(maxsplit=1)[-1] for line in output.splitlines() if line.strip()}
    if {"awslc_version_string", "FIPS_mode", "BORINGSSL_self_test"} - symbols:
        raise SystemExit("The binary is missing the pinned static AWS-LC FIPS symbols")
    if any(re.match(r"aws_lc_(?:fips_)?\d+_\d+_\d+_", symbol) for symbol in symbols):
        raise SystemExit("The binary links an additional AWS-LC implementation")
    startup = subprocess.run(
        [str(binary), "fips-status"], env=environment, capture_output=True, text=True, check=False
    )
    if startup.returncode:
        raise SystemExit(startup.stderr.strip() or f"FIPS startup exited {startup.returncode}")
    if startup.stderr or startup.stdout.splitlines() != [STARTUP_EVIDENCE]:
        raise SystemExit("The binary did not report verified FIPS startup cleanly")
    print(startup.stdout.strip())


def module_environment(target: str) -> dict[str, str]:
    environment = dict(os.environ)
    normalized_target = target.replace("-", "_")
    required = {"USE_SYSTEM": "1", "STATIC": "1", "NO_PREFIX": "1"}
    for setting in (*required, "SYSTEM_DIR", "SYSTEM_BINDINGS", "SYSTEM_SKIP_VERSION_CHECK"):
        key = f"AWS_LC_FIPS_SYS_{setting}"
        environment.pop(key, None)
        environment.pop(f"{key}_{normalized_target}", None)
        if setting in required:
            environment[key] = required[setting]
    environment.setdefault("GOFLAGS", "-buildvcs=false")
    environment.setdefault("CMAKE_BUILD_PARALLEL_LEVEL", "4")
    return environment


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target" / "fips")
    parser.add_argument("--regression", action="store_true", help="Run the FIPS workspace tests")
    parser.add_argument("--capability-report", type=Path,
                        help="Require all external functional cases and write a new evidence file")
    parser.add_argument("--release-measurements", action="store_true",
                        help="Run the release-only timing cases on an isolated reference worker")
    args = parser.parse_args()
    if args.capability_report and not args.regression:
        parser.error("--capability-report requires --regression")
    if args.release_measurements and not args.capability_report:
        parser.error("--release-measurements requires --capability-report")
    if sys.platform != "linux":
        parser.error("the FIPS build runs on Linux")
    target = subprocess.check_output(["rustc", "--print", "host-tuple"], text=True, cwd=ROOT).strip()
    environment = module_environment(target)
    if args.capability_report:
        capability_pack.prerequisites(environment)
        if args.capability_report.exists():
            parser.error("use a fresh capability report path")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    directory = args.target_dir.resolve()
    common = ["--locked", "--target", target, "--target-dir", str(directory)]
    with tempfile.TemporaryDirectory(prefix="tatarus-fips-") as temporary:
        staged = Path(temporary)
        source = prepare_workspace(staged, commit)
        module = install_module(staged, environment)
        environment["AWS_LC_FIPS_SYS_SYSTEM_DIR"] = str(module)
        environment["AWS_LC_FIPS_SYS_SYSTEM_BINDINGS"] = str(
            generate_bindings(source, module, target, environment)
        )
        subprocess.run(
            ["cargo", "build", *common, "--release", "-p", "tatarusctl", "--features", "fips"],
            cwd=source, env=environment, check=True,
        )
        binary = directory / target / "release" / "tatarusctl"
        verify_artifact(binary, environment)
        if args.regression:
            cargo = ["cargo", "test", *common, "--workspace", "--no-fail-fast", "--features", "tatarusctl/fips"]
            if args.release_measurements:
                cargo.append("--release")
            subprocess.run(cargo, cwd=source, env=environment, check=True)
            cases = capability_pack.inspect_pack(
                source, cargo, environment, execute=args.capability_report is not None,
                measurements=args.release_measurements,
            )
            if args.capability_report:
                capability_pack.record(args.capability_report, ROOT, commit, target, binary, cases,
                                       measurements=args.release_measurements)
            else:
                print(f"{len(capability_pack.REQUIRED)} external cases listed only. "
                      "Release 2 capability testing remains open.")
    print(binary)


if __name__ == "__main__":
    main()
