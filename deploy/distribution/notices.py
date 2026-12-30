"""Collect redistribution notices for the Linux amd64 service binaries from the offline build inputs."""

import argparse
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib


SERVICES = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
TARGET = "x86_64-unknown-linux-gnu"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
LEGAL = re.compile(r"^(?:licen[cs]es?|unlicense|copying|copyright|notices?|authors)(?:$|[._-])", re.I)
# The published crates omit these files from their source repository. Git blob IDs
# pin the exact upstream text. Cedar's THIRD_PARTY_LICENSES.txt is a symlink in
# upstream's root; the target is cedar-policy-cli/THIRD_PARTY_LICENSES.txt.
SUPPLEMENTS = {
    "cedar": ("https://github.com/cedar-policy/cedar", "0fec026978317f36d5f996bbfac0cc80defe5f0b", {
        "LICENSE": "67db8588217f266eb561f75fae738656325deac9",
        "NOTICE": "9649f99ac1a9978e11d23717b2db6942ca839102",
        "THIRD_PARTY_LICENSES.txt": "b2c09e76b0f05847a786a30a3337b8fdf1d045d0",
    }),
    "asn1-rs": ("https://github.com/rusticata/asn1-rs", "a20e5f7319c896737ad0f2557037817b91ad854f", {
        "LICENSE-APACHE": "16fe87b06e802f094b3fbb0894b137bca2b16ef1",
        "LICENSE-MIT": "290e7b9be19d39a81c8eb24c75a6b5f1e57fea71",
    }),
}


def command(root, *args):
    return subprocess.check_output(args, cwd=root, text=True).strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dependency_set(root):
    metadata = json.loads(command(root, "cargo", "metadata", "--format-version", "1",
                                  "--locked", "--offline", "--filter-platform", TARGET))
    selection = [flag for name in SERVICES for flag in ("-p", name)]
    tree = command(root, "cargo", "tree", "--locked", "--offline", "--target", TARGET,
                   "--edges", "normal,build", "--prefix", "none", "--format", "{p}", *selection)
    pairs = set()
    for line in tree.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r"([\w-]+) v([^\s]+)(?: \([^\n]*\))*", line)
        require(match, f"unrecognized Cargo tree entry: {line}")
        pairs.add(match.groups())
    selected = [p for p in metadata["packages"] if (p["name"], p["version"]) in pairs]
    require(len(selected) == len(pairs), "missing or ambiguous Cargo package source")
    return [p for p in selected if p["id"] not in metadata["workspace_members"]]


def supplement(package, manifest, vcs, documents):
    name = package["name"]
    if name in {"cedar-policy", "cedar-policy-core", "cedar-policy-formatter"}:
        group = "cedar"
    elif name == "asn1-rs-impl":
        group = "asn1-rs"
    else:
        return
    repo, revision, files = SUPPLEMENTS[group]
    require(manifest["repository"].removesuffix(".git") == repo and vcs["git"]["sha1"] == revision,
            f"review upstream notices for the new {name} revision")
    for filename, blob in files.items():
        raw = (Path(__file__).parent / "licenses" / group / filename).read_bytes()
        header = f"blob {len(raw)}\0".encode("ascii")
        require(hashlib.sha1(header + raw, usedforsecurity=False).hexdigest() == blob,
                f"upstream notice blob differs: {group}/{filename}")
        documents[f"{repo}/blob/{revision}/{filename}"] = raw.decode()


def collect(package, locks):
    name, version = package["name"], package["version"]
    require(package["source"] == CRATES_IO, f"unreviewed dependency source: {name}")
    locked = locks[name, version, CRATES_IO]["checksum"]
    manifest_path = Path(package["manifest_path"])
    cache = manifest_path.parents[3] / "cache" / manifest_path.parents[1].name
    archive = cache / f"{name}-{version}.crate"
    documents = {}
    manifest, vcs = {}, {}
    prefix = f"{name}-{version}/"
    explicit = package.get("license_file")
    if explicit and Path(explicit).is_absolute():
        explicit = str(Path(explicit).relative_to(manifest_path.parent))
    with archive.open("rb") as source:
        require(hashlib.file_digest(source, "sha256").hexdigest() == locked,
                f"archive differs from Cargo.lock: {archive.name}")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r|gz") as tar:
            for member in tar:
                require(member.name.startswith(prefix), f"unexpected member in {archive.name}")
                relative = member.name[len(prefix):]
                path = PurePosixPath(relative)
                legal = (LEGAL.match(path.name) or relative == explicit
                         or path.name.upper().startswith(("THIRD_PARTY_LICENSE", "THIRD-PARTY-NOTICE"))
                         or any(p.lower() in ("licenses", "licences", "notices") for p in path.parts[:-1]))
                if member.isdir() or not (legal or relative in ("Cargo.toml", ".cargo_vcs_info.json")):
                    continue
                require(member.isfile(), f"review nonregular notice in {archive.name}: {relative}")
                text = tar.extractfile(member).read().decode("utf-8-sig")
                if relative == "Cargo.toml":
                    manifest = tomllib.loads(text)["package"]
                elif relative == ".cargo_vcs_info.json":
                    vcs = json.loads(text)
                else:
                    require(text.strip() and "\0" not in text, f"empty or binary notice: {name}/{relative}")
                    documents[relative] = text
    require(manifest.get("name") == name and manifest.get("version") == version, "crate identity mismatch")
    supplement(package, manifest, vcs, documents)
    require(any(re.match(r"^(?:licen[cs]e|copying|unlicense)", PurePosixPath(k).name, re.I)
                or k == explicit for k in documents), f"no license text for {name} {version}")
    if explicit:
        require(explicit in documents, f"declared license file absent for {name}: {explicit}")
    if name == "aws-lc-sys":
        require({"LICENSE", "aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE"} <= documents.keys(),
                "embedded AWS-LC or Fiat Cryptography notices are missing")
    return {"name": name, "version": version, "archive_sha256": locked,
            "license": manifest.get("license"), "license_file": explicit, "authors": manifest.get("authors", []),
            "repository": manifest.get("repository")}, documents


class ReadableHTML(HTMLParser):
    """Preserve the standard library's visible copyright and license text."""

    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        self.parts.append(data)

    def handle_endtag(self, tag):
        if tag in ("p", "li", "h1", "h2", "h3", "pre", "div", "tr"):
            self.parts.append("\n")


def write_atomic(path, text):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp, "output")
        staged.write_text(text, encoding="utf-8")
        os.replace(staged, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=Path.cwd())
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--inventory", type=Path)
    parser.add_argument("--cyclonedx", type=Path)
    args = parser.parse_args()
    require(not args.inventory or args.output.resolve() != args.inventory.resolve(),
            "use separate notice and inventory paths")
    require(not args.cyclonedx or args.output.resolve() != args.cyclonedx.resolve(),
            "use separate notice and CycloneDX paths")
    root = args.source_dir.resolve()
    pinned = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    rustc = command(root, "rustc", "--version")
    require(rustc.split()[1] == pinned, f"use the source tree's pinned Rust toolchain {pinned}")
    lock_bytes = (root / "Cargo.lock").read_bytes()
    locks = {(p["name"], p["version"], p.get("source")): p
             for p in tomllib.loads(lock_bytes.decode())["package"]}
    packages, texts = [], {}
    output = ["Third-party notices for the TatarusGate Linux amd64 service binaries",
              ", ".join(SERVICES),
              "Includes normal and build dependencies selected for this target, their published notices,"
              " and the Rust standard library. Identical texts are reproduced once by SHA-256.", ""]
    for package in sorted(dependency_set(root), key=lambda p: (p["name"], p["version"])):
        record, documents = collect(package, locks)
        record["documents"] = {}
        license_display = record["license"] or record["license_file"]
        output.extend((f'{record["name"]} {record["version"]} — {license_display}',
                       f'Cargo archive SHA-256 {record["archive_sha256"]}'))
        if record["authors"]:
            output.append("Authors: " + ", ".join(record["authors"]))
        if record["repository"]:
            output.append(record["repository"])
        for path, text in sorted(documents.items()):
            key = hashlib.sha256(text.encode()).hexdigest()
            texts[key] = text
            record["documents"][path] = key
            output.append(f"  {path} — {key}")
        output.append("")
        packages.append(record)
    for key, text in sorted(texts.items()):
        output.extend((f"===== Notice SHA-256 {key} =====", text, ""))
    rust_doc = Path(command(root, "rustc", "--print", "sysroot")) / "share/doc/rust"
    html = (rust_doc / "COPYRIGHT-library.html").read_bytes()
    readable = ReadableHTML()
    readable.feed(html.decode())
    readable.close()
    output.extend((f"===== Rust standard library — {rustc} =====",
                   re.sub(r"\n(?:[ \t]*\n){2,}", "\n\n", "".join(readable.parts))))
    rust_licenses = sorted((rust_doc / "licenses").glob("*.txt"))
    require({"Apache-2.0.txt", "MIT.txt"} <= {p.name for p in rust_licenses},
            "Rust toolchain is missing standard library license files")
    for license_file in rust_licenses:
        output.extend((f"===== Rust license file {license_file.name} =====",
                       license_file.read_text(encoding="utf-8")))
    notices = "\n".join(output) + "\n"
    targets = [p.resolve() for p in (args.output, args.inventory, args.cyclonedx) if p is not None]
    require(len(set(targets)) == len(targets), "output, inventory, and cyclonedx paths must be distinct")
    write_atomic(args.output, notices)
    if args.inventory:
        inventory = {"target": TARGET, "services": SERVICES, "dependency_edges": ["normal", "build"],
                     "cargo_lock_sha256": hashlib.sha256(lock_bytes).hexdigest(), "rustc": rustc,
                     "standard_library_notice_sha256": hashlib.sha256(html).hexdigest(),
                     "notices_sha256": hashlib.sha256(notices.encode()).hexdigest(), "packages": packages}
        write_atomic(args.inventory, json.dumps(inventory, indent=2, sort_keys=True) + "\n")
    if args.cyclonedx:
        from urllib.parse import quote
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "traceability"))
        from cyclonedx_validate import add_cargo_license
        subject_ref = "app:tatarusgate-services@0.1.0-pre.1a.1"
        components = []
        for p in packages:
            purl = f"pkg:cargo/{quote(p['name'], safe='')}@{quote(p['version'], safe='')}"
            entry = {
                "bom-ref": purl,
                "type": "library",
                "name": p["name"],
                "version": p["version"],
                "purl": purl,
                "hashes": [{"alg": "SHA-256", "content": p["archive_sha256"]}],
            }
            add_cargo_license(entry, p["license"], p["license_file"])
            components.append(entry)
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "bom-ref": subject_ref,
                    "type": "application",
                    "name": "tatarusgate-services",
                    "version": "0.1.0-pre.1a.1",
                }
            },
            "components": components,
            "dependencies": [
                {"ref": subject_ref, "dependsOn": [c["bom-ref"] for c in components]}
            ],
        }
        write_atomic(args.cyclonedx, json.dumps(bom, indent=2, sort_keys=True) + "\n")
    print(f"{len(packages)} verified third-party Cargo packages; {len(texts)} distinct notice texts; {rustc}")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        sys.exit(f"notice generation failed: {error}")
