"""Verify the public engineering floor and archive its public inputs for offline review."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.1.0-pre.1a.1"
FILES = ("README.md", "policy-bundle.json", "trust-roots.json", "verification.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    source = ROOT / "deploy/distribution/policy/engineering"
    metadata = json.loads((source / "verification.json").read_bytes())
    for name, field in (("trust-roots.json", "roots_sha256"), ("policy-bundle.json", "bundle_sha256")):
        if hashlib.sha256((source / name).read_bytes()).hexdigest() != metadata[field]:
            raise ValueError(f"invalid {name} checksum")
    envelope = json.loads((source / "policy-bundle.json").read_bytes())
    policy = json.loads(base64.b64decode(envelope["payload"], validate=True))["kind"]
    floor = (ROOT / "crates/tatarus-policy/floor/release-1a.cedar").read_bytes()
    if (policy["floor_cedar"].encode() != floor or policy["teams"] or policy["floor_exceptions"]
            or hashlib.sha256(floor).hexdigest() != metadata["floor_sha256"]):
        raise ValueError("the engineering policy must contain exactly the canonical floor without team rules or exceptions")
    subprocess.run([str(args.verifier.resolve()), "policy", "verify", "--trust-roots", str(source / "trust-roots.json"),
                    "--trust-roots-digest", metadata["roots_sha256"], "--bundle", str(source / "policy-bundle.json"),
                    "--as-of-ms", str(metadata["as_of_ms"])], check=True)
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    with args.output.open("xb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=epoch) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in FILES:
                path = source / name
                entry = tarfile.TarInfo(f"tatarusgate-{VERSION}-engineering-floor/{name}")
                entry.size, entry.mtime, entry.mode = path.stat().st_size, epoch, 0o644
                entry.uname = entry.gname = "root"
                with path.open("rb") as stream:
                    archive.addfile(entry, stream)


if __name__ == "__main__":
    main()
