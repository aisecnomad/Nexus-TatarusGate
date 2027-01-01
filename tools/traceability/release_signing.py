"""Authorize Release 1a signing offline and verify the protected workflow's output.

Only the isolated keyless job acquires signing authority. Nothing in this
module requests a token, executes an artifact, edits a tag or publishes.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import release_distribution as dist  # noqa: E402

candidate, gate, rebuild = dist.candidate, dist.gate, dist.rebuild
NAMESPACE = "service-signing-request-v1@tatarusgate"
REVIEWERS = ("maintainer-1", "maintainer-2")
INVENTORIES = {name + ".cdx.json" for name in candidate.BINARIES}
PUBLIC_INPUTS = {
    **{name: 32 << 20 for name in INVENTORIES},
    **{role + ".sig": 4096 for role in ("builder", *REVIEWERS)},
    "trusted_root.json": 4 << 20,
    "request.json": 32 << 10,
}


def exact(directory: Path, names: set[str]) -> None:
    if directory.is_symlink() or {path.name for path in directory.iterdir()} != names:
        raise ValueError(f"unexpected file set in {directory.name}")


def request(build: dict, review: str, inventories: Path, root: Path, builder: Path) -> bytes:
    """Bind the completed inventories as well as the independently reviewed binaries."""
    if not isinstance(review, str) or not gate.SHA256_RE.fullmatch(review):
        raise ValueError("expected a candidate review SHA-256")
    if rebuild.run("tag object", "git", "cat-file", "-t", build["tag_oid"]) != b"tag\n":
        raise ValueError("expected an annotated release tag")
    exact(inventories, INVENTORIES)
    hashes = {}
    with TemporaryDirectory() as tmp:
        for name in candidate.BINARIES:
            path = Path(tmp) / (name + ".cdx.json")
            rebuild.snapshot(inventories / path.name, path, 32 << 20)
            dist.check_sbom(path, name, build["sha256"][name])
            hashes[path.name] = gate.sha256_file(path)
    return candidate.encode({
        "schema": NAMESPACE, "build": build, "review_sha256": review,
        "builder_sha256": candidate.digest(builder, 4096),
        "inventories_sha256": hashes, "trusted_root_sha256": candidate.digest(root, 4 << 20),
    })


def prepare(args: argparse.Namespace) -> bytes:
    """Each maintainer runs this on the private reports, before signing anything."""
    result = candidate.verify_production(args)
    return request(result["build"], result["record_sha256"], args.inventories,
                   args.trust / "trusted_root.json", args.proofs / "builder.sig")


def check_run(tag: str, commit: str) -> None:
    lock = gate.read_lock(rebuild.HERE / "release.lock")
    check_protected_push(lock, tag, commit, lock["RELEASE_ENTRY_POINT"])


def check_protected_push(lock: dict, tag: str, commit: str, workflow: str) -> None:
    """Each caller supplies its fixed entry point, never a workflow selected by the CLI."""
    repo, ref = lock["RELEASE_SOURCE_REPOSITORY"], "refs/tags/" + tag
    expected = {
        "GITHUB_REPOSITORY": repo, "GITHUB_REPOSITORY_ID": lock["RELEASE_SOURCE_REPOSITORY_ID"],
        "GITHUB_REPOSITORY_OWNER_ID": lock["RELEASE_SOURCE_OWNER_ID"],
        "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag, "GITHUB_REF_PROTECTED": "true", "GITHUB_REF": ref,
        "GITHUB_EVENT_NAME": "push", "GITHUB_SHA": commit, "GITHUB_WORKFLOW_SHA": commit,
        "GITHUB_WORKFLOW_REF": f"{repo}/{workflow}@{ref}",
    }
    if not gate.TAG_RE.fullmatch(tag) or not gate.SHA1_RE.fullmatch(commit) or any(
            os.environ.get(key) != value for key, value in expected.items()):
        raise ValueError("expected a protected final tag push from the pinned workflow")


def read_inputs(oid: str, tag: str, target: Path) -> None:
    """Read only plain, size-bounded blobs from a reviewed later main commit."""
    read_approved_tree(oid, tag, target, "release-requests", PUBLIC_INPUTS)


def read_approved_tree(oid: str, tag: str, target: Path, folder: str, limits: dict[str, int]) -> None:
    if not gate.SHA1_RE.fullmatch(oid) or not gate.TAG_RE.fullmatch(tag):
        raise ValueError("expected an immutable input commit and final tag")
    if rebuild.run("request object", "git", "cat-file", "-t", oid) != b"commit\n":
        raise ValueError("expected an input commit")
    rebuild.run("request ancestry", "git", "merge-base", "--is-ancestor", oid,
                rebuild.exact_ref("refs/remotes/origin/main"))
    tree = f"{oid}:{folder}/{tag}"
    for entry in rebuild.run("request directory", "git", "ls-tree", "-lz", tree).split(b"\0")[:-1]:
        meta, name = entry.decode("ascii").split("\t", 1)
        mode, kind, blob, size = meta.split()
        if (mode != "100644" or kind != "blob" or name not in limits
                or not 0 < int(size) <= limits[name]):
            raise ValueError("unexpected public signing input")
        data = rebuild.run("request file", "git", "cat-file", "blob", blob)
        if len(data) != int(size):
            raise ValueError("signing input size changed")
        with (target / name).open("xb") as file:
            file.write(data)
    exact(target, set(limits))


def verify_request(directory: Path, build: dict, expected: str) -> bytes:
    manifest = directory / "request.json"
    if candidate.digest(manifest, PUBLIC_INPUTS["request.json"]) != expected:
        raise ValueError("unexpected signing request digest")
    review = dist.load_object(manifest).get("review_sha256")
    record = request(build, review, directory / "inventories", directory / "trusted_root.json",
                     directory / "builder.sig")
    if hashlib.sha256(record).hexdigest() != expected:
        raise ValueError("reviewed binaries, inventories, tag or trust root changed")
    return record


def authorize(args: argparse.Namespace) -> bytes:
    """Return one single-subject SLSA matrix entry per verified executable."""
    check_run(args.tag, args.commit)
    return authorize_services(args)


def authorize_services(args: argparse.Namespace) -> bytes:
    """Verify the independent builder and both service approvals after checking the workflow."""
    args.output.mkdir(mode=0o700)
    with TemporaryDirectory(dir=args.output) as tmp:
        private = Path(tmp)
        inputs = private / "inputs"
        inputs.mkdir()
        read_inputs(args.input_commit, args.tag, inputs)
        staged = private / "reviewed"
        staged.mkdir()
        for folder in ("inventories", "binaries"):
            (staged / folder).mkdir()
        for name in INVENTORIES:
            (inputs / name).rename(staged / "inventories" / name)
        for name in ("request.json", "builder.sig", "trusted_root.json"):
            (inputs / name).rename(staged / name)
        exact(args.binaries, set(candidate.BINARIES))
        for name in candidate.BINARIES:
            rebuild.snapshot(args.binaries / name, staged / "binaries" / name, 1 << 30)
        build = candidate.inventory(staged / "binaries", args.tag, args.commit)
        record = verify_request(staged, build, args.request_sha256)
        keys = {candidate.verify_role("builder", args.trust, staged, candidate.encode(build),
                                      candidate.BUILD)}
        for role in REVIEWERS:
            keys.add(candidate.verify_role(role, args.trust, inputs, record, NAMESPACE,
                                           hardware=args.custody == "hardware"))
        if len(keys) != 3:
            raise ValueError("builder and signing reviewers must be distinct")
        matrix = []
        for name, digest in build["sha256"].items():
            subject = base64.b64encode(f"{digest}  {name}\n".encode("ascii")).decode("ascii")
            matrix.append({"name": name, "subject": subject})
        staged.rename(args.output / "reviewed")
    return candidate.encode({"include": matrix})


def check_output(args: argparse.Namespace) -> bytes:
    """Recheck the exact public handoff after the isolated OIDC jobs finish."""
    checked = args.reviewed
    exact(checked, {"request.json", "binaries", "inventories", "trusted_root.json", "builder.sig"})
    build = candidate.inventory(checked / "binaries", args.tag, args.commit)
    verify_request(checked, build, args.request_sha256)
    exact(args.provenance, {name + ".intoto.jsonl" for name in candidate.BINARIES})
    exact(args.bundles, {name + ".sigstore.json" for name in INVENTORIES | set(candidate.BINARIES)})
    args.output.mkdir(mode=0o700)
    with TemporaryDirectory(dir=args.output) as tmp:
        stage = Path(tmp)
        public = stage / "review"
        binaries = public / "binaries"
        attachments = public / "attachments"
        binaries.mkdir(parents=True)
        attachments.mkdir()
        for name in candidate.BINARIES:
            rebuild.snapshot(checked / "binaries" / name, binaries / name, 1 << 30)
        for source in (checked / "inventories", args.provenance, args.bundles):
            for path in source.iterdir():
                limit = 32 << 20 if path.name in INVENTORIES else gate.MAX_ENVELOPE_BYTES
                rebuild.snapshot(path, attachments / path.name, limit)
        rebuild.snapshot(checked / "builder.sig", public / "builder.sig", 4096)
        rebuild.snapshot(checked / "request.json", public / "request.json", 32 << 10)
        rebuild.snapshot(checked / "trusted_root.json", stage / "trusted_root.json", 4 << 20)
        rebuild.snapshot(args.cosign, stage / "cosign-linux-amd64", 512 << 20)
        expected = dist.load_object(public / "request.json")
        if (gate.sha256_file(public / "request.json") != args.request_sha256
                or gate.sha256_file(public / "builder.sig") != expected["builder_sha256"]
                or gate.sha256_file(stage / "trusted_root.json") != expected["trusted_root_sha256"]):
            raise ValueError("request or trusted root changed before verification")
        hashes = dist.evidence(argparse.Namespace(
            binaries=binaries, attachments=attachments, trust=stage,
        ), build)
        if any(hashes[name] != expected["inventories_sha256"][name] for name in INVENTORIES):
            raise ValueError("signed inventory differs from approved inventory")
        public.rename(args.output / "review")
    return candidate.encode({"status": "awaiting-distribution-review",
                             "request_sha256": args.request_sha256, "attachments_sha256": hashes})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name, fn, fields in (
        ("request", prepare, ("binaries", "inventories", "trust", "proofs", "deployment", "image-inventory")),
        ("authorize", authorize, ("binaries", "trust", "output")),
        ("check-output", check_output, ("reviewed", "provenance", "bundles", "cosign", "output")),
    ):
        sub = commands.add_parser(name)
        sub.set_defaults(fn=fn)
        for field in fields:
            sub.add_argument("--" + field, type=Path, required=True)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--commit", required=True)
        if name == "request":
            sub.add_argument("--environment", required=True)
        else:
            sub.add_argument("--request-sha256", required=True)
        if name == "authorize":
            sub.add_argument("--input-commit", required=True)
            # Release authorization: `hardware` refuses a reviewer key that is
            # not held by a FIDO2 authenticator. The default `rehearsal`
            # accepts the file-backed keys the offline drills use, so the
            # rehearsal stays reproducible without a token.
            sub.add_argument("--custody", choices=("rehearsal", "hardware"),
                             default="rehearsal")
    args = parser.parse_args()
    try:
        sys.stdout.buffer.write(args.fn(args))
        return 0
    except (KeyError, ValueError, OSError, TypeError) as error:
        print("signing request refused:", error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
