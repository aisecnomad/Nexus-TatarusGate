#!/usr/bin/env python3
"""List every file of one engineering build for signing, and check the signed result.

``pre-release-1a-signatures.yml`` signs ``SHA256SUMS``, which names every file in the two
artifacts that one engineering build retains. The signature and the provenance say which
workflow, commit and repository produced those bytes. Neither is a release approval: the
two-maintainer path in ``slsa-provenance.yml`` is separate, and its verifier accepts
neither this workflow nor a branch.

``stage`` writes the file before anything is signed. ``verify`` checks the signature, the
provenance and every downloaded byte. ``drill`` then repeats the signed checks with one
wrong expectation at a time and fails unless each is refused, and for that reason.

Standard library only. The caller supplies cosign; ``fetch_cosign.sh`` gets the pinned one.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import release_gate as gate  # noqa: E402

WORKFLOW = ".github/workflows/pre-release-1a-signatures.yml"
BRANCH = "main"
EVENTS = ("schedule", "workflow_dispatch")
ISSUER = "https://token.actions.githubusercontent.com"
# The binary cosign.lock names.
COSIGN_SHA256 = "318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6"
RECORD = "engineering-build.json"
REHEARSAL = "commissioned-read.json"
PACKED = "engineering-distribution.tar"
SUMS = "SHA256SUMS"
BUNDLE = "SHA256SUMS.sigstore.json"
PROVENANCE = "pre-release-1a.intoto.jsonl"
MAX_SUMS_BYTES = 1 << 20
# A name cannot start with a dash, be hidden, climb out of its directory or need the
# escaping that sha256sum applies to a backslash or a line break.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~-]*(?:/[A-Za-z0-9][A-Za-z0-9._+~-]*)+")
LINE_RE = re.compile(r"([0-9a-f]{64})  (.+)")


class Refused(ValueError):
    """The build, its signature or its provenance is not what was expected."""


def artifacts(commit: str) -> tuple[str, str]:
    """The two artifacts of one build, which are also the directories a download makes."""
    if not gate.SHA1_RE.fullmatch(commit):
        raise Refused("expected a full commit SHA")
    return f"commissioned-engineering-{commit}", f"pre-release-1a-{commit}"


def _open(path: Path) -> int:
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


def sha256(path: Path) -> str:
    with os.fdopen(_open(path), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refused(f"{path.name} is not a regular file")
        return hashlib.file_digest(stream, "sha256").hexdigest()


def bounded(path: Path, limit: int) -> bytes:
    with os.fdopen(_open(path), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refused(f"{path.name} is not a regular file")
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise Refused(f"{path.name} is empty or larger than {limit} bytes")
    return data


def files(downloads: Path, commit: str) -> dict[str, str]:
    """Hash every file of both artifacts. Anything but a plain file or directory is refused."""
    found: dict[str, str] = {}
    names = artifacts(commit)
    if downloads.is_symlink():
        raise Refused("downloads must be a plain directory")
    for entry in downloads.iterdir():
        if entry.name not in names:
            raise Refused(f"unexpected download {entry.name!r}")
    for name in names:
        root = downloads / name
        if root.is_symlink() or not root.is_dir():
            raise Refused(f"artifact {name} is missing")
        before = len(found)
        # rglob can silently skip unreadable subtrees. A partial inventory must fail.
        pending = [root]
        while pending:
            for path in pending.pop().iterdir():
                relative = path.relative_to(downloads).as_posix()
                mode = path.lstat().st_mode
                if stat.S_ISDIR(mode):
                    pending.append(path)
                    continue
                if not stat.S_ISREG(mode):
                    raise Refused(f"{relative!r} is not a regular file")
                if not NAME_RE.fullmatch(relative):
                    raise Refused(f"{relative!r} is not a portable file name")
                found[relative] = sha256(path)
        if len(found) == before:
            raise Refused(f"artifact {name} is empty")
    return dict(sorted(found.items()))


def differences(left: dict[str, str], right: dict[str, str]) -> str:
    names = sorted(name for name in left.keys() | right.keys() if left.get(name) != right.get(name))
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def _strict_json(data: bytes) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key {key!r}")
            obj[key] = value
        return obj

    def reject_constant(token: str) -> Any:
        raise ValueError(f"non-standard JSON constant {token!r}")

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)


def check_record(downloads: Path, found: dict[str, str], commit: str, repository: str, run: str,
                 require_companions: bool = True) -> None:
    """The build recorded the digest of each file it retained. Require exactly those files."""
    commissioned, prefix = (name + "/" for name in artifacts(commit))
    for name in (prefix + RECORD, commissioned + REHEARSAL, commissioned + PACKED):
        if name not in found:
            raise Refused(f"the build has no {name.split('/')[1]}")
    try:
        record = _strict_json(bounded(downloads / (prefix + RECORD), MAX_SUMS_BYTES))
        bound = (record["source"]["repository"], record["source"]["commit"], record["execution"]["run_id"])
        recorded = dict(record["sha256"])
        receipt = _strict_json(bounded(downloads / (commissioned + REHEARSAL), MAX_SUMS_BYTES))
        rehearsed = (receipt["source_commit"], receipt["success"])
    except (ValueError, KeyError, TypeError) as error:
        raise Refused(f"{RECORD} or {REHEARSAL} is not a build record") from error
    if (*bound, rehearsed[0]) != (repository, commit, run, commit):
        raise Refused("the build record describes another repository, commit or run")
    if rehearsed[1] is not True:
        raise Refused("the rehearsal of this build failed")
    if receipt.get("run_id") != run or receipt.get("archive_sha256") != found[commissioned + PACKED]:
        raise Refused("the commissioned archive or run differs from the rehearsal receipt")
    companions = {name.removeprefix(commissioned): value for name, value in found.items()
                  if name.startswith(commissioned) and name not in (commissioned + REHEARSAL, commissioned + PACKED)}
    recorded_companions = receipt.get("commissioned_sha256")
    # New signatures MUST bind non-empty scan and recovery files in the receipt.
    # Legacy receipts (only when require_companions=False) remain verifiable
    # when the field is absent; if present, it must still match exactly.
    if require_companions:
        if (not isinstance(recorded_companions, dict)
                or not recorded_companions
                or recorded_companions != companions
                or "backend-recovery.json" not in recorded_companions
                or not any(k.startswith("commissioned-scans/") for k in recorded_companions)
                or not all(isinstance(name, str) and isinstance(digest, str)
                           for name, digest in recorded_companions.items())):
            raise Refused("commissioned file differs from the rehearsal receipt")
    elif "commissioned_sha256" in receipt:
        if (not isinstance(recorded_companions, dict) or recorded_companions != companions
                or not all(isinstance(name, str) and isinstance(digest, str)
                           for name, digest in recorded_companions.items())):
            raise Refused("commissioned file differs from the rehearsal receipt")
    retained = {name.removeprefix(prefix): value for name, value in found.items()
                if name.startswith(prefix) and name != prefix + RECORD}
    if retained != recorded:
        raise Refused(f"the artifact differs from its build record: {differences(retained, recorded)}")


def stage(downloads: Path, commit: str, repository: str, run: str, require_companions: bool = True) -> bytes:
    found = files(downloads, commit)
    check_record(downloads, found, commit, repository, run, require_companions)
    listed = "".join(f"{value}  {name}\n" for name, value in found.items()).encode("ascii")
    if len(listed) > MAX_SUMS_BYTES:
        raise Refused("checksum list exceeds the verification size cap")
    return listed


def parse(data: bytes, commit: str) -> dict[str, str]:
    """Read the one form ``stage`` writes: sorted, unique names below the two directories."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as error:
        raise Refused(f"{SUMS} is not ASCII") from error
    if not text.endswith("\n"):
        raise Refused(f"{SUMS} is cut short")
    sums: dict[str, str] = {}
    last = ""
    for line in text[:-1].split("\n"):
        match = LINE_RE.fullmatch(line)
        if not match or not NAME_RE.fullmatch(match[2]) or match[2].split("/")[0] not in artifacts(commit):
            raise Refused(f"unexpected line in {SUMS}: {line[:120]!r}")
        if match[2] <= last:
            raise Refused(f"{SUMS} is not sorted, or repeats {match[2]!r}")
        last = match[2]
        sums[last] = match[1]
    return sums


@dataclass(frozen=True)
class Expected:
    """What the signed build has to be. Each drill changes one field."""

    commit: str
    repository: str
    repository_id: str
    owner_id: str
    builder: str
    build_type: str
    workflow: str = WORKFLOW
    branch: str = BRANCH

    @classmethod
    def pinned(cls, commit: str) -> Expected:
        lock = gate.read_lock(HERE / "release.lock")
        artifacts(commit)
        return cls(commit, lock["RELEASE_SOURCE_REPOSITORY"], lock["RELEASE_SOURCE_REPOSITORY_ID"],
                   lock["RELEASE_SOURCE_OWNER_ID"], lock["RELEASE_BUILDER_ID"], lock["RELEASE_BUILD_TYPE"])

    @property
    def ref(self) -> str:
        return "refs/heads/" + self.branch


def check_statement(provenance: bytes, expected: Expected, sums: dict[str, str]) -> None:
    """Compare what the attestation claims with what was expected. Cosign checks who signed it."""
    problems: list[str] = []
    statement = gate.decode_envelope(provenance, problems)
    if statement is None or problems:
        raise Refused("provenance: " + "; ".join(problems))

    def at(*keys: str) -> Any:
        value: Any = statement
        for key in keys:
            value = value.get(key) if isinstance(value, dict) else None
        return value

    subjects = at("subject")
    named: dict[str, str] = {}
    for subject in subjects if isinstance(subjects, list) else []:
        entry = subject if isinstance(subject, dict) else {}
        name, value = entry.get("name"), entry.get("digest")
        if not isinstance(name, str) or not isinstance(value, dict) or name in named:
            raise Refused("provenance: a subject is malformed or repeated")
        named[name] = str(value.get("sha256"))
    if named != sums:
        problems.append(f"its subjects differ from {SUMS}: {differences(named, sums)}")
    source = ("predicate", "invocation", "configSource")
    environment = ("predicate", "invocation", "environment")
    for keys, value in (
        (("_type",), gate.STATEMENT_TYPE),
        (("predicateType",), gate.PREDICATE_TYPE),
        (("predicate", "builder", "id"), expected.builder),
        (("predicate", "buildType"), expected.build_type),
        ((*source, "uri"), f"git+https://github.com/{expected.repository}@{expected.ref}"),
        ((*source, "digest", "sha1"), expected.commit),
        ((*source, "entryPoint"), expected.workflow),
        ((*environment, "github_ref"), expected.ref),
        ((*environment, "github_ref_type"), "branch"),
        ((*environment, "github_sha1"), expected.commit),
        # Immutable ids, so that a repository re-created under the same name is refused.
        ((*environment, "github_repository_id"), expected.repository_id),
        ((*environment, "github_repository_owner_id"), expected.owner_id),
    ):
        if at(*keys) != value:
            problems.append(f"{keys[-1]} is {at(*keys)!r}, not {value!r}")
    if at(*environment, "github_event_name") not in EVENTS:
        problems.append(f"github_event_name is {at(*environment, 'github_event_name')!r}")
    if problems:
        raise Refused("provenance: " + "; ".join(problems))


class Cosign:
    """The pinned program. Each call gets a private home, a private binary snapshot, and no inherited secrets."""

    def __init__(self, program: Path, trusted_root: Path | None = None):
        self._stage = tempfile.TemporaryDirectory(prefix="cosign-bin-")
        stage_dir = Path(self._stage.name).resolve()
        staged_program = stage_dir / "cosign"
        try:
            with os.fdopen(_open(program), "rb") as src:
                if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
                    raise Refused("cosign executable is not a regular file")
                digest = hashlib.sha256()
                total = 0
                with staged_program.open("xb") as dst:
                    while chunk := src.read(1 << 20):
                        total += len(chunk)
                        if total > 512 << 20:
                            raise Refused("cosign executable exceeds limit")
                        digest.update(chunk)
                        dst.write(chunk)
            if digest.hexdigest() != COSIGN_SHA256:
                raise Refused("unrecognised cosign executable")
            staged_program.chmod(0o500)
            staged_root: Path | None = None
            if trusted_root is not None:
                staged_root = stage_dir / "trusted_root.json"
                staged_root.write_bytes(bounded(trusted_root, 4 << 20))
                staged_root.chmod(0o400)
        except Exception:
            self._stage.cleanup()
            raise
        self.program, self.trusted_root = staged_program, staged_root

    def close(self) -> None:
        self._stage.cleanup()

    def __enter__(self) -> Cosign:
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def _check(self, command: str, identity: str, expected: Expected, *arguments: str | Path) -> None:
        # Without a trusted root, cosign fetches the current one from Sigstore.
        root = ["--trusted-root", self.trusted_root] if self.trusted_root else []
        keep = ("PATH", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")
        environment = {name: os.environ[name] for name in keep if name in os.environ}
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run(
                [str(part) for part in (
                    self.program, command, *root, "--certificate-identity", identity,
                    "--certificate-oidc-issuer", ISSUER,
                    "--certificate-github-workflow-repository", expected.repository,
                    "--certificate-github-workflow-ref", expected.ref,
                    "--certificate-github-workflow-sha", expected.commit, *arguments)],
                env={**environment, "HOME": home}, cwd=home, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=300)
        if result.returncode:
            raise Refused((result.stderr + result.stdout).strip()[-1500:] or f"exit {result.returncode}")

    def signature(self, expected: Expected, sums: Path, bundle: Path) -> None:
        identity = f"https://github.com/{expected.repository}/{expected.workflow}@{expected.ref}"
        self._check("verify-blob", identity, expected, "--bundle", bundle, sums)

    def provenance(self, expected: Expected, digest: str, provenance: Path) -> None:
        # The generator signs as itself. The certificate also names the repository,
        # branch and commit that called it. The file names are not checked here.
        self._check("verify-blob-attestation", expected.builder, expected, "--bundle", provenance,
                    "--type", "slsaprovenance02", "--digest", digest, "--digestAlg", "sha256")


def check_bundle(name: str, data: bytes, content: str) -> None:
    """Accept only a Sigstore v0.3 bundle, the form that cosign and the generator write.

    Cosign reads any other file in its older form, by other member names, and check_statement would
    read a bare envelope. One file could then show cosign a genuine statement and the check an
    invented one."""
    try:
        bundle = _strict_json(data)
    except (ValueError, RecursionError) as error:
        raise Refused(f"{name} is not JSON: {error}") from error
    if (not isinstance(bundle, dict) or bundle.keys() != {"mediaType", "verificationMaterial", content}
            or bundle["mediaType"] != gate.BUNDLE_TYPE):
        raise Refused(f"{name} is not a Sigstore v0.3 bundle with one {content}")


def private_copies(signatures: Path, home: Path) -> dict[str, Path]:
    """Every reader sees the same bytes, whatever happens to the download meanwhile."""
    copies = {}
    for name, limit, content in ((SUMS, MAX_SUMS_BYTES, None),
                                 (BUNDLE, gate.MAX_ENVELOPE_BYTES, "messageSignature"),
                                 (PROVENANCE, gate.MAX_ENVELOPE_BYTES, "dsseEnvelope")):
        data = bounded(signatures / name, limit)
        if content:
            check_bundle(name, data, content)
        copies[name] = home / name
        copies[name].write_bytes(data)
    return copies


def verify(cosign: Cosign, expected: Expected, downloads: Path, signatures: Path) -> dict[str, str]:
    """Authenticate the list first, so that nothing unsigned decides which files are compared."""
    with tempfile.TemporaryDirectory() as directory:
        copies = private_copies(signatures, Path(directory).resolve())
        cosign.signature(expected, copies[SUMS], copies[BUNDLE])
        sums = parse(copies[SUMS].read_bytes(), expected.commit)
        # One envelope covers every file. check_statement compares all names and digests.
        cosign.provenance(expected, next(iter(sums.values())), copies[PROVENANCE])
        check_statement(copies[PROVENANCE].read_bytes(), expected, sums)
    found = files(downloads, expected.commit)
    if found != sums:
        raise Refused(f"the download differs from {SUMS}: {differences(found, sums)}")
    return sums


def drill(cosign: Cosign, expected: Expected, signatures: Path) -> list[str]:
    """Require each refusal and its reason. A verifier that cannot run also exits non-zero."""
    release = gate.read_lock(HERE / "release.lock")["RELEASE_ENTRY_POINT"]
    wrong = {
        "repository": replace(expected, repository=expected.repository + "-fork"),
        "branch": replace(expected, branch="not-" + expected.branch),
        "commit": replace(expected, commit="0" * 40),
    }
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory).resolve()
        copies = private_copies(signatures, home)
        sums, bundle, provenance = copies[SUMS], copies[BUNDLE], copies[PROVENANCE]
        built = next(iter(parse(sums.read_bytes(), expected.commit).values()))
        changed = home / "changed"
        changed.write_bytes(sums.read_bytes() + b"\n")
        cases = (
            ("a changed list", "invalid signature", lambda: cosign.signature(expected, changed, bundle)),
            ("a list signed by the release workflow", "expected SAN value",
             lambda: cosign.signature(replace(expected, workflow=release), sums, bundle)),
            ("a list from another repository", "expected SAN value",
             lambda: cosign.signature(wrong["repository"], sums, bundle)),
            ("a list from another branch", "expected SAN value",
             lambda: cosign.signature(wrong["branch"], sums, bundle)),
            ("a list from another commit", "expected GithubWorkflowSHA",
             lambda: cosign.signature(wrong["commit"], sums, bundle)),
            ("a file that was not built", "does not match any digest in statement",
             lambda: cosign.provenance(expected, "0" * 64, provenance)),
            ("a build of another repository", "expected GithubWorkflowRepository",
             lambda: cosign.provenance(wrong["repository"], built, provenance)),
            ("a build of another branch", "expected GithubWorkflowRef",
             lambda: cosign.provenance(wrong["branch"], built, provenance)),
            ("a build of another commit", "expected GithubWorkflowSHA",
             lambda: cosign.provenance(wrong["commit"], built, provenance)),
        )
        for name, reason, attempt in cases:
            try:
                attempt()
            except Refused as refusal:
                if reason not in str(refusal):
                    raise Refused(f"drill: {name} was refused for another reason: {refusal}") from refusal
            else:
                raise Refused(f"drill: {name} was accepted")
    return [name for name, _, _ in cases]


def refusal(error: BaseException, start: str = "signed distribution refused: ") -> str:
    """The reason, for a terminal or a log. It can quote the download and cosign. Every line starts
    as a refusal and holds printable ASCII only, so that no line moves the cursor or passes for
    another result. The runner reads a command from `::` at the start of a line and from `##[`
    anywhere in it. The start rules out the first, and the second is broken up."""
    lines: list[str] = []
    for line in str(error).splitlines():
        shown = "".join(c if " " <= c <= "~" else ascii(c)[1:-1] for c in line).replace("##[", r"##\x5b")
        # A line fits 80 columns or is one word: no sentence starts where a terminal wraps it.
        lines += textwrap.wrap(shown, 79 - len(start), break_long_words=False, break_on_hyphens=False)
    return "\n".join(start + line for line in lines or ["no reason given"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("stage", "verify", "drill"):
        sub = commands.add_parser(action)
        sub.add_argument("--commit", required=True, help="the commit on main that the build has to be from")
        if action != "drill":
            sub.add_argument("--downloads", type=Path, required=True, help="the directory that holds both artifacts")
        if action == "stage":
            sub.add_argument("--repository", required=True)
            sub.add_argument("--run", required=True, help="the workflow run that built the artifacts")
            sub.add_argument("--output", type=Path, required=True)
        else:
            sub.add_argument("--signatures", type=Path, required=True)
            sub.add_argument("--cosign", type=Path, required=True)
            sub.add_argument("--trusted-root", type=Path, help="a Sigstore trusted root, to verify without a network")
    args = parser.parse_args()
    try:
        if args.action == "stage":
            data = stage(args.downloads, args.commit, args.repository, args.run)
            with args.output.open("xb") as stream:
                stream.write(data)
            print(f"listed {data.count(10)} files built from {args.commit}")
            return 0
        expected = Expected.pinned(args.commit)
        with Cosign(args.cosign, args.trusted_root) as cosign:
            if args.action == "verify":
                count = len(verify(cosign, expected, args.downloads, args.signatures))
                print(f"verified {count} files built from {args.commit} on {BRANCH}")
            else:
                for name in drill(cosign, expected, args.signatures):
                    print(f"refused as expected: {name}")
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(refusal(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
