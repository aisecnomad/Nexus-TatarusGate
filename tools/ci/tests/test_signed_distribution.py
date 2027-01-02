"""The signature over an engineering build covers every retained file, and only from main."""

import base64
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

from tools.ci import signed_distribution as signed

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_governance import job_lines, job_names, job_parts  # noqa: E402
from test_release_on_main import code_lines  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
COMMIT = "a" * 40
RUN = "12"
BUILD, COMMISSIONED = f"pre-release-1a-{COMMIT}", f"commissioned-engineering-{COMMIT}"


def downloads(code):
    """(job, what is taken, where to) of every artifact download of a workflow, in order."""
    taken = []
    for job in job_names(code):
        if "    steps:" in job_lines(code, job):
            for step in job_parts(code, job)[1]:
                if any("actions/download-artifact@<pinned>" in line for line in step):
                    taken.append((job, *(line.strip() for line in step if line.startswith("          "))))
    return taken


def step_keys(step):
    """The keys of a workflow step, but for the one on its first line."""
    return [line.split(":")[0].strip() for line in step[1:] if line[8:9] != " "]


def check_id_guard(test, code, job, expressions):
    """Given an empty ID, download-artifact takes every artifact of the run. A step before the first
    download by ID has to refuse that, and everything else that is not one decimal ID."""
    header, steps = job_parts(code, job)
    # The script runs in the workflow's shell, and the job names no other.
    shell = code.index("defaults:")
    test.assertEqual(code[shell:shell + 3], ["defaults:", "  run:", "    shell: bash"])
    test.assertFalse([line for line in header if line.startswith("    defaults:")], job)
    at, guard = next((index, step) for index, step in enumerate(steps)
                     if step[0].startswith("      - name: Require the ID of "))
    by_id = [index for index, step in enumerate(steps)
             if any(line.startswith("          artifact-ids:") for line in step)]
    test.assertLess(at, by_id[0])
    # Nothing skips the step, forgives its failure or hands its script to another shell. A download
    # with an `if` of its own would run after the step failed.
    test.assertEqual(step_keys(guard), ["env", "run"], job)
    for index in by_id:
        test.assertEqual(step_keys(steps[index]), ["with"], job)
    text = "\n".join(guard)
    env = dict(line.strip().split(": ", 1) for line in text.split("env:\n")[1].split("        run: |")[0].split("\n") if line)
    test.assertEqual(sorted(env.values()), sorted(expressions))
    script = textwrap.dedent(text.split("run: |\n")[1])
    good = {name: "7" + str(index) for index, name in enumerate(env)}
    test.assertEqual(subprocess.run(["bash", "-c", script], env=good).returncode, 0)
    for name in env:
        for value in ("", "x", "12x", "1,2", "12\n13", "-1"):
            with test.subTest(job=job, name=name, value=value):
                test.assertNotEqual(subprocess.run(["bash", "-c", script], env={**good, name: value}).returncode, 0)


class StandIn:
    """Answers as cosign v3.1.6 does for the signed build that ``sums`` describes."""

    def __init__(self, expected, sums, refuse=None):
        self.expected, self.sums, self.refuse, self.calls = expected, sums, refuse, []

    def _certificate(self, expected, fields):
        if self.refuse:
            raise signed.Refused(self.refuse)
        for field, text in fields:
            if getattr(expected, field) != getattr(self.expected, field):
                raise signed.Refused(f'no matching CertificateIdentity found, last error: {text} "x", got "y"')

    def signature(self, expected, sums, bundle):
        self.calls.append("signature")
        self._certificate(expected, (("workflow", "expected SAN value"), ("repository", "expected SAN value"),
                                     ("branch", "expected SAN value"), ("commit", "expected GithubWorkflowSHA to be")))
        if sums.read_bytes() != self.sums:
            raise signed.Refused("invalid signature when validating ASN.1 encoded signature")

    def provenance(self, expected, digest, provenance):
        self.calls.append("provenance")
        self._certificate(expected, (("repository", "expected GithubWorkflowRepository to be"),
                                     ("branch", "expected GithubWorkflowRef to be"),
                                     ("commit", "expected GithubWorkflowSHA to be")))
        if digest.encode() not in self.sums:
            raise signed.Refused("provided artifact digest does not match any digest in statement")


class SignedDistributionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.downloads, self.signatures = self.root / "downloads", self.root / "signatures"
        self.signatures.mkdir()
        self.expected = signed.Expected.pinned(COMMIT)
        self.write(f"{BUILD}/distribution/tatarusgate-0.1.0~pre1a.g0-linux-amd64.tar.gz", "archive")
        self.write(f"{BUILD}/chart/chart-0.1.0+build.tgz", "chart")
        self.write(f"{COMMISSIONED}/{signed.PACKED}", "commissioned")
        self.default_scan = self.write(f"{COMMISSIONED}/commissioned-scans/summary.json", '{"clean":true}')
        self.default_recovery = self.write(f"{COMMISSIONED}/backend-recovery.json", '{"recovered":true}')
        self.rehearsed()
        self.record()

    def write(self, name, text):
        path = self.downloads / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def rehearsed(self, **changes):
        archive = self.downloads / COMMISSIONED / signed.PACKED
        payload = {"source_commit": COMMIT, "success": True, "run_id": RUN,
                   "archive_sha256": signed.sha256(archive)}
        if "commissioned_sha256" not in changes:
            payload["commissioned_sha256"] = {
                "backend-recovery.json": signed.sha256(self.default_recovery),
                "commissioned-scans/summary.json": signed.sha256(self.default_scan),
            }
        elif changes["commissioned_sha256"] is None:
            changes = {k: v for k, v in changes.items() if k != "commissioned_sha256"}
        self.write(f"{COMMISSIONED}/{signed.REHEARSAL}", json.dumps({**payload, **changes}))

    def record(self, **changes):
        root = self.downloads / BUILD
        value = {
            "source": {"repository": self.expected.repository, "commit": COMMIT, "tree": "b" * 40},
            "execution": {"run_id": RUN, "run_attempt": "1"},
            "sha256": {str(path.relative_to(root)): signed.sha256(path)
                       for path in root.rglob("*") if path.is_file() and path.name != signed.RECORD},
        }
        self.write(f"{BUILD}/{signed.RECORD}", json.dumps({**value, **changes}))

    def stage(self):
        return signed.stage(self.downloads, COMMIT, self.expected.repository, RUN)

    def refused(self, reason, function, *arguments):
        with self.assertRaises(signed.Refused) as caught:
            function(*arguments)
        self.assertIn(reason, str(caught.exception))

    def statement(self, sums):
        source = f"git+https://github.com/{self.expected.repository}@refs/heads/main"
        return {
            "_type": signed.gate.STATEMENT_TYPE, "predicateType": signed.gate.PREDICATE_TYPE,
            "subject": [{"name": name, "digest": {"sha256": value}} for name, value in reversed(sums.items())],
            "predicate": {
                "builder": {"id": self.expected.builder}, "buildType": self.expected.build_type,
                "invocation": {
                    "configSource": {"uri": source, "digest": {"sha1": COMMIT}, "entryPoint": signed.WORKFLOW},
                    "environment": {
                        "github_ref": "refs/heads/main", "github_ref_type": "branch", "github_sha1": COMMIT,
                        "github_repository_id": self.expected.repository_id,
                        "github_repository_owner_id": self.expected.owner_id,
                        "github_event_name": "schedule"}}}}

    @staticmethod
    def envelope(statement):
        payload = base64.b64encode(json.dumps(statement).encode()).decode()
        return json.dumps({"payloadType": signed.gate.PAYLOAD_TYPE, "payload": payload,
                           "signatures": [{"sig": "x"}]}).encode()

    @staticmethod
    def bundle(content, value, **changes):
        """The one form of Sigstore bundle that cosign and the generator write."""
        return {"mediaType": signed.gate.BUNDLE_TYPE, "verificationMaterial": {}, content: value, **changes}

    def signed_build(self, refuse=None):
        data = self.stage()
        (self.signatures / signed.SUMS).write_bytes(data)
        (self.signatures / signed.BUNDLE).write_text(json.dumps(self.bundle("messageSignature", {})))
        envelope = json.loads(self.envelope(self.statement(signed.parse(data, COMMIT))))
        (self.signatures / signed.PROVENANCE).write_text(json.dumps(self.bundle("dsseEnvelope", envelope)))
        return StandIn(self.expected, data, refuse)

    def run_main(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(sys, "argv", ["signed_distribution.py", *arguments]):
            status = signed.main()
        return status, out.getvalue(), err.getvalue()

    def test_a_signature_file_in_another_form_is_refused_before_cosign_reads_it(self):
        # Cosign reads a file that is no v0.3 bundle in its older form, by other member names. The
        # provenance check reads a bare envelope. One file with both would show cosign a genuine
        # statement and the check an invented one.
        cosign = self.signed_build()
        statement = self.statement(signed.parse((self.signatures / signed.SUMS).read_bytes(), COMMIT))
        bare = json.loads(self.envelope(statement))
        older = {"base64Signature": "x", "cert": "x", "rekorBundle": {}}
        for name, content, other in ((signed.BUNDLE, "messageSignature", "dsseEnvelope"),
                                     (signed.PROVENANCE, "dsseEnvelope", "messageSignature")):
            path = self.signatures / name
            genuine = path.read_text()
            held = json.loads(genuine)[content]
            for label, data in (
                ("a bare envelope beside the older form", {**bare, **older}),
                ("the older form", older),
                ("a bare envelope", bare),
                ("older members beside the bundle", self.bundle(content, held, **older)),
                ("another version", self.bundle(content, held, mediaType="application/vnd.dev.sigstore.bundle+json;version=0.2")),
                ("no media type", {"verificationMaterial": {}, content: held}),
                ("no verification material", {"mediaType": signed.gate.BUNDLE_TYPE, content: held}),
                ("the other content", self.bundle(other, held)),
                ("both contents", self.bundle(content, held, **{other: held})),
                ("not an object", [held]),
            ):
                with self.subTest(name=name, label=label):
                    path.write_text(json.dumps(data))
                    reason = f"{name} is not a Sigstore v0.3 bundle with one {content}"
                    self.refused(reason, signed.verify, cosign, self.expected, self.downloads, self.signatures)
                    self.refused(reason, signed.drill, cosign, self.expected, self.signatures)
                    self.assertEqual(cosign.calls, [])
            for label, text in (("a member twice", genuine[:-1] + ', "mediaType": "x"}'), ("cut short", genuine[:-1]),
                                ("not a number", genuine[:-1] + ', "x": NaN}'), ("too deep", "[" * 100_000)):
                with self.subTest(name=name, label=label):
                    path.write_text(text)
                    self.refused(f"{name} is not JSON", signed.verify,
                                 cosign, self.expected, self.downloads, self.signatures)
                    self.assertEqual(cosign.calls, [])
            path.write_text(genuine)
        signed.verify(cosign, self.expected, self.downloads, self.signatures)

    def test_a_refusal_quotes_the_download_and_cosign_as_printable_lines_only(self):
        # A terminal and the Actions log obey what a line holds and how it starts.
        success = f"verified 5 files built from {COMMIT} on main"
        forged = f"x\r\x1b[2K\u202e\n{success}\n::error::x ##[error]x ##[add-mask]x v\u0435rified"
        start = "signed distribution refused: "
        self.signed_build()
        downloads = ["--downloads", str(self.downloads)]

        def shown(result):
            status, out, err = result
            self.assertEqual((status, out), (1, ""))
            self.assertRegex(err, rf"\A(?:{start}[ -~]+\n)+\Z")
            # The runner reads a command from `##[` anywhere in a line.
            self.assertNotIn("##[", err)
            return err.replace("\n" + start, " ")

        # Provenance subjects, which the message names as they are written.
        program = self.root / "cosign"
        program.write_text(f"#!{sys.executable}\n")
        program.chmod(0o700)
        verify = ["verify", "--commit", COMMIT, *downloads, "--signatures", str(self.signatures),
                  "--cosign", str(program)]
        path = self.signatures / signed.PROVENANCE
        genuine = path.read_text()
        statement = self.statement(signed.parse((self.signatures / signed.SUMS).read_bytes(), COMMIT))
        statement["subject"].append({"name": forged, "digest": {"sha256": "0" * 64}})
        path.write_text(json.dumps(self.bundle("dsseEnvelope", json.loads(self.envelope(statement)))))
        with mock.patch.object(signed, "COSIGN_SHA256", signed.sha256(program)):
            message = shown(self.run_main(*verify))
        self.assertIn("its subjects differ", message)
        self.assertIn(r"x \x1b[2K\u202e " + success, message)
        self.assertIn(r"##\x5berror]x ##\x5badd-mask]x v\u0435rified", message)
        path.write_text(genuine)

        # Whatever cosign writes, however long.
        program.write_text(f"#!{sys.executable}\nimport sys\n"
                           f"sys.stderr.write({forged!r} + 'pad ' * 60 + {success!r})\nsys.exit(1)\n")
        with mock.patch.object(signed, "COSIGN_SHA256", signed.sha256(program)):
            status, out, err = self.run_main(*verify)
        shown((status, out, err))
        self.assertIn(r"\x1b[2K", err)
        self.assertNotIn("\n" + success, err)
        self.assertLessEqual(max(map(len, err.splitlines())), 79)

        # Names from the build record, which the message names as they are written.
        self.record(sha256={forged: "0" * 64})
        message = shown(self.run_main(
            "stage", *downloads, "--commit", COMMIT, "--repository", self.expected.repository,
            "--run", RUN, "--output", str(self.root / "sums")))
        self.assertIn("differs from its build record", message)
        self.assertIn(r"\x1b[2K\u202e", message)

    def test_the_list_names_every_file_and_reads_back(self):
        listed = signed.parse(self.stage(), COMMIT)
        self.assertEqual(list(listed), sorted(
            str(path.relative_to(self.downloads)) for path in self.downloads.rglob("*") if path.is_file()))
        self.assertIn(f"{BUILD}/{signed.RECORD}", listed)

    def test_stage_refuses_a_checksum_list_larger_than_verify_accepts(self):
        # verify copies SHA256SUMS through MAX_SUMS_BYTES. stage must refuse first.
        record = (self.downloads / BUILD / signed.RECORD).stat().st_size
        receipt = (self.downloads / COMMISSIONED / signed.REHEARSAL).stat().st_size
        listed = len(self.stage())
        cap = max(record, receipt) + 1
        self.assertLess(cap, listed)
        with mock.patch.object(signed, "MAX_SUMS_BYTES", cap):
            self.refused("checksum list exceeds", self.stage)

    def test_stage_refuses_a_scan_or_recovery_file_the_receipt_does_not_bind(self):
        scan = self.write(f"{COMMISSIONED}/commissioned-scans/summary.json", '{"clean":true}')
        recovery = self.write(f"{COMMISSIONED}/backend-recovery.json", '{"recovered":true}')
        self.rehearsed(commissioned_sha256={
            "commissioned-scans/summary.json": signed.sha256(scan),
            "backend-recovery.json": signed.sha256(recovery),
        })
        signed.stage(self.downloads, COMMIT, self.expected.repository, RUN)
        scan.write_text('{"clean":false}')
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)
        self.rehearsed(commissioned_sha256=None)
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)
        signed.stage(self.downloads, COMMIT, self.expected.repository, RUN, require_companions=False)
        scan.unlink()
        recovery.unlink()
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)
        self.rehearsed(commissioned_sha256={})
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)
        recovery = self.write(f"{COMMISSIONED}/backend-recovery.json", '{"recovered":true}')
        self.rehearsed(commissioned_sha256={"backend-recovery.json": signed.sha256(recovery)})
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)
        recovery.unlink()
        scan = self.write(f"{COMMISSIONED}/commissioned-scans/summary.json", '{"clean":true}')
        self.rehearsed(commissioned_sha256={"commissioned-scans/summary.json": signed.sha256(scan)})
        self.refused("commissioned file differs from the rehearsal receipt", self.stage)

    def test_a_build_that_differs_from_its_record_is_not_listed(self):
        archive = f"{BUILD}/chart/chart-0.1.0+build.tgz"
        self.write(archive, "changed")
        self.refused("differs from its build record: chart/chart-0.1.0+build.tgz", self.stage)
        (self.downloads / archive).unlink()
        self.refused("differs from its build record", self.stage)
        self.record()
        self.write(f"{BUILD}/chart/added.tgz", "added")
        self.refused("differs from its build record: chart/added.tgz", self.stage)

    def test_a_record_of_another_build_is_refused(self):
        repository = self.expected.repository
        for source, execution in (
            ({"repository": "example/fork", "commit": COMMIT}, {"run_id": RUN}),
            ({"repository": repository, "commit": "b" * 40}, {"run_id": RUN}),
            ({"repository": repository, "commit": COMMIT}, {"run_id": "13"}),
        ):
            with self.subTest(source=source, execution=execution):
                self.record(source=source, execution=execution)
                self.refused("another repository, commit or run", self.stage)
        self.record(sha256=None)
        self.refused("is not a build record", self.stage)

    def test_only_a_rehearsed_build_is_listed(self):
        # The rehearsal retains its artifact even when it fails.
        self.rehearsed(source_commit="b" * 40)
        self.refused("another repository, commit or run", self.stage)
        for value in (False, None, "true"):
            with self.subTest(value=value):
                self.rehearsed(success=value)
                self.refused("the rehearsal of this build failed", self.stage)
        self.rehearsed()
        for name in (f"{COMMISSIONED}/{signed.REHEARSAL}", f"{COMMISSIONED}/{signed.PACKED}",
                     f"{BUILD}/{signed.RECORD}"):
            with self.subTest(name=name):
                path = self.downloads / name
                held = path.read_bytes()
                path.unlink()
                self.refused(f"the build has no {path.name}", self.stage)
                path.write_bytes(held)

    def test_stage_requires_the_rehearsed_archive_from_this_run(self):
        for changes in ({"run_id": "13"}, {"archive_sha256": None}, {"archive_sha256": "0" * 64}):
            with self.subTest(changes=changes):
                self.rehearsed(**changes)
                self.refused("differs from the rehearsal receipt", self.stage)
        self.rehearsed()
        self.write(f"{COMMISSIONED}/{signed.PACKED}", "changed before signing")
        self.refused("differs from the rehearsal receipt", self.stage)

    def test_missing_and_empty_artifacts_are_refused(self):
        artifact = self.downloads / COMMISSIONED
        for path in artifact.iterdir():
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
        self.refused(f"{COMMISSIONED} is empty", self.stage)
        artifact.rmdir()
        self.refused(f"{COMMISSIONED} is missing", self.stage)

    def test_commissioned_digests_refuses_unsafe_or_incomplete_inputs(self):
        from tools.ci import commissioned_digests

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scans = root / "commissioned-scans"
            scans.mkdir()
            recovery = root / "backend-recovery.json"
            recovery.write_text('{"recovered":true}')
            with self.assertRaises(SystemExit):
                commissioned_digests.digests(root)
            summary = scans / "summary.json"
            summary.write_text('{"clean":true}')
            result = commissioned_digests.digests(root)
            self.assertEqual(sorted(result), ["backend-recovery.json", "commissioned-scans/summary.json"])
            link = scans / "escape.json"
            link.symlink_to(recovery)
            with self.assertRaises(SystemExit):
                commissioned_digests.digests(root)
            link.unlink()
            fifo = scans / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(SystemExit):
                commissioned_digests.digests(root)
            fifo.unlink()
            bad = scans / "bad name.json"
            bad.write_text("{}")
            with self.assertRaises(SystemExit):
                commissioned_digests.digests(root)

    def test_links_special_files_and_unusual_names_are_refused(self):
        root = self.downloads / COMMISSIONED
        for name, make in (
            ("link", lambda path: path.symlink_to(signed.PACKED)),
            ("directory-link", lambda path: path.symlink_to(self.downloads / BUILD)),
            ("pipe", os.mkfifo),
        ):
            with self.subTest(name=name):
                make(root / name)
                self.refused("is not a regular file", self.stage)
                (root / name).unlink()
        for name in (".hidden", "-option", "two words", "line\nbreak", "back\\slash", "caf\u00e9"):
            with self.subTest(name=name):
                (root / name).write_text("x")
                self.refused("is not a portable file name", self.stage)
                (root / name).unlink()

    def test_an_unreadable_subtree_cannot_escape_the_inventory(self):
        cosign = self.signed_build()
        unreadable = self.write(f"{COMMISSIONED}/extra/file", "unlisted").parent
        iterdir = Path.iterdir

        def read(path):
            if path == unreadable:
                raise PermissionError("cannot enumerate extra")
            return iterdir(path)

        with mock.patch.object(Path, "iterdir", read):
            with self.assertRaisesRegex(PermissionError, "cannot enumerate extra"):
                self.stage()
            with self.assertRaisesRegex(PermissionError, "cannot enumerate extra"):
                signed.verify(cosign, self.expected, self.downloads, self.signatures)

    def test_unexpected_downloads_outside_the_two_artifacts_are_refused(self):
        cosign = self.signed_build()
        self.write("unlisted", "unexpected")
        self.refused("unexpected download", self.stage)
        self.refused("unexpected download", signed.verify,
                     cosign, self.expected, self.downloads, self.signatures)

    def test_only_the_listed_form_is_read(self):
        good = self.stage()
        lines = good.decode().splitlines(keepends=True)
        for reason, data in (
            ("cut short", good[:-1]),
            ("cut short", b""),
            ("not sorted, or repeats", "".join(reversed(lines)).encode()),
            ("not sorted, or repeats", (lines[0] + "".join(lines)).encode()),
            ("unexpected line", good + b"\n"),
            ("unexpected line", good + b"0" * 64 + b"  zz/../../etc/passwd\n"),
            ("unexpected line", good + b"0" * 64 + b"  zzz-other-artifact/file\n"),
            ("unexpected line", good.replace(b"  ", b" *")),
            ("not ASCII", good + "caf\u00e9".encode()),
        ):
            with self.subTest(reason=reason, data=data[-40:]):
                self.refused(reason, signed.parse, data, COMMIT)
        self.refused("unexpected line", signed.parse, good, "b" * 40)
        self.refused("full commit SHA", signed.parse, good, "main")

    def test_a_signed_build_is_verified(self):
        cosign = self.signed_build()
        verified = signed.verify(cosign, self.expected, self.downloads, self.signatures)
        self.assertEqual(verified, signed.files(self.downloads, COMMIT))
        self.assertEqual(cosign.calls, ["signature", "provenance"])

    def test_an_unsigned_list_is_never_read(self):
        cosign = self.signed_build(refuse="no matching CertificateIdentity found")
        (self.signatures / signed.SUMS).write_text("not a checksum file")
        self.refused("no matching CertificateIdentity", signed.verify,
                     cosign, self.expected, self.downloads, self.signatures)
        self.assertEqual(cosign.calls, ["signature"])

    def test_every_downloaded_file_has_to_match_the_signed_list(self):
        packed = self.downloads / COMMISSIONED / signed.PACKED
        for name, change in (
            ("changed", lambda: packed.write_text("changed")),
            ("missing", packed.unlink),
            ("added", lambda: packed.with_name("added").write_text("added")),
        ):
            with self.subTest(name=name):
                packed.write_text("commissioned")
                cosign = self.signed_build()
                change()
                self.refused("the download differs", signed.verify,
                             cosign, self.expected, self.downloads, self.signatures)

    def test_every_provenance_fact_is_compared(self):
        sums = signed.parse(self.stage(), COMMIT)
        signed.check_statement(self.envelope(self.statement(sums)), self.expected, sums)

        def changed(path, value):
            statement = self.statement(sums)
            target = statement
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return self.envelope(statement)

        invocation = ("predicate", "invocation")
        cases = [
            ("_type", ("_type",)), ("predicateType", ("predicateType",)),
            ("id", ("predicate", "builder", "id")), ("buildType", ("predicate", "buildType")),
            ("uri", (*invocation, "configSource", "uri")), ("sha1", (*invocation, "configSource", "digest", "sha1")),
            ("entryPoint", (*invocation, "configSource", "entryPoint")),
        ]
        environment = self.statement(sums)["predicate"]["invocation"]["environment"]
        cases += [(name, (*invocation, "environment", name)) for name in environment]
        for name, path in cases:
            for value in ("other", None, {"nested": 1}):
                with self.subTest(name=name, value=value):
                    self.refused(f"{name} is ", signed.check_statement, changed(path, value), self.expected, sums)
        subjects = self.statement(sums)["subject"]
        # Cosign compares digests only, so two files under each other's names pass it.
        swapped = [{**subjects[0], "name": subjects[1]["name"]}, {**subjects[1], "name": subjects[0]["name"]}]
        for value in ([], None, subjects[1:], [*swapped, *subjects[2:]],
                      [*subjects, {"name": "extra", "digest": {"sha256": "0" * 64}}]):
            with self.subTest(subjects=value):
                self.refused("subjects differ", signed.check_statement, changed(("subject",), value),
                             self.expected, sums)
        for value in ([{"name": subjects[0]["name"]}], ["text"], [subjects[0]] * 2):
            with self.subTest(subjects=value):
                self.refused("malformed or repeated", signed.check_statement, changed(("subject",), value),
                             self.expected, sums)

    def test_the_drill_needs_each_refusal_and_its_reason(self):
        cosign = self.signed_build()
        self.assertEqual(len(signed.drill(cosign, self.expected, self.signatures)), 9)
        self.assertEqual(cosign.calls, ["signature"] * 5 + ["provenance"] * 4)
        cosign.provenance = lambda *_: None
        self.refused("drill: a file that was not built was accepted", signed.drill,
                     cosign, self.expected, self.signatures)
        offline = StandIn(self.expected, cosign.sums, refuse="dial tcp: no route to host")
        self.refused("was refused for another reason: dial tcp", signed.drill,
                     offline, self.expected, self.signatures)

    def test_cosign_gets_exact_identities_and_no_inherited_secrets(self):
        program = self.root / "cosign"
        program.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                           f"json.dump([sys.argv[1:], dict(os.environ)], open({str(self.root / 'log')!r}, 'w'))\n")
        program.chmod(0o700)
        self.refused("unrecognised cosign executable", signed.Cosign, program)
        pin, signed.COSIGN_SHA256 = signed.COSIGN_SHA256, signed.sha256(program)
        self.addCleanup(setattr, signed, "COSIGN_SHA256", pin)
        os.environ["SIGNED_DISTRIBUTION_SECRET"] = "x"
        self.addCleanup(os.environ.pop, "SIGNED_DISTRIBUTION_SECRET")
        repository = "aisecnomad/Nexus-TatarusGate"
        root, bundle = self.root / "trusted_root.json", self.root / "bundle"
        root.write_bytes(b'{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}')
        for cosign, call, identity, rest in (
            (signed.Cosign(program), lambda c: c.signature(self.expected, self.root / "sums", bundle),
             f"https://github.com/{repository}/.github/workflows/pre-release-1a-signatures.yml@refs/heads/main",
             ["--bundle", str(bundle), str(self.root / "sums")]),
            (signed.Cosign(program, root), lambda c: c.provenance(self.expected, "0" * 64, bundle),
             "https://github.com/slsa-framework/slsa-github-generator/"
             ".github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0",
             ["--bundle", str(bundle), "--type", "slsaprovenance02", "--digest", "0" * 64, "--digestAlg", "sha256"]),
        ):
            self.addCleanup(cosign.close)
            self.assertNotEqual(cosign.program, program.resolve())
            call(cosign)
            arguments, environment = json.loads((self.root / "log").read_text())
            with self.subTest(command=arguments[0]):
                self.assertNotIn("SIGNED_DISTRIBUTION_SECRET", environment)
                self.assertNotEqual(environment["HOME"], os.environ.get("HOME"))
                offline = ["--trusted-root", str(cosign.trusted_root)] if cosign.trusted_root else []
                self.assertEqual(arguments[1:], [
                    *offline, "--certificate-identity", identity,
                    "--certificate-oidc-issuer", "https://token.actions.githubusercontent.com",
                    "--certificate-github-workflow-repository", repository,
                    "--certificate-github-workflow-ref", "refs/heads/main",
                    "--certificate-github-workflow-sha", COMMIT, *rest])

        # Post-init TOCTOU defense: overwriting the source binary after Cosign()
        # construction must not alter the private, hash-verified snapshot.
        cosign_live = signed.Cosign(program)
        snapshot_before = cosign_live.program.read_bytes()
        program.write_text("#!/bin/sh\nexit 0\n")
        self.assertNotEqual(cosign_live.program.read_bytes(), program.read_bytes())
        self.assertEqual(cosign_live.program.read_bytes(), snapshot_before)
        cosign_live.signature(self.expected, self.root / "sums", bundle)
        cosign_live.close()

        # Duplicate JSON keys or non-standard constants in build records are refused.
        record_path = self.downloads / BUILD / signed.RECORD
        valid_record = record_path.read_text()
        for malformed in (
            '{"source":{"repository":"other/repo","commit":"' + "0" * 40 + '"},' + valid_record[1:],
            valid_record[:-1] + ',"extra":NaN}',
        ):
            record_path.write_text(malformed)
            self.refused("not a build record", self.stage)
        record_path.write_text(valid_record)


class SigningWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.code = code_lines((ROOT / signed.WORKFLOW).read_text(encoding="utf-8"))
        self.text = "\n".join(self.code)

    def test_only_main_of_this_repository_is_signed(self):
        guard = "\n".join(job_lines(self.code, "distribution"))
        lock = signed.gate.read_lock(ROOT / "tools/ci/release.lock")
        self.assertIn("github.ref == 'refs/heads/main' &&", guard)
        self.assertIn(f"github.repository_id == '{lock['RELEASE_SOURCE_REPOSITORY_ID']}' &&", guard)
        self.assertIn(f"github.repository_owner_id == '{lock['RELEASE_SOURCE_OWNER_ID']}'", guard)
        # A certificate names the called workflow, so a workflow_call trigger would
        # let another repository sign under this name.
        triggers = self.code[self.code.index("on:") + 1:self.code.index("permissions: {}")]
        self.assertEqual([line.strip() for line in triggers if line.startswith("  ") and line[2] != " "],
                         ["workflow_dispatch:", "schedule:"])
        needs = {name: next(line.split(": ", 1)[1] for line in job_lines(self.code, name)
                            if line.startswith("    needs: ")) for name in job_names(self.code)[1:]}
        self.assertEqual(needs, {"subjects": "distribution", "provenance": "subjects", "signature": "subjects",
                                 "verify": "[distribution, provenance, signature]"})
        # A status function in a later job would run it after a skipped or failed one.
        self.assertEqual(self.text.count("    if: "), 1)

    def test_ref_is_checked_case_sensitively_before_preparing_subjects(self):
        header, steps = job_parts(self.code, "subjects")
        self.assertNotIn("continue-on-error", "\n".join(header))
        self.assertEqual(steps[0], [
            "      - name: Require the exact main branch before signing",
            '        run: test "$GITHUB_REF" = refs/heads/main',
        ])
        script = steps[0][1].split("run: ", 1)[1]
        for ref in ("refs/heads/main", "refs/heads/Main", "refs/heads/MAIN", "refs/tags/main", ""):
            with self.subTest(ref=ref):
                result = subprocess.run(["bash", "-c", script], env={"GITHUB_REF": ref})
                self.assertEqual(result.returncode, 0 if ref == "refs/heads/main" else 1)

    def test_the_signing_job_runs_only_the_pinned_signer(self):
        header, steps = job_parts(self.code, "signature")
        self.assertEqual(header[header.index("    permissions:"):], ["    permissions:", "      id-token: write"])
        self.assertEqual([step[0] for step in steps],
                         ["      - name: Sign with a pinned cosign",
                          "      - uses: actions/upload-artifact@<pinned>"])
        script = "\n".join(steps[0]).split("run: |\n")[1]
        self.assertNotIn("${{", script)
        self.assertEqual(self.text.count("id-token: write"), 2)
        self.assertIn("      upload-assets: false", job_lines(self.code, "provenance"))

    def test_the_signing_step_signs_exactly_the_list_and_only_with_the_pinned_binary(self):
        _, steps = job_parts(self.code, "signature")
        script = textwrap.dedent("\n".join(steps[0]).split("run: |\n")[1])
        data = b"0" * 64 + b"  a/b\n"
        for genuine in (True, False):
            with self.subTest(genuine=genuine), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                stand_ins = root / "stand-ins"
                stand_ins.mkdir()
                for name, text in (
                    ("curl", "#!/bin/sh\nwhile [ \"$1\" != --output ]; do shift; done\n"
                             "printf '#!/bin/sh\\necho \"$@\" > arguments\\n' > \"$2\"\n"),
                    # The real comparison is against a 140 MB download.
                    ("sha256sum", f"#!/bin/sh\ncat > compared\nexit {0 if genuine else 1}\n"),
                ):
                    (stand_ins / name).write_text(text)
                    (stand_ins / name).chmod(0o700)
                result = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True,
                    env={"PATH": f"{stand_ins}:{os.environ['PATH']}", "RUNNER_TEMP": str(root),
                         "SUBJECTS": base64.b64encode(data).decode()})
                self.assertEqual((root / "compared").read_text(), f"{signed.COSIGN_SHA256}  cosign\n")
                if not genuine:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((root / "arguments").exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / "signed" / signed.SUMS).read_bytes(), data)
                self.assertEqual((root / "arguments").read_text().split(), [
                    "sign-blob", "--yes", "--oidc-provider=github-actions",
                    "--bundle", f"signed/{signed.BUNDLE}", f"signed/{signed.SUMS}"])

    def test_the_verified_set_is_named_only_after_the_drill(self):
        _, steps = job_parts(self.code, "verify")
        text = ["\n".join(step) for step in steps]
        order = [next(i for i, step in enumerate(text) if needle in step) for needle in (
            "signed_distribution.py verify", "signed_distribution.py drill",
            "pre-release-1a-signatures-${{ github.sha }}")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(order[-1], len(steps) - 1)
        self.assertIn(f"      provenance-name: {signed.PROVENANCE}", job_lines(self.code, "provenance"))
        signature = "\n".join(job_lines(self.code, "signature"))
        self.assertNotIn("pre-release-1a-signatures-${{ github.sha }}", signature)
        self.assertIn("unverified-engineering-signature", signature)

    def test_only_the_three_verified_files_are_published(self):
        # The provenance is downloaded by name, so another file can arrive in that artifact.
        _, steps = job_parts(self.code, "verify")
        at = steps[-1].index("          path: |")
        self.assertEqual(steps[-1][at + 1:at + 5], [
            *("            ${{ runner.temp }}/signatures/" + name
              for name in (signed.SUMS, signed.BUNDLE, signed.PROVENANCE)),
            "          if-no-files-found: error"])

    def test_builds_and_the_unverified_signature_are_taken_by_the_id_of_their_upload(self):
        build = "artifact-ids: ${{ needs.distribution.outputs.build }}"
        archive = "artifact-ids: ${{ needs.distribution.outputs.archive }}"
        signature = "artifact-ids: ${{ needs.signature.outputs.artifact-id }}"
        where = "path: ${{ runner.temp }}/"
        built = where + "downloads/pre-release-1a-${{ github.sha }}"
        commissioned = where + "downloads/commissioned-engineering-${{ github.sha }}"
        # The generator hands over no ID. Its file is taken first, so that nothing in that artifact
        # can replace a file that was taken by ID.
        provenance = "name: ${{ needs.provenance.outputs.provenance-name }}"
        self.assertEqual(downloads(self.code), [
            ("subjects", build, built), ("subjects", archive, commissioned),
            ("verify", provenance, where + "signatures"),
            ("verify", build, built), ("verify", archive, commissioned),
            ("verify", signature, where + "signatures"),
        ])
        check_id_guard(self, self.code, "subjects", [build.split(": ")[1], archive.split(": ")[1]])
        check_id_guard(self, self.code, "verify",
                       [build.split(": ")[1], archive.split(": ")[1], signature.split(": ")[1]])
        header, steps = job_parts(self.code, "signature")
        self.assertIn("      artifact-id: ${{ steps.signed.outputs.artifact-id }}", header)
        upload = next(step for step in steps if "        id: signed" in step)
        self.assertIn("      - uses: actions/upload-artifact@<pinned>", upload)
        self.assertIn("          name: unverified-engineering-signature", upload)

    def test_the_build_hands_over_the_id_of_each_upload(self):
        code = code_lines((ROOT / ".github/workflows/engineering-distribution.yml").read_text(encoding="utf-8"))
        outputs = code[code.index("    outputs:") + 1:code.index("  workflow_dispatch:")]
        self.assertEqual([line.strip() for line in outputs], [
            "build:", "value: ${{ jobs.distribution.outputs.build }}",
            "archive:", "value: ${{ jobs.commissioned-rehearsal.outputs.archive }}"])
        for job, output, name in (("distribution", "build", "pre-release-1a-${{ github.sha }}"),
                                  ("commissioned-rehearsal", "archive", "commissioned-engineering-${{ github.sha }}")):
            with self.subTest(output=output):
                header, steps = job_parts(code, job)
                self.assertIn(f"      {output}: ${{{{ steps.{output}.outputs.artifact-id }}}}", header)
                upload, = [step for step in steps if f"        id: {output}" in step]
                self.assertIn("        uses: actions/upload-artifact@<pinned>", upload)
                self.assertIn(f"          name: {name}", upload)
        check_id_guard(self, code, "commissioned-rehearsal", ["${{ needs.distribution.outputs.build }}"])

    def test_one_daily_build_serves_both(self):
        engineering = code_lines((ROOT / ".github/workflows/engineering-distribution.yml").read_text(encoding="utf-8"))
        self.assertNotIn("  schedule:", engineering)
        self.assertIn("  schedule:", self.code)

    def test_receipt_binds_the_exact_bundle_used_in_rehearsal(self):
        workflow = ROOT / ".github/workflows/engineering-distribution.yml"
        _, steps = job_parts(code_lines(workflow.read_text()), "commissioned-rehearsal")
        bundle = next(step for step in steps if "        id: bundle" in step)
        exercise = next(step for step in steps if "        id: commissioned" in step)
        bind = next(step for step in steps if "          ARCHIVE_SHA256: ${{ steps.bundle.outputs.sha256 }}" in step)
        self.assertLess(steps.index(bundle), steps.index(exercise))
        self.assertLess(steps.index(exercise), steps.index(bind))

        def execute(step, env):
            script = textwrap.dedent("\n".join(step).split("run: |\n")[1])
            return subprocess.run(["bash", "-c", script], env=env, cwd=ROOT, capture_output=True)

        for case in ("ok", "changed archive", "changed input", "wrong digest", "failed rehearsal"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                dist = root / "engineering-distribution"
                dist.mkdir()
                (dist / "distribution.json").write_text("{}")
                output = root / "output"
                env = {"RUNNER_TEMP": tmp, "GITHUB_RUN_ID": RUN, "GITHUB_OUTPUT": str(output),
                       "PATH": os.environ["PATH"]}
                result = execute(bundle, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                archive = root / signed.PACKED
                pin = signed.sha256(archive)
                self.assertEqual(output.read_text(), f"sha256={pin}\n")
                receipt = root / signed.REHEARSAL
                receipt.write_text(json.dumps({"success": case != "failed rehearsal", "source_commit": COMMIT}))
                (root / "backend-recovery.json").write_text("{}")
                scans = root / "commissioned-scans"
                scans.mkdir()
                (scans / "summary.json").write_text("{}")
                if case == "changed archive":
                    archive.write_bytes(b"changed")
                if case == "changed input":
                    (dist / "distribution.json").write_text("changed")
                env["ARCHIVE_SHA256"] = "0" * 64 if case == "wrong digest" else pin
                result = execute(bind, env)
                self.assertEqual(result.returncode == 0, case == "ok", result.stderr)
                data = json.loads(receipt.read_bytes())
                if case == "ok":
                    self.assertEqual(data, {"archive_sha256": pin, "source_commit": COMMIT,
                                            "run_id": RUN, "success": True,
                                            "commissioned_sha256": {
                                                "backend-recovery.json": signed.sha256(root / "backend-recovery.json"),
                                                "commissioned-scans/summary.json": signed.sha256(scans / "summary.json"),
                                            }})
                else:
                    self.assertNotIn("archive_sha256", data)


if __name__ == "__main__":
    unittest.main()
