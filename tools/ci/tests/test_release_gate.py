"""Unit tests for release_gate.py: one accepted shape, and a refusal for every pinned value."""

from __future__ import annotations

import base64
import contextlib
import copy
import io
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import release_gate  # noqa: E402

FIXTURES = Path(__file__).with_name("fixtures")
ARTIFACT = b"tar.gz bytes stand in for the source archive\n"
ARTIFACT_SHA256 = hashlib.sha256(ARTIFACT).hexdigest()
COMMIT = "0e8042a18ed34144403e87d2d988e6e39f556b27"
TAG = "v1.2.3"

LOCK = {
    "RELEASE_SOURCE_REPOSITORY": "aisecnomad/Nexus-TatarusGate",
    "RELEASE_SOURCE_REPOSITORY_ID": "1481738990",
    "RELEASE_SOURCE_OWNER_ID": "193167434",
    "RELEASE_ENTRY_POINT": ".github/workflows/slsa-provenance.yml",
    "RELEASE_BUILDER_ID": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.1.0",
    "RELEASE_BUILD_TYPE": "https://github.com/slsa-framework/slsa-github-generator/generic@v1",
    "RELEASE_SUBJECT_NAME": "source.tar.gz",
}


def good_statement() -> dict:
    uri = f"git+https://github.com/{LOCK['RELEASE_SOURCE_REPOSITORY']}@refs/tags/{TAG}"
    return {
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "subject": [{"name": "source.tar.gz", "digest": {"sha256": ARTIFACT_SHA256}}],
        "predicate": {
            "builder": {"id": LOCK["RELEASE_BUILDER_ID"]},
            "buildType": LOCK["RELEASE_BUILD_TYPE"],
            "invocation": {
                "configSource": {"uri": uri, "digest": {"sha1": COMMIT}, "entryPoint": LOCK["RELEASE_ENTRY_POINT"]},
                "parameters": {},
                "environment": {
                    "github_ref": f"refs/tags/{TAG}",
                    "github_ref_type": "tag",
                    "github_event_name": "push",
                    "github_repository_id": LOCK["RELEASE_SOURCE_REPOSITORY_ID"],
                    "github_repository_owner_id": LOCK["RELEASE_SOURCE_OWNER_ID"],
                    "github_sha1": COMMIT,
                    "github_run_id": "1",
                },
            },
            "metadata": {"buildInvocationID": "1-1", "completeness": {"parameters": True, "environment": False, "materials": False}, "reproducible": False},
            "materials": [{"uri": uri, "digest": {"sha1": COMMIT}}, {"uri": "https://github.com/actions/virtual-environments/releases/tag/ubuntu24/20250622.1.0"}],
        },
    }


def envelope(statement: dict, *, payload_type: str = release_gate.PAYLOAD_TYPE, signatures=None) -> bytes:
    payload = base64.b64encode(json.dumps(statement).encode()).decode()
    if signatures is None:
        signatures = [{"keyid": "", "sig": "c2lnbmVkIGVsc2V3aGVyZQ=="}]
    return json.dumps({"payloadType": payload_type, "payload": payload, "signatures": signatures}).encode()


def bundle(statement: dict) -> dict:
    return {
        "mediaType": release_gate.BUNDLE_TYPE,
        "verificationMaterial": {"certificate": {"rawBytes": "Y2VydGlmaWNhdGU="}},
        "dsseEnvelope": json.loads(envelope(statement)),
    }


class GateHarness(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.artifact = self.root / "source.tar.gz"
        self.artifact.write_bytes(ARTIFACT)
        self.lock = self.write_lock(LOCK)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_lock(self, values: dict, name: str = "release.lock") -> Path:
        path = self.root / name
        path.write_text("# test lock\n" + "".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")
        return path

    def run_gate(
        self, raw: bytes, tag: str = TAG, lock: Path | None = None, artifact: Path | None = None,
        *, expected_commit: str | None = None,
    ):
        provenance = self.root / "p.intoto.jsonl"
        provenance.write_bytes(raw)
        return release_gate.verify(
            provenance, artifact or self.artifact, tag, lock or self.lock, expected_commit=expected_commit
        )

    def assert_refused(self, raw: bytes, needle: str, **kwargs) -> None:
        refusals, _ = self.run_gate(raw, **kwargs)
        self.assertTrue(refusals, "expected a refusal")
        self.assertTrue(any(needle in r for r in refusals), f"{needle!r} not in {refusals}")


class AcceptedShape(GateHarness):
    def test_the_pinned_shape_is_accepted_and_reported(self) -> None:
        refusals, facts = self.run_gate(envelope(good_statement()))
        self.assertEqual(refusals, [])
        self.assertTrue(any("matches the artifact" in f for f in facts))
        self.assertTrue(any(f"@refs/tags/{TAG}" in f for f in facts))
        self.assertTrue(any("tag push of repository id 1481738990" in f for f in facts))

    def test_numeric_ids_in_the_environment_are_accepted(self) -> None:
        statement = good_statement()
        env = statement["predicate"]["invocation"]["environment"]
        env["github_repository_id"] = 1481738990
        env["github_repository_owner_id"] = 193167434
        refusals, _ = self.run_gate(envelope(statement))
        self.assertEqual(refusals, [])

    def test_the_pinned_generators_sigstore_bundle_is_accepted(self) -> None:
        statement = good_statement()
        raw = json.dumps(bundle(statement)).encode()
        self.assertEqual(
            self.run_gate(raw, expected_commit=COMMIT),
            self.run_gate(envelope(statement), expected_commit=COMMIT),
        )
        refusals, _ = self.run_gate(raw, expected_commit=COMMIT)
        self.assertEqual(refusals, [])

    def test_main_exit_codes(self) -> None:
        provenance = self.root / "p.intoto.jsonl"
        provenance.write_bytes(envelope(good_statement()))
        args = ["--provenance", str(provenance), "--artifact", str(self.artifact), "--lock", str(self.lock)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(release_gate.main(args + ["--tag", TAG, "--commit", COMMIT]), 0)
            self.assertEqual(release_gate.main(args + ["--tag", "v9.9.9"]), 1)
            self.assertEqual(release_gate.main(args + ["--tag", TAG, "--commit", "a" * 40]), 1)
            self.assertEqual(release_gate.main(args[:-2] + ["--lock", str(self.root / "missing.lock"), "--tag", TAG]), 2)
        self.assertIn("accepted source.tar.gz for v1.2.3", out.getvalue())
        self.assertIn("REFUSED source.tar.gz for v9.9.9", err.getvalue())
        self.assertIn("cannot run", err.getvalue())


class RefusedSource(GateHarness):
    def test_wrong_repository_in_lock_is_refused(self) -> None:
        lock = self.write_lock({**LOCK, "RELEASE_SOURCE_REPOSITORY": "aisecnomad/not-tatarusgate"}, "other.lock")
        self.assert_refused(envelope(good_statement()), "source repository is", lock=lock)

    def test_same_name_different_repository_id_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_repository_id"] = "999"
        self.assert_refused(envelope(statement), "github_repository_id")

    def test_different_owner_id_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_repository_owner_id"] = "1"
        self.assert_refused(envelope(statement), "github_repository_owner_id")

    def test_branch_build_is_refused(self) -> None:
        statement = good_statement()
        uri = f"git+https://github.com/{LOCK['RELEASE_SOURCE_REPOSITORY']}@refs/heads/main"
        statement["predicate"]["invocation"]["configSource"]["uri"] = uri
        statement["predicate"]["materials"][0]["uri"] = uri
        env = statement["predicate"]["invocation"]["environment"]
        env["github_ref"], env["github_ref_type"] = "refs/heads/main", "branch"
        refusals, _ = self.run_gate(envelope(statement))
        self.assertTrue(any("source ref is" in r for r in refusals))
        self.assertFalse(any("source repository is" in r for r in refusals))
        self.assertTrue(any("github_ref_type is 'branch'" in r for r in refusals))

    def test_dispatch_build_of_a_tag_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_event_name"] = "workflow_dispatch"
        self.assert_refused(envelope(statement), "github_event_name")

    def test_other_tag_than_expected_is_refused(self) -> None:
        self.assert_refused(envelope(good_statement()), "source ref is", tag="v1.2.4")

    def test_a_trailing_line_feed_is_not_well_formed(self) -> None:
        # `$` matches before a final line feed; the gate uses fullmatch.
        self.assert_refused(envelope(good_statement()), "not of the form", tag=TAG + "\n")
        statement = good_statement()
        statement["subject"][0]["digest"]["sha256"] = ARTIFACT_SHA256 + "\n"
        self.assert_refused(envelope(statement), "no well-formed sha256 digest")
        statement = good_statement()
        statement["predicate"]["invocation"]["configSource"]["digest"]["sha1"] = COMMIT + "\n"
        self.assert_refused(envelope(statement), "missing or malformed")

    def test_malformed_expected_tag_is_refused(self) -> None:
        for tag in ("1.2.3", "v1.2", "v01.2.3", "v1.2.3-rc.1", "refs/tags/v1.2.3"):
            with self.subTest(tag=tag):
                self.assert_refused(envelope(good_statement()), "vMAJOR.MINOR.PATCH", tag=tag)

    def test_other_entry_point_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["configSource"]["entryPoint"] = ".github/workflows/verified-ci.yml"
        self.assert_refused(envelope(statement), "entry point")

    def test_source_commit_must_match_environment_and_materials(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_sha1"] = "f" * 40
        self.assert_refused(envelope(statement), "github_sha1")
        statement = good_statement()
        statement["predicate"]["materials"][0]["digest"]["sha1"] = "f" * 40
        self.assert_refused(envelope(statement), "materials")
        statement = good_statement()
        statement["predicate"]["invocation"]["configSource"]["digest"] = {"sha1": "not-hex"}
        self.assert_refused(envelope(statement), "configSource.digest.sha1")

    def test_source_commit_must_match_the_release_workflow_commit(self) -> None:
        wrong_commit = "a" * 40
        refusals, _ = self.run_gate(
            json.dumps(bundle(good_statement())).encode(), expected_commit=wrong_commit
        )
        self.assertEqual(refusals, [f"source commit is {COMMIT!r}, not the release commit {wrong_commit!r}"])

    def test_environment_ref_alone_is_checked(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_ref"] = "refs/tags/v1.2.4"
        refusals, _ = self.run_gate(envelope(statement))
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("github_ref is 'refs/tags/v1.2.4'", refusals[0])


class RefusedBuilderAndSubject(GateHarness):
    def test_other_builder_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["builder"]["id"] = LOCK["RELEASE_BUILDER_ID"].replace("v2.1.0", "v2.0.0")
        self.assert_refused(envelope(statement), "builder id")

    def test_other_build_type_is_refused(self) -> None:
        statement = good_statement()
        statement["predicate"]["buildType"] = "https://github.com/slsa-framework/slsa-github-generator/go@v1"
        self.assert_refused(envelope(statement), "buildType")

    def test_tampered_artifact_is_refused(self) -> None:
        tampered = self.root / "tampered.tar.gz"
        tampered.write_bytes(ARTIFACT + b"\x00")
        self.assert_refused(envelope(good_statement()), "is not the artifact's", artifact=tampered)

    def test_subject_count_and_name(self) -> None:
        statement = good_statement()
        statement["subject"].append(copy.deepcopy(statement["subject"][0]))
        self.assert_refused(envelope(statement), "2 subjects")
        statement = good_statement()
        statement["subject"] = []
        self.assert_refused(envelope(statement), "0 subjects")
        statement = good_statement()
        statement["subject"][0]["name"] = "tatarusctl"
        self.assert_refused(envelope(statement), "subject name")
        statement = good_statement()
        statement["subject"][0]["digest"] = {"sha512": "ab" * 64}
        self.assert_refused(envelope(statement), "no well-formed sha256")


class RefusedEnvelope(GateHarness):
    def test_refuses_incomplete_or_ambiguous_sigstore_bundles(self) -> None:
        statement = good_statement()
        for field, value, refusal in (
            ("mediaType", "application/vnd.dev.sigstore.bundle.v1+json", "unsupported mediaType"),
            ("verificationMaterial", [], "no verificationMaterial object"),
            ("dsseEnvelope", [], "no dsseEnvelope object"),
            ("messageSignature", {}, "ambiguous signed content"),
            ("payload", "YQ==", "ambiguous signed content"),
        ):
            with self.subTest(field=field):
                malformed = {**bundle(statement), field: value}
                self.assert_refused(json.dumps(malformed).encode(), refusal)

    def test_applies_the_same_policies_to_the_inner_bundle_statement(self) -> None:
        statement = good_statement()
        statement["predicate"]["invocation"]["environment"]["github_repository_id"] = "999"
        document = bundle(statement)
        document["dsseEnvelope"]["signatures"] = []
        refusal, _ = self.run_gate(json.dumps(document).encode())
        self.assertTrue(any("github_repository_id" in message for message in refusal))
        self.assertTrue(any("no signature" in message for message in refusal))

    def test_other_statement_or_predicate_version_is_refused(self) -> None:
        statement = good_statement()
        statement["predicateType"] = "https://slsa.dev/provenance/v1"
        self.assert_refused(envelope(statement), "predicateType")
        statement = good_statement()
        statement["_type"] = "https://in-toto.io/Statement/v1"
        self.assert_refused(envelope(statement), "_type")

    def test_missing_signature_is_refused(self) -> None:
        self.assert_refused(envelope(good_statement(), signatures=[]), "no signature")
        self.assert_refused(envelope(good_statement(), signatures=[{"keyid": "", "sig": ""}]), "no signature")

    def test_a_payload_that_is_not_strict_base64_is_refused(self) -> None:
        # b64decode without validate=True drops every character outside the
        # alphabet, so a payload that another decoder refuses would be read here.
        good = json.loads(envelope(good_statement()))
        payload = good["payload"]
        for name, glued in (
            ("a space", payload[:12] + " " + payload[12:]),
            ("a line feed", payload[:12] + "\n" + payload[12:]),
            ("an exclamation mark", payload[:12] + "!" + payload[12:]),
        ):
            with self.subTest(inserted=name):
                raw = json.dumps({**good, "payload": glued}).encode()
                self.assert_refused(raw, "not strict base64")

    def test_wrong_payload_type_is_refused(self) -> None:
        self.assert_refused(envelope(good_statement(), payload_type="application/json"), "payloadType")

    def test_garbage_is_refused_not_crashed(self) -> None:
        for raw in (b"", b"[]", b"not json", b'{"payloadType":"application/vnd.in-toto+json","payload":"!!!","signatures":[{"sig":"x"}]}',
                    b'{"payloadType":"application/vnd.in-toto+json","payload":"' + base64.b64encode(b"[1,2]").decode().encode() + b'","signatures":[{"sig":"x"}]}'):
            with self.subTest(raw=raw[:30]):
                refusals, facts = self.run_gate(raw)
                self.assertTrue(refusals)
                self.assertEqual(facts, [])

    def test_deep_nesting_is_refused_not_crashed(self) -> None:
        # json.loads raises RecursionError, not ValueError, on deep nesting.
        deep = b"[" * 100_000 + b"]" * 100_000
        refusals, facts = self.run_gate(deep)
        self.assertTrue(any("envelope is not UTF-8 JSON" in r for r in refusals), refusals)
        self.assertEqual(facts, [])
        inner = base64.b64encode(deep).decode().encode()
        raw = b'{"payloadType":"application/vnd.in-toto+json","payload":"' + inner + b'","signatures":[{"sig":"x"}]}'
        self.assertLess(len(raw), release_gate.MAX_ENVELOPE_BYTES)
        refusals, facts = self.run_gate(raw)
        self.assertTrue(any("payload is not UTF-8 JSON" in r for r in refusals), refusals)
        self.assertEqual(facts, [])

    def test_oversized_envelope_is_refused(self) -> None:
        raw = envelope(good_statement())
        padded = raw[:-1] + b', "pad": "' + b"a" * release_gate.MAX_ENVELOPE_BYTES + b'"}'
        self.assert_refused(padded, f"exceeds the {release_gate.MAX_ENVELOPE_BYTES}-byte limit")

    def test_missing_environment_is_refused(self) -> None:
        statement = good_statement()
        del statement["predicate"]["invocation"]["environment"]
        self.assert_refused(envelope(statement), "invocation.environment is missing")


class LockFile(GateHarness):
    def test_incomplete_or_malformed_lock_is_an_error(self) -> None:
        incomplete = self.write_lock({k: v for k, v in LOCK.items() if k != "RELEASE_BUILDER_ID"}, "a.lock")
        with self.assertRaises(release_gate.LockError):
            release_gate.read_lock(incomplete)
        bad = self.root / "b.lock"
        bad.write_text("RELEASE_SOURCE_REPOSITORY aisecnomad/Nexus-TatarusGate\n", encoding="utf-8")
        with self.assertRaises(release_gate.LockError):
            release_gate.read_lock(bad)
        twice = self.root / "c.lock"
        twice.write_text("".join(f"{k}={v}\n" for k, v in LOCK.items()) + "RELEASE_SUBJECT_NAME=other\n", encoding="utf-8")
        with self.assertRaises(release_gate.LockError):
            release_gate.read_lock(twice)
        not_int = self.write_lock({**LOCK, "RELEASE_SOURCE_REPOSITORY_ID": "abc"}, "d.lock")
        with self.assertRaises(release_gate.LockError):
            release_gate.read_lock(not_int)
        not_owner_name = self.write_lock({**LOCK, "RELEASE_SOURCE_REPOSITORY": "Nexus-TatarusGate"}, "e.lock")
        with self.assertRaises(release_gate.LockError):
            release_gate.read_lock(not_owner_name)

    def test_a_line_that_bash_would_run_is_not_a_comment(self) -> None:
        # The workflow sources the lock. U+00A0 looks like a space in a diff and
        # str.strip() removes it, but bash does not: the line is a command.
        body = "".join(f"{k}={v}\n" for k, v in LOCK.items())
        for blank in ("\u00a0", "\u2003", "\u3000"):
            with self.subTest(blank=hex(ord(blank))):
                sneaky = self.root / "g.lock"
                sneaky.write_text(body + f'{blank}# || echo x >> "$GITHUB_ENV"\n', encoding="utf-8")
                with self.assertRaises(release_gate.LockError):
                    release_gate.read_lock(sneaky)
        plain = self.root / "h.lock"
        plain.write_text(body + "  # a comment is still a comment\n\t# so is this\n", encoding="utf-8")
        self.assertEqual(release_gate.read_lock(plain), LOCK)

    def test_a_line_that_bash_reads_differently_is_refused(self) -> None:
        # Each line is data here. Sourced by bash, each runs a command, expands
        # something, or sets a variable that a later command reads.
        body = "".join(f"{k}={v}\n" for k, v in LOCK.items())
        for line in (
            "RELEASE_SUBJECT_NAME =x",  # bash runs RELEASE_SUBJECT_NAME
            "RELEASE_SUBJECT_NAME= x",  # bash runs x
            "RELEASE_SUBJECT_NAME=a b",  # bash runs b
            "RELEASE_SUBJECT_NAME=$(id)",
            "RELEASE_SUBJECT_NAME=`id`",
            "RELEASE_SUBJECT_NAME=a;id",
            "RELEASE_SUBJECT_NAME=a&&id",
            "RELEASE_SUBJECT_NAME=a|id",
            'RELEASE_SUBJECT_NAME="a"',
            "RELEASE_SUBJECT_NAME=~/a",
            "RELEASE_SUBJECT_NAME=a\\",
            "RELEASE_SUBJECT_NAME=a\r",
            "RELEASE_SUBJECT_NAME=a\u00a0",
            "export RELEASE_SUBJECT_NAME=a",
        ):
            with self.subTest(line=line):
                lock = self.root / "i.lock"
                lock.write_text(body.replace("RELEASE_SUBJECT_NAME=source.tar.gz\n", line + "\n"), encoding="utf-8")
                with self.assertRaises(release_gate.LockError):
                    release_gate.read_lock(lock)
        for name in ("PATH", "BASH_ENV", "GIT_DIR", "RELEASE_EXTRA"):
            with self.subTest(name=name):
                lock = self.root / "j.lock"
                lock.write_text(body + f"{name}=/tmp/x\n", encoding="utf-8")
                with self.assertRaisesRegex(release_gate.LockError, "not a pinned name"):
                    release_gate.read_lock(lock)

    def test_ids_are_ascii_digits(self) -> None:
        # str.isdigit() is true of "\u0661" (ARABIC-INDIC DIGIT ONE) and "\u00b2".
        for value in ("\u0661\u0662", "1\u00b2"):
            with self.subTest(value=ascii(value)):
                lock = self.root / "k.lock"
                lock.write_text("".join(f"{k}={v}\n" for k, v in {**LOCK, "RELEASE_SOURCE_OWNER_ID": value}.items()), encoding="utf-8")
                with self.assertRaises(release_gate.LockError):
                    release_gate.read_lock(lock)

    def test_the_repository_lock_parses(self) -> None:
        lock = release_gate.read_lock(Path(__file__).resolve().parents[1] / "release.lock")
        self.assertEqual(lock["RELEASE_SOURCE_REPOSITORY"], "aisecnomad/Nexus-TatarusGate")
        self.assertEqual(lock["RELEASE_SUBJECT_NAME"], "source.tar.gz")


class RealProvenance(GateHarness):
    """A real, signed attestation from the pinned builder family, published by the slsa-verifier project.

    With that project's values pinned it passes; with this repository's lock it is refused for
    every pinned value at once, which is the wrong-source drill the roadmap asks for.
    """

    FIXTURE = FIXTURES / "slsa-verifier-v2.7.1-linux-amd64.intoto.jsonl"
    THEIR_LOCK = {
        "RELEASE_SOURCE_REPOSITORY": "slsa-framework/slsa-verifier",
        "RELEASE_SOURCE_REPOSITORY_ID": "474162642",
        "RELEASE_SOURCE_OWNER_ID": "80431187",
        "RELEASE_ENTRY_POINT": ".github/workflows/release.yml",
        "RELEASE_BUILDER_ID": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_go_slsa3.yml@refs/tags/v2.0.0",
        "RELEASE_BUILD_TYPE": "https://github.com/slsa-framework/slsa-github-generator/go@v1",
        "RELEASE_SUBJECT_NAME": "slsa-verifier-linux-amd64",
    }

    def subject_sha256(self) -> str:
        statement = json.loads(base64.b64decode(json.loads(self.FIXTURE.read_bytes())["payload"]))
        return statement["subject"][0]["digest"]["sha256"]

    def test_passes_with_its_own_pins_only_when_the_artifact_matches(self) -> None:
        their_lock = self.write_lock(self.THEIR_LOCK, "theirs.lock")
        refusals, _ = release_gate.verify(self.FIXTURE, self.artifact, "v2.7.1", their_lock)
        # The test artifact is not the slsa-verifier binary, so the one refusal is the digest.
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("is not the artifact's", refusals[0])
        self.assertIn(self.subject_sha256(), refusals[0])

    def test_refused_with_this_repositorys_pins(self) -> None:
        refusals, facts = release_gate.verify(self.FIXTURE, self.artifact, "v2.7.1", self.lock)
        self.assertEqual(facts, [])
        joined = "\n".join(refusals)
        for needle in ("subject name", "builder id", "buildType", "source repository is", "entry point", "github_repository_id", "github_repository_owner_id"):
            self.assertIn(needle, joined)


class DuplicateKeySmuggling(GateHarness):
    def test_duplicate_key_in_outer_envelope_is_refused(self) -> None:
        raw = envelope(good_statement()).decode("utf-8")
        smuggled = raw.replace('"payloadType":', '"payloadType":"evil","payloadType":', 1).encode("utf-8")
        self.assert_refused(smuggled, "duplicate JSON key")

    def test_duplicate_key_in_statement_is_refused(self) -> None:
        raw_stmt = json.dumps(good_statement())
        smuggled_stmt = raw_stmt.replace('"_type":', '"_type":"evil","_type":', 1)
        payload = base64.b64encode(smuggled_stmt.encode("utf-8")).decode("ascii")
        outer = json.dumps({
            "payloadType": release_gate.PAYLOAD_TYPE,
            "payload": payload,
            "signatures": [{"keyid": "", "sig": "c2lnbmVkIGVsc2V3aGVyZQ=="}],
        }).encode("utf-8")
        self.assert_refused(outer, "duplicate JSON key")


if __name__ == "__main__":
    unittest.main()
