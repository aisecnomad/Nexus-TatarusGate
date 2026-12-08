"""What the SPIRE rehearsal prints when it fails goes to a public log."""

import base64
import hashlib
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[3] / "examples" / "spire-workload-api" / "rehearse.py"
spec = importlib.util.spec_from_file_location("spire_rehearse", SCRIPT)
rehearse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearse)

JWT = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly9leGFtcGxlIn0.c2lnbmF0dXJlLWJ5dGVzLWhlcmU"
KEY = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVcB/UNPxalR9zDYAjQIfjojUDiQuGnSJrFEEzZPT"
JOIN = "3f2a9c1e-7b4d-4e6f-8a1b-0c9d8e7f6a5b"
HEX = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
PATH = "/tmp/tatarus-spire-k3j2h1g0/server/data/datastore/registration/entries"


class FailureLog(unittest.TestCase):
    def test_what_is_shaped_like_a_credential_is_masked(self):
        for label, secret in (("a compact JWT", JWT), ("base64 key material", KEY),
                              ("a join token", JOIN), ("a hexadecimal digest", HEX),
                              ("upper-case hexadecimal", HEX.upper())):
            with self.subTest(label):
                printed = rehearse.redact(f'level=error msg="attestation failed" value={secret} next')
                self.assertNotIn(secret, printed)
                self.assertNotIn(secret[:16], printed)
                self.assertEqual(printed, 'level=error msg="attestation failed" value=<redacted> next')

    def test_a_run_that_starts_like_hexadecimal_is_masked_to_its_end(self):
        # Twenty-four hexadecimal characters and then more base64: no tail is left over.
        secret = "abcdef0123456789abcdef01" + "XyZ9+/Qw"
        self.assertEqual(rehearse.redact(f"key={secret}."), "key=<redacted>.")

    def test_a_hexadecimal_run_takes_whatever_follows_it(self):
        # Under 32 characters in all, so only the hexadecimal rule sees it, and its tail of
        # any case goes with it.
        for tail in ("XyZ", "xyz", "+/Q"):
            with self.subTest(tail):
                value = hashlib.sha256(tail.encode()).hexdigest()[:24] + tail
                self.assertEqual(rehearse.redact(f"id={value} next"), "id=<redacted> next")

    def test_what_makes_the_log_worth_reading_is_kept(self):
        line = f'level=error msg="could not open socket" path={PATH} error="permission denied"'
        self.assertEqual(rehearse.redact(line), line)
        # A runner path mixes cases (the repository name) and digits (a build hash).
        runner = ("/home/runner/work/Nexus-TatarusGate/Nexus-TatarusGate/target/debug/deps/"
                  "workload_api-3f2a9c1e7b4d4e6f")
        self.assertEqual(rehearse.redact(f"panicked at {runner}:12"), f"panicked at {runner}:12")
        self.assertEqual(rehearse.redact("-" * 40), "-" * 40)

    def test_a_credential_inside_a_path_is_still_masked(self):
        join = str(JOIN)
        material = base64.b64encode(hashlib.sha512(b"rehearsal").digest()).decode()
        self.assertEqual(
            rehearse.redact(f"id=spiffe://{rehearse.DOMAIN}/spire/agent/join_token/{join} ok"),
            f"id=spiffe://{rehearse.DOMAIN}/spire/agent/join_token/<redacted> ok")
        for value in (f"/{material}", f"/data/{HEX}/x", f"/svid/{JWT}"):
            with self.subTest(value):
                printed = rehearse.redact(f"at {value} end")
                self.assertNotIn(HEX, printed)
                self.assertNotIn(JWT[:20], printed)
                for part in material.split("/"):
                    if len(part) >= 20:
                        self.assertNotIn(part, printed)

    def test_a_line_that_names_a_credential_is_not_printed_at_all(self):
        log = "\n".join([
            "level=info msg=starting",
            "level=debug msg=\"join Token accepted\"",
            "level=debug msg=\"loaded PRIVATE key\"",
            "level=debug msg=\"Authorization: Bearer abc\"",
            "level=debug msg=\"db password set\"",
            "level=debug msg=\"client_secret read\"",
            f"level=error msg=\"svid rejected\" svid={JWT}",
        ])
        self.assertEqual(rehearse.log_tail(log), [
            "level=info msg=starting",
            'level=error msg="svid rejected" svid=<redacted>',
        ])

    def test_only_the_end_of_a_log_is_printed(self):
        log = "\n".join(f"line {n}" for n in range(100))
        self.assertEqual(rehearse.log_tail(log), [f"line {n}" for n in range(92, 100)])
        self.assertEqual(rehearse.log_tail(""), [])

    def test_a_command_that_fails_reports_a_masked_reason(self):
        with self.assertRaises(RuntimeError) as caught:
            rehearse.run(["/bin/sh", "-c", f"echo 'bad token {JOIN} and {KEY}' >&2; exit 3"])
        reason = str(caught.exception)
        self.assertIn("sh -c failed", reason)
        self.assertNotIn(JOIN, reason)
        self.assertNotIn(KEY, reason)

    def test_a_credential_cut_by_the_length_limit_is_masked_before_the_cut(self):
        # The join token straddles byte 600 of the error output.
        padding = "x" * 590
        with self.assertRaises(RuntimeError) as caught:
            rehearse.run(["/bin/sh", "-c", f"printf '%s %s' '{padding}' '{JOIN}' >&2; exit 3"])
        reason = str(caught.exception)
        self.assertNotIn(JOIN[:9], reason)


if __name__ == "__main__":
    unittest.main()
