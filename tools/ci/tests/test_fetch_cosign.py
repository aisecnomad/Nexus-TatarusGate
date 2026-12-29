"""tools/ci/fetch_cosign.sh, and every copy of the digest it pins."""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_fetch_slsa_verifier as fetch  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[3]


class FetchCosign(fetch.FetchSlsaVerifier):
    SCRIPT, NAME, PREFIX = fetch.TOOLS / "fetch_cosign.sh", "cosign", "COSIGN_"
    RELEASES = "https://github.com/sigstore/cosign/releases/download"


class CosignPin(unittest.TestCase):
    def test_signer_and_verifier_use_one_release(self):
        # A signing job has no checkout, so it cannot read the lock and keeps a literal.
        lock = dict(line.split("=") for line in (fetch.TOOLS / "cosign.lock").read_text().splitlines() if "=" in line)
        release = f"releases/download/v{lock['COSIGN_VERSION']}/{lock['COSIGN_ASSET']}"
        copies = 0
        for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            digests = re.findall(r"""echo ["']([0-9a-f]{64})  \S*cosign["'] \| sha256sum --check --strict""", text)
            with self.subTest(path=path.name):
                self.assertEqual(digests, [lock["COSIGN_SHA256"]] * text.count("sigstore/cosign/releases"))
                self.assertEqual(text.count(release), len(digests))
            copies += len(digests)
        self.assertGreaterEqual(copies, 3)
        for path in ("tools/ci/signed_distribution.py", "tools/traceability/release_distribution.py"):
            with self.subTest(path=path):
                self.assertIn(f'COSIGN_SHA256 = "{lock["COSIGN_SHA256"]}"', (ROOT / path).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
