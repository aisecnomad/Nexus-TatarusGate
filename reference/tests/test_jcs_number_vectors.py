"""Replay shared JCS number-rule vectors across the Python reference gateway and JCS oracle (CCA-053)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

import rfc8785

from tatarusgate import protocol
from tatarusgate.protocol import Refusal


REPO_ROOT = Path(__file__).resolve().parents[2]
NUMBER_VECTORS_PATH = REPO_ROOT / "crates" / "tatarus-canon" / "tests" / "fixtures" / "numbers" / "vectors.json"
CONTRACT_CANON_PATH = REPO_ROOT / "contracts" / "jcs" / "python" / "canon.py"


def _load_contract_canon():
    spec = importlib.util.spec_from_file_location("contracts_jcs_python_canon", CONTRACT_CANON_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {CONTRACT_CANON_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SharedNumberVectorsTest(unittest.TestCase):
    def test_shared_number_vectors_and_4096_spelling_ceiling(self) -> None:
        contract_canon = _load_contract_canon()
        doc = json.loads(NUMBER_VECTORS_PATH.read_text(encoding="utf-8"))
        vectors = doc["vectors"]
        self.assertGreaterEqual(len(vectors), 40)

        for idx, vec in enumerate(vectors):
            raw = vec["input"].encode("utf-8")
            if vec["accepted"]:
                expected = vec["canonical"].encode("utf-8")

                parsed = protocol.parse(raw)
                ref_canon = rfc8785.dumps(parsed)
                self.assertEqual(ref_canon, expected, f"reference protocol mismatch at vector[{idx}] {vec['input']}")
                self.assertEqual(rfc8785.dumps(protocol.parse(ref_canon)), expected)

                oracle_canon = contract_canon.canonicalize(raw)
                self.assertEqual(oracle_canon, expected, f"contract oracle mismatch at vector[{idx}] {vec['input']}")
                self.assertEqual(contract_canon.canonicalize(oracle_canon), expected)
            else:
                with self.assertRaises(Refusal, msg=f"reference protocol accepted vector[{idx}] {vec['input']}"):
                    protocol.parse(raw)
                with self.assertRaises(ValueError, msg=f"contract oracle accepted vector[{idx}] {vec['input']}"):
                    contract_canon.canonicalize(raw)

        # Exact 4,096-character raw number token is accepted; 4,097 characters is refused (CCA-053).
        exact_4096 = ("[1." + ("0" * 4094) + "]").encode("ascii")
        over_4097 = ("[1." + ("0" * 4095) + "]").encode("ascii")

        self.assertEqual(rfc8785.dumps(protocol.parse(exact_4096)), b"[1]")
        self.assertEqual(contract_canon.canonicalize(exact_4096), b"[1]")

        with self.assertRaises(Refusal):
            protocol.parse(over_4097)
        with self.assertRaises(ValueError):
            contract_canon.canonicalize(over_4097)


if __name__ == "__main__":
    unittest.main()
