"""Check a drill's JSONL with a separately installed Nexus-Symbiote verifier."""

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from nexus_symbiote.runtime import key_id
from nexus_symbiote.runtime_receipts import verify_receipt_chain


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", type=Path)
    parser.add_argument("trusted_public_key", type=Path)
    parser.add_argument("--expected-count", type=int, default=7, help="required number of signed drill records")
    args = parser.parse_args()
    if args.expected_count < 1:
        parser.error("--expected-count must be positive")
    key = serialization.load_pem_public_key(args.trusted_public_key.read_bytes())
    result = verify_receipt_chain(args.receipts, trusted_keys={key_id(key): key}, require_signatures=True)
    print(result.to_dict())
    passed = (result.verified and result.authenticated
              and result.count == result.verified_signature_count == args.expected_count)
    raise SystemExit(int(not passed))
