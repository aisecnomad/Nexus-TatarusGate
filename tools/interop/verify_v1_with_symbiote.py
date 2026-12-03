"""Verify a v1 projection chain with Nexus-Symbiote's own verifier.

Usage: python verify_v1_with_symbiote.py <receipts.jsonl> <ed25519-public-key-hex> <expected-merkle-root>

Prints a JSON report and exits 0 only when Symbiote reports the chain
verified, every receipt signed by the trusted key, and the Merkle root equal
to the one TatarusGate computed.
"""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nexus_symbiote.runtime import key_id
from nexus_symbiote.runtime_receipts import verify_receipt_chain


def main() -> int:
    path, public_hex, expected_root = sys.argv[1:4]
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    result = verify_receipt_chain(
        Path(path),
        trusted_keys={key_id(public): public},
        require_signatures=True,
        expected_merkle_root=expected_root,
    )
    report = result.to_dict()
    print(json.dumps(report, sort_keys=True))
    ok = result.verified and result.verified_signature_count == result.count
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
