# Reference receipt fixtures

The Tartarus Gate Python reference gateway generated this synthetic seven-entry
receipt chain during its two-process drill. The gateway source is commit
`0d5ac32ecbd16cce72d582d614b989356457d39a`. The test uses a disposable
Ed25519 key and a local public catalog. The fixture contains its public key
and the signed JSONL export. [Reference source](https://github.com/aisecnomad/Nexus-TatarusGate/tree/0d5ac32ecbd16cce72d582d614b989356457d39a/reference)

The record profile is `nexus-symbiote/runtime-receipt/v1`. The Go
differential test pins the final count and hash. `SHA256SUMS` covers both
captured files. The independently installed, pinned Nexus-Symbiote verifier
authenticated all seven signatures and reported the same final hash. Verified
CI repeats that on every run: the reference lane's step "Authenticate the
exported receipts with the pinned verifier" checks `SHA256SUMS` and then runs
`reference/tests/verify_symbiote.py` on these two files with
`--expected-count 7`.
[Pinned runtime verifier](https://github.com/aisecnomad/Nexus-Symbiote/blob/76c28bebd417f8ea55000740bf7dd1e762b40a1a/src/nexus_symbiote/runtime_receipts.py)
