# Canonical JSON contract

`vectors.json` is the shared test set for every implementation that reads or writes JSON whose bytes are hashed: tool pins, the approval digest H, and receipts. Two oracles in this repository replay it:

- `contracts/jcs/python` (Python, standard library)
- `contracts/jcs/go` (Go, standard library)

A disagreement fails the build. Neither oracle is allowed to become the source of canonical bytes for the other. The vectors are the contract. Go verifying a signature re-checks these bytes; it does not re-canonicalise a struct and treat that as the signed payload.

## Numeric profile

The ledger approved the Range profile on 4 December 2026. The contract applies the following rules to the magnitude of the parsed finite binary64 value. [Ledger decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7403249407)

| Magnitude | Rule | Example |
| --- | --- | --- |
| Below 2^53 | Use the nearest binary64 value and its RFC 8785 spelling. | `0.10000000000000001` becomes `0.1`. |
| From 2^53 inclusive to 1e21 exclusive | Refuse every spelling, including decimal and exponent forms. | `-9007199254740992.0`, `1e17` and `1e20` are refused. |
| At least 1e21 | Limit the literal to 64 characters. Its decimal value must equal the decimal value of its RFC 8785 spelling. A plain-digit integer must already have that exact spelling. | `1E21` becomes `1e+21`. A plain integer with the digits of 1e21 is refused. |

Each accepted document's canonical bytes must survive a second read unchanged. The shared corpus includes all 46 numerical vectors from the Rust kernel and preserves the general JSON cases from this contract. Each vector carries its original JSON text so the reader can check the sender's spelling before rounding. [Kernel vectors](https://github.com/aisecnomad/Nexus-TatarusGate/blob/6a14391/crates/tatarus-canon/tests/fixtures/numbers/vectors.json)

Duplicate object keys, a lone `\u` surrogate, and any byte sequence that is not UTF-8 are refused. `encoding/json` in Go would otherwise replace those bytes and accept the document, so two invalid inputs could share one digest. The vector file is itself JSON and cannot hold an invalid UTF-8 input; both oracles test those bytes directly. Object keys sort by UTF-16 code unit.
