# Provenance of the Nexus-Symbiote vectors

These files are copied byte for byte from the public Nexus-Symbiote repository.
TatarusGate's tests replay them, so a pin or attestation computed by one
product verifies in the other. Do not edit them here. A change to an expected
value changes stored fingerprints and needs a new scheme version in both
products.

| File here | Source path | Source commit | SHA-256 |
|---|---|---|---|
| `tool-definition-rfc8785-jcs-v2.json` | `tests/vectors/tool-definition-rfc8785-jcs-v2.json` | `76c28bebd417f8ea55000740bf7dd1e762b40a1a` (2026-12-03) | `f736e12f561918cf49a53b6cad36c57ea417707a8a90b536b1cfd0beacac474c` |
| `attestation-inventory-v1.json` | `tests/vectors/attestation/inventory-v1.json` | `76c28bebd417f8ea55000740bf7dd1e762b40a1a` (2026-12-03) | `d49c411b3ac3fe539fa9314ad868994680c539a66e5f4935fff0a4ff2e6a42a0` |

Source: https://github.com/aisecnomad/Nexus-Symbiote (MIT licence).

One file records Symbiote's outcomes rather than copying a Symbiote file. It
is TatarusGate's shared descriptor contract from
[pull request #12](https://github.com/aisecnomad/Nexus-TatarusGate/pull/12),
byte for byte. Its `pin` values and refusals are what Symbiote's
`runtime.tool_definition_digest` returns at the commit the file names.

| File here | Source | Source commit | SHA-256 |
|---|---|---|---|
| `tool-descriptor-contract-388e0c8.json` | TatarusGate `tests/fixtures/contracts/symbiote-tool-pins/vectors.json` (#12); outcomes from Symbiote `76c28bebd417f8ea55000740bf7dd1e762b40a1a` | `388e0c888609402141d1ff94967239de0ef58394` | `791cbabc22b98d6de2a198f345a138ca1c3854488c57701ed148c7f37dfc3580` |

When pull request #12 merges, the tests should read the shared fixture and
this copy should go, so that the contract has one home.

To refresh, copy the files from a reviewed Symbiote commit, update this table,
and run `cargo test --workspace`. A reviewer checks the hashes against that
commit.
