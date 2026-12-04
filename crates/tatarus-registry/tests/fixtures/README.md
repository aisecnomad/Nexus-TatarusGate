# Test fixtures

## tool-definition-rfc8785-jcs-v2.json

The 14 test vectors of the tool-definition hash scheme `rfc8785-jcs-v2`, copied
without modification from the reference AgentBOM tool. Each vector has the
members of a tool definition, the exact canonical JSON text that is hashed, and
the expected digest. `tests/suite/pin_vectors.rs` checks both the text and the
digest of every vector.

- Source repository: <https://github.com/aisecnomad/nexus-symbiote>
- Path in that repository: `tests/vectors/tool-definition-rfc8785-jcs-v2.json`
- Commit: `76c28bebd417f8ea55000740bf7dd1e762b40a1a`
- Licence: MIT, Copyright (c) 2026 Emmanuel Dahunsi (AISecNomad)
- SHA-256 of the file: `f736e12f561918cf49a53b6cad36c57ea417707a8a90b536b1cfd0beacac474c`

The vectors say about themselves that changing an expected value changes
stored fingerprints and therefore needs a new profile version. If the reference
tool publishes a new profile, add a new file here; do not edit this one.

## symbiote-tool-pins-vectors.json

The 27 descriptor cases of the shared contract of tool pins, copied without
modification from PR 12 (`tests/fixtures/contracts/symbiote-tool-pins/vectors.json`
at commit `388e0c888609402141d1ff94967239de0ef58394`). Each case has a
descriptor and either the digest the pinned reference release computes or the
fact that it refuses the descriptor. The file records its source: Nexus-Symbiote
at `76c28bebd417f8ea55000740bf7dd1e762b40a1a`, function
`nexus_symbiote.runtime.tool_definition_digest`.

- SHA-256 of the file: `791cbabc22b98d6de2a198f345a138ca1c3854488c57701ed148c7f37dfc3580`,
  equal to PR 12's `SHA256SUMS`. `tests/suite/contract_replay.rs` checks it.
- `tests/suite/contract_replay.rs` replays every case. The Registry agrees with
  the contract on 26. The one difference, `description-null`, is the one ledger
  decision V10 keeps on purpose (see `docs/adr/0019-unsupported-tool-members.md`).
- This is a second home for a file that has one in PR 12. When PR 12 merges,
  point the test at the shared file and delete this copy, so that the contract
  has one home.
