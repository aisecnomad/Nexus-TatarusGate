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
