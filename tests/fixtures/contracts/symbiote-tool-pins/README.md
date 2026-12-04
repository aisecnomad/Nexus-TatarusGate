# MCP tool descriptor pins

Each entry in `vectors.json` contains a complete MCP descriptor and its expected outcome under the `rfc8785-jcs-v2` profile. The source repository, full commit and function are recorded in the file. `SHA256SUMS` hashes its exact UTF-8 bytes, including the final newline. Verify the file with `sha256sum --check SHA256SUMS` in this directory.

For each entry, pass `descriptor` to the implementation under test. An entry with `pin` must return that exact digest. An entry with `upstream_error` must refuse the descriptor. The error string is the pinned Symbiote release's reason. TatarusGate reports `invalid_descriptor` at its HTTP boundary.

Cases cover absent and null fields, unsupported fields and types, ordering of object members and arrays, response schemas, annotations and Unicode strings. A decomposed accent and its composed spelling retain different pins. Values in this corpus are within the safe integer range.

The reference gateway replays the file in its unit suite. CI also verifies every entry using the pinned upstream package in an isolated environment. Updating a contract requires recording the new upstream revision and outcomes, updating the checksum, and reviewing the resulting fixture diff. [Pinned digest implementation](https://github.com/aisecnomad/Nexus-Symbiote/blob/76c28bebd417f8ea55000740bf7dd1e762b40a1a/src/nexus_symbiote/runtime.py#L880)
