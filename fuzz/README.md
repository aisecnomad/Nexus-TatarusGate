# Fuzz targets

Twelve [libFuzzer](https://llvm.org/docs/LibFuzzer.html) targets drive the
code that first touches untrusted bytes. Every target parses or validates
under the same `Limits` the gateway applies; a crash, a hang or a stack
overflow is a finding, a clean refusal is not.

| Target | Crate under test | Surface |
| --- | --- | --- |
| `fuzz_canon_parse` | `tatarus-canon` | Parse arbitrary bytes as JSON, canonicalise, and check the canonical form is a fixed point (RFC 8785) |
| `fuzz_schema_compile` | `tatarus-schema` | Compile arbitrary JSON as a tool-argument schema; attacks the compile bounds |
| `fuzz_schema_validate` | `tatarus-schema` | Validate arbitrary JSON against a fixed, awkward schema; attacks the bounded-work accounting (known limit S1) |
| `fuzz_mcp_sse` | `tatarus-mcp` | Feed arbitrary bytes to the SSE stream parser and close the stream |
| `fuzz_mcp_request` | `tatarus-mcp` | Classify arbitrary HTTP headers and JSON-RPC request bodies across MCP eras, verify mirrored headers, and exercise forwarding/filtering |
| `fuzz_mcp_response` | `tatarus-mcp` | Parse arbitrary bodies as tool-call responses in every declared content type |
| `fuzz_extproc_peer_cert` | `tatarus-extproc-server` | Parse URL-encoded forwarded PEM certificates and X.509 leaf DER (`peer::read_forwarded_certificate`, `read_leaf_der`) |
| `fuzz_extproc_proto` | `tatarus-extproc-server` | Decode hand-written Envoy `ext_authz` and `ext_proc` protobuf frames (`CheckRequest`, `ProcessingRequest`, responses) |
| `fuzz_token_verify` | `tatarus-token`, `tatarus-crypto` | Verify compact JWS delegation tokens (`verify`), decode/round-trip `DelegationClaims`, and parse strict DSSE envelopes |
| `fuzz_wal_record` | `tatarus-wal`, `tatarus-crypto` | Parse canonical WAL DSSE envelopes (`WalRecord::from_envelope`) and all six typed WAL statement payloads (`Statement::parse`) |
| `fuzz_inspection_fast_path` | `tatarus-inspection` | Screen untrusted text through stealth-Unicode normalization, fast-path scanners, spotlighting marker stripping (fixed-point check), streaming link/secret filter, tool-call delta buffer, and fail-closed auditor parser |
| `fuzz_registry_envelope` | `tatarus-registry` | Pin MCP tool definitions (`pin_tool_definition`, `pinned_members` idempotency) and decode/validate/lint `RegistryFile` documents |

The fuzz crate is deliberately its own workspace: the targets build on a
pinned nightly (`nightly-2026-12-06`) with sanitizer instrumentation, which
the main workspace does not pin, and nothing in it ships in a release.
`libfuzzer-sys` is exact-pinned and the lock file is committed, like every
other dependency in this repository.

Verified CI calls `.github/workflows/fuzz.yml` for a required smoke run of
all twelve targets for 10 seconds each on every change. The same workflow also
runs standalone confirmation campaigns for 60 seconds per target when the
targets or fuzzed crates change, and 300 seconds per target weekly. These
longer campaigns remain advisory. A smoke failure fails the required Verified
CI aggregate; short runs are regression checks, not exhaustive coverage.

Run a target locally:

```bash
rustup toolchain install nightly-2026-12-06 --profile minimal
cargo install --locked --version 0.13.2 cargo-fuzz
cargo +nightly-2026-12-06 fuzz run fuzz_canon_parse -- -max_total_time=60
```

Crash artifacts are written to `fuzz/artifacts/` (never committed); the
fuzzer prints the reproduce and minimise commands for each one. Baseline seed
inputs live under `fuzz/corpus/<target>/seed-*` while libFuzzer-generated
mutations remain untracked. Please report a genuine crash through
[SECURITY.md](../SECURITY.md) rather than a public issue.
