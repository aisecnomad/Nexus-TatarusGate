# Fuzz targets

Eleven [libFuzzer](https://llvm.org/docs/LibFuzzer.html) targets drive the
code that first touches untrusted bytes. Every target parses or validates
under the same `Limits` the gateway applies; a crash, a hang or a stack
overflow is a finding, a clean refusal is not. The targets added for the
hand-written parsers also assert what the code promises (round trips, and
that verification never accepts what parsing refused), so a failed
assertion is a finding too.

| Target | Crate under test | Surface |
| --- | --- | --- |
| `fuzz_canon_parse` | `tatarus-canon` | Parse arbitrary bytes as JSON, canonicalise, and check the canonical form is a fixed point (RFC 8785) |
| `fuzz_schema_compile` | `tatarus-schema` | Compile arbitrary JSON as a tool-argument schema; attacks the compile bounds |
| `fuzz_schema_validate` | `tatarus-schema` | Validate arbitrary JSON against a fixed, awkward schema; attacks the bounded-work accounting (known limit S1) |
| `fuzz_mcp_sse` | `tatarus-mcp` | Feed arbitrary bytes to the SSE stream parser and close the stream |
| `fuzz_mcp_request` | `tatarus-mcp` | Classify arbitrary HTTP headers and JSON-RPC request bodies across MCP eras, verify mirrored headers, and exercise forwarding/filtering |
| `fuzz_mcp_response` | `tatarus-mcp` | Parse arbitrary bodies as tool-call responses in every declared content type |
| `fuzz_jws_compact` | `tatarus-crypto` | Split and verify compact JWS tokens and read JWKs: tokens are edited from RFC 7515/8037 vectors, the RS256 fixtures in `crates/tatarus-crypto/tests/fixtures/rs256/` and freshly signed ones, and checked against a reference base64url decoder, a reference header policy read with `tatarus-canon`, and the keys' own signature checks |
| `fuzz_crypto_der` | `tatarus-crypto` | Decode DER ECDSA (ES256) signatures, PKCS#8 and SPKI key encodings, and P-256/Ed25519 points, against a strict reference DER decoder and P-256 curve arithmetic: only the one canonical spelling of a valid signature verifies |
| `fuzz_dsse_envelope` | `tatarus-crypto`, `tatarus-wal` | Parse, verify and re-serialise DSSE envelopes and WAL records against reference PAE, base64 and envelope-shape checks; a resolver is called once per signature and only after the envelope's shape is accepted |
| `fuzz_wal_framed_log` | `tatarus-wal` | Write fuzzed segment files (CRC-valid, corrupt, torn, oversized and stray frames) and open, recover, read and append through `FramedLog`, against a reference model of the frame format; uses a scratch directory under `/dev/shm` (or the temporary directory) that each run removes, except after a failure, which leaves it for inspection |
| `fuzz_inspection_stream` | `tatarus-inspection` | Stream text through `StreamFilter` in fuzzed chunks under fuzzed route settings and compare with `scan_whole_tool_result`; also checks that `normalize_url` is idempotent and finds the same host as `http::Uri`, and that `ToolCallDeltaBuffer` releases only the exact, strictly valid call |

The fuzz crate is deliberately its own workspace: the targets build on a
pinned nightly (`nightly-2026-12-06`) with sanitizer instrumentation, which
the main workspace does not pin, and nothing in it ships in a release.
`libfuzzer-sys` is exact-pinned and the lock file is committed, like every
other dependency in this repository.

`.github/workflows/fuzz.yml` runs short confirmation runs when the targets
or the fuzzed crates change, and a longer weekly campaign. It also runs the
controller's Go native fuzz test for DSSE envelopes (`FuzzEnvelope` in
`controller/internal/dsse`), for 60 s on a pull request and 300 s weekly,
and it checks that its `pull_request` paths name every crate and Go package
the targets compile. Verified CI remains the merge gate; this workflow is
not a required check.

Run a target locally:

```bash
rustup toolchain install nightly-2026-12-06 --profile minimal
cargo install --locked --version 0.13.2 cargo-fuzz
cargo +nightly-2026-12-06 fuzz run fuzz_canon_parse -- -max_total_time=60
```

Each target has a `-max_len` in `.github/workflows/fuzz.yml` sized to its
crate's limits; pass the same value locally. The Go test runs from
`controller/` with
`go test ./internal/dsse -run '^$' -fuzz '^FuzzEnvelope$' -fuzztime 60s`
and writes any failing input under `internal/dsse/testdata/fuzz/`.

`fuzz_inspection_stream` is built in CI but not run there yet. It asserts
that `normalize_url` is idempotent, and it is not: `"a://b? #"` normalises
to `"a://b/? "`, which normalises to `"a://b/?"` (finding F-1, reported on
the coordination ledger). The change that fixes `normalize_url` adds the
target to the workflow's run list.

Crash artifacts are written to `fuzz/artifacts/` (never committed); the
fuzzer prints the reproduce and minimise commands for each one. Please
report a genuine crash through [SECURITY.md](../SECURITY.md) rather than a
public issue.
