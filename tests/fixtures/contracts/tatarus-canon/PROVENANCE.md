# Provenance: tatarus-canon contract vectors

These files are the vectors that other implementations of the JSON rules
replay: the Go differential code and the TypeScript conformance runner read
them without a Rust toolchain. They are authored in this repository, not
copied from another one.

| File | Source | How it is kept current |
| --- | --- | --- |
| `number-rule-vectors.json` | `crates/tatarus-canon/tests/fixtures/numbers/vectors.json` | A byte-identical copy. `crates/tatarus-canon/tests/contract_vectors.rs` fails if the two differ. |
| `strict-json-vectors.json` | the cases in `crates/tatarus-canon/tests/contract_vectors.rs` | Written by that test with `TATARUS_WRITE_VECTORS=1`. The test fails if the file is stale. Each case states by hand whether a strict reader accepts it, so the file records the cases and not only what the code does. |

`SHA256SUMS` lists the digest of each file. CI runs `sha256sum -c SHA256SUMS`
in this directory, so a file cannot change without its digest changing in the
same commit.

## What a replayer does

For `strict-json-vectors.json`, read each `input_hex` as bytes. If `accepted`
is false, the reader must refuse the document; the reason is not part of the
contract. If it is true, the reader must accept it and write exactly
`canonical` (RFC 8785), and reading `canonical` must be accepted and written
unchanged. `number-rule-vectors.json` has its own description in its `about`
member.

## What these vectors do not show

They show that the Rust reader decides each listed document as the table says.
They do not show that another implementation agrees: that is what replaying
them is for, and no replay of these two files has been run outside Rust. The
cases are a list of known hazards, not a proof that no other hazard exists.
