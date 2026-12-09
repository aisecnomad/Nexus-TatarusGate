# Provenance: canonicalisation vectors (CR-18)

`vectors.json` is written by `crates/tatarus-canon/tests/canonical_vectors.rs`
when that test runs with `TATARUS_WRITE_FIXTURES=1`; without the variable the
test fails if the committed file or `SHA256SUMS` is stale. Each case states by
hand whether the strict reader accepts the document, so the file records the
cases and not only what the code does. It is authored in this repository, not
copied from another one.

Rust is the only writer. The TypeScript conformance runner
(`conformance/test/canonical-vectors.test.ts`) and the Python reference
(`reference/tests/test_canonical_vectors.py`) replay the file and must agree
with it; neither is an oracle of its own.

`SHA256SUMS` lists the digest of `vectors.json`. The Rust test checks it, and
`sha256sum -c SHA256SUMS` in this directory checks it without a toolchain.

## What a replayer does

Read each `input_hex` as bytes and apply the reader's `limits` (bytes, nesting
depth, value count). If `accepted` is false, refuse the document and report
`refusal`, one of `too_large`, `byte_order_mark`, `invalid_utf8`, `too_deep`,
`too_many_nodes`, `duplicate_key`, `number_out_of_range`, `syntax` and
`trailing_data`. If it is true, accept it and write exactly `canonical_hex`
(RFC 8785), whose SHA-256 is `sha256`; reading those bytes under the same
limits must be accepted and written unchanged.

The number rule is decision V9, `Range`: an integer up to 2^53 - 1 in magnitude
is held exactly whatever its spelling (`1.0`, `1e0` and `-0` are `1`, `1` and
`0`); every number from 2^53 up to 10^21 is refused however it is written; from
10^21 up a number is accepted only when its spelling means exactly what its
canonical form says. A replayer that cannot hold a number exactly refuses it
and never approximates.

## What these vectors do not show

They pin the Rust reader's decision on each listed document and that the two
replayers agree on them. They are a list of known hazards, not a proof that no
other hazard exists, and they say nothing about policy decisions: those are
`conformance/vectors/decisions.json`, which is still written by the TypeScript
kernel.
