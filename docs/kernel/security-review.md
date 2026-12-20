# Security review of the Rust kernel workspace

This page records an adversarial review of the eleven crates under `crates/`:
what was looked at, what was found, what was changed and what was not looked
at. It covers the supply chain, secrets in logs and `Debug` output, panics and
unbounded work on untrusted input, and the boundaries between crates. It does
not cover the services, the gateway or the control plane, because this branch
does not contain them. Where this page and the code disagree, the code is
right: fix the page.

**Verdict for the kernel crates: ship.** Nothing found lets untrusted input
bypass a decision, leak a key or exhaust a process in the code that exists.
The first version of this page set two conditions, and both are met on this
branch: a dependency gate (finding 1, with its workflow, which has not yet run
on GitHub) and HTTP/2 flood limits that are set in this code and tested
(finding 3). A third finding, added later, is also closed: the JWS primitive
did not check the header's `alg` (finding 8). What remains is outside the
crates: nothing calls the new verifier yet, and the services and the gateway
that would are not built here.

How the evidence is labelled: **verified** means a command was run in this
container and its output read; **read** means the source was read and nothing
was run; **inferred** means a conclusion drawn from the two. Dates are
2026-12-04 unless stated. The tree was `3c1e289` plus the test added below.

## Findings, most important first

**[Medium | High] 1. No dependency gate ran on this branch (closed here)**
- Where: the workspace root. There is no `deny.toml` on this branch and no
  advisory, licence or source check in `.github/workflows/rust-workspace.yml`.
  The branch of `zealous-bardeen` carries a `deny.toml` and a `supply-chain`
  job; they are not merged here.
- Attack: a maintainer or a dependency update brings in a yanked crate, a
  crate with a published advisory, a git or non-crates.io source, a
  copyleft licence, or a second TLS or cryptography stack, and every check
  stays green. The workspace pins all 24 direct third-party versions with `=`
  and `Cargo.lock` holds a checksum for each of the 248 registry packages
  (verified), but a pin does not say whether the pinned version is still safe.
- Evidence (verified): `cargo-deny` 0.22.3 run on this tree with the policy
  from `zealous-bardeen`'s branch (`deny.toml` at their `origin` head) reports
  `advisories ok, bans ok, licenses ok, sources ok`, against the RustSec
  database at `7a3b44c` (committed 2026-12-03). It warns about three crates
  present in two versions each: `itertools`, `syn` and `unicode-width`, all
  pulled in by `cedar-policy`. All 248 packages come from the crates.io index;
  there are no git sources. Their policy has no ban list.
- Fix now: merge their `deny.toml` and job with the ban list below, which I
  ran on this tree (`bans ok`) and also on a copy in which
  `rustls-webpki` was given its `ring` feature (`error[banned]: crate
  'ring = 0.17.14' is explicitly banned`). Structural: also run
  `cargo deny check advisories` on a schedule, because a new advisory against
  an unchanged lockfile breaks no pull request.
- Verify: the second run above is the test. In CI, `cargo deny --locked check`
  must pass on `main` and fail on a branch that enables the feature.
- Done: `deny.toml` is byte-identical to the one on `zealous-bardeen`'s branch
  at `5615a39`, which already carries the ban list below, so the two merge
  without a conflict. `.github/workflows/supply-chain.yml` runs
  `cargo deny --locked --all-features check advisories bans licenses sources`
  when a manifest, the lockfile or the policy changes, and every Monday. The
  tool is built from crates.io at `--version 0.22.3 --locked`, and the job uses
  no third-party action. Verified here with cargo-deny 0.22.3: on this tree,
  `advisories ok, bans ok, licenses ok, sources ok`, with the same three
  duplicate-version warnings; on a scratch copy in which `rustls-webpki` was
  given its `ring` feature, `error[banned]: crate 'ring = 0.17.14' is
  explicitly banned` and `bans FAILED`. On GitHub, the `Supply chain` workflow
  finished `success` for `3bf191e`, with its install and policy steps. The
  weekly run starts only once the file is on the default branch. cargo-deny is pinned by version, not by hash, so a yanked or
  replaced release would change what runs; I judged that cheaper than an
  action whose commit I cannot check from this session.
- Maps to: OWASP LLM03 (supply chain), CWE-1104 (unmaintained components),
  CWE-829.

```toml
# Add to the [bans] section of deny.toml. Tested with cargo-deny 0.22.3.
# One cryptography provider (aws-lc-rs, reached through tatarus-crypto and
# rustls) and no ambient trust: the trust bundle is the only root.
[[bans.deny]]
crate = "ring"
reason = "one cryptography provider: aws-lc-rs"
[[bans.deny]]
crate = "openssl"
[[bans.deny]]
crate = "openssl-sys"
[[bans.deny]]
crate = "native-tls"
[[bans.deny]]
crate = "rustls-native-certs"
reason = "ambient trust: the trust bundle is the only root"
[[bans.deny]]
crate = "webpki-roots"
reason = "ambient trust: the trust bundle is the only root"
[[bans.deny]]
crate = "reqwest"
reason = "brings its own TLS, proxy and redirect behaviour; use tatarus-net"
```

**[Low | High] 2. `ring` is in `Cargo.lock` though nothing compiles it (guarded here)**
- Where: `Cargo.lock`, as a dependency of `rustls-webpki`.
- Attack: none today. `rustls-webpki` lists `ring` as an optional dependency,
  and Cargo records optional dependencies in the lockfile whether or not a
  feature turns them on. A tool that reads the lockfile and not the build
  graph (a lockfile scanner, a software bill of materials built from it)
  reports `ring 0.17.14` as part of the product. A later change that adds the
  `ring` feature to `rustls-webpki` would put a second cryptography provider
  into the gateway without touching `tatarus-crypto`.
- Evidence (verified): `cargo tree -i ring --target all -e all` prints
  `nothing to print`, so no target and no dependency kind reaches it. The ban
  in finding 1 fails the build when it is reached.
- Fix: the ban. Note the false positive in the bill of materials: build it
  from `cargo metadata` or `cargo tree`, which follow features.
- Verify: as for finding 1.
- Maps to: CWE-1104.

**[Low | Medium] 3. The HTTP/2 reset-flood limits were library defaults (closed here)**
- Where: `crates/tatarus-net/src/server.rs`, `http2_builder`. It set the
  header list size, the concurrent stream count and the keep-alive; it did
  not set `max_pending_accept_reset_streams` or `max_local_error_reset_streams`.
- Attack: a client opens streams and resets them faster than the server
  accepts them (the "rapid reset" pattern), or provokes protocol errors that
  each cost the server a reset, to hold CPU and memory without ever holding
  100 streams open.
- Evidence: the locked `h2` is 0.4.21. In its source the defaults are 20
  streams reset by the peer and not yet accepted, and 1,024 resets the server
  sent because of the peer's errors (`hyper` 1.13.0 sets the same 1,024 itself;
  read), so the pattern was bounded. Nothing in this repository fixed those
  numbers and no test sent a flood. The RustSec database holds no advisory
  against `h2` 0.4.21 (verified, finding 1).
- Fix (done): both are now constants in `server.rs`, set on the builder, at the
  values that were already in force (20 and 1,024), so behaviour does not
  change and a later change of a library default cannot raise them. Two tests in
  `tests/loopback/adversarial.rs` speak HTTP/2 by hand over the mutual-TLS
  connection, with no new dependency:
  `an_http2_peer_that_cancels_streams_faster_than_they_are_accepted_is_closed`
  writes 1,000 `HEADERS` + `RST_STREAM` pairs in one write, and
  `an_http2_peer_that_provokes_a_reset_for_every_request_is_closed` writes 3,000
  requests with no `:path`. Both pass (verified). Observed on the current limits:
  the first ends in a `GOAWAY` with error `ENHANCE_YOUR_CALM` (11) with no
  handler call; the second receives exactly 1,024 `RST_STREAM` frames, then the
  same `GOAWAY`. A third test,
  `an_http2_peer_that_never_ends_a_header_block_is_closed`, sends `HEADERS`
  with no `END_HEADERS` and then up to 4 MiB of `CONTINUATION` frames: the
  server answers `GOAWAY ENHANCE_YOUR_CALM` in about 0.03 s with no handler call.
- Verify: raising either constant to 1,000,000 makes exactly the matching test
  fail (verified, one mutant each). Setting the builder's header list size to
  `u32::MAX` makes the third test fail: the connection then ends only at the
  10-second first-request timeout, with `GOAWAY NO_ERROR` (verified). What the tests do not detect: deleting the
  two builder calls, because the library defaults are the same numbers. They
  detect a limit that is too high, not a limit that is unset today. Whether 20 and
  1,024 are the right numbers for this service was not measured.
- Maps to: OWASP LLM10 (unbounded consumption), CWE-770.

**[Low | High] 4. The identity parsers had no property tests (closed here)**
- Where: `tatarus-core`, `SpiffeId::parse` and `ResourceUri::parse`. The first
  names the caller and the second names the audience of a token; both are then
  compared as exact strings, so each must accept one spelling of a name.
- Attack: a second spelling that one parser accepts and another reads
  differently (a dot segment, an upper-case host, a host written as an
  address such as `0x7f.1`, `2130706433` or `0xa9fea9fe`) would be a second
  principal or an audience that points at loopback or the cloud metadata
  service.
- Evidence (verified): the parsers were already strict and their 45 unit tests
  passed. The new `crates/tatarus-core/tests/identifier_properties.rs` adds
  seven tests: a SPIFFE grammar oracle written from the specification and
  compared in both directions on 4,096 generated strings per run; soundness
  properties for resource URIs (an accepted URI is one canonical spelling and
  never an address, judged by a model of how `inet_aton` reads a host and by
  the rule that a host ending in a number is read as one); the exact length
  limits; a list of known addresses; and a check that the generators reach
  both accepted and refused names, because a property that only sees garbage
  proves nothing. A mutation check (nine single-edit mutants of the two
  parsers) killed eight; the ninth removes a trailing-slash check that the
  empty-segment check already makes redundant, so it changes no behaviour.
- Fix: the test file, and `proptest` as a development dependency of
  `tatarus-core` (one line in its `Cargo.toml` and one in `Cargo.lock`; the
  crate is already locked).
- Verify: `cargo test -p tatarus-core --test identifier_properties`.
- Maps to: CWE-20, CWE-918 (a host that is an address).

**[Low | High] 5. A test of mine did not test what its comment said (closed here)**
- Where: `crates/tatarus-mcp/src/jsonrpc.rs`,
  `duplicate_members_are_refused_at_every_depth`. Two of its inputs were
  written as "a duplicate hidden behind an escape" and were byte-identical to
  the plain duplicate cases next to them.
- Attack: none. The parser was right and the test passed. The risk is a reader
  who relies on "the MCP parser is tested against a member that repeats under a
  `\u` escape" when no test sent one.
- Evidence (verified): with real escapes (`"\u006dethod"`, `"\u006eame"`) the
  test passes, so the code did refuse them. A scan of the tests of the eleven
  crates for the same pattern (one literal bound to different names in one
  function) found no other case; that is a heuristic over text.
- Fix (done): the two inputs now contain an escape.
- Verify: `cargo test -p tatarus-mcp duplicate_members_are_refused_at_every_depth`.
  I did not mutate the parser to see this test fail without its escape handling.
- Maps to: CWE-1164 (irrelevant code) is the nearest; this is a test-quality finding.

**[Info | High] 6. Build-time code execution**
- Where: the dependency graph for `x86_64-unknown-linux-gnu`, which has 192
  third-party packages (verified with `cargo tree` and `cargo metadata`).
- Attack: a build script or a procedural macro runs on the machine that
  builds, with that machine's credentials. A compromised release of any of
  them would run code in CI and on every developer machine.
- Evidence (verified): 25 packages in that graph have a build script and 16
  are procedural macros. Only three build native code: `aws-lc-sys` (needs
  CMake and a C compiler; it builds the AWS-LC library from the source it
  ships), `psm` and `stacker` (a small assembly stub; both reached through
  `cedar-policy`). The workspace's own crates have no build scripts and no
  `unsafe` (`unsafe_code = "forbid"`, verified by the build).
- Fix now: keep exact `=` pins, `--locked` in CI (already in the workflow) and
  the checksums in `Cargo.lock`; build in a CI job that has no secrets (the
  workflow's `permissions` is `contents: read`, read). Structural: a
  `cargo vet` or `cargo-crev` record for the 40 packages that run code at build
  time (25 build scripts and 16 procedural macros, one of which is both), and a hermetic build with no network after fetch. Not done here.
- Verify: `cargo metadata --locked --offline` and count targets of kind
  `custom-build` and `proc-macro`.
- Maps to: OWASP LLM03, CWE-1357.

**[Info | Medium] 7. A host may be written in Punycode**
- Where: `ResourceUri::check_host`. It accepts `xn--` labels, since they are
  lower-case letters, digits and hyphens.
- Attack: an approval screen that shows the host decoded could show a name
  that looks like another. This does not change what is authorised: an
  audience is compared as the exact string.
- Evidence (read): no code path decodes Punycode in this workspace.
- Fix: whoever renders an approval must show the ASCII form.
- Maps to: CWE-1007.

**[Medium | High] 8. The JWS primitive did not check the header's `alg` (closed here)**
- Where: `tatarus_crypto::jws::verify_compact`. Its documentation told the
  caller to check that the header names the key's algorithm. Nothing on this
  branch did, and `DEL-012` says a token whose header names another algorithm,
  a symmetric algorithm or `none` is refused.
- Attack: the algorithm cannot be confused. The key's own algorithm is the
  only one tried, and the module has no MAC and no unsigned mode. What was
  possible is a disagreement: a token that is genuinely signed and whose header
  says `none`, `HS256` or another key's algorithm verified here, while any
  verifier that honours the header refuses it, or the reverse. An outsider
  cannot start this, because it takes a signing key; a signer that is
  compromised or too trusting can. A header with a repeated `alg` is worse: a
  parser that keeps the first member and one that keeps the last check
  different algorithms.
- Evidence (verified): a test signs a token with the header `{"alg":"none"}`
  under an ES256 key; `verify_compact` accepts it. Six single-edit mutants of the
  new verifier (no `alg` comparison, `crit` ignored, a repeated `alg` allowed,
  a case-insensitive comparison, the header decided before the signature, and
  Ed25519 accepting `ES256`) each fail a named test.
- Fix (done): `verify_compact_pinned` checks the signature first, and only then
  reads the authenticated header. It requires one `alg`, as a string, spelled
  as JOSE spells the key's algorithm (`ES256`; `EdDSA` or `Ed25519`),
  refuses a repeated `alg` or `crit` however it is written, including with a
  `\u` escape, and refuses any `crit`, because this module understands no
  extension (RFC 7515 section 4.1.11). `verify_compact` is unchanged, so no
  other branch breaks.
- Structural fix (done): `verify_compact` is private to `tatarus-crypto`
  (`pub(crate)`), and `tatarus-token` verifies through
  `verify_compact_pinned_low_s`. No crate outside `tatarus-crypto` can call the
  check that does not read the header, so the residual risk recorded here, a
  caller that picks the unpinned function, no longer exists.
- Verify: `cargo test -p tatarus-crypto --lib jws`; the seven tests are listed
  under `DEL-012` in `docs/traceability/evidence.md`.
- Maps to: CWE-347; RFC 8725 section 3.1.

## Second review, 2026-12-19

A second adversarial pass over the crates that hold the trust decisions:
`tatarus-token` and `tatarus-edge-auth` (tokens and proofs), `tatarus-crypto`
and `tatarus-trust` (keys and signatures), `tatarus-net` and `tatarus-policy`
(transport and decisions), `tatarus-canon` and `tatarus-schema` (what is
parsed). Four reviewers read the code without running it, each with the
same brief: find a way for untrusted input to bypass a decision, leak a
secret, or exhaust a process, and name the line. Every finding below was
then checked against the code by the author of this section, and each that
was fixed has a test named after it. The tree was the parent of the commit
that adds this section. Nothing Critical, High or Medium was found.

| # | Severity | Where | Finding | Done |
| --- | --- | --- | --- | --- |
| R2-1 | Low | `tatarus_crypto::keystore` | The software key store checked a file's mode but not its owner, so a store that another account owns and keeps at mode 0600 was read. | Fixed: the owner must be the process's effective user (`KeyStoreError::NotOwned`). Pinned by `a_store_that_belongs_to_another_account_is_refused_before_a_key_is_read`. Verified. |
| R2-2 | Low | `tatarus_token::mint::Plan::bind` | The operation envelope a token carries was not compared with the dispatch intent the spend reserved under: a service that bound a token to one dispatch could reserve for another. The service's own check made this unreachable from outside; the library did not enforce it. | Fixed: the envelope's `operation_id` must be the spend's operation and its `request_digest` the intent's (`IntentField::Operation`, `IntentField::Request`). Pinned by `the_envelope_a_token_carries_must_be_for_the_operation_and_request_of_its_intent`. Verified. |
| R2-3 | Low | `tatarus_edge_auth::state::MemoryProofReplay` | The default per-principal share of the replay store was 10,000 whatever the capacity, so about a hundred principals, or one attacker with a hundred users' tokens, could fill a 1,000,000-proof store and turn every later proof from anyone into `503`. | Fixed: the default share is `capacity / 256`, clamped between 64 and 10,000 (`fair_share_per_principal`), so at any capacity of at least 16,384 (including the 1,000,000 default) fewer than 256 principals cannot fill the store, and one at its share is told `429` while the rest are served. Pinned by `the_default_per_principal_share_cannot_fill_the_store_with_few_principals` and `fair_share_per_principal_bounds_floor_and_ceiling`. Verified. |
| R2-4 | Low | `tatarus_canon::DecodeError::Mismatch` | The error quoted up to 160 escaped characters of `serde`'s message, which quotes member names and values of the document being decoded, so a secret in the wrong field reached logs and receipts. | Fixed: the error carries no text from the document. Pinned by `a_decode_error_never_quotes_the_document`. Verified. |
| R2-5 | Low | `tatarus_canon::to_value`, `from_serde_json` | A double from 2^53 up to 10^21 was written as plain digits that `parse` refuses (V9), so a signer or JSON bridge could make bytes no verifier of this crate reads. | Fixed: both `to_value` and `from_serde_json` refuse the double (`EncodeError::IntegerOutOfRange`). Pinned by `to_value_refuses_a_double_that_parse_would_refuse_when_written` and `serde_json_conversions_are_exact_and_apply_the_number_rules`. Verified. |
| R2-6 | Low | `tatarus_net::client` | The HTTP client left the response-head limits at `hyper`'s defaults, while the server sets its request-head limits explicitly. | Fixed: HTTP/1.1 pinned at `MAX_RESPONSE_HEADER_BYTES` (32 KiB via both `max_header_size` and `max_buf_size`) and 100 headers; HTTP/2 pinned at `MAX_HTTP2_HEADER_LIST_BYTES` (16 KiB, matching `hyper`'s tighter default without loosening it). Pinned by `oversized_response_headers_are_refused_on_http1_and_http2`. Verified. |
| R2-7 | Info | `tatarus_net::uds::create_staging` | The staging directory a socket is created in had a predictable name (pid and attempt), so another user of the directory could pre-create all sixteen and stop a bind. Denial only: creation of an existing name failed closed. | Fixed: six random bytes in the name. Pinned by `pre_created_staging_names_do_not_stop_a_bind`. Verified. |
| R2-8 | Info | `tatarus_token::signed::HeaderIn` | The token header was read with a derived `Deserialize`, which also accepts a positional array; the JWS layer refused it first, so the profile leaned on another layer. | Fixed: the header is read from an object only, with nothing after it. Pinned by `an_array_header_is_refused_by_this_profile_not_only_by_the_jws_layer`. Verified. |
| R2-9 | Info | `tatarus_crypto::jws` | The module documentation said `verify_compact_pinned` does not read the header; it does, and the sentence invited a caller to add a check of its own. Finding 8 above still calls the crate-private `verify_compact` a structural fix not done; it is done. | Both corrected by pull request 503, which this review defers to for the files the two changes share. Read. |
| R2-10 | Info | `tatarus_crypto::pinned::PinnedKey::select` | A key without a `kid` beside named keys is never selected. Fails closed. | Documented and pinned by `an_unnamed_key_beside_a_named_one_is_never_selected`; known limit C2. |
| R2-11 | Info | `tatarus_crypto::keymanager::derive_user_handle` | The user handle keeps 64 bits of the derivation. | Known limit C3. |
| R2-12 | Info | `tatarus_net::tls` | A leaf without an Extended Key Usage extension is accepted for either role (`webpki` default). | Known limit N8. |
| R2-13 | Info | `tatarus_net::server` | HTTP/2 flow-control windows are `hyper`'s defaults. | Known limit N9, with the memory formula. |
| R2-14 | Info | `tatarus_edge_auth::gate` | `htu` is compared with the route endpoint, not the request target. | Known limit E8. |
| R2-15 | Info | `tatarus_edge_auth::config` | 60 s default clock leeway. | Known limit E9. |
| R2-16 | Info | `tatarus_schema` | The alias rule reaches nested objects only in branches that are evaluated. | Documentation qualified; known limit S8. S1 corrected: `enum` comparisons are charged. |

Not done in this pass: no fuzzing, no mutation testing, nothing run against a
deployed edge. The reviewers read the source; the author ran the tests named
above and the full workspace gates (`cargo fmt --check`, `cargo clippy
--workspace --all-targets -- -D warnings`, `cargo test --workspace`, the
Python suites). The six `ledger::tests` in `tatarus-extproc-server` that
refuse a root peer cannot pass in a container that runs as root; they are
unchanged and pass in CI.

## Examined, and nothing found

Each line says how far the check went. None is a proof.

| Question | Result | Evidence |
|---|---|---|
| Can a panic on untrusted input abort the process? Release builds use `panic = "abort"` and `overflow-checks = true`, so one would end the gateway. | No path found. `unwrap`, `expect`, `panic`, `indexing_slicing`, `unreachable`, `todo` and casts are denied in library code, and `arithmetic_side_effects` is a warning that CI turns into an error. | Verified: clippy `-D warnings` passes. Only two `#[allow(clippy::arithmetic_side_effects)]` exist in all library code, both on date arithmetic with inputs that are bounded before the call (`civil_from_days` takes at most an `i64` of milliseconds divided by 86,400,000; `seconds_since_epoch` takes a checked date of at most four digits). |
| Panicking standard calls that clippy does not lint. | The three `split_at` calls take an index from `find` or a fixed-size array; the `copy_from_slice` calls follow a length check or a `split_at_mut_checked`; `drain(..n)` takes `n` from a count of the same buffer. No `chunks(0)`, `step_by`, `from_secs_f64` or `Duration` subtraction. | Read, by a scan of non-test code for 13 patterns. |
| Allocation sized by an untrusted length. | None unbounded. A log frame's length is checked against `max_record_bytes` (at most 4 GiB by type, 1 MiB by default, and the option is validated) before the buffer grows; an HTTP body is read in chunks against a limit and reserves at most a fixed initial capacity; the SSE reader bounds event, stream, event count and event-type size; key and certificate files are read through `take(limit)`. | Read. The SSE and body limits have named tests. |
| Secrets in `Debug`, logs or error text. | Every type that holds key material has a hand-written `Debug` that prints `[redacted]` or a length: `Secret`, `HmacKey`, `SigningKey`, `SealingKey`, `SoftwareKeyStore`, `RootSigner`, `WorkloadIdentity`, `IdentitySource`, `IssuedIdentity`, `DevCa`, `SessionId`, `ApprovalLink`, `ForwardRequest`, `Continuation`. Key files are read into `Zeroizing` buffers and the development authority's key PEM is a `Zeroizing<String>`. | Read, plus a scan for types that derive `Debug` while holding one of these; the seven it listed contain only types with hand-written `Debug`, or identifiers (`MintRecord` holds a `jti`, not a token). The scan matches names, so a secret held under another name would be missed. |
| Can a development-only crate reach a production binary? | No. `tatarus-devpki` is a `[dev-dependencies]` entry of `tatarus-net` and `tatarus-wal` and nothing else. | Verified from `cargo metadata`. |
| Is a connection verified for one server reused for another? | No. The client's pool is keyed by the destination, which includes the expected server identity, and a test covers two destinations that differ only in it. | Read, with the named test. |
| Does an evaluation error in a policy allow a request? | No. An error in a floor rule, a team rule or an approval rule is a deny. | Named tests in `crates/tatarus-policy/tests/errors_deny.rs`. |
| Is a number written at 2^53 or more read differently by the parser and by policy? | No. The rule is in `docs/kernel/status.md`. | Verified there. |

## What was not done

- No coverage-guided fuzzing. The parsers have property tests and, for
  `tatarus-canon`, a differential run of 645,388 inputs against the Go
  package; none of that is a fuzzer.
- The network attacks run against a listener are the reset floods and the
  endless header block of finding 3, and three more that found no defect: a
  `PING` flood and a `SETTINGS` flood from a peer that reads nothing (the
  server stops reading after the socket buffers, about 7 MiB, and holds no
  queue), the same two from a peer that reads (one acknowledgement per frame,
  and a later request is still served), and 20,000 empty `DATA` frames
  (closed with `ENHANCE_YOUR_CALM`). Not run: a slow read of a response body,
  `SETTINGS` with extreme values, and `WINDOW_UPDATE` and `PRIORITY` floods.
  The tests pin the behaviour of the pinned `hyper` and `h2`; they cannot
  mutate either, so they guard an upgrade and not this repository's code.
  The process's resident memory grew by at most 1 MiB in the unread runs
  (14 to 15 MiB), measured in the exploration and not asserted by the tests,
  because it is too noisy under parallel tests. That the answers wait in the
  kernel's buffers and not in the process is inferred from that and from the
  stall. The flooding peer is already an authenticated workload, so these are
  limits on cost, not on access.
- The advisory check is a snapshot: the database at `7a3b44c` and the lockfile
  at this commit. It says nothing about tomorrow, and it does not find an
  undisclosed flaw. The code of the 192 third-party packages was not read.
- Nothing here is a reproducible-build check, a signature check on the
  dependencies or a check of the toolchain's own provenance.
- The weekly schedule of the supply-chain workflow has not fired, because a
  schedule runs only from the default branch.
- The scans in the table are heuristics over source text. They show where to
  look, and they do not prove that a pattern is absent.

## Reproduce

```bash
cargo install cargo-deny --locked          # 0.22.3 was used
cargo deny --locked --all-features check advisories bans licenses sources   # deny.toml
cargo tree -i ring --target all -e all     # prints "nothing to print"
cargo test -p tatarus-core --test identifier_properties
cargo test -p tatarus-net --test loopback http2_peer             # the two reset-flood tests
cargo test -p tatarus-net --test loopback never_ends_a_header_block
cargo test -p tatarus-net --test loopback never_reads_cannot_make   # PING and SETTINGS, unread
cargo test -p tatarus-net --test loopback in_bulk_are_answered_once # PING and SETTINGS, read
cargo test -p tatarus-net --test loopback sends_empty_data_frames   # empty DATA frames
cargo test -p tatarus-mcp duplicate_members_are_refused_at_every_depth
cargo test -p tatarus-crypto --lib jws                            # finding 8
```
