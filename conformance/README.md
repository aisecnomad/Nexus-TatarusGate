# Decision conformance

This directory is the language-neutral contract for the decisions Nexus TatarusGate
must make the same way in every enforcement point. It is Phase 0 evidence: executable
vectors, not a gateway, not a Cedar implementation, and not a claim that a control
is supported in a deployment.

The rules are the ones the architecture pins down outside the model.

- An exchange narrows. One audience, at most 60 seconds, key binding, hop budget by
  what the callee is, no tenant claim, no caller-chosen actor.
- Scope strings are not copied across audiences.
- The floor beats a team permit. An advisor cannot grant. An evaluation error is a
  deny (`policy_error`, HTTP 403). A missed advisor is HTTP 503.
- A hold is not opened when the call would still be denied.
- Zone 3 is spotlighted. Forged markers are stripped. They do not instruct.
- Approval is a digest `H` over the exact request. A different body, a reused
  assertion, a stale challenge or a wrong entry-mode code voids it. A hold
  publishes H once its approval subject exists.
- A missing taint record counts as tainted. `pass_tainted` may continue a
  low-impact call when the fast path is down, and that decision is tainted.
  It is not a clean allow.
- Cumulative totals only rise, in integer minor units. A sum that would leave
  the safe-integer range is a deny, not a wrap.
- A killed tree is refused at token verification. A stale freshness timestamp
  stops high-impact work with 503, not with a pretend allow.
- A call that was sent and not answered is `outcome_unknown` (HTTP 504), with no
  `Retry-After`.
- The dispatch WAL must be available for a high-impact or approved call.
  The reference permits an ordinary, unheld read when that WAL is unavailable.
- Every decision seals a hash-chained receipt. Rewriting the decision breaks the chain.

`npm test` in this directory runs the vectors. `conformance/vectors/decisions.json`
holds each scenario's full call and its verdict. A Rust or Go implementation
parses `input`, runs its own decision function, and compares `result`. The
parser refuses unknown keys. This decision fixture accepts safe integers. The shared wire-number contract
is covered by the V9 vectors in `tests/fixtures/contracts/jcs/`. The file is written by the
TypeScript kernel and read back as an oracle by [`test/decision-oracle.test.ts`](test/decision-oracle.test.ts);
no Rust harness reads its `input` schema yet, so Rust does not write it (CR-18).

`src/canonical.ts` is a consumer of the Rust canonical JSON rule
(`crates/tatarus-canon`, decision V9 `Range`), not a profile of its own.
[`test/canonical-vectors.test.ts`](test/canonical-vectors.test.ts) replays
`tests/fixtures/conformance/canonical/vectors.json`, which only the Rust test
`canonical_vectors.rs` writes: 105 documents covering integers at and beyond
2^53, negative zero, fractions, exponents, duplicate names, invalid UTF-8, lone
surrogates, nesting and size at the limit. `parseStrict` reads bytes with the
Rust limits and refusal kinds; `canonicalize` writes `1.0` as `1`, `-0` as `0`,
`1e21` as `1e+21`, and refuses a double from 2^53 up to 10^21 because it cannot
know which integer it stands for. Where this runner cannot hold a number
faithfully it refuses; it never approximates.

[`vectors/policy-rule-rejections.json`](vectors/policy-rule-rejections.json) contains
rules that the policy fixture decoder and the published policy rule schema must
reject before evaluation. Each entry includes an `id` and the unmodified `rule`
to pass to the decoder. The reserved keys `__proto__`, `constructor` and
`prototype` each appear at three places: on the rule itself (`rule-rejects-…`),
directly under `when` (`condition-rejects-…`) and inside one clause
(`clause-rejects-…`). Parse the file as JSON, so that `__proto__` stays an
ordinary key of the rule.

[`vectors/token-profile.json`](vectors/token-profile.json) is the Phase 0 signed
RFC 9068 ingress corpus for RMP-020. It carries public verification keys, the
registered caller and an authenticated-peer certificate fixture. Use `verify_at`
as the test clock and join the flattened JWS `protected`, `payload` and
`signature` members with dots to replay each compact token. The ES256 issuer
pins its algorithm and key ID. The RS256 refusal supplies the matching RSA
verification key and keeps the issuer's ES256 algorithm pin to exercise the
algorithm check independently. All signing keys were disposable. The reference
gateway CI lane checks each case's signature and intended change before replay
through the ingress verifier. The untrusted signer case supplies
`fixture_signer_public_key_pem` for fixture signature verification. The ingress
verifier uses the issuer pin.

The Rust workspace also verifies each accepted token against the pinned issuer
and decodes its signed `jti`, `txn` and `sub` with the kernel's identifier types.
The reference corpus uses a canonical lowercase UUID for `jti` and a `del-`
prefix followed by a canonical lowercase UUID for `txn`.

The conformance package follows the repository's MIT licence.

The architecture's Control matrix and Configuration reference were not in the
document package this work was built from. The scenario ids here belong to this
kernel. They are not release-gate ids from a missing sheet.

What this does not do: mutual TLS, SPIRE, a Cedar SMT proof, WebAuthn ceremonies,
the proxy, sandboxes, a general RFC 8785 library beyond the strict profile the
Rust vectors pin (money is still integer minor units before it is digested), or
a measured latency target. Those stay open until the workstream that owns them publishes evidence.
