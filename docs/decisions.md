# Decisions

Each entry records a choice the specification left open or ambiguous, why it was made, and what would reverse it. Open owner questions (Q-n) and settled owner decisions (D-n) are listed in [`work-packages.md`](work-packages.md) and tracked in the [Coordination Merge Ledger, issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

Format: **ADR-n: Title.** Status · Context · Decision · Consequences.

## ADR-1: Rust workspace; the Engine is a library

- **Status:** accepted.
- **Context:** the specification puts the Engine in a separate process beside each enforcement point (agentgateway fork, Envoy `ext_proc` server, sidecar, middleware daemon, hook daemon). Upstream agentgateway is Rust.
- **Decision:**
  - One Cargo workspace.
  - The Engine is a synchronous library whose dependencies are traits (`Ports`), so each enforcement point embeds the same gate logic.
  - `unsafe` is forbidden; panics, indexing and unchecked arithmetic are linted; release builds abort on panic and check overflow.
  - Dependencies are pinned exactly, so only `Cargo.lock` changes them.
- **Consequences:** the network servers are separate crates (WP-EP1, WP-EP2). They own async I/O, deadlines and the Unix-socket peer check.

## ADR-2: aws-lc-rs for all cryptography

- **Status:** accepted.
- **Context:** the specification requires a FIPS build in Release 2.
- **Decision:** SHA-256, HMAC, HKDF, Ed25519 and ES256 all come from `aws-lc-rs`. No other crypto crate is allowed. One binding means one module to name in the release notes and one cryptographic inventory.
- **Consequences:**
  - The FIPS build (WP-KM2) is a separate build with its own version pin, as the specification's *FIPS* section requires. It is not just a feature flag.
    - The workspace pins `aws-lc-rs =1.19.0`. Its `fips` feature pulls `aws-lc-fips-sys` 0.14.x, which bundles AWS-LC 4.2.0 (checked in the crate source).
    - AWS's own `FIPS.md` lists the 4.x module as "in process" and lists v3 under certificates #5298 and #5314. The `aws-lc-rs` 1.17.x line links the v3 module (`aws-lc-fips-sys` 0.13.17 bundles 3.6.0).
    - These certificate facts come from vendor documents, not from NIST. Check them on the CMVP site before a release names a certificate.
  - The fork and the Engine share one FIPS plan. The decision crates link no TLS today, but the deployed Engine process is a TLS client: it pulls bundles and the freshness timestamp, registers approval tickets, and calls the policy advisor, over mutual TLS 1.3 (specification lines 327, 336–337, 438, 745 and 863).
  - `rustls` 0.23.44 and later need `aws-lc-rs` 1.18 or later. The options are:
    - a custom `rustls` crypto provider on `aws-lc-rs` 1.17.x (untested; needs a spike);
    - waiting for the 4.x certificate;
    - holding `rustls` at 0.23.43, which is not acceptable for a gateway. It misses RUSTSEC-2026-0285 (handshake messages accepted across encryption levels, fixed in 0.23.45) and RUSTSEC-2026-0349 (an unauthenticated ServerHello downgrades later connections to classical key exchange, fixed in 0.23.46).

    Re-decide at the start of Release 2.
  - No CI job builds the FIPS variant yet (WP-KM2).
  - WebAuthn is open under this decision (WP-AP1).
    - `webauthn-rs` does its cryptography with RustCrypto crates, which this ADR does not allow.
    - The Token Service verifies every assertion itself before it mints (specification lines 845 and 873). So whatever language the Approval Verifier's ceremony uses, the Token Service needs an assertion verifier built on `aws-lc-rs`, with conformance vectors.

## ADR-3: Two receipt chains, native and v1

- **Status:** accepted.
- **Context:** the specification requires receipts "compatible with `nexus-symbiote/runtime-receipt/v1`". That format has exactly 28 fields and refuses extra ones, while TatarusGate records about 50.
- **Decision:**
  - The native chain (`tatarusgate/receipt/v1`, 50 body fields) is the system of record.
  - `V1Projector` writes a second, independently signed chain in Symbiote's format, using the mapping table in `v1.rs`.
  - CI verifies the projection with Symbiote's own verifier at a pinned commit.
- **Consequences:** two chains to checkpoint. The v1 chain is lossy by design, and its mapping is documented field by field.

## ADR-4: Tool pins refuse `description: null`

- **Status:** accepted; this diverges from Symbiote.
- **Context:** Symbiote hashes a missing description as `""`, but passes an explicit `null` through, so it hashes as JSON `null` (`runtime.py`: `definition.get("description", "")`, Nexus-Symbiote `76c28be`). Its 14 shared vectors include neither case. The specification says a descriptor with a field outside the list is refused, never hashed around.
- **Decision:** a missing description hashes as `""`, matching Symbiote. An explicit `null` is refused, because a type change is drift, not equivalence. `title: null` hashes like an absent title, and `annotations` that are `null`, `{}` or absent hash alike, both matching Symbiote.
- **Consequences:**
  - One documented divergence. A descriptor with `description: null` has a Symbiote digest but no TatarusGate pin, so the tool stays hidden. This fails closed.
  - Every Symbiote vector matches byte for byte.
  - Any other implementation of this digest must also pass the null and absent-field cases in `crates/tatarus-pin/tests/pinning.rs`, because the shared vectors do not exercise them.

## ADR-5: Delegation token details the specification leaves open

- **Status:** accepted.
- **Context:** the Configuration reference tab, which would fix these, was not supplied.
- **Decision:**
  - The claim set is closed: unknown claims are refused.
  - `act` nests at most 8 deep.
  - Clock skew is ±5 s.
  - Tokens are capped at 8 KiB.
  - RS256 is not implemented.
  - Scope is compared with the parent only at the same audience.
  - Three denials suspend a tree.
- **Consequences:** revisit when the Configuration reference arrives (Q-2).

## ADR-6: Revocation semantics the specification leaves open

- **Status:** accepted.
- **Decision:**
  - A transaction kill cannot be lifted; it expires with its tree.
  - Every other lift needs two distinct people, and two keys of one person count once.
  - A kill applies even out of order; a lift applies only in sequence.
  - A sequence gap buffers up to 4,096 entries.
  - A snapshot never drops a held kill unless it carries a verified two-person lift.
  - A lift removes only its own list's kill.
  - A heartbeat naming an older list than the one held is treated as a rollback.
  - Pulling sidecars contain at 15 minutes and have no page level.
- **Consequences:** documented in `tatarus-revocation/src/lib.rs`.

## ADR-7: Approval details the specification leaves open

- **Status:** accepted.
- **Decision:**
  - The 30-minute clock and entry mode apply when two or more approvals are required in total.
  - A group rule needs 1 or 2 people.
  - The duplicate key leaves out the txn, nonce, expiry, bundle version and preview, so a repeat from a new tree is still joined.
  - When a group queue is full, a higher-lane request sheds the newest ticket in the lowest lane; otherwise the request gets a 503.
  - A challenge is consumed once it is presented with the right `H`.

## ADR-8: Caller-facing error taxonomy

- **Status:** accepted; one code is provisional.
- **Decision:**
  - Refusals are 4xx with JSON-RPC `-32080`.
  - A header and body mismatch is 400 with `-32020`.
  - Parse errors are `-32700`.
  - An unknown outcome is 504 with `-32080`, reason `outcome_unknown`, the op id, and no `Retry-After`.
  - An outage is 503 with `Retry-After`, under JSON-RPC `-32603`. That code is provisional because the specification fixes the HTTP status but not a JSON-RPC code (Q-4).
  - A response withheld at gate 8 is 403 `response_withheld` (Q-5).
- **Consequences:** client SDKs must branch on `data.reason`, not on the code alone.

## ADR-9: Argument provenance keeps the most trusted zone a value was seen in

- **Status:** accepted, following the specification.
- **Decision:** `arg_zones` reports the most trusted zone in which the exact (normalised) value appeared. Values shorter than 8 characters, low-entropy values and literals from tool descriptions or the system prompt never gain trust from a match. The tenant Z3 list overrides, and an unreadable list makes every value Z3.
- **Consequences:** residual T1 in [`threat-model.md`](threat-model.md).
