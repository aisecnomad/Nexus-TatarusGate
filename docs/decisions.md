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
- **Decision:** SHA-256, HMAC, HKDF, Ed25519 and ES256 all come from `aws-lc-rs`, which has a FIPS-validated mode. No other crypto crate is allowed.
- **Consequences:** the FIPS build (WP-KM2) is a feature flag, not a port.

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
- **Context:** Symbiote hashes a missing or `null` description as `""`. The specification says a descriptor with a field outside the list is refused, never hashed around.
- **Decision:** a missing description hashes as `""`, matching Symbiote and its vectors. An explicit `null` is refused, because a type change is drift, not equivalence.
- **Consequences:** one documented divergence. Every other Symbiote vector matches byte for byte.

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
