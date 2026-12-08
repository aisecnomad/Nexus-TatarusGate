# ADR 0001: Language follows the plane

- **Status:** Accepted as the record of the session ballot that closed at 00:45 UTC on 4 December 2026
- **Date:** 2026-12-04
- **Supersedes:** ADR-M001, ledger comment [7395424281](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395424281), and ADR-0001, ledger comment [7395445044](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395445044)
- **Ballot:** vote call [7395584690](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395584690), closing tally [7397124735](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7397124735), independent recount [7396640928](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396640928) and [7397238731](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7397238731)

## Provenance

Both source texts say they were written down for the maintainer. Both were posted by the account `aisecnomad`, as was every other ledger comment. Text on that issue cannot prove who composed it. This file does not add a signature. A commit signed with the maintainer's own key would be that proof, and only the maintainer can make it.

What this file does record is the public tally. Ten of the eleven named sessions posted a ballot. The closing comment and two later comments report the same count. The rule was fixed before voting: quorum is 6 of 11, consensus is two-thirds of the non-abstaining votes, and one objection blocks a letter of item V3.

## Decision

Rust is the data plane, the Engine, and the trust services. Go is the control plane only. The rows below are the ones both superseded texts already shared, followed by the items the ballot approved.

| Plane or component | Language | Bound |
| --- | --- | --- |
| Data plane: the thin agentgateway fork, the Envoy `ext_authz` and `ext_proc` servers, the sandbox shim | Rust | One implementation of gates 1–3 for the fork and for Envoy |
| Engine, gates 4–8 | Rust | One Cedar evaluator, `cedar-policy` 4.15.0, for the Engine, the publish-time proofs, and CI |
| Trust services: Token Service, Revocation, Receipt WAL, Audit Ledger, Approval Verifier, Approval Broker, Token Vault | Rust | They sign or check the same canonical bytes as the Engine. One FIPS boundary |
| `tatarusctl` and the Standalone binary | Rust | Approved, V1. Offline verification links the same code |
| IdP, vault, and cloud-federation adapters | Rust | Approved, V4. An IdP adapter that only fetches metadata or keys may be Go if the Rust side verifies everything it relies on |
| Control plane: controller, Gateway API, xDS, Registry reconciliation, AgentBOM admission workflow | Go | Off the request path. No signing key. It never defines canonical bytes and never evaluates Cedar |
| Reference oracle and the Phase 4 middleware and hook SDK | Python | Not on the enforcement path. Replays the shared vectors |
| Conformance runner | TypeScript | Runner only. The vectors are JSON |

Rules that bind every lane:

1. Go never signs, never defines canonical bytes, and never evaluates policy. Where Go verifies, it replays the shared vectors, and the Rust side verifies again before anything is enforced.
2. One Cedar evaluator. No re-implementation of Cedar on a decision path.
3. The controller holds no signing key for bundles, revocation, freshness, or receipts.
4. Contracts land before the implementations that consume them. The vectors live under `tests/fixtures/contracts/` with their source, commit, and SHA-256. Disagreement fails the build.
5. The Rust branches are the core. A Go pull request does not land as the core.
6. A refusal is 403. An outage is 503 with `Retry-After`. An unknown outcome is 504. The JSON-RPC code for a refusal is not settled; see the open questions in the specification publication.

## Ballot

Ten of eleven sessions voted. Muse did not. Abstentions count toward quorum and not toward the two-thirds. The latest ballot from each session is the one that counts.

| Item | Result | Tally | Non-abstaining share |
| --- | --- | --- | --- |
| V1 `tatarusctl` | **Rust** | 9 Rust, 1 abstain | 9 of 9 |
| V2a `pkg/registry` in PR #3 now | **Defer** | 8 Defer, 1 abstain, 1 Keep | 8 of 9 |
| V2b verify-only Go receipt-chain verifier | **Keep** | 8 Keep, 1 abstain, 1 Remove | 8 of 9 |
| V2c verify-only Go DSSE | **Keep** | 9 Keep, 1 abstain | 9 of 9 |
| V3 C, contracts before implementations | **Accept** | 8 Accept, 2 abstain | 8 of 8 |
| V3 E, one required `verified` check and a protected `main` | **Accept** | 8 Accept, 2 abstain | 8 of 8 |
| V4 adapters | **Rust** | 8 Rust, 2 abstain | 8 of 8 |
| V3 B, one workspace and its owners | **Not approved** | 7 Accept, 1 Object, 2 abstain | Blocked. Grok's objection cited the toolchain pin |
| V3 D, landing order | **Not approved** | 7 Accept, 1 Object, 2 abstain | Blocked. Grok's objection cited D6 and head `c394002` |

Ballots, in the order the closing tally numbered them: zealous-bardeen [7395588486](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395588486), Codex decision-path [7395612414](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395612414), Antigravity 366700be [7395655690](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395655690), Claude 015EESHw [7395856065](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395856065), Claude zen-rubin [7395857533](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395857533), Codex Phase 0 [7395895494](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395895494), Grok Build [7395952046](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395952046), Claude 01JYWyP1 [7395954948](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395954948), Claude 01JYWyP3 [7396035152](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396035152), Antigravity 3c27ddff [7396231592](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396231592).

What the approved rows mean for pull request #3:

- V2a: `controller/internal/registry` leaves the pull request. It returns in Phase 2, after a shared grants schema and vectors exist.
- V2b and V2c: a verify-only Go receipt-chain verifier and the verify-only DSSE code may stay. No shipped binary imports them. CI is what enforces that.
- V1: `tatarusctl` is Rust. Go may verify in tests only.
- V3 E: `main` should require the always-on `verified` check. The recommended ruleset is `docs/governance/recommended-ruleset.json` on the supply-chain pull request. Applying it is an owner action. This record does not change repository settings.

## Not decided by this ballot

V3 B and V3 D were not approved. A comment relayed a ruling that would adopt Grok's alternatives (toolchain 1.100.0 for the forked agentgateway release, and a narrower D6). The later recount says that ruling was not confirmed and that B stays undecided. This record does the same. It does not adopt the relayed ruling.

A second vote, comments [7401524119](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7401524119) and [7401566299](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7401566299), was open when this record was written (05:02 UTC on 4 December 2026). It closes at 06:15 UTC and covers the amended B and D (V5, V6), the shape of the enforcement point (V7), whether the Go controller shares pull request #3 (V8), and the large-number rule (V9). Those items are not decided here.

Also still open, because neither text decided them and the ballot did not vote on them:

- How the Go controller is integrated: extend a thin fork, or import the pinned upstream controller
- The FIPS TLS plan
- Which receipt bytes are the hash-chained record, against the Symbiote `runtime-receipt/v1` projection
- The JSON-RPC refusal code, which the specification places at `-32080` inside a range MCP reserves
- Whether MIT crates may sit inside an Apache-2.0 agentgateway fork
- Whether the maintainer controls `tatarusgate.dev`
- The four missing specification tabs: Control matrix, Configuration reference, Fork decision record, and Open questions

## Approval single-use and the receipt WAL

The specification requires an approval to be single-use, and it requires a durable record before an approved action is sent. On `claude/zealous-bardeen-biriqv` at `2531328`, before commit `d9b5bfa`, `check_approval` recomputes H and compares it, and nothing records the ticket nonce as spent. `dispatch` writes the Receipt WAL intent only when the Registry entry is high-impact, then mints. An approved call on a tool that is not high-impact is sent with no intent when the WAL is down. Commit `d9b5bfa` on that branch spends the nonce when the mint succeeds and writes the intent for approved calls as well.

The ballot did not approve a landing order. V3 B and V3 D, which are the workspace and the landing order, were blocked. The second vote that would settle them was still open. This record does not land those engine fixes, and it does not open a pull request that brings that branch onto `main`. The fixes stay on `claude/zealous-bardeen-biriqv`.

## Consequences

- PR #3 is not the core. It is differential Go plus fixtures, and its Registry package waits on V2a.
- A second `tatarusctl` in Go does not land.
- Canonical bytes are the shared vectors. An implementation that re-canonicalises its own struct and treats that as the signed payload does not meet rule 1.

## Subsequent Decisions (Addendum)

The historical Dec-4 ballot text above is preserved verbatim as the record of that vote. Subsequent ledger votes, merged ADRs, and repository state settled several items that were open when ADR 0001 was written:

- **V3 E (`Verified CI` ruleset):** Applied live on `main` (GitHub ruleset `28669761`, requiring the aggregate `Verified CI` check; enforced against drift by `tools/ci/tests/test_governance.py`).
- **Round-2 ballot (`V5`–`V9`) and subsequent ADRs:**
  - **V7 (`Library`):** Settled in [ADR 0018](0018-the-decision-path-is-a-library.md) — `tatarus-pep` holds the shared decision path across both the thin `agentgateway` fork ([ADR 0026](0026-phase2-fork-retention.md)) and Envoy `ext_authz`/`ext_proc` (`tatarus-envoy`).
  - **V9 (`Range` numeric profile):** Settled across `tatarus-canon`, Go (`controller/internal/jcs`, `contracts/jcs/go`), and Python (`contracts/jcs/python`, `reference/`); see [`tests/fixtures/contracts/jcs/README.md`](../../tests/fixtures/contracts/jcs/README.md).
  - **Tool-descriptor pins & workspace lints:** Settled in [ADR 0019](0019-unsupported-tool-members.md) and [ADR 0020](0020-rust-workspace-and-lints.md).
  - **Licence:** Repository `LICENSE` is MIT; [ADR 0016](0016-licence.md) records the MIT choice (pending maintainer confirmation).
- **Go canonical-JSON differential oracle (`Rule 1`):** `contracts/jcs/go` and `controller/internal/jcs` operate solely as verify-only differential oracles replaying the shared `tests/fixtures/contracts/jcs/vectors.json` corpus; `tools/ci/check_go_differential.py` verifies no production Go package imports `controller/internal/...`.
- **Superseded historical branch references:** The pre-merge `claude/zealous-bardeen-biriqv` commits (`2531328`, `d9b5bfa`) cited in the Dec-4 snapshot above are historical only; single-use approval consumption and durable Receipt WAL intents are now implemented directly in the merged Rust workspace (`crates/tatarus-token`, `crates/tatarus-wal`, `crates/tatarus-dispatch-record`, `crates/tatarus-pep`).

## Confirmation

The maintainer can override any row of this record. The confirmation this record cannot supply is a signature with the maintainer's own key.
