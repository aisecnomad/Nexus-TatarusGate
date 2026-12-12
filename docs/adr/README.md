# Architecture decision records

Each record states one decision, why it was made, what it costs, and where it
departs from the architecture specification. A record marked **Deviation**
describes a place where this implementation does something other than what
the specification prescribes. Deviations are also collected in
[`docs/kernel/deviations.md`](../kernel/deviations.md).

A record is immutable once accepted. To change a decision, add a new record
that supersedes the old one and link the two.

| No. | Title | Status |
| --- | --- | --- |
| [0001](0001-language-follows-the-plane.md) | Language follows the plane | Accepted by ledger ballot; see the section below |
| [0002](0002-scope-of-the-first-release.md) | The first release is the deterministic security kernel | Accepted |
| [0003](0003-native-reference-enforcement-point.md) | A native reference enforcement point with the Engine in process | Accepted, deviation; superseded in part by 0018 |
| [0004](0004-cryptography-and-key-custody.md) | One cryptography crate, key classes and custody that is reported honestly | Accepted |
| [0005](0005-signed-statements.md) | Signed statements are canonical JSON in DSSE, verified against pinned roots | Accepted |
| [0006](0006-delegation-tokens-at-a-gateway.md) | Who a delegation token is bound to at each leg of a gateway call | Accepted |
| [0007](0007-typed-grants.md) | Authority is a set of typed grants, and the scope claim is only its rendering | Accepted |
| [0008](0008-policy-evaluation.md) | Cedar decides, errors deny, and a permit cannot be forged in code | Accepted |
| [0009](0009-receipts.md) | Receipts are runtime-receipt/v1 records that commit to a TatarusGate detail record | Accepted |
| [0010](0010-write-ahead-log.md) | The write-ahead log stores signed statements keyed by operation | Accepted |
| [0011](0011-revocation-and-freshness.md) | A signed, numbered revocation list and a freshness ladder on the monotonic clock | Accepted |
| [0012](0012-human-approval.md) | Approval is a WebAuthn signature over a digest every component recomputes | Accepted |
| [0013](0013-mcp-mediation.md) | MCP is mediated in two eras that are never translated, tools only | Accepted; item 7 superseded in part by 0019 |
| [0014](0014-argument-schema-validation.md) | An in-house validator for a strict subset of JSON Schema | Accepted, deviation |
| [0015](0015-internal-apis.md) | Internal APIs are JSON over HTTP on mutual TLS | Accepted, deviation |
| [0016](0016-licence.md) | The licence is MIT | Accepted |
| [0017](0017-trust-service-state.md) | Trust services keep their state in a local journal, one instance each | Accepted, deviation |
| [0018](0018-the-decision-path-is-a-library.md) | The decision path is a library, and proxies call it | Accepted, deviation |
| [0019](0019-unsupported-tool-members.md) | A tool definition with a member the pin does not cover is refused | Accepted |
| [0020](0020-rust-workspace-and-lints.md) | One Rust workspace with deny-by-default lints | Accepted; numbered 0001 before the branches met |
| [0023](0023-identity-provider-events.md) | Identity-provider events are signed security event tokens, checked against pinned issuers | Accepted (merged in PR #143 at `953f604`; 0021 and 0022 reserved from pre-merge branch history) |
| [0024](0024-session-check-and-expiry-rule.md) | The session check and the expiry rule | Accepted (merged in PR #143 at `953f604`) |
| [0025](0025-edge-resource-server.md) | The edge is an OAuth 2.1 resource server: pinned RFC 9068 tokens, DPoP when offered, sessions held to DPoP | Accepted, pending confirmation of decision 5 (merged in PR #143 at `953f604`; IDN-Q13 open) |
| [0026](0026-phase2-fork-retention.md) | Phase 2 decision on thin fork retention vs unmodified upstream (`RMP-060`) | Accepted (Phase 2 exit gate `RMP-060`; updated for Round 13 V21 PR #150 at `0fdda1d`) |
| [0027](0027-release-1a-is-one-qualified-path.md) | Release 1a is one qualified path on stock Envoy; its contract is the short list of falsifiable claims in `docs/release-contract.md`; two guarantees are reworded | Accepted (maintainer decision on issues #242, #243, #246, #247 and #248; amends 0026 in one respect) |
| [0028](0028-policy-evaluation-target.md) | The policy-evaluation release gate is at most 600 µs | Accepted (maintainer decision, 2026-12-10; revises one performance target and the Phase 2 exit gate) |
| [0029](0029-irreversible-effects-need-backend-authorization.md) | Under the highest-assurance profile, an irreversible effect is dispatched only to a backend that verifies the approval, checks the approved version, orders revocation with commit and atomically records the operation and approval | Proposed (vote V12 on issue #240; the maintainer accepts or rejects) |
| [0030](0030-a-task-is-authorized-by-a-signed-grant.md) | A task is authorized by a signed `TaskGrant` from a trusted workflow or a human approval, recorded in the Receipt WAL; the platform floor holds any argument outside it for approval | Proposed (vote V13 on issue #238; the maintainer accepts or rejects) |
| [0031](0031-payment-confirmation.md) | Require the native payment ceremony at ticket recording and mint | Proposed |

## ADR-M001 — Language follows the plane

`0001-language-follows-the-plane.md` is the decision record for the implementation language of each plane. It replaces the two ledger texts ADR-M001 (issue #1, comment 7395424281) and ADR-0001 (comment 7395445044). Those comments remain in the ledger as history. They are not the record.

The record is the rows both texts share, plus the items the session ballot approved when it closed at 00:45 UTC on 4 December 2026. It is not a commit signed with the maintainer's key. Every comment on the ledger was posted by the same GitHub account, so the text of a comment cannot prove who composed it. The ballot is a public tally of those comments, recounted in the ledger, and this file copies that tally.

## Scope of these records

These records cover the Rust workspace under `crates/` and repository-wide plane and release decisions (`0001`, `0026`, `0027`). Other implementations
in this repository (the Python reference gateway under `reference/`, the TypeScript conformance suite under `conformance/`, and the
Go packages under `controller/` and `contracts/`) make their own package-level decisions
and are coordinated through the
[Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).
