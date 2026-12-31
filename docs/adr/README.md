# Architecture decision records

One decision per record: context, decision, consequences, and where it departs from the [specification](../spec/architecture.md). Records marked **Deviation** are also listed in [`deviations.md`](../kernel/deviations.md).

Immutable once accepted. To change a decision, add a new record that supersedes it.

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
| [0023](0023-identity-provider-events.md) | IdP events are signed security event tokens, checked against pinned issuers | Accepted |
| [0024](0024-session-check-and-expiry-rule.md) | The session check and the expiry rule | Accepted |
| [0025](0025-edge-resource-server.md) | The edge is an OAuth 2.1 resource server with pinned RFC 9068 tokens and DPoP when offered, key-bound thereafter | Accepted, decision 5 pending and IDN-Q13 open |
| [0026](0026-phase2-fork-retention.md) | Phase 2: thin fork retention vs unmodified upstream | Accepted |
| [0027](0027-release-1a-is-one-qualified-path.md) | Release 1a is one qualified path on stock Envoy | Accepted; amends 0026 |
| [0028](0028-policy-evaluation-target.md) | The policy-evaluation release gate is at most 600 µs | Accepted |
| [0029](0029-irreversible-effects-need-backend-authorization.md) | Highest-assurance irreversible effects need backend authorization | Proposed (V12, issue #240) |
| [0030](0030-a-task-is-authorized-by-a-signed-grant.md) | A signed TaskGrant authorizes work within its recorded scope | Proposed (V13, issue #238) |
| [0031](0031-payment-confirmation.md) | Require the native payment ceremony at ticket recording and mint | Proposed |
| [0032](0032-outcome-recovery-horizon.md) | An unresolved outcome may be a day late, and a replay is the same digest | Accepted |
| [0033](0033-the-gateway-answers-discovery.md) | The gateway answers the MCP handshake and the tool list | Proposed |
| [0034](0034-behaviour-limits-are-a-signed-route-setting.md) | Behaviour thresholds are a signed route setting | Proposed, deviation |
| [0035](0035-pre-release-1a-test-environment-qualification.md) | Pre-Release 1a has a named test-environment qualification profile | Accepted; amends 0027 |
| [0036](0036-release-1a-requires-a-current-heartbeat.md) | Release 1a refuses all reads at a stale or missing heartbeat | Accepted, amends 0027 |
| [0037](0037-persist-accounting-and-plan-audit-capacity.md) | Persist gateway accounting and make history capacity explicit | Proposed |
| [0040](0040-one-build-and-one-deployment-manifest.md) | One build for every artifact, and one manifest for a deployment | Proposed |

## ADR-M001 — Language follows the plane

`0001-language-follows-the-plane.md` is the decision record for the implementation language of each plane. It replaces the two ledger texts ADR-M001 (issue #1, comment 7395424281) and ADR-0001 (comment 7395445044). Those comments remain in the ledger as history. They are not the record.

The record is the rows both texts share, plus the items the session ballot approved when it closed at 00:45 UTC on 4 December 2026. It is not a commit signed with the maintainer's key. Every comment on the ledger was posted by the same GitHub account, so the text of a comment cannot prove who composed it. The ballot is a public tally of those comments, recounted in the ledger, and this file copies that tally.

## Scope

These records cover the Rust workspace (`crates/`) and repository-wide decisions (`0001`, `0026`, `0027`). The Python reference gateway, TypeScript conformance suite, and Go packages under `controller/` and `contracts/` make package-level decisions coordinated through the [Coordination Merge Ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).
