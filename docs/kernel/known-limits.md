# Known limits and open review findings

Every crate is implemented and then attacked by an independent reviewer. This
page lists what a reviewer found and the team did **not** fix, so that nobody
relies on a property the code does not have. Each entry says what to do now
and what the structural fix is. An item leaves this page when a test pins its
fix. Findings that were fixed are in the commit history, not here.

Status of the claims below: the crate behaviour was demonstrated by a test
unless the entry says "inferred".

## tatarus-policy

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| P1 | Medium | `Permit::covers(&DecisionInput)` is the only thing that binds a permit to the evaluated request. The accessors `principal()`, `backend()` and `tool()` work without it, a `Permit` can be used twice, and it is not tied to the policy-store version. | The dispatcher must call `covers` on the exact request it forwards and compare the versions in `trace()`. Review rule. | `Permit::redeem(self, &DecisionInput) -> Result<Authorized, Refused>`, where `Authorized` carries the covered input so forwarded arguments come from it. Needs a consumer to fix the shape. |
| P2 | Low-Medium | A permit limited by an `unless { context.input has x && ... }` clause grants a request that omits `x`. Pinned by `known_limit_a_permit_limited_by_an_unless_clause_grants_a_request_without_the_argument`. | Write permits so a missing value does not match (`when`, not `unless`). | Refuse a permit clause that mentions `has` and cannot restrict when its own attributes are missing. Changes loader semantics for authors; the owner decides. |
| P3 | Low | A forbid with an unrelated alternative, `(has a && a > 500) \|\| context.boundary`, loads and fails open on a missing `a` when `boundary` is false. Pinned by `known_limit_a_forbid_with_an_unrelated_alternative_...`. | Review rule: forbids over optional attributes have a fail-closed form. | A SAT-style check over the other facts. Specification publish-time proofs (deviation D13) cover it. |
| P4 | Low | Integers beyond 2^53-1 in `input` or `arg_zones` are denied as `NotCanonical`. 64-bit identifiers are the likely casualty. | Tool owners pass such identifiers as strings. | Decide per tool in the schema. |
| P5 | Info | The loader's guard analysis allows 10 optional-attribute paths per rule and checks all combinations. | None. | None. |
| P6 | Info | The conversion of a `DecisionInput` to the wire form must be injective (`100` and `100.00` both become the decimal `100.0000`), and duplicate JSON keys are the parser's job. | Strict parser upstream of policy (`tatarus-canon`). | None. |

## tatarus-net

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| N1 | Low | `UdsListener::bind` probes a live socket with a blocking `connect`. A listener whose accept queue is full hangs the replacement at start-up (demonstrated for `connect`; `bind` itself inferred). With the directory lock other binders time out after 10 s. | Start one instance per socket path. | Run the probe in a helper thread with a 2 s timeout and treat a timeout as `InUse`. |
| N2 | Low | `IdentitySource::reload` installs the identity as one unit: a leaf that is not yet valid by more than 60 s, or an expired or torn one, also holds back a simultaneous trust-bundle change, which delays removing a CA (inferred from the code). | Rotate the bundle and the leaf in separate steps. | Install the new bundle with the old leaf and key. |
| N3 | Low | Only the leaf's `notAfter` is tracked for an open connection. An intermediate or anchor that expires first is not enforced until a bundle change makes the server re-judge the chain (pre-existing, inferred). | Keep intermediates at least as long-lived as the leaves. | Track the earliest `notAfter` in the chain. |
| N4 | Low | `max_connection_age` has no jitter, so connections made together reconnect together. | None. | Add jitter. |
| N5 | Info | There is no CRL or OCSP checking. Short certificate lifetimes plus rotation are the revocation mechanism. A killed workload's certificate lives until `notAfter`. | Keep lifetimes short. Rely on the revocation list for authority. | None in this release. |

The per-peer connection cap counts by (SPIFFE ID, pod UID). A holder of
attested certificates for several pods gets one allowance per pod. The
development CA signs any pod UID, so the cap is not a security control there.

## What a reader should do with this page

If you depend on a property of a crate and an entry here weakens it, the
entry wins over any other document. If you fix an entry, add the test that
shows the fix and delete the row in the same change.
