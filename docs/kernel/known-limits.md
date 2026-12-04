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
| P3 | Info | The loader refuses a forbid or an approval rule when it cannot show that leaving an argument out never makes the rule match less, and some correct rules are refused with it. `(has a && c) \|\| !(has a)` is one: it means what `if has a then c else true` means. Pinned by `a_forbid_that_can_match_less_when_an_argument_is_left_out_is_refused` and `a_rule_outside_the_closed_forms_can_match_less_when_an_attribute_is_left_out`. | Write the guard as `if has a then c else true` and join it to other conditions with `&&`. The refusal names this form. | A solver over the other facts: the specification's publish-time proofs (deviation D13) would accept the correct rules as well. |
| P4 | Low | Integers beyond 2^53-1 in `input` or `arg_zones` are denied as `NotCanonical`, including one written as plain digits at 2^53 or more, which `tatarus-canon` also refuses under V9 (`Range`) when it is below 10^21. 64-bit identifiers are the likely casualty. | Tool owners pass such identifiers as strings. | Decide per tool in the schema. |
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
| N6 | Info | An HTTP/2 peer that reads is answered once for each `PING` and each `SETTINGS` frame it sends, with no rate limit: 5,000 of each in one burst were all acknowledged and the connection still served a request. The cost is proportional to the peer's own traffic (17 bytes in, 17 out; 9 in, 9 out), which is not amplification. A peer that does not read cannot grow a queue: the server stops reading after about 7 MiB, in loopback. Measured, not read from the code of `h2`. | The per-peer connection cap bounds the number of connections, not the rate of frames. Authenticated workloads only. | A per-connection control-frame rate limit if a deployment sees abuse. |
| N7 | Low | A peer with no certificate holds a handshake place for up to `tls_handshake_timeout` (5 s by default) with a socket that sends nothing. From `max_handshakes / max_handshakes_per_source` source addresses (16 with the defaults) such peers can hold every place: new connections are then refused at accept, while connections that already authenticated are served until `max_connection_age`. An IPv6 source counts by its /64, so a network that holds many /64 prefixes has an allowance for each. Clients behind one address translation share one address's allowance. Pinned by `a_full_handshake_pool_delays_new_connections_and_leaves_authenticated_ones_alone`. | Let only a service's callers reach its port (a NetworkPolicy), above all for WAL replicas. Give replicas a short `tls_handshake_timeout`. Raise `max_handshakes_per_source` where many clients share one address. | Close the oldest unfinished handshake when the pool is full, and limit the rate of new connections per address. |

The per-peer connection cap counts by (SPIFFE ID, pod UID). A holder of
attested certificates for several pods gets one allowance per pod. The
development CA signs any pod UID, so the cap is not a security control there.

## tatarus-schema

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| S1 | Low | Validation time is O(N x V) by design, with the bound (errors+1) x subschemas x values enforced. A maximal schema against a maximal instance is slow. `enum`, `const` and `uniqueItems` compare values by name within a run, so their cost is bounded separately, by 3 x (W + L) units, where W is the weight of the instance and L that of the values the schema lists; that bound is enforced too. One `uniqueItems` check of a large array costs about 1.6 times what a canonical-string pass did, the price of keyed hashing. | Callers run `validate` under their own deadline. | None for comparisons. |
| S2 | Low | `PolicyInput` proves that an input was projected only if `tatarus-policy` requires that type. Today `CallContext.input` takes a plain value. | Gate 4 must pass only the output of `project`. Review rule. | Make `CallContext` accept `PolicyInput` only. |
| S3 | Low | `Violation.pointer` carries member names chosen by the caller. | Treat it as untrusted text in logs and errors. | Escape and bound it at the type. |
| S4 | Low | The opaque-property lint does not cover properties declared under `allOf` or beside a `$ref`. The Draft-07 dialect accepts the 2020-12 keyword `prefixItems`. | None needed for the supported subset. | Extend the lint; refuse `prefixItems` in Draft-07. |
| S5 | Info | Long values are limited to the safe-integer range, narrower than Cedar's 64-bit Long. Validation recursion is bounded by a depth ceiling of 32 and assumes a 2 MiB thread stack. | Run gate 4 on a worker with at least that stack. | Make validation iterative. |
| S6 | Info | The specification asks for JSON Schema 2020-12. This is a documented subset; any schema outside it fails to compile and its tool cannot be registered (deviation D5). Non-local `$ref` is refused, so a schema never makes the gateway fetch anything. | None. | None. |
| S7 | Medium | Member names are matched exactly by policy and by the alias rule only against **declared** names, and only for equivalence under case folding (checked against every simple-fold orbit that Go knows). A tool server that equates names by something else (Unicode normalisation, or ignoring `_` and `-`) can still bind a member that policy never read to a declared argument, and an undeclared member is invisible to policy whatever the server does with it. Names inside `const` and `enum` values are compared exactly, so `{"not": {"const": {"force": true}}}` lets `{"Force": true}` through. | Register tools whose backend binds loosely with `additionalProperties: false` at every object whose properties policy reads. | The Registry treats an object whose properties policy reads as closed unless the entry opts in, and records the backend's binder (decision for the next vote round). |

## tatarus-mcp

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| M1 | Low | The client's JSON-RPC id is forwarded to the tool server unchanged. Safe only if every client session has its own upstream session; with a shared upstream session one client can cancel another's request by id. | One upstream session per client session. | Assign gateway-side ids and map them back. |
| M3 | Info | Every response-gate failure maps to `ResponseWithheld`, including cases where the call already ran. | After a forwarded call, answer with `outcome_unknown` or write the receipt first. | Distinguish the two outcomes. |
| M4 | Info | `parse_response` checks length only after the body is in memory. | Bound the body before it reaches `parse_response`. | Read the body in a bounded loop and stop at the limit. |
| M5 | Info | Debug redaction is a convention. `Cursor`, `TraceContext` and `ModernMeta` still derive `Debug`. Implementation names reject control characters only. | Do not log these types raw. | Hand-written `Debug`; stricter name check. |
| M6 | Info | The refusal code `-32080` lies inside MCP's reserved `-32020..-32099` range (spec issue S4). | None. | Pick a code outside the reserved range. |
| M8 | Low | The Registry's checks reach the gateway's two steps as closures: `filter_tools_list` takes `pin_check`, and `ServerInitialize::result_with_instructions` takes `approved`. Neither can be called without one, but a call site can pass a check that approves everything. `tatarus-mcp` does not depend on `tatarus-registry` (the reverse is a dev-dependency), so no value that only the Registry can make is available to the filter. | When the gateway is written, review both call sites: they must be `registry.check_tools_list(..).visible_flags()` and `registry.instructions_are_approved(..)`. | A trait in a crate both depend on, implemented once over the Registry; or one crate that owns the join, so that an unchecked filter is crate-private. |
| M9 | Low | A tool whose pin matched is served with the server's live text, not with `Registry::approved_definition`. The two are equal in every member served, because the pin is the SHA-256 of the canonical form of exactly those members and `rebuild_tool` refuses any other member. A defect in the pin or in the canonical form would not be caught at this step. | None. | Serve `approved_definition` for each approved tool and use the live text only to decide whether it matches. |

## tatarus-wal

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| W1 | Medium | `reconcile` joins statements by operation ID but does not compare the transaction, the request digest or the approval hash across the joined statements (inferred from the code, not shown by a test). | Treat a finding as a lead; compare those fields in the caller. | Compare them in the join and add findings for a mismatch. |
| W2 | Medium | Single use of an approval ticket is neither enforced by the WAL nor reconciled. The Token Service must enforce it. | Rely on the Token Service ticket state machine only. | A reconcile finding for two uses of one ticket. |
| W3 | Low | `reconcile` reports nothing for two different first outcomes of one operation that one key signed (a node that contradicts itself on two replicas), and accepts a "resolution" outcome when nothing was unknown. Two outcomes signed by two keys are reported, as `OutcomeFromAnotherKey`. | None. | Add the two findings. |
| W4 | Low | `call_deadline` on an intent is unbounded. `NodeSigner::sign` does not apply the 60 s skew check that the replica applies, and a writer whose clock is more than 60 s off is refused with the same reason as a malformed request. | Keep node clocks synchronised. | Bound the deadline; add a distinct reason. |
| W5 | Low | Whether a Mint is high-impact depends on the `approval_h` field the writer sets. | The Token Service must set it. | Derive it from the token. |
| W6 | Low | There is no revocation lookup for a node chain on the write path. | None. | Check the revocation set in `verify_with_chain`. |
| W7 | Low | Reopening a log with a smaller `max_record_bytes` truncates valid tail records as if they were torn. | Never lower the limit on an existing log. | Refuse to open instead of truncating. |
| W8 | Info | The 15 ms write deadline was never measured on real storage or against a first TLS handshake. If `fdatasync` or the handshake exceeds it, the writer fails closed with 503. Writers should keep connections warm. | Measure before relying on the target. | Replica-side cache of verified node chains. |
| W9 | Info | The in-memory index grows with every record and is rebuilt by a full scan at open. There is no compaction, retention, snapshot catch-up or anti-entropy between replicas. A poisoned replica recovers only by being reopened. | Size disks and restarts for it. | Design retention and catch-up. |
| W10 | Info | A torn tail truncated at open can drop acknowledged records when the damage is mid-file on the last segment. With `Replication::single` that risk is accepted. The directory lock is advisory and may not be honoured on network file systems. | Use a quorum; use local disks. | None in this release. |
| W11 | Info | There is no multi-replica reader that merges all replicas for `reconcile`. Callers page through `MtlsTransport::read_page`. | None. | Add the union reader. |
| W12 | Medium | A resolution (an outcome with `resolved_by`) is bound to no one. A replica takes the first one it is sent for an operation, from any holder of the outcome grant, and does not check that an `unknown` outcome exists. A compromised Engine pod that has the operation's ID can write a false resolution before the true one, and every replica then refuses the true one as a contradiction. This is the attack on first outcomes that the one-key rule closes, one step later (demonstrated for first outcomes; inferred for resolutions from the same code path). | Treat a resolution as a claim of the key that signed it. | Put the digest of the intent, and of the `unknown` outcome it resolves, in `DispatchOutcome`; refuse a resolution of an operation that holds no `unknown` outcome; accept it only from the party the Token Service minted the re-send or status token for, or from a person's key. |
| W13 | Low | A replica holds an operation's intent and first outcome to one node key. A node that rotates its audit key between the two cannot record the outcome: the replica refuses it, the operation stays open, and `reconcile` reports an intent without an outcome after the deadline (shown by a test of the rule, not run with a real rotation). | A writer finishes an operation under the key that wrote its intent, while that key is valid, and signs new operations with the new key. | Hold the pair to the certified pod UID where a certificate names one, so that a new key of the same pod is the same writer; rebuilding that index at open needs the pod UID in the log entry. |

## tatarus-registry

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| R1 | Info | A backend address and an approver `rp_id` are checked as spellings: a lowercase DNS name that is not a number in any resolver spelling (decimal, octal, `0x` hex). A valid name can still resolve to a private or metadata address. | The gateway must apply deny ranges to the resolved address at connect time. | Enforce it in `tatarus-net`'s client. |
| R2 | Info | The registry proves who signed the file and that it is internally consistent, not that the content is wise: two reviewers can sign a harmful but valid file. Lint findings are advisory. | CI or the gateway decides whether a lint finding fails a release. | A policy over lint findings. |
| R3 | Info | `pin` is a stand-in for `tatarus-pin`. It follows that crate's rules (`null` reads as absent for `inputSchema`, `annotations`, `title`, `outputSchema` and `_meta`; `description: null` is refused). A top-level member outside the seven covered ones (`icons`, `execution`, an unknown one) makes the definition unpinnable, as the specification and the reference release require ([0019](../adr/0019-unsupported-tool-members.md)); a conformant tool that carries one cannot be registered (spec issue S5). The gateway's `tools/list` filter refuses a `null` for an optional member that the pin reads as absent, which can only deny. | When `tatarus-pin` moves onto this foundation, delete the module and import it. Keep the covered members and the refusal of any other. Decide whether the filter reads `null` as absent too. | One owner of the digest. |
| R4 | Info | An explicit empty `action_classes` list reads as every high-impact class, the same as an absent list; `tatarus-core`'s `ActionClasses::try_from` refuses an empty list as a mistake. | None. | Make the registry refuse an explicit empty list at decode. |
| R5 | Info | `Registry::load` exists on Unix only, because `tatarus_trust::VersionGuard` does. | None. | A guard for other platforms. |

## tatarus-crypto

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| C1 | Low | An ES256 token has a second spelling that verifies: `(r, s)` and `(r, n - s)` both do, and `verify_compact_pinned` accepts both, for a token that the product mints as well as for a third party's. A replay cache, a one-use check or a revocation list keyed on the token text, on its signature, or on a hash of either does not see the second spelling. Nothing keys on token text yet. Pinned by `an_es256_token_has_a_second_spelling_that_also_verifies`. | Key such a list on `VerifiedCompact::token_digest()` (the signed bytes) or on `jti`, never on the text. Review rule for the Token Service and for every consumer of a token. | The Token Service mints low-S signatures, and the product's own verifier refuses high-S for tokens whose issuer is the product. Third-party tokens stay lenient. |

## tatarus-trust

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| T1 | Medium | A node audit certificate is dated by its signer, and nothing that the signer does not control says when the enrolment key signed it. The holder of a stolen enrolment working key (certified for 12 hours) can sign node certificates after the key expired, dated into its window, for any workload of the trust domain. They verify for up to 30 days from the date the thief chose (about 60 before the rule `ValidTooLongAfterIssue`). The reader path, `WalRecord::verify_with_chain`, has no peer binding; the replica's write path also needs the matching mTLS identity, which narrows it. `CertifiedKey` does not carry the enrolment certificate's serial or key identifier, so a revocation list cannot cut the middle link. Pinned, down to 30 days, by `a_node_certificate_cannot_stay_valid_for_longer_than_a_lifetime_after_its_date`. | Keep the enrolment working key in a key manager that signs without exporting it, and treat the theft of one as an incident. Inferred, not tested: the chains under an enrolment root stop verifying only when that root is removed from the pinned roots, which also ends every honest chain under it. | The list of enrolled node keys that the Revocation service distributes (specification line 1744), so that a key that was never enrolled fails however it is dated. Put the enrolment certificate's serial and key identifier in `CertifiedKey`, so that revocation can cut the middle link. |

## The workspace as a whole

From the [security review](security-review.md), which has the evidence and the
attack for each.

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| W1 | Medium | No dependency gate runs on this branch: nothing fails when a dependency is yanked, has an advisory, changes licence, comes from another source or brings a second cryptography provider. | Merge a `deny.toml` and its CI job, with the ban list in the review (tested on this tree). | Also run the advisory check on a schedule. |
| W2 | Low | `ring` is in `Cargo.lock` as an optional dependency of `rustls-webpki`, though no target compiles it. A lockfile scanner reports it; a later feature change would add it. | Ban it in `deny.toml`; build a bill of materials from the build graph, not the lockfile. | None needed. |
| W3 | Low | Closed on this branch: the HTTP/2 reset-flood limits (20 and 1,024) are set in `tatarus-net` and two tests send a flood. An endless header block is also tested. `PING`, `SETTINGS` and empty-`DATA` floods are also tested and found bounded (limit N6). Not measured: whether those numbers suit the service; not tested: slow-read of a response body, `SETTINGS` with extreme values, `WINDOW_UPDATE` and `PRIORITY` floods. | Measure with a real client. | A flood in CI with the other adversarial tests, as now. |
| W4 | Info | 40 packages in the Linux build graph run code at build time (25 build scripts, 16 procedural macros, one both). | Exact pins, `--locked`, checksums and a CI job without secrets, as now. | `cargo vet` records and a hermetic build. |
| W5 | Info | A resource URI may carry a Punycode (`xn--`) host. It is compared as the exact string, so authorisation is unaffected. | Show the ASCII form on an approval screen. | None. |

## What a reader should do with this page

If you depend on a property of a crate and an entry here weakens it, the
entry wins over any other document. If you fix an entry, add the test that
shows the fix and delete the row in the same change.
