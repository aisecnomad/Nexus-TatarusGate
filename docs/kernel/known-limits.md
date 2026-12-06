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
| P4 | Low | Integers beyond 2^53-1 in `input` or `arg_zones` are denied as `NotCanonical`, including one written as plain digits at 2^53 or more, which `tatarus-canon` also refuses under V9 (`Range`) when it is below 10^21. 64-bit identifiers are the likely casualty. | Tool owners pass such identifiers as strings. | Decide per tool in the schema. |
| P5 | Info | The loader's guard analysis allows 10 optional-attribute paths per rule and checks all combinations. | None. | None. |
| P6 | Info | The conversion of a `DecisionInput` to the wire form must be injective (`100` and `100.00` both become the decimal `100.0000`), and duplicate JSON keys are the parser's job. | Strict parser upstream of policy (`tatarus-canon`). | None. |
| P7 | Low | A bundle's width is bounded by the commas it spells out outside strings and comments (`MAX_BUNDLE_ELEMENTS`, 16,384), counted before the text is parsed. A width with no commas (a very long flat chain of operators) is not counted, and the cost of one has not been measured. Found by review: one 976 KiB set literal took 9 s and 900 MiB to lint and every lint passed it. | Review bundles from teams you do not trust before loading them. | Count Cedar syntax nodes, not commas, once the parser exposes them. |

## tatarus-net

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| N1 | Low | `UdsListener::bind` probes a live socket with a blocking `connect`. A listener whose accept queue is full hangs the replacement at start-up (demonstrated for `connect`; `bind` itself inferred). With the directory lock other binders time out after 10 s. | Start one instance per socket path. | Run the probe in a helper thread with a 2 s timeout and treat a timeout as `InUse`. |
| N2 | Low | `IdentitySource::reload` installs the identity as one unit: a leaf that is not yet valid by more than 60 s, or an expired or torn one, also holds back a simultaneous trust-bundle change, which delays removing a CA (inferred from the code). | Rotate the bundle and the leaf in separate steps. | Install the new bundle with the old leaf and key. |
| N3 | Low | Only the leaf's `notAfter` is tracked for an open connection. An intermediate or anchor that expires first is not enforced until a bundle change makes the server re-judge the chain (pre-existing, inferred). | Keep intermediates at least as long-lived as the leaves. | Track the earliest `notAfter` in the chain. |
| N4 | Low | `max_connection_age` has no jitter, so connections made together reconnect together. | None. | Add jitter. |
| N5 | Info | There is no CRL or OCSP checking. Short certificate lifetimes plus rotation are the revocation mechanism. A killed workload's certificate lives until `notAfter`. | Keep lifetimes short. Rely on the revocation list for authority. | None in this release. |
| N6 | Info | An HTTP/2 peer that reads is answered once for each `PING` and each `SETTINGS` frame it sends, with no rate limit: 5,000 of each in one burst were all acknowledged and the connection still served a request. The cost is proportional to the peer's own traffic (17 bytes in, 17 out; 9 in, 9 out), which is not amplification. A peer that does not read cannot grow a queue: the server stops reading after about 7 MiB, in loopback. Measured, not read from the code of `h2`. | The per-peer connection cap bounds the number of connections, not the rate of frames. Authenticated workloads only. | A per-connection control-frame rate limit if a deployment sees abuse. |
| N7 | Low | When the listener is full, the oldest connection still in its TLS handshake is displaced by each new arrival, so peers with no certificate cannot hold every place (found by review: eight idle sockets locked out a valid workload). The price is that anyone who can reach the port can still churn the handshaking connections, and an honest handshake that is slower than `max_connections` newer arrivals is displaced too. There is no per-source-address cap. A connection that has authenticated is never displaced. | Keep the listener off untrusted networks; use network policy and a per-source limit at the edge. | A per-source-address cap on connections in their handshake. |

The per-peer connection cap counts by (SPIFFE ID, pod UID). A holder of
attested certificates for several pods gets one allowance per pod. The
development CA signs any pod UID, so the cap is not a security control there.

## tatarus-schema

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| S1 | Low | Validation time is O(N x V) by design, with the bound (errors+1) x subschemas x values enforced. A maximal schema against a maximal instance is slow. The cost of comparing `enum` members is not charged to the work counter. | Callers run `validate` under their own deadline. | Charge enum comparisons to the counter. |
| S8 | Low | `uniqueItems` is charged to the work counter as one evaluation, but each evaluation canonicalises the whole subtree, which adds up to the depth ceiling as a factor to the documented bound (measured in release: 200 sibling `{"uniqueItems":true}` branches over an array of 100,000 integers took 4 s). | Callers run `validate` under their own deadline, as for S1. | Charge `uniqueItems` at the node count of the subtree, or canonicalise each node once. |
| S2 | Low | `PolicyInput` proves that an input was projected only if `tatarus-policy` requires that type. Today `CallContext.input` takes a plain value. | Gate 4 must pass only the output of `project`. Review rule. | Make `CallContext` accept `PolicyInput` only. |
| S3 | Low | `Violation.pointer` carries member names chosen by the caller. | Treat it as untrusted text in logs and errors. | Escape and bound it at the type. |
| S4 | Low | The opaque-property lint does not cover properties declared under `allOf` or beside a `$ref`. The Draft-07 dialect accepts the 2020-12 keyword `prefixItems`. | None needed for the supported subset. | Extend the lint; refuse `prefixItems` in Draft-07. |
| S5 | Info | Long values are limited to the safe-integer range, narrower than Cedar's 64-bit Long. Validation recursion is bounded by a depth ceiling of 32 and assumes a 2 MiB thread stack. | Run gate 4 on a worker with at least that stack. | Make validation iterative. |
| S6 | Info | The specification asks for JSON Schema 2020-12. This is a documented subset; any schema outside it fails to compile and its tool cannot be registered (deviation D5). Non-local `$ref` is refused, so a schema never makes the gateway fetch anything. | None. | None. |
| S7 | Medium | Member names are matched exactly by policy and by the alias rule only against **declared** names, and only for equivalence under case folding (checked against every simple-fold orbit that Go knows). A tool server that equates names by something else (Unicode normalisation, or ignoring `_` and `-`) can still bind a member that policy never read to a declared argument, and an undeclared member is invisible to policy whatever the server does with it. | Register tools whose backend binds loosely with `additionalProperties: false` at every object whose properties policy reads. | The Registry treats an object whose properties policy reads as closed unless the entry opts in, and records the backend's binder (decision for the next vote round). |

## tatarus-mcp

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| M1 | Low | The client's JSON-RPC id is forwarded to the tool server unchanged. Safe only if every client session has its own upstream session; with a shared upstream session one client can cancel another's request by id. | One upstream session per client session. | Assign gateway-side ids and map them back. |
| M3 | Info | Every response-gate failure maps to `ResponseWithheld`, including cases where the call already ran. | After a forwarded call, answer with `outcome_unknown` or write the receipt first. | Distinguish the two outcomes. |
| M4 | Info | `parse_response` checks length only after the body is in memory. | Bound the body before it reaches `parse_response`. | Read the body in a bounded loop and stop at the limit. |
| M5 | Info | Debug redaction is a convention. `Cursor`, `TraceContext` and `ModernMeta` still derive `Debug`. Implementation names reject control characters only. | Do not log these types raw. | Hand-written `Debug`; stricter name check. |
| M6 | Info | The refusal code `-32080` lies inside MCP's reserved `-32020..-32099` range (spec issue S4). | None. | Pick a code outside the reserved range. |

## tatarus-wal

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| W1 | Medium | `reconcile` joins statements by operation ID but does not compare the transaction, the request digest or the approval hash across the joined statements (inferred from the code, not shown by a test). | Treat a finding as a lead; compare those fields in the caller. | Compare them in the join and add findings for a mismatch. |
| W2 | Medium | Single use of an approval ticket is neither enforced by the WAL nor reconciled. The Token Service must enforce it. | Rely on the Token Service ticket state machine only. | A reconcile finding for two uses of one ticket. |
| W3 | Low | `reconcile` reports nothing for contradictory outcomes, and accepts a "resolution" outcome when nothing was unknown. | None. | Add the two findings. |
| W4 | Low | `call_deadline` on an intent is unbounded. `NodeSigner::sign` does not apply the 60 s skew check that the replica applies, and a writer whose clock is more than 60 s off is refused with the same reason as a malformed request. | Keep node clocks synchronised. | Bound the deadline; add a distinct reason. |
| W5 | Low | Whether a Mint is high-impact depends on the `approval_h` field the writer sets. | The Token Service must set it. | Derive it from the token. |
| W6 | Low | There is no revocation lookup for a node chain on the write path. | None. | Check the revocation set in `verify_with_chain`. |
| W7 | Low | Reopening a log with a smaller `max_record_bytes` truncates valid tail records as if they were torn. | Never lower the limit on an existing log. | Refuse to open instead of truncating. |
| W8 | Info | The 15 ms write deadline was never measured on real storage or against a first TLS handshake. If `fdatasync` or the handshake exceeds it, the writer fails closed with 503. Writers should keep connections warm. | Measure before relying on the target. | Replica-side cache of verified node chains. |
| W9 | Info | The in-memory index grows with every record and is rebuilt by a full scan at open. There is no compaction, retention, snapshot catch-up or anti-entropy between replicas. A poisoned replica recovers only by being reopened. | Size disks and restarts for it. | Design retention and catch-up. |
| W10 | Info | A torn tail truncated at open can drop acknowledged records when the damage is mid-file on the last segment. With `Replication::single` that risk is accepted. The directory lock is advisory and may not be honoured on network file systems. | Use a quorum; use local disks. | None in this release. |
| W11 | Info | There is no multi-replica reader that merges all replicas for `reconcile`. Callers page through `MtlsTransport::read_page`. | None. | Add the union reader. |
| W12 | Info | Closed by review: a writer could pad the signature list of the enrolment and node certificates of its chain, and a page of such records outgrew the node budget of `read_page`. The node certificate now carries exactly one signature (`verify_node_chain`) and the client's budget is the most a page of entries the store admits can hold. The enrolment certificate may still carry the signatures of several roots, and padding it costs verification time in proportion to the 16-signature cap. | None. | None. |

## tatarus-a2a

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| A1 | Medium | The task directory is in memory. It is not persisted and not shared between replicas: after a restart, or on a replica that did not issue a key, every task is unknown and refused (fail closed). MED-112's cross-replica case is not shown. | Run one replica per route, or route a caller to the replica that issued its keys, and tell callers that a restart ends their tasks. | A directory backed by the WAL or a shared store, with the tree's lifetime as the retention. |
| A2 | Info | "The same user from a later tree" is read strictly: a task made in one delegation tree is not reachable from a later tree of the same user (MED-Q18 does not say). | A caller that needs it starts the follow-up inside the original tree. | Decide MED-Q18, then relax one rule in `Directory::authorise`. |
| A3 | Low | A `ListTasks` page token is the agent's own and is forwarded as written. An agent that encodes another tenant's task identifier in it tells the caller that identifier. The tasks in the page are cut to the caller's. | Do not route agents that put identifiers in page tokens. | Wrap page tokens in a gateway-issued, caller-bound token. |
| A4 | Info | The reply for an unknown and for a foreign task is the same bytes. The time to produce it is not equalised. | None. | Constant-work lookup, if timing ever matters here. |
| A5 | Medium | Nothing calls this crate: no gate, route or adapter applies `classify`, `Directory`, `AgentCard` or `PushPolicy`. Every requirement it supports is partial for that reason. | Do not claim a route is protected by it. | The A2A gate adapter of Phase 2. |
| A6 | Low | The reference implementation was read, not run, so "the agent reads what the gateway read" rests on the SDK's source and on this reader being stricter, not on a differential run. | A reviewer who may run the SDKs adds the comparison. | A differential harness over a generated corpus, as `tools/differential` does for canonical JSON. |
| A7 | Low | In a served card only the endpoints are rewritten. Other URLs (security schemes, extensions, documentation, icons) stay as the origin wrote them, so an origin address can still appear in one. A text part's own `mediaType` is not examined against the card. | Review a card for such URLs when it is pinned. | Rewrite or refuse every URL of a served card that is not on an allow-list. |
| A8 | Info | A webhook "matches the Registry" only if the URL is recorded exactly (MED-Q20 does not say what is recorded). | Record each webhook URL that is meant. | Decide MED-Q20. |
| A9 | Low | The directory's limits are per tree and total. One subject that uses many delegation trees can fill the table and make every other tenant's registration fail with `Full`. | Keep the number of trees per subject low upstream. | Per-tenant and per-subject caps. |
| A10 | Low | The attachment URI of a file part is checked for spelling only; nothing looks it up, so any `https` name (an internal one included) passes. A data part is treated as `application/json` and a url part by the `mediaType` the client states, so the declared-type check rests on the client's claim. | Apply a registry of attachment hosts and inspect content in the caller. | An attachment registry; inspection of parts (Phase 3). |
| A11 | Info | The crate has no response side: task and context identifiers in a returned task, history, stream event or push configuration are not rewritten back to the client keys, and the reply's `totalSize` and page tokens are the agent's. Whether a signer that omits default-valued fields signs the same bytes is unchecked. `for_gateway` and `signed_by` do not require that the card passed `check_pin` or `signing`. `Entry`, `KillTarget` and `Authorised` print the agent's own identifiers in `Debug`. | Rewrite responses in the caller; check pin and signature before serving; do not log those types. | Response rewriting here; a typestate from verified card to served card. |

## tatarus-registry

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| R1 | Info | A backend address and an approver `rp_id` are checked as spellings: a lowercase DNS name that is not a number in any resolver spelling (decimal, octal, `0x` hex). A valid name can still resolve to a private or metadata address. `tatarus-net` now checks the resolved addresses at connect time and dials only what it checked (`Client::hardened`, [0025](../adr/0025-resolved-addresses-are-checked-at-connect-time.md)), and `Address::new` refuses a host that ends in a number. `Client::new` is unchanged and checks nothing, and no gateway adapter builds a hardened client yet, so no call is protected until one does. | The gateway must build its client with `Client::hardened` and a policy (`public_and_private` for backends inside the cluster). | An adapter that does, and then `Client::new` made crate-private. |
| R2 | Info | The registry proves who signed the file and that it is internally consistent, not that the content is wise: two reviewers can sign a harmful but valid file. Lint findings are advisory. | CI or the gateway decides whether a lint finding fails a release. | A policy over lint findings. |
| R3 | Info | `pin` is a stand-in for `tatarus-pin`. It follows that crate's rules (`null` reads as absent for `inputSchema`, `annotations`, `title`, `outputSchema` and `_meta`; `description: null` is refused). A top-level member outside the seven covered ones (`icons`, `execution`, an unknown one) makes the definition unpinnable, as the specification and the reference release require ([0019](../adr/0019-unsupported-tool-members.md)); a conformant tool that carries one cannot be registered (spec issue S5). The gateway's `tools/list` filter refuses a `null` for an optional member that the pin reads as absent, which can only deny. | When `tatarus-pin` moves onto this foundation, delete the module and import it. Keep the covered members and the refusal of any other. Decide whether the filter reads `null` as absent too. | One owner of the digest. |
| R4 | Info | An explicit empty `action_classes` list reads as every high-impact class, the same as an absent list; `tatarus-core`'s `ActionClasses::try_from` refuses an empty list as a mistake. | None. | Make the registry refuse an explicit empty list at decode. |
| R5 | Info | `Registry::load` exists on Unix only, because `tatarus_trust::VersionGuard` does. | None. | A guard for other platforms. |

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
