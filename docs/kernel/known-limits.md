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
| P7 | Info | A rule that can never match loads with a warning, in the platform floor as in a team bundle: the specification says lint "reports" it (line 752). A floor forbid with a condition that is always false, or one that names an action it cannot apply to, therefore does nothing, the bundle loads, and nobody is stopped. Pinned for the floor by `a_floor_rule_that_can_never_match_is_only_a_warning_too`. | Treat every warning that `lint` reports for the floor as a blocker in the step that builds and signs the floor, and review the floor's rule list against the rules it is meant to hold. | Make a rule that can never match an error when it is in the floor. It changes what the specification says lint does, so it needs a decision. |

## tatarus-net

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| N1 | Low | `UdsListener::bind` probes a live socket with a blocking `connect`. A listener whose accept queue is full hangs the replacement at start-up (demonstrated for `connect`; `bind` itself inferred). With the directory lock other binders time out after 10 s. | Start one instance per socket path. | Run the probe in a helper thread with a 2 s timeout and treat a timeout as `InUse`. |
| N2 | Low | `IdentitySource::reload` installs the identity as one unit: a leaf that is not yet valid by more than 60 s, or an expired or torn one, also holds back a simultaneous trust-bundle change, which delays removing a CA (inferred from the code). | Rotate the bundle and the leaf in separate steps. | Install the new bundle with the old leaf and key. |
| N3 | Low | Only the leaf's `notAfter` is tracked for an open connection. An intermediate or anchor that expires first is not enforced until a bundle change makes the server re-judge the chain (pre-existing, inferred). | Keep intermediates at least as long-lived as the leaves. | Track the earliest `notAfter` in the chain. |
| N4 | Low | `max_connection_age` has no jitter, so connections made together reconnect together. | None. | Add jitter. |
| N5 | Info | There is no CRL or OCSP checking. Short certificate lifetimes plus rotation are the revocation mechanism. A killed workload's certificate lives until `notAfter`. | Keep lifetimes short. Rely on the revocation list for authority. | None in this release. |
| N6 | Info | An HTTP/2 peer that reads is answered once for each `PING` and each `SETTINGS` frame it sends, with no rate limit: 5,000 of each in one burst were all acknowledged and the connection still served a request. The cost is proportional to the peer's own traffic (17 bytes in, 17 out; 9 in, 9 out), which is not amplification. A peer that does not read cannot grow a queue: the server stops reading after about 7 MiB, in loopback. Measured, not read from the code of `h2`. | The per-peer connection cap bounds the number of connections, not the rate of frames. Authenticated workloads only. | A per-connection control-frame rate limit if a deployment sees abuse. |

The per-peer connection cap counts by (SPIFFE ID, pod UID). A holder of
attested certificates for several pods gets one allowance per pod. The
development CA signs any pod UID, so the cap is not a security control there.

## tatarus-schema

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| S1 | Low | Validation time is O(N x V) by design, with the bound (errors+1) x subschemas x values enforced. A maximal schema against a maximal instance is slow. The cost of comparing `enum` members is not charged to the work counter. | Callers run `validate` under their own deadline. | Charge enum comparisons to the counter. |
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

## tatarus-node-state (dormant)

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| M-144-1 | Medium | DORMANT (2026-12-07): no workspace crate currently depends on `tatarus-node-state` yet. `NodeKeyRevocationList` provides canonical JSON serialization and atomic `0o600` durable file persistence (`save_to_path` / `load_from_path`), but `verify_node_state` and `NodeStateVerifier` are not yet wired into a deployed delegation-tree consumer process. | Persist and reload `NodeKeyRevocationList` at startup before calling `verify_node_state` or `NodeStateVerifier::verify_and_advance`; do not treat `tatarus-node-state` as an active runtime control until wired. | Wire `NodeStateVerifier` and `NodeKeyRevocationList::load_from_path` / `save_to_path` into the delegation-tree consumer binary. |

## tatarus-wal

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| W2 | Low | `call_deadline` on an intent is unbounded. `NodeSigner::sign` does not apply the 60 s skew check that the replica applies, and a writer whose clock is more than 60 s off is refused with the same reason as a malformed request. | Keep node clocks synchronised. | Bound the deadline; add a distinct reason. |
| W3 | Low | Whether a Mint is high-impact depends on the `approval_h` field the writer sets. | The Token Service must set it. | Derive it from the token. |
| W4 | Low | There is no revocation lookup for a node chain on the write path. | None. | Check the revocation set in `verify_with_chain`. |
| W5 | Low | Reopening a log with a smaller `max_record_bytes` truncates valid tail records as if they were torn. | Never lower the limit on an existing log. | Refuse to open instead of truncating. |
| W6 | Info | The 15 ms write deadline was never measured on real storage or against a first TLS handshake. If `fdatasync` or the handshake exceeds it, the writer fails closed with 503. Writers should keep connections warm. | Measure before relying on the target. | Replica-side cache of verified node chains. |
| W7 | Info | The in-memory index grows with every record and is rebuilt by a full scan at open. There is no compaction, retention, snapshot catch-up or anti-entropy between replicas. A poisoned replica recovers only by being reopened. | Size disks and restarts for it. | Design retention and catch-up. |
| W8 | Info | A torn tail truncated at open can drop acknowledged records when the damage is mid-file on the last segment. With `Replication::single` that risk is accepted. The directory lock is advisory and may not be honoured on network file systems. | Use a quorum; use local disks. | None in this release. |
| W9 | Info | There is no multi-replica reader that merges all replicas for `reconcile`. Callers page through `MtlsTransport::read_page`. | None. | Add the union reader. |
| W10 | Low | The writers' grants (`WalAccess`) have no dates. A reader judges every record, however old, by the grants it is given today: remove or rename a workload's grant and its past records are reported as written without a grant; add one and old records from that workload are kept. | Keep every workload that ever wrote in the reader's grants, and treat a change of grants as a change to how history reads. | Grants with a validity interval, read against the statement's time. |
| W11 | Low | Resolutions are not ordered in time. A re-send, a status call or a person's decision dated before the `unknown` it resolves counts, and a person's decision written while the call is still in flight closes its intent. A person's decision names no person and no evidence. | Review the resolver's decisions against its own audit trail. | Require a resolution to be later than the outcome it resolves, and name who decided. |
| W12 | Low | Where a node audit certificate names no pod, the key is the instance, so a renewed key is another writer. The outcome of a call that is open across the renewal is signed by the old key while that key is in force. Once it has expired the outcome cannot be recorded, and reconciliation reports the intent. | Certify node audit keys for their pod. Where that is not possible, renew a key at least one call window (at most one hour) before it expires. | A renewal certificate that names the key it replaces. |
| W13 | Low | `VerifiedRecord`, `Attested` and `Durable` prove what their caller's configuration proved. A reader is given its trust roots, verification time and grants by its caller, a client its transport, and `WalStore::append` applies no grant: the replica server does, before it calls the store. The types stop code from skipping a check, and do not stop a caller that builds roots, grants or a transport of its own. | Build roots, grants and transport once, from the deployment's configuration, and write to a store only through the replica server. | Hold the grants in the store. |

## tatarus-audit-ledger

The library that verifies each node replica's receipt chain, its RFC 6962 checkpoints and its spool recovery (`OBS-037..040`, `OBS-065..068`, `OBS-073`). No crate in the workspace calls it yet, and no receipt producer is in the workspace (deviation D7).

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| AL1 | Low | A key rotation names no last stream position for the key it retires. While a replica has an open gap and no receipt signed by a later key is stored, whoever holds the retired key and can present a spool batch can append receipts signed by it, stamped from the last stored receipt's timestamp (from the retired key's activation when the stream is empty) up to the rotation. It cannot write after a receipt a later key signed, stamp earlier than the receipt before it, or stamp at or after its retirement (`T-017`). A checkpoint signed by the new key over its first receipt pins those positions, but only once the ledger stores it and only while it is not set aside with `quarantine_checkpoints`, so it cannot help while the node is disconnected. The forgery shows when the node's own next receipt no longer links (`InvalidSequence`, `BrokenHashChain` or `CheckpointRootMismatch`). Pinned by `known_limit_a_leaked_retired_key_can_still_append_before_its_successor_signs` and `known_limit_on_an_empty_stream_a_leaked_retired_key_is_bounded_only_by_its_window`; the mitigation by `a_stored_successor_checkpoint_over_its_first_receipt_closes_the_known_limit`. | Right after a rotation, have the node sign its first receipt with the new key and a checkpoint with the new key that covers it, send the checkpoint at once, and recover its spool through that receipt in one batch. Do not set that checkpoint aside before the spool through it is recovered. Destroy retired audit keys. Treat a sequence, link or checkpoint mismatch on a replica that rotated recently as a possible retired-key compromise. | Rotation enrolment names the retiring key and its last `seq` and link hash, signed under the SVID and the new key, and the ledger refuses that key's receipts after that position (as W12: a renewal that names the key it replaces). It changes the enrolment format, so it needs a decision. |
| AL2 | Info | The ledger refuses a receipt stamped earlier than the one before it in its stream (equal stamps pass) and a receipt signed by an older key after a newer key has signed (`T-017`). Receipts are signed before the ledger sees them, so a producer that breaks the receipt producer contract in the crate documentation has its receipts refused, and a refused receipt holds up its stream. A refused live receipt is re-signed at the same `seq`. A refused spooled receipt never recovers as signed, so it and every receipt after it are re-signed, after an operator sets aside any checkpoint that pinned them. Pinned by the four tests in `tests/producer_contract.rs`. | Build the producer to that contract: stamp `max(now, last)` when a receipt is sequenced, keep `last` across restarts, switch keys at one stream position, sign with the successor once the stamp reaches its `issued_at`, and never re-stamp a spooled receipt. | A receipt signer in the workspace that follows the contract, with its own tests. |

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
| C1 | Low | An ES256 token has a second spelling that verifies: `(r, s)` and `(r, n - s)` both do, and `verify_compact_pinned` accepts both, for a token that the product mints as well as for a third party's. A replay cache, a one-use check or a revocation list keyed on the token text, on its signature, or on a hash of either does not see the second spelling. No list in the workspace is keyed on token text: the replay stores key on a `jti` held next to the key or issuer that vouches for it, and the revocation list holds selectors (a tenant, a user, a workload), not tokens. An Ed25519 or RS256 signature has one spelling (pinned for Ed25519 by `an_ed25519_signature_has_one_spelling`). Two places hash the text. The `ath` of a DPoP proof and of an exchange proof binds the proof to the string that was presented, as RFC 9449 defines it, so a second spelling fails the binding. `tatarus-federation` records `credential_digest`, a digest of the presented text, as evidence; two spellings of one credential give two digests there. Pinned by `an_es256_token_has_a_second_spelling_that_also_verifies`. | Key such a list on `VerifiedCompact::token_digest()` (the key that verified the token and the bytes it signed) or on `jti` next to the issuer, never on the text and never on the signed bytes alone, which two issuers can share. Review rule for every consumer of a token. Read `credential_digest` as naming a presentation, not a credential. | The Token Service mints low-S signatures, and the product's own verifier refuses high-S for tokens whose issuer is the product. Third-party tokens stay lenient. `tatarus-federation` records `VerifiedCompact::token_digest()`, and `tatarus-idp-events` takes its `signed_digest` from `VerifiedCompact::signed_digest()` so that the value has one definition. |

## tatarus-idp-events

The identity-provider event receiver (ADR 0023). Its own review and mutation
results are recorded with the commit that adds it.

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| I1 | Medium | The endpoint checks no transport credential: anyone who can reach it can make it parse a body of up to 16 KiB and run one signature check. No event is believed without a signature by a pinned key, so this is load, not a way in. | Serve the endpoint behind the edge listener with a rate limit per source, or behind mutual TLS where the identity provider supports it. | A transport credential per issuer, checked before the signature, as a configuration option. |
| I2 | Medium | The event type URIs (CAEP, RISC and RFC 9967 final texts) and RFC 9967's subject format were not read in their final text: the build environment refused `openid.net` and `www.rfc-editor.org`. If RFC 9967 names a SCIM resource rather than an `iss_sub`, every SCIM event is refused. | Confirm each URI against the published text before listing it for an issuer. | Read the final texts; add an RFC 9967 subject profile if needed. |
| I3 | Low | `MemoryReplayStore` is per process, with a share per issuer. A repeat that reaches another replica, or this one after a restart, is written again; if the user's entry was lifted in between, the user is revoked again (fails toward revoking). | None needed for safety. | A shared store behind `ReplayStore`. |
| I4 | Low | Issuer keys are pinned, never fetched. A rotation at the identity provider that is not pinned beforehand defers its events (`503`, five minutes) until it is; a transmitter that stops retrying first loses them. The other two signals still end trees. | Pin the next key before the provider switches; the configuration takes up to eight. | A signed configuration update path for issuer keys. |
| I5 | Low | The receiver trusts the Token Service's subject mapping. A mapping that differs from the one applied at the edge names handles no tree carries. | None until the Token Service lands. | A conformance test across both services, with the Token Service. |
| I6 | Info | Whether Microsoft Entra ID transmits security event tokens was not established; an Entra deployment may need a relay that signs Entra's events under a key pinned for it. | Pin the relay as the issuer. | None. |
| I7 | Info | RSA keys above 4096 bits cannot be pinned (`tatarus-crypto` refuses them to cap verification cost). No identity provider this product names uses one. | None. | Raise the bound in `tatarus_crypto::rsa` if one does. |

*(Historical finding I8 — flat 10,000-entry journal cap and unbounded user revocations in `tatarus-revocation-state` — was resolved by Round 13 V22+V23 in PR `#149`, which reserves `2,000` slots exclusively for operator kills, caps automated IdP entries at `1,000` per tenant, and adds monotonic `SessionCutoff` bounds.)*

## tatarus-idp-session

The session check and the expiry rule (ADR 0024).

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| S1 | Medium | With a provider that pushes and offers no introspection, no session is polled and these rules set no bound, as the specification words it. A push that is lost leaves a tree renewable until the tree's own lifetime (eight hours at most). | Prefer providers that offer introspection, or configure such a provider as `Neither` so that the expiry rule applies. | A specification change that applies the expiry rule to push-only providers too. |
| S2 | Medium | The Token Service does not check a user's session with the identity provider. `TokenService::mint_root` ends a user's tree at the earlier of the lifetime the edge asks for (15 minutes when it asks for none, eight hours at most) and the session end the edge states (`RootMintRequest::session_ends_at`, which a user's tree must carry), and it refuses trees a `SessionCutoff` revocation covers. `Session::ceiling` and the polling of `tatarus-idp-session` are not wired into it, so a session that the identity provider ends early, with no revocation event reaching the list, keeps its tree until the end the edge stated. | The edge states the earliest end it verified: the access token's expiry, the federation ceiling and the identity provider's session end. Deliver session-ending events to the revocation list. | Wire `start_tree`, `ceiling` and the scheduler into the networked Token Service process, with an end-to-end conformance test across it and the `tatarus-idp-session` scheduler. |
| S3 | Low | The introspection call, its TLS trust and the signing key of the client assertion are ports with no implementation here. | None. | An `Introspector` over the egress client, and a key class for the client assertion in the key manager. |
| S4 | Low | The interval and the proof lifetime are the defaults the claim proposed (60 s and 70 s); no measurement chose them. | None. | Measure provider latency on the reference deployment. |
| S5 | Info | Sessions live in memory in this library. The Token Service's store (PostgreSQL, state isolation) is where they must persist, so that a restart neither forgets an ended session nor resets a failed one to unchecked. | None. | Persist `Session` with the txn records. |

## tatarus-token-service

The service that composes the mint (`RMP-029`, `RMP-031`, `RMP-043`, `RMP-045`). It is a library on `main`: no networked process runs it yet.

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| TS1 | Low | The dispatch intents the service holds are bounded by two constants that no measurement chose: an intent stays on record for one hour past its call deadline, and at most 262,144 are on record (`set_intent_capacity` sets fewer, never more). The count is for the whole service, not for each writer. At that count a new intent is refused and leaves no trace, and so is the exchange for its operation: the reader stops at that record and offers it again, in order. So a workload that may write intents can stop the mints that name an operation: all of them by keeping the record full (36 intents a second with the longest call window do it), and one of them by writing a second intent for its operation, after which the service mints for neither. A second intent for an operation, written after the first one's deadline and first read after the first has gone off the record, is taken as a new intent; a Receipt WAL replica refuses it. | Grant the writing of intents to enforcement points only. Watch `StoreSize::intents`. Reconcile the Receipt WAL, which reports two intents for one operation. | Read an operation's intent from the replicas when it is needed, so that the service keeps none. |
| TS2 | Low | An exchange is held to a dispatch intent only when it names an operation. The service is not told which tools are high-impact, so an exchange for a high-impact call that names no operation reads no intent, and its token is held to none of what an intent brings: the call's tool, its deadline, and one token for the operation. The intent's approval digest is not read: no token minted through the service carries an approval. | The enforcement point names the operation on every exchange for a high-impact call. | The entry file marks high-impact tools, and an exchange toward one that names no operation is refused. |
| TS3 | Low | A pod's binding to its tree or user is kept for the life of the process, so the bindings grow by one for each pod bound under `PerTxnPod` or `SingleUser`. Dropping one would let a pod that held one tree's state serve another. | Watch `StoreSize::pod_bindings`. | Drop a binding when the platform attests that the pod is gone. |
| TS4 | Low | Every call takes the time from its caller. A host that passes a time ahead of the real one to `drop_ended_trees`, or to `mint_root`, which calls it, drops live trees, and to `register_durable_intent` drops intents early. A time behind the real one makes what has ended live again: a token, a tree and an intent past its call deadline are each judged by the time that is passed. | Give every call the same clock, and one that does not run back. | A clock port the service owns. |
| TS5 | Low | `renew` gives the successor up to 60 seconds, or what is left of the tree, whatever the renewed token had: a child that was given its parent's last five seconds is renewed to sixty. Whether INV-02 allows that is the open decision `CCA-025`. A token minted for an operation is never renewed. | None. | The decision on `CCA-025`, then a test that pins it. |

## tatarus-edge-auth

Gates 1 and 2 for a user's token at the edge (ADR 0025).

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| E1 | Medium | The replay cache and the session store are in memory, per process. With several edge replicas, a proof replayed at another replica is not seen, and a session held to DPoP at one replica can use a bearer token at another. | Run one edge replica per resource, or route a session to one replica, until the shared stores exist. | The shared stores of the state-store component (Valkey's volatile instance in the specification) behind `ProofReplayStore` and `DpopSessions`, with a test across two replicas. |
| E2 | Low | After a restart, a failover or a rebuild of the replay cache, every proof is refused for 10 s, because a proof dated ahead could have been accepted by the lost copy. A client whose clock runs more than 10 s fast is refused until it corrects it. | Restart one replica at a time; keep client clocks synchronised. | Server nonces (RFC 9449 section 8), which take the client's clock out of both. |
| E3 | Low | No server nonces (RFC 9449 section 8). A client whose key is stolen, or a compromised client, can make proofs ahead of time, each good for 60 s around its `iat`. | Keep `PROOF_MAX_AGE` at 60 s. | Nonces on routes that require DPoP. |
| E4 | Medium | IDN-Q13 is open: an issuer that cannot put the resource in `aud` cannot be used at the edge. Entra rejects the resource parameter, types its access tokens `JWT` and does not bind them to DPoP keys, so Entra users cannot reach the edge as it stands. | Use an authorization server that issues `at+jwt` tokens for the resource, or decide IDN-Q13. | A decision on IDN-Q13 and, if it allows one, a per-issuer audience with its own test. |
| E5 | Low | A hold covers the user and the client as well as the session (ADR 0025, R3). Once one session of a user with one client uses DPoP, the user's other sessions with that client cannot use bearer tokens until the hold lapses, even on another device. | Have every instance of a client use DPoP. | None needed: it fails toward DPoP. |
| E6 | Low | A key rotation at an identity provider needs a configuration change first; until it is made, tokens under the new `kid` are refused with `401`. | Pin the next key before the provider switches to it. | Signed key updates through the trust bundle, as for other pinned keys. |
| E7 | Info | The gate returns the verified subject, client, session and expiry; while `tatarus-token-service` and `tatarus-pep` are merged on `main` as libraries, wiring `Gate::admit` into the networked edge proxy ahead of the Token Service exchange remains deployment integration. | None. | Wire `Gate::admit` into the deployed enforcement point's request path ahead of the exchange. |

## tatarus-federation

Adapters that turn a credential from Entra, Okta, Keycloak, AWS or Google Cloud
into a `FederatedIdentity` and an `ExchangeBootstrap` (RMP-032, RMP-034). All
three entries are inferred from the code and the dependency graph; no test pins
them.

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| FED1 | Medium | Nothing calls the crate (M-146-1). No crate in the workspace depends on it (`cargo tree --workspace -i tatarus-federation` lists no dependant), and `FederationRouter::bootstrap_exchange` and `ExchangeBootstrap` have no consumer. The Token Service's exchange takes no `ExchangeBootstrap`, so no federated credential reaches it through this code. | Do not count the Entra and Okta flows of RMP-032, or RMP-034, as controls that are enforced. A Keycloak user's token is checked at the edge by `tatarus-edge-auth`, which does not use this crate. | Have the Token Service's exchange take an `ExchangeBootstrap`, with end-to-end tests that refuse a provider that is not configured and a bootstrap for another tenant. |
| FED2 | Low | The AWS adapter does not verify anything AWS signed (L-146-2). AWS STS answers `GetCallerIdentity` to a signed request; it does not issue a signed token. `AwsStsAdapter::verify` therefore checks a JWS made by a bridge, under that bridge's pinned keys (`AwsStsConfig::keys`). Whether the caller holds the AWS role is decided by the bridge, which is not in this repository. The adapter is as strong as the bridge and its signing key, and no stronger. The crate's own documentation calls every credential "cryptographically verified" without saying this. | Treat the bridge as a component of the trust boundary and review it as one. It must send the caller's signed `GetCallerIdentity` request to AWS STS itself, over TLS to a pinned regional endpoint; require a signed header that names this audience, so that a request made for another service cannot be replayed to it; take `account` and `arn` from the answer of STS, never from the caller; sign a short `exp`; and keep its signing key in an HSM or a KMS. Pin the keys of that bridge only. | A bridge in this repository with those checks under test, or a token that AWS signs itself, verified under keys pinned for the account's issuer. |
| FED3 | Info | A credential whose `aud` is an array is refused as malformed by all five adapters (L-146-1): each reads `aud` as one string. This fails closed. Keycloak issues an array when a token has more than one audience. | Configure the provider to issue one audience for this resource. | Accept an array of exactly one member, and keep refusing more than one. |

## controller/pkg/rollout (dormant)

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| D-ROLL-1 | Medium | DORMANT (2026-12-07, M-140-1): the rollout Controller has no production caller — no Go file imports `controller/pkg/rollout`, and `controller/pkg/reconcile` runs its own unrelated policy-version rollout. RMP-002 is scaffolding, not a live control. | Do not rely on it as an enforcement control until it is wired into an enforcement path. | Wire `NewController` into the enforcement path. (M-140-2 fixed 2026-12-07: the audit window is now measured on the Controller's own monotonic clock, not caller-supplied wall clock.) |

## The workspace as a whole

From the [security review](security-review.md), which has the evidence and the
attack for each. *(Historical finding W1 — missing dependency gate — is closed on `main` via `deny.toml` and `Verified CI`.)*

| # | Severity | Limit | Do now | Structural fix |
| --- | --- | --- | --- | --- |
| W2 | Low | `ring` is in `Cargo.lock` as an optional dependency of `rustls-webpki`, though no target compiles it. A lockfile scanner reports it; a later feature change would add it. | Ban it in `deny.toml`; build a bill of materials from the build graph, not the lockfile. | None needed. |
| W3 | Low | Closed on this branch: the HTTP/2 reset-flood limits (20 and 1,024) are set in `tatarus-net` and two tests send a flood. An endless header block is also tested. `PING`, `SETTINGS` and empty-`DATA` floods are also tested and found bounded (limit N6). Not measured: whether those numbers suit the service; not tested: slow-read of a response body, `SETTINGS` with extreme values, `WINDOW_UPDATE` and `PRIORITY` floods. | Measure with a real client. | A flood in CI with the other adversarial tests, as now. |
| W4 | Info | 40 packages in the Linux build graph run code at build time (25 build scripts, 16 procedural macros, one both). | Exact pins, `--locked`, checksums and a CI job without secrets, as now. | `cargo vet` records and a hermetic build. |
| W5 | Info | A resource URI may carry a Punycode (`xn--`) host. It is compared as the exact string, so authorisation is unaffected. | Show the ASCII form on an approval screen. | None. |
| SUP-1 | Info | `chrono` 0.4.45 is in `Cargo.lock` as a transitive dependency of `cedar-policy` and is flagged unmaintained ([RUSTSEC-2026-0543](https://osv.dev/RUSTSEC-2026-0543)). No workspace crate names it. The advisory is informational: no defect is reported. No drop-in maintained equivalent exists, and removing chrono is a `cedar-policy` upstream change. | `deny.toml` fails on unmaintained crates across the whole graph (`unmaintained = "all"`) and carries exactly one recorded acceptance for this advisory; review it on every `cedar-policy` bump. | Removes itself when `cedar-policy` moves off `chrono` (or forks it). |

## What a reader should do with this page

If you depend on a property of a crate and an entry here weakens it, the
entry wins over any other document. If you fix an entry, add the test that
shows the fix and delete the row in the same change.
