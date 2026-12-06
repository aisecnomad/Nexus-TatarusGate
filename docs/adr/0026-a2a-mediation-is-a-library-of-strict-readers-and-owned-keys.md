# 0026. A2A mediation: one strict reader, keys the gateway issues, pinned cards, and push notifications off

Status: Proposed. No ledger ballot has been held on it. The number is the next
free one after 0025 on this branch; 0021 and 0022 are used on
`claude/confident-mayer-zdjd86`, and 0023 and 0024 are claimed on the ledger. It
adds nothing to the deviations register. It answers MED-Q18 (what "the same user"
means for a task from a later tree) and MED-Q20 (what "matches the Registry" means
for a webhook) in the narrowest way the text allows, and says so, so that a ballot
can widen them.

## Context

Requirements MED-104 to MED-131 and MED-147 (Phase 2) describe what the gateway
does with Agent2Agent traffic: read a request as one of eleven operations in
either of two protocol forms, keep each task with the user and tree that made it,
serve only agents whose Agent Card was approved and pinned, serve callers a card
that leads to the gateway, and keep push notifications from becoming an outbound
request that a caller controls. Nothing of this existed. `tatarus-mcp` is the
sibling for MCP and its refusal reply is reused here.

Reading the reference implementation's source (`a2a-sdk` 1.4.0 for the current
form and 0.3.26 for the older one) showed why a gateway cannot simply parse what
it needs:

- The current form's parameters are read by a protobuf JSON parser. It accepts
  `task_id` as well as `taskId` and ignores any member it does not know. A gateway
  that looked for `taskId` alone would see no task in `{"task_id": "<someone
  else's>"}`, treat the call as one that starts a task, authorise it, and forward
  it. The agent would continue the other user's task.
- The 0.3 form is read by pydantic models with the same leniency, and has a second
  spelling of every method name.
- The agent's own identifiers are the only ones it knows, and a client that is
  told them can name them in any later request.

## Decision

`tatarus-a2a` is a new crate with no I/O: it opens no socket, reads no clock and
draws no random number. The caller owns those. It has four parts.

### 1. One strict reader (MED-104, 106, 107, 108, 109, 110)

`classify(headers, body) -> Request` reads the body as strict JSON (the
`tatarus-canon` parser: no duplicate member, no number a double cannot hold, at
most 2 MiB, depth 64, 400,000 values and members), then the envelope, the method,
the `A2A-Version` header against the method, and each operation's parameters
against a closed member list.

- **There is exactly one way to write each member.** A request with any member the
  specification does not give is refused, including the protobuf spelling of one
  that it does. `null`, an empty identifier, a part with two contents and a file
  with both `bytes` and `uri` are refused. This is stricter than the SDKs on
  purpose, and a client that sends what the specification does not allow is
  refused.
- **Both forms are mediated as the same eleven operations** and are never
  translated into one another. A method name is matched byte for byte, so a name a
  lenient backend would read as `SendMessage` is not an operation, and the request
  is refused (MED-108). The 0.3 form has no way to list tasks, so `tasks/list` is
  refused in it. A method of one form under the header of the other is refused, a
  repeated header is refused whatever it says, and an absent header means 0.3 and
  nothing else.
- **What is forwarded is a canonical rewrite** of what was authorised, not the
  bytes that arrived (`Request::canonical_bytes`).
- A file travels as a resource URI in the one canonical spelling, and a file whose
  bytes are inside the request is refused (LIFE-184). Only the spelling is checked:
  nothing here looks the URI up, so `https://attacker.example/x` and an internal
  name pass. A registry of attachment hosts is the caller's.
- Every error has a fixed message and holds no text from the input. The refusal
  reply is the one `tatarus-mcp` writes.

### 2. A directory of tasks the gateway issued (MED-111, 112, 113, 114)

The gateway issues its own identifier for every task and every context: a prefix
(`tg-task-`, `tg-ctx-`) and 128 random bits in unpadded base64url, 22 characters
whose last character carries two data bits, so exactly one spelling of each key
reads back (the other 60 characters of the final position are refused). The
`Directory` maps a key to its owner (tenant, subject, delegation tree), its
placement (backend, and the pod when there is one) and the agent's own identifier.

`Directory::authorise(request, owner, backend)` checks every identifier a request
names: the task, the context, and each task a message refers to. Each must be a
key this directory issued, owned by the caller on all three axes, and held by the
backend the request is routed to. A context and a task named together must be a
pair that was registered together. A context the client chose is refused. It
returns the request with the agent's identifiers in it, and the client never
learns them. A list is cut down to what the caller owns on the route
(`owned_among`).

- **The wire tenant is the caller's.** A 1.0 request carries a `tenant` that is
  forwarded as written and that an agent may use to scope its store, so
  `authorise` refuses a request whose tenant is not the caller's (found by review).
- **Requests only.** The client never learns the agent's identifiers in what it
  sends, but this crate has no response side: task and context identifiers in a
  returned task, its history, a stream event and a push configuration are not
  rewritten back, and the caller must do that.
- **One answer for "no such task" and "not yours".** The caller gets one reply
  (`Reason::InvalidTarget` at the authorise stage) with the same bytes whatever
  was wrong; `Denied::kind` says which for the audit log, and prints no key and no
  name.
- **A kill is the one exception** (MED-114): `tasks_of_tree` lists what a kill has
  to cancel whoever is asking. The token that is good for `CancelTask` alone is
  the revocation component's to issue; this crate does not decide it.
- **Bounded.** The directory refuses to register when it is full, per tree and in
  total, instead of forgetting something someone owns. A key that is already in
  use is never issued again, and a source that repeats itself registers nothing.
  Ended tasks are kept for a retention period (24 hours by default) so that a late
  read gets the answer a caller expects, and are then swept; a swept tree gets its
  quota back; a clock that goes backwards sweeps nothing.
- **A model test.** `tests/directory_model.rs` runs random sequences against a
  model written with no shared code, and a second test shows the model is not
  idle.
- **"The same user from a later tree" is denied.** MED-Q18 does not say whether a
  user who starts a new delegation tree may reach a task of the same user's earlier
  tree. The directory reads "owned by the same user and tree" as written: it may
  not. The weaker reading is a one-line change in `authorise`, and it is a ballot's
  to make.

### 3. Agent Cards (MED-115 to MED-123, 125, 127, 147; LIFE-043; THR-038; IDN-025)

`AgentCard::parse` reads a card as strict JSON within 256 KiB, depth 16 and 20,000
nodes, removes its `signatures`, and keeps the canonical bytes (RFC 8785) of what
is left. **The pin is the SHA-256 of those bytes**, so a card re-signed with the
same content has the same pin and a card with one field changed does not (MED-115,
MED-119). `CARD_PATH` is the one path a card is fetched from (MED-118); the crate
fetches nothing.

- **Signatures are JWS over the canonical card** (MED-120). The signing input is
  `protected "." base64url(canonical card)`, so what is signed is what is pinned.
  Each signature is checked by `tatarus_crypto::jws::verify_compact_pinned`, which
  takes the algorithm from the key, not from the header, and refuses a header that
  lists a critical extension. The `kid` of the protected header is read as strict
  JSON to choose among the keys the Registry pinned, and for nothing else.
  `PinnedKeys` indexes keys by their computed thumbprint, so no one can choose
  which key a `kid` means.
- **A key URL is never followed** (MED-121). `jku`, `jwk`, `x5u` and `x5c` are read
  by nobody, the crate does no I/O, and a test signs with an attacker's key that is
  offered in every one of those places and shows that only the pin decides.
- **A signature that is there and wrong is not the absence of one.** A card with
  signatures of which none verifies is `BadSignature`, not unsigned.
- **Admission** (MED-116, 117): a partner's card needs a signature that verifies
  (`PartnerUnsigned` otherwise); an internal card may be unsigned and is held for
  the Registry's review, counter-signature and pin, which are not decided here
  (MED-Q19).
- **The card the gateway serves** (MED-122, 123, 125, 127) is built from the pinned
  card: every JSON-RPC endpoint names the gateway, every endpoint of another
  binding is dropped (a card that listed the origin's gRPC address would lead
  around the gateway), the origin's signatures are dropped, skills can be masked to
  the ones a caller may use, a minimal public card keeps only the members it is
  told to, and `signed_by` signs the canonical card with the gateway's key. A card
  with no JSON-RPC endpoint is refused rather than served as it came.
- **Declared payload types** (MED-147): the media types a card declares are its
  `defaultInputModes` and its skills' `inputModes`, compared by type and subtype
  without parameters or case. A wildcard (`*/*` or `image/*`) is declared only if
  the card says so. A text part is `text/plain`, a data part is `application/json`
  and a file is the type it names, so a file that names none is refused. The error
  names the position of the first part and nothing the client sent.

### 4. Push notifications (MED-128, 129, 130, 131; THR-162; THR-163)

`PushPolicy` is `Disabled` by default. Disabled, every operation that registers,
reads, lists or removes a webhook is refused, and so is any request that carries a
registration (a send with a push configuration); the refusal does not depend on
the URL, so it reveals no webhook. `Enabled(WebhookRegistry)` accepts a
registration only for a URL the Registry recorded.

- **"Matches the Registry" is an exact match of the canonical URL** (MED-Q20 does
  not say what is recorded). There is no prefix, no pattern and no "same host".
  Anything broader is made by recording each URL meant.
- **A delivery is decided again.** `PushPolicy::delivery(&PushRegistration)`
  checks the policy as it stands now (the feature may have been turned off and the
  webhook may have left the Registry since) and returns a `Delivery` whose
  `action_class()` is `ActionClass::ExternalSink`. The delivery carries the
  destination and neither the token nor the credentials. The engine decides it with
  the taint and sensitive data of the task's tree, and the delivery connects only
  to what the egress guard of ADR 0025 resolved and checked.

## Consequences

- **This is a library with no caller.** No gate, no gateway adapter and no route
  uses it yet. Until one does, nothing in the product is protected by it, and every
  requirement above is `partial` in the evidence file for that reason.
- **The directory is in memory.** It is not persisted and not shared between
  replicas. A restart or a second replica knows no task and refuses every one
  (fail closed). MED-112 asks the gateway to keep the mapping; a store that
  survives a restart and is shared is not built, so the cross-replica case in the
  requirement is not shown.
- **A tenant can fill the table.** The limits are per tree and total, not per
  tenant or subject, so one subject with many trees can use up the directory for
  everyone (found by review; known limit A9).
- **Strictness has a price.** A client library that sends a snake-case member, a
  `null` for an absent one, or a message from a role other than the user is
  refused. The price is accepted: the alternative is a gateway and an agent that
  read two requests.
- **A `ListTasks` page token is the agent's own.** The answer's tasks are cut to
  the caller's, but the token is opaque and forwarded as the agent wrote it. An
  agent whose token encodes another tenant's identifier tells the caller that
  identifier. Agents are expected not to; nothing here can check.
- **Timing is not equalised.** The reply for an unknown and for a foreign task is
  the same bytes. How long the directory took to say so is not made the same.
- **Cards.** The `securitySchemes` and other URLs of a card that are not endpoints
  are left as the origin wrote them; a text part's `mediaType` is not examined;
  MED-124 (card text is shown to a model as untrusted data) belongs to the model
  mediation component and is not done here.
- **Cost.** One crate of about 5,600 lines of source (about 11,000 with its tests) that depends on `thiserror`, `http`,
  `tatarus-canon`, `tatarus-core`, `tatarus-crypto` and `tatarus-mcp` as
  dependencies, all in the workspace already.

## What this does not do

- It does not fetch a card, call an agent or deliver a webhook. It has no I/O.
- It does not decide who counter-signs an internal card (MED-Q19), the gateway's
  signing key class (the key manager is never called per request), or the fields
  of the minimal card, which the caller names.
- It does not do MED-111's rate limits (MED-110): `Operation` is the key, the
  limiter is not here. MED-132, MED-140 to MED-146 are untouched.
- The reference implementation was read, not run. This session's rules treat a
  downloaded package as data to be read and never executed, so there is no
  differential run of the SDKs against `classify`, and the claim "the agent reads
  what the gateway read" rests on the SDK's source and on the gateway being
  stricter. `tests/properties.rs` compares `classify` with `serde_json`, an
  independent JSON parser, over generated and edited bodies. A reviewer who may run
  the SDK should add the comparison.
- It has not been run against a live agent.
- Open questions from the review, not settled: whether the specification's rule to
  omit default-valued fields before signing a card applies (this crate canonicalises
  the card as sent, so a signer that omits defaults fails closed with
  `BadSignature`, and the same card with and without defaults has two pins);
  whether extension-defined `metadata` keys can carry task identifiers an
  extension-aware agent reads; the `totalSize` and next-page token of a list reply;
  and the fact that `for_gateway` and `signed_by` work on a card that never passed
  `check_pin` or `signing`, so the gateway's signature can vouch for an unchecked
  card if a caller skips those steps.

## How it was checked

Counts are from the run of the commit that adds this record.

- **Tests.** 237 in the crate: 53 inside `src/`, `tests/classify.rs` (37),
  `tests/templates.rs` (8: every operation's template has each member added, removed
  and corrupted), `tests/properties.rs` (5: never panics on any bytes or edited
  requests; what is accepted reads as the independent parser reads it; what is
  forwarded reads back as the same request), `tests/directory.rs` (44),
  `tests/directory_model.rs` (2), `tests/card.rs` (71) and `tests/webhook.rs` (17).
  The canonical form of a card is compared with `serde_json`, and the cards in the
  signature tests are signed from that independent rendering, so a card signed
  outside the crate is what the crate verifies.
- **Mutation testing** (`cargo-mutants` 27.1) over `directory.rs`, `rewrite.rs`,
  `keys.rs`, `limits.rs`, `card.rs` and `webhook.rs`: see the numbers in the commit
  message and in `docs/traceability/evidence.md`.
- **Hand-made sabotage** of the reader: an alias fallback in `Members::take`,
  `finish` that always succeeds, an absent version header read as current, the
  attachment URI left unchecked, a method name matched without case. Each makes a
  test fail.
- **Independent review.** One adversarial review by a separate agent, with failing
  tests written for each claim. It found no High defect. Fixed with tests that fail
  before the change: the wire tenant not checked (Medium), CR, LF, NUL and
  non-ASCII accepted in a webhook token, credentials and scheme, an ended task
  that the agent reports again staying ended (so a kill missed it and a sweep
  deleted it), and a context swept while a live task still names it. Not fixed and
  recorded as known limits A7 to A11: the per-tenant quota, URLs in a served card
  that are not endpoints, an attachment URI that is only spelled, a declared-type
  check that rests on the client's own `mediaType`, and the unchecked questions
  below. That is one reviewer's pass, not a qualification.
