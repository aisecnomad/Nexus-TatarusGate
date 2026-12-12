# Admit a buffered text turn

This profile runs inside the trusted adapter for one internal stateless
text model. Keep hosted tools on their dedicated read path. Reject tool
deltas, stored conversations, raw provider messages, reasoning blocks and
non-text responses before adapting them to this profile.

1. Load the Registry and active policy, bind the backend to the verified
   transport and install the primary and roles in [live taint](live-taint.md).
   Keep one `live_taint::model::Context` per tenant, tree and route. Give
   it the fixed system prompt digest, processing domain, required classes,
   action classes and router. High-impact endpoints are ineligible.
2. Resolve the authenticated delegation and current revision for every
   turn. Construct `Block::User` only from a trusted edge capture. Use
   `External` for untrusted material and `History` for resubmitted blocks.
   A provider role cannot attest to input method. Keep policy, identity
   and block provenance outside the agent. A history block retains Zone 2
   only if its exact bytes match a prior trusted capture and its origin
   still permits that zone. Case or indentation changes lower the shared
   origin to Zone 3 before any duplicate is rendered. Once the bounded
   digest set is full, new captures cannot confer trust on later history.
3. Call `Context::send` with the complete blocks and current scanner.
   It screens the original blocks separately and joined, both with and
   without a space between blocks. Spotlighting
   removes marker shapes separately in each block. The adapter also
   checks each resulting data block and both joins in order,
   using the least trusted zone for combined text. A finding from any
   check persists in the tree's taint and classes even on a refusal.
   It checks the current class matrix under the tree lock. The Engine
   callback must independently check the actor, destination, policy
   version, resource, compartment and any required audit. Return
   `Authorization::Audited` only after verifying an aligned result
   bound to the same tree, backend, request digest, policy and revision.
   A plain permit cannot satisfy an escalation. Do no network I/O in
   this callback. Deny if the required evidence is unavailable.
4. The transport callback receives the admitted backend and immutable
   JSON bytes after lease commit. Preserve the exact system text and
   guidance as instructions and the ordered text blocks as data. Do
   not splice in other messages. Enforce a 30-second call deadline.
   Call `Response::push` only for decoded text chunks and `finish`
   only on authenticated, complete end of stream. Withhold all bytes
   until it returns success. Record the lease revision from
   `Response::checkpoint` in independent trusted state while receiving.
   Retain `Context::checkpoint` after every turn, including refusals,
   transport failures and dropped replies, before handing off the tree.
   An incomplete response is dropped and its lease expires
   conservatively. A lost reply is never permission to send again.

The input ceiling is 256 blocks and 4 MiB including the fixed prompt.
The rendered body is capped at 16 MiB. The response is buffered to
4 MiB. A changed route, policy or lost in-memory provenance requires
a fresh context from current trusted state. Unattributed history then
starts at Zone 3. The context records model replies as Zone 3 before
release. If a reply repeats a user block, its shared digest retains the
less trusted zone on later turns. Do not reconstruct trust from provider
history.

Run the integration test with disposable PostgreSQL 17 or later.

```sh
cargo test --locked -p tatarus-state-store --test live_taint -- --ignored --test-threads=1
```

Monitor lease timeouts, withheld responses and rejected revisions without
recording prompts. Stop intake, drain or let leases expire, and retain
the primary state during rollback. This fixture exercises the Engine
and transport callback boundaries. It does not certify a deployed
model provider, independent auditor, or gateway.
