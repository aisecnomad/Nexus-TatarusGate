# Run a Token Service approval ceremony

This in-process adapter joins [ADR 0012](../adr/0012-human-approval.md) to exchange.
It does not start a signing origin or authenticate HTTP requests.

## Let the Token Service own the ceremony

1. Load the signed catalog, Registry and live exclusion facts into the Token
   Service. Configure protected payment routes, then call
   `with_approval_origin` once with the dedicated HTTPS origin and exact
   relying-party host. Discard an instance that fails configuration. This mode
   rejects imports through `hold_approval_ticket`.
2. Only the trusted policy path may call `register_approval`. Supply the
   final canonical call, independently derived display metadata, fresh ticket
   ID and trusted time. Retain the returned subject including its new nonce
   privately. Send the broker only a link identifying the ticket.
3. Authenticate each verifier POST independently. Call `signing_request`
   with server-side login facts, a trusted clock and the tenant's current
   entry key. Bind the login to its exact origin and session. The verifier
   may request a page for a rule, submit an assertion or deny the ticket.
   It gets no registration, registry-update or import capability.
4. On `open`, use a separate authenticated notifier that resolves the
   directory recipient and confirms the exact delivery and timestamp.
   A queued message is insufficient. Keep delivery bounded because the call
   borrows the service exclusively. Send only the resulting page to the
   verifier. On `submit`, use one durable, atomic counter store for each
   credential across all shards. Keep entry codes, assertions and arguments
   out of logs.
5. Recompute the subject from the held call. Bind its digest to the durable
   dispatch intent and supply the matching approval evidence to exchange.
   Only a successful mint permits the downstream operation. Reconcile a
   missing response against the intent and outcome before retrying.

Tickets are local to one process. Route the entire ceremony to one instance.
On denial, ticket expiry, lost standing or restart, refuse the old ticket.
A new attempt must pass policy and receive a fresh ticket and signatures.
Before rollback stop new holds, invalidate unfinished ceremonies and keep
protected routes closed until the replacement has the required authorities.

Run the disposable service tests from the repository root.

```sh
cargo test --locked -p tatarus-token-service --test approval_redemption
```

These tests use real signed registries, WebAuthn assertions and token mints.
The notifier and counter store are test fixtures. Qualify origin isolation,
independent delivery, counter durability and recovery separately.

## Embed the trusted processor approval host

[`ApprovalHost`](../../crates/tatarus-extproc-server/src/approval_host/mod.rs)
is a reusable adapter for an application that embeds the processor and
Token Service together. It performs the human ceremony with the existing
WebAuthn verifier, installs the verified task grant, stages the exact
request and hands the same opaque approved ticket to the Token Service.
It supports the pilot's additive, low-impact, preview-bound operation.
It exposes no HTTP endpoint, browser login, independent notification
service or serialized approved-ticket format.

Choose the owner of the ceremony explicitly. This adapter hands an
in-process ticket to `TokenEndpoint::hold_approval_ticket`; a Token
Service configured with `with_approval_origin` owns its own ceremony and
refuses that import. Do not combine the two flows or relax the refusal.
The independently configured Token Service must still hold the current
signed approver Registry and live exclusion facts.

Provision the host's two different counter authorities before admitting
work. The WebAuthn authenticator counter detects reuse or a cloned
credential. The Engine's task-grant counter charges calls and cumulative
amounts. One does not substitute for the other.

- `approval_host::DurableCounters` stores authenticator counters on a
  private local filesystem with working exclusive locks and `fsync`.
  Explicitly `create` its new store and `enroll` each reviewed credential
  once. Normal startup uses `open`, which refuses missing, corrupt,
  unsafe, busy or oversized state; exhausted capacity refuses further
  updates. Never fall back to `create` after an open
  failure. Retain the store and backups against rollback.
- Configure the Engine with a real `RecordCheck` and durable
  `GrantCounter`. A single-host application can use
  `tatarus_engine::GrantJournal`; multiple hosts require a shared
  transactional authority. The authenticator counter store also supports
  processes sharing one local filesystem, not independent hosts or a
  network filesystem.

An embedding's startup and registration flow has this shape. The named
inputs below are trusted application objects; they are not deserialized
from the browser or MCP request as authority.

```rust
use tatarus_extproc_server::approval_host::{ApprovalHost, DurableCounters};

let counters = DurableCounters::open(counter_directory)?;
let mut host = ApprovalHost::new(deployment, endpoint, relying_party, clock, counters);
let registered = host.register(
    ticket_spec,
    display_metadata,
    signed_task_grant,
    canonical_request_body,
    agent_proof,
    &live_exclusions,
)?;
```

Keep the returned subject and its newly generated nonce private to the
trusted application. `register` checks the signed grant, current
Registry, exact canonical body, tool and destination, preview enforcement,
expiry and tenant. It bounds pending ceremonies to 128, bodies to 64 KiB
and agent proofs to 16 KiB. It accepts neither an approved-rule boolean
nor an imported serialized ticket.

For this synchronous buffered path, registration refuses an asynchronous
ticket lifetime, a request to let one person approve multiple rules, or
more than the kernel's three wrong-code attempts. It retains at least a
three-second reading threshold for the verifier's fast-decision flag;
this is not an artificial delay before dispatch.

For every signing-page action, the application independently authenticates
the human and derives a fresh `Login` with the exact origin and session.
Refresh exclusion facts as well. Invoke `host.open` with those facts,
the requested rule, applicable entry-code key and a separately authenticated
`Notifier`. Only confirmed delivery opens the page. `host.submit` checks
the real assertion, session and challenge, advances the durable
authenticator counter, and transfers authority only after every required
rule is approved. `host.deny` drops the pending ceremony. None of these
operations retries the business effect.

Pending ceremonies are process-local and become unavailable after restart
or a Registry change. Start them again through policy and fresh human
signatures. Retain authenticator counters, task-grant counters, backend
spent approvals and journal state. Do not restore an old counter journal
to make an assertion succeed. A failed storage operation fences that
counter-store instance; investigate and reopen verified state.

The [approved-write integration tests](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)
exercise this host with real WebAuthn assertions, wrong-origin and
wrong-session refusals, failed notification and durable counter recovery.
The network adapters contact separately authenticated loopback TLS peer
fixtures; those fixtures do not establish real IdP authentication or delivery.
A deployment must supply and qualify the peer services, origin isolation,
relationship lookup and counter recovery. The embedded host API itself stays
inside a trusted host binary; for standalone deployments, enable the opt-in
multi-pod write-authority API documented below (unqualified for production
without external IdP, notification, and hardware key custody).

Reproduce the engineering exercise from the repository root with the pinned
Rust toolchain and native build prerequisites:

```sh
cargo test --locked -p tatarus-extproc-server \
  --test approval_adapters --test approval_counters --test token_exchange
```

Then obtain and verify the pinned stock Envoy executable using the
[read and approved-write rehearsal guide](qualify-the-read-pilot.md), set
`TATARUS_ENVOY_BIN` to its absolute path, and run the exact ignored case:

```sh
cargo test --locked -p tatarus-extproc-server --test token_exchange -- \
  --ignored --exact approved::an_approved_write_through_stock_envoy_commits_once
```

Stock Envoy is an actual separate process. The approval host, Token Service
endpoint and IdP/delivery fixture servers are embedded in the test program;
their separate generated mTLS identities do not establish independent
process or administrative custody. The backend snapshot and authenticator
counters use real private local files. Qualify external providers, durable
deployment storage and a standalone signing application separately.

## Connect independent session and notification services

The [mTLS adapters](../../crates/tatarus-extproc-server/src/approval_host/adapters.rs)
provide concrete network clients for the embedding. They do not implement
an identity provider, browser session login or message delivery service.
Configure `ApprovalAdaptersConfig` with a `session` and a `notifier`.
The paired builder refuses the same SPIFFE identity for both roles;
different identities alone do not establish administrative independence.

Each peer has an operator-pinned `host`, `port`, exact `identity` and
`timeout_ms` between 1 and 1,000. The session configuration also carries
the sole `tenant`, isolated HTTPS `origin`, exact `rp_id` host, and
`max_session_ttl_ms` between 1 and 86,400,000. Keep the client workload
identity and trust bundle under the host's custody. The adapters verify
the exact peer over mutual TLS, use fixed request paths and never follow
redirects.

The application should use `SessionAuthenticator::authenticate_headers`
on each signing-page action. It requires one actual `Origin` header;
missing, duplicate, non-UTF-8 or foreign origins fail before any IdP
request. Supply the opaque session from the authenticated application's
session boundary, never a browser-provided `Login` object. For example:

```rust
let (sessions, mut notifier) = adapters_config.build(client, clock)?;
let authenticated = sessions
    .authenticate_headers(request.headers(), opaque_session)
    .await?;
// Use authenticated.login() for this action's host.open/submit/deny call.
// Pass notifier to host.open; authenticate again for the next action.
```

The session bridge receives `POST /v1/approval/session/introspect` with
schema `tatarus.approval.session-request.v1`, a fresh `nonce`, the exact
`origin` and opaque `session`. Its strict JSON reply has schema
`tatarus.approval.session.v1`, the same nonce, `active`, `origin`, `tenant`,
`person`, `session_sha256` and `expires_at`. The bridge must validate the
session against the real provider. The adapter refuses an inactive,
expired, overlong or mismatched response; only its private
`AuthenticatedLogin` object exposes the verified facts to the host.

`RemoteNotifier` sends `POST /v1/approval/notices/deliver` with schema
`tatarus.approval.notice-request.v1`, the sanitized `notice`, and exact
`delivery` fields: `tenant`, `recipient`, `ticket`, `h`, `rule` and a
base64url `nonce`. The separate service resolves the directory recipient
and confirms actual delivery. Its strict reply has schema
`tatarus.approval.delivery.v1`, status `delivered`, the identical delivery
object and `delivered_at`. A queue acknowledgement is not delivery.
The approval kernel separately checks that the delivery time is valid
for the ceremony.

Both protocols require HTTP 200 with one `application/json` content type
and no content encoding. They reject unknown reply fields and responses
over 32 KiB. The notifier has a bounded worker queue and one deadline
covering queueing, TLS and response consumption. An unavailable peer,
timeout, mismatched delivery or full queue returns no confirmation; there
is no retry, permissive fallback or cached authorization. Keep sessions,
assertions, entry codes and response bodies out of logs.

`RemoteNotifier` implements a synchronous port and can block its caller
for that configured deadline, up to one second. An async HTTP embedding
must run the mutable ceremony on a bounded blocking worker or dedicated
service thread instead of the Tokio reactor. The notifier's internal
runtime prevents nested-runtime panics; it does not make `host.open`
nonblocking. Limit host concurrency and queueing explicitly.

The [adapter tests](../../crates/tatarus-extproc-server/tests/approval_adapters.rs)
use actual loopback mutual TLS to exercise these boundaries. Deploying
the trusted peer services, authenticating their real provider/delivery
backends and qualifying their independence remain operator responsibilities.

## Standalone verifier service and Token Service–hosted desk

For deployed Kubernetes or multi-process topologies, run the browser signing
origin (`tatarus-approval-verifier serve`) separately from the Token Service
and point it at `tatarus-tokend`'s opt-in `approval_desk` listener (`APR-007`,
`APR-009`, `APR-011`, `APR-012`, `APR-015`):

1. Configure `approval_desk` in `tokend.json` on a dedicated mTLS listener
   distinct from `/v1/token/exchange` (see [Run the Token Service](run-the-token-service.md#hosted-approval-desk-opt-in)).
   The desk authenticates intake and ceremony callers by disjoint SPIFFE IDs,
   delivers independent notices through a pinned mTLS notifier, and hands each
   approved ticket directly into `TokenEndpoint::hold_approval_ticket` inside
   the Token Service process so approved tickets never cross the network.
2. Start `tatarus-approval-verifier serve` with `--desk-address` targeting the
   Token Service's desk port (for example `<release>-tokend:8444`) and
   `--desk-spiffe-id` set to the Token Service SPIFFE ID. In the composite
   Helm chart (`deploy/helm/tatarusgate`), enable `tokend.approvalDesk.enabled: true`,
   `approvalVerifier.enabled: true`, `approvalVerifier.useTokendDesk: true`,
   and configure `externalDependencies.notifier` and
   `tokend.approvalDesk.intakeCallers` as described in the
   [chart guide](../../deploy/helm/tatarusgate/README.md#hosted-approval-desk).
   NetworkPolicies then permit the
   verifier pod to reach only the desk port and never the token port (`8443`).
3. Enforce shared monotonic WebAuthn `signCount` checks across restarts and
   replicas (`APR-023`) by installing
   [authenticator_counter.sql](../../crates/tatarus-exchange-proof/sql/authenticator_counter.sql)
   after `replay.sql` under the migration owner and granting `EXECUTE` on
   `tatarus_proof.advance_authenticator_counter(text, bytea, bigint)` solely
   to a dedicated PostgreSQL writer role distinct from `replay.postgres.writer`:

   ```sql
   GRANT USAGE ON SCHEMA tatarus_proof TO authenticator_counter_writer;
   GRANT EXECUTE ON FUNCTION tatarus_proof.advance_authenticator_counter(
       text, bytea, bigint
   ) TO authenticator_counter_writer;
   ```

   Pass that role through `approval_desk.authenticator_counter.postgres` in
   `tokend.json` (mandatory whenever `replay.postgres` is configured), or
   through `--authenticator-counter-postgres <path>` when running
   `tatarus-approval-verifier` with a local desk (`--registry`). The JSON file
   must be owner-only (`0600` or `0400`) and contain `address`, `identity`,
   `database` and `writer`.

   The database key uses the raw credential ID (16 through 1023 bytes) scoped
   to its relying party. If a pilot stored base64url text as bytes, stop all
   writers and reconcile the old keys against the enrolled credentials before
   switching over. Preserve the highest committed count for each credential.
   Keep the service closed on ambiguity. Mixing encodings would create
   separate counters for the same credential.

4. Enable the processor's opt-in write-authority control plane on a dedicated
   mTLS listener distinct from Envoy `ext_proc` (`--write-authority-listen`,
   mutually exclusive with `--engineering-approval-pilot`):
   - Pass `--approval-desk-address <release>-tokend:8444` (pinned to
     `--token-service` and distinct from `--token-service-address`),
     `--approval-origin`, `--approval-rp-id`, and disjoint repeatable
     `--task-grant-caller` and `--write-ceremony-caller` SPIFFE allowlists.
   - The processor serves three mTLS endpoints:
     - `POST /v1/task-grants` (only `--task-grant-caller`): verifies a
       WebAuthn-signed `SignedTaskGrant` against the signed Registry and
       relying party and installs it into the live `Deployment`.
     - `POST /v1/write-ceremonies` (only `--write-ceremony-caller`): verifies
       the caller's mTLS identity and sender-constrained delegation JWT,
       assesses the canonical MCP request against the processor's own signed
       Registry, live revocation replica, relationship gate, and Cedar
       `PolicyStore` without mutating budgets or counters, derives the holding
       rules and exact `policy_version`, and registers the ticket with
       `tokend`'s hosted Approval Desk over pinned mTLS. A processor started
       without `--annotation-task` refuses `annotate_record` here with 403
       `no_annotation_task`, before any ticket or notice. The chart passes
       no task ([known limit QL-19](../kernel/known-limits.md#release-artifacts-and-qualification)).
     - `POST /v1/write-ceremonies/{ticket_id}/commit` (same caller SPIFFE ID
       and pod UID): accepts an optional JSON body (`{"proof": "<fresh>"}`) so
       the caller can supply a fresh request-bound exchange proof after a human
       approval that outlasts the 60-second proof TTL, queries `tokend:8444`
       for terminal `Approved` state, rechecks revocation, registry digest,
       `policy_version`, and proof freshness/binding, and stages the exact
       preview-bound write for single-use MCP dispatch. No
       `tatarus_approval::Ticket` ever crosses a network boundary.
   - For hardware-custody WAL signing (`TD4`), use `--node-pkcs11 <path>` (see
     [hardware audit signing](run-the-token-service.md#hardware-audit-signing)).
     In the composite Helm chart (`deploy/helm/tatarusgate`), enable
     `processor.writeAuthority.enabled: true` (alongside
     `tokend.approvalDesk.enabled: true` and
     `tokend.approvalDesk.allowProcessorIntake: true`) and optionally set
     `processorWalPkcs11Config`. NetworkPolicies admit `taskGrantCallers`
     and `writeCeremonyCallers` strictly to the write-authority port (default
     `9444`) and never to Envoy port `9443`. The ceremony caller is the
     agent. It may share the gateway `client` namespace. A task-grant issuer
     must use a distinct namespace.

Run the shared counter, hosted Desk, and multi-service processor
write-authority control plane tests locally.

```sh
cargo test --locked -p tatarus-approval-verifier --test shared_counter
cargo test --locked -p tatarus-tokend --test deployed_write_ceremony
cargo test --locked -p tatarus-extproc-server --test deployed_write_path
```

The positive exchange test uses a software stand-in for hardware custody.
Standing up external IdP session binding, an independent notification channel,
PostgreSQL synchronous replication, and hardware-custody Receipt WAL node
signing (`KeyCustody::Hardware`) remain deployment qualification prerequisites.
