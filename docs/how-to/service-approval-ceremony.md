# Run a Token Service approval ceremony

This in-process adapter joins [ADR 0012](../adr/0012-human-approval.md) to exchange.
It does not start a signing origin or authenticate HTTP requests.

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
