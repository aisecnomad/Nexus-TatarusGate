# 0031. Require the native payment ceremony at ticket recording and mint

Status: Proposed

## Context

[ADR 0012](0012-human-approval.md) binds a signature to one request. A signed
challenge alone does not establish which payee and amount the browser showed.
The Token Service can receive an already approved ticket. Checking the ceremony
only at the page or only in the assertion handler leaves another route to mint.

## Decision

Use the [W3C Secure Payment Confirmation verification procedure](https://www.w3.org/TR/secure-payment-confirmation/#sctn-verifying-assertion)
with a narrow same-origin profile. A trusted operator dedicates one backend and
one destructive scope to one pinned financial tool. Its funding instrument,
approval origin, RP ID and enrolled credential IDs come from authenticated
configuration outside the page, agent and request. An unsupported browser
cannot choose a fallback for this backend.

- Bind a ticket with `Ticket::register_payment` before issuing challenges. For
  this transfer schema the arguments are exactly `amount_minor` (positive safe
  integer), `currency` (USD), `destination` (1–32 ASCII letters, digits, dot,
  underscore or hyphen) and `idempotencyKey` matching the subject. A different
  schema or currency requires its own reviewed mapping. The destination must
  itself identify the recipient unambiguously to the approver.
- Build the native payment request from `ticket.payment()`, its credential IDs,
  and the decoded challenge from `issue_challenge`. Use `payeeName` for the
  destination and the integer-derived two-decimal total. Use the deployment's
  fixed instrument label and same-origin `/spc-instrument.png`. This profile
  accepts exactly the signed fields exposed by `display()`. Extra payment
  fields, including optional logos and browser-bound keys, fail closed.
- Verify the raw response with `PaymentConfirmation::verify` against the live
  Registry. Only `payment.get` with the expected signed object may satisfy a
  payment ticket. The ordinary verifier refuses payment data. Record the
  assertion with the independent entry code and enforce the existing signer,
  rotation, freshness, challenge and quorum rules. Persist the counter and
  ticket transition together before acknowledging the response.
- Install `TokenService::with_required_payment` on every issuer. The exchange
  rechecks the ticket against its own policy, current signed Registry and
  catalog. It denies missing evidence, ordinary tickets, other instruments,
  unknown credentials, broader scopes and ambiguous tool grants. Root mint
  and renewal cannot issue authority for this backend. An incompatible
  catalog update leaves the old catalog in effect.

## Consequences

Unconfigured backends keep the existing WebAuthn policy. This is an opt-in
server implementation. Route provisioning, browser integration, independent
notification, counter persistence and hardware qualification remain deployment
work. The software authenticator tests exercise real signatures and token
exchange. They cannot prove that a particular browser displayed the transaction.

Deploy with traffic stopped. Load the matching signed catalog and Registry,
install the route from trusted configuration on every replica, then test the
native display and independent notice with a controlled transaction. Revoke
or drain earlier grants before routing traffic. A successful exchange spends
one ticket and produces one approval-use record. On an ambiguous response,
reconcile that operation against the durable receipt before issuing another
payment. Monitor payment refusals and missing receipts by route without
recording raw assertions, codes, account IDs or tokens. On rollback, keep
the backend disabled until all issuers again enforce the required ceremony.

Run `cargo test --locked -p tatarus-approval --test payment_confirmation` and
`cargo test --locked -p tatarus-token-service --test approval_redemption`.
