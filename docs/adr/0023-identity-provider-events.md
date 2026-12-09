# 0023. Identity-provider events are signed security event tokens, checked against pinned issuers

Status: Accepted (merged in PR #143 at `953f604` after ledger notice in
[7449503696](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449503696)).
Decides the open questions IDN-Q16 and
REV-Q15 of the register for the first of the three identity-provider signals.
No deviation from the specification.

## Context

The specification (*Session revocation from the IdP*, Identity and trust)
gives three signals that end a user's delegation trees. The first: "Phase 1
ships an authenticated endpoint, POST /v1/revocations/idp-events, that accepts
signed session-revocation and user-deactivation events from Entra, Okta and
SCIM lifecycle hooks, and security event tokens pushed over HTTP (RFC 8935).
It writes the sub to the revocation list at once." The register holds this as
IDN-143 to IDN-147 and REV-134 to REV-137, all Phase 1 and security-critical,
and as part of the Phase 1 exit gate ("identity-provider termination ... tests
pass").

The specification leaves open how the endpoint authenticates, where the
verification keys are pinned, how replays are refused, the response codes,
how an identity provider's subject maps to the opaque `sub`, and which
component hosts it (IDN-Q16, REV-Q15). It adds that SCIM lifecycle hooks
define no signature of their own.

Two existing decisions bound the answer. ADR 0004: identity-provider tokens
are verified with RS256 or ES256, verification only, RSA keys under 2048 bits
refused, the algorithm taken from pinned configuration. And the subject map:
`sub` "is an opaque identifier that the Token Service maps once from the IdP's
issuer and subject", and `AccessPolicy` gives the subject-map derivation
master (`DerivationMaster::SubjectMap`) to exactly one workload.

## Decision

The receiver is the crate `tatarus-idp-events`, hosted by the Revocation
service. `tatarus-crypto` gains the RS256 verification ADR 0004 already
admits (`rsa::RsaPublicKey`, `jws::verify_compact_rs256_pinned`).

1. **An event is an RFC 8417 security event token, and "authenticated" means
   signed by a key pinned for its issuer.** Configuration pins, per issuer:
   its exact `iss`; one to eight keys, each RS256 (2048 to 4096 bits, exponent
   65537) or ES256, with a `kid` whenever there is more than one; the identity
   providers it may name; the event types it may send; and its window for
   `iat`. The algorithm is the pinned key's. The authenticated header must
   carry `typ` `secevent+jwt`, `aud` must name the receiver, and `iat` must
   fall inside the issuer's window (one day by default, one minute to one
   week, so that it covers a transmitter's retries through an outage) and at most a minute ahead (five at most). Keys are not fetched from a
   JWKS endpoint at run time; a rotation is pinned with old and new keys
   overlapping. Transport client authentication stays a deployment option:
   no event is believed without the signature. `iat` may be an RFC 7519
   NumericDate with a fraction. A `kid` is any 1 to 256 bytes of visible
   ASCII, so identifiers in standard base64 can be pinned, and a key placed
   in the ES256 variant that is not P-256 is refused at load.

2. **Delivery is RFC 8935.** `202` with no body only after the revocation
   entry is durable. `400` with `{"err", "description"}` for a refused token,
   with the codes of RFC 8935 section 2.4 and a fixed description that never
   quotes the token. `503` with `Retry-After` when the token may be accepted
   later, so that a genuine revocation is never lost to a condition that is
   not the token's: a `kid` the issuer has not pinned yet (a rotation; five
   minutes), an `iat` up to five minutes beyond the skew (until the clock
   reaches it), or an issuer over its write budget (until a write is free).
   `503` with `Retry-After: 5` when the subject mapping, the list or the
   replay store cannot answer, with nothing acknowledged, so the transmitter
   retries. `405`, `404` and `413` for a request that is not a
   delivery.

3. **Each transmitter speaks for identities in its configured tenant.** For CAEP
   and RISC, the receiver reads the top-level `sub_id` as an RFC 9493 `iss_sub`
   or a complex subject whose `user` is an `iss_sub`. The provider must be
   in the transmitter's configured allowlist. An optional legacy `subject` in
   these event payloads must agree with the entire primary subject, including
   device and session members. Comparison rejects duplicate JSON members. SSF
   prohibits top-level `sub` and `exp`, including null values. For other
   configured RFC 8417 profiles the existing issuer and subject checks apply.

4. **Event types are an explicit list per issuer, matched as exact URIs**,
   each mapped to a cause (session revoked, user disabled, user deleted).
   Anything else is refused with `400`, never acknowledged and dropped,
   because a misspelt URI must show as an error and not as a terminated user
   who keeps running. A token carries exactly one event.

5. **Signed SCIM deactivation uses the enrolled directory resource.** RFC
   9967 requires top-level `sub_id` with `format: scim` and a relative
   `uri`. The receiver gives the tenant, the authenticated transmitter and
   the exact resource path to the Token Service's subject resolver. The resolver
   returns the enrolled user-token issuer and subject. The receiver verifies
   that this transmitter may speak for the returned issuer before requesting
   the ordinary opaque user handle. An absent enrollment or unavailable
   directory yields a retryable 503. The receiver performs an offline lookup.
   Optional attributes such as `externalId` cannot select the affected user.

6. **Revocation only, and a session revocation is bounded.** No event lifts
   an entry; lifting remains a two-person act. A disablement or a deletion
   covers every tree of the user. A session revocation covers "every live
   tree for that sub": the trees whose root access token was issued at or
   before the event (its `event_timestamp` when given and not after `iat`,
   else `iat`), carried as `UserRevocation::issued_before`. Writing an
   unbounded user entry for it would refuse every later sign-in until two
   people lift it, which turns each logout into a lockout. A list that cannot
   express the bound writes the entry without it, which refuses more; the
   Phase 0 journal is such a list (known limit I8).

7. **Replay.** The receiver keys its memory on the issuer and the `jti`, and
   compares the digest of the signed bytes, not the token's text (an ES256
   signature has a second spelling). A repeat is answered `202` and writes
   nothing. A `jti` reused for other bytes is processed and reported: the
   token is authentic and can only revoke, so refusing it would only lose a
   revocation. The store is consulted before the write and updated only
   after it, so a failed write leaves the retry to be processed in full. The
   in-memory store gives each issuer its own share.

8. **A write budget per issuer.** 600 entries a minute by default (1 to
   100,000), as a token bucket. Beyond it the receiver defers, so a mass
   revocation is slowed and not lost, and a stolen issuer key cannot fill
   the list faster than the operator can unpin the issuer. A write that
   fails gives its budget back. The list's own capacity per tenant is the
   list's to guard (known limit I8).

9. **Ports, not links.** The receiver reaches the Token Service's subject
   mapping through `SubjectResolver` and the list through `RevocationSink`.
   It reads no clock and holds no private key.

10. **No personal data at rest.** Neither the token nor the identity
    provider's subject is stored or logged. The replay store keeps digests,
    the outcome carries the opaque handle and an event identifier hashed
    from the issuer and the `jti` (not from the signed bytes, which hold the
    subject), and `IdpSubject` prints its subject's length only.

## Consequences

- An identity provider that cannot sign its events, or cannot name the user
  by issuer and subject, cannot use this endpoint. That is the intent: an
  unsigned or loosely named event is a lever to revoke any user, or a way to
  miss one.
- A key rotation at an identity provider needs a configuration change. A
  rotation not pinned in time is deferred (`503`, five minutes), so its
  events are delivered once the key is pinned, as long as the transmitter
  keeps retrying.
- The replay memory in `MemoryReplayStore` is per process. A repeat that
  reaches another replica, or this one after a restart, is processed again.
  Writing an entry for a user who has one changes nothing, so the only effect
  is when the entry was lifted in between: the user is revoked again. That
  fails toward revoking.
- The receiver depends on the Token Service's mapping. While the mapping
  cannot answer, every event gets `503` and is retried; the other two signals
  are unaffected.

## Alternatives not taken

- **A static bearer secret per transmitter as the authentication.** A shared
  secret configured at the identity provider, which the specification avoids
  elsewhere ("No shared client secrets"), and it proves nothing about the
  event once it leaks. A deployment may still put one in front.
- **Fetching each issuer's JWKS.** It makes the issuer's web server and DNS
  part of the trust path for a list that can revoke anyone, and it lets a
  compromised endpoint add a key silently.
- **Acknowledging unknown event types with `202`.** It turns a misconfigured
  URI into a silent failure to revoke.
- **Using a SET expiration as the revocation deadline.** Final SSF prohibits
  `exp`. The receiver rejects an SSF event containing it. For a generic
  configured event the receiver applies its own signed-issuance window.

## Standards checked

| Source | Confirmed behavior |
| --- | --- |
| CAEP 1.0 and RISC 1.0 | The configured URIs for session revoked, account disabled and account purged match the working group's retained 1.0 specifications. |
| Shared Signals Framework 1.0 | The primary subject is top-level `sub_id`. Existing CAEP and RISC events may repeat it as a payload `subject`. A complex subject uses `format: complex` with optional simple members. The receiver handles user-resolvable subjects. SSF recommends one event and permits aliases for the same event type. This receiver accepts one configured event URI. |
| RFC 8935 §§2.2–2.4 | Successful delivery has an empty 202 response. The handler returns a 400 JSON error with `Content-Language: en` for invalid tokens. |
| RFC 9967 §§2.1 and 2.4.6 | The deactivation URI is `urn:ietf:params:scim:event:prov:deactivate`. A SCIM subject requires the resource's relative path. Published text from three repositories agreed after removing the UTF-8 byte-order mark. |

[CAEP](https://github.com/openid/sharedsignals/blob/d8f89abf37729b923d72db151aade2b8040659d9/CAEP_1.0/openid-caep-1_0.md) · [RISC](https://github.com/openid/sharedsignals/blob/d8f89abf37729b923d72db151aade2b8040659d9/RISC_1.0/openid-risc-1_0.xml) · [Shared Signals Framework](https://github.com/openid/sharedsignals/blob/d8f89abf37729b923d72db151aade2b8040659d9/SSF_1.0/openid-sharedsignals-framework-1_0.md) · [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935.html#section-2.3) · [RFC 9967](https://www.rfc-editor.org/rfc/rfc9967.html#section-2.1)

## Review

An adversarial read by a separate agent of the authoring session (not an
independent session's review) found no way to a write without a pinned
signature, no write into another tenant or for another user, no parser
differential that changes a decision, no panic and no leak of the subject
or the token. Its findings and what was done:

| # | Severity | Finding | Done |
| --- | --- | --- | --- |
| R5 | High | One issuer can fill the shared Phase 0 journal (10,000 records for every tenant), after which other tenants' revocations and operator kills fail | A write budget per issuer (decision 8). The journal's global cap is the list's: known limit I8, reported on the ledger |
| R2 | Medium | A genuine revocation ended in a final `400` after a receiver outage longer than the window, from a clock 61 s fast, or during a key rotation not yet pinned | The default window is one day (a week at most); an `iat` a little ahead and an unpinned `kid` are deferred with `503` (decision 2) |
| R7 | Medium | A session revocation, even a user's own logout, became an unbounded user entry | Bounded by the event (decision 6), unbounded only where the list cannot express the bound |
| R3 | Low | A `jti` reused for other bytes lost a genuine revocation | Processed and reported (decision 7) |
| R4 | Low | One issuer could fill the shared replay store and switch off replay protection for the others | A share per issuer (decision 7) |
| R1 | Low | An Ed25519 key placed in the public `Es256` variant was accepted at load, and with it EdDSA tokens | Refused at load |
| R6 | Low | A NumericDate `iat` with a fraction was refused | Accepted, rounded down to whole seconds |
| R8 | Info | A `kid` in standard base64 could not be pinned | Any printable `kid` up to 256 bytes |
| R10 | Info | A `sub` naming the same person as `sub_id` was refused | A matching claim is accepted for a generic configured profile. SSF prohibits the claim. |

Fixing R5 brought out one more defect, fixed with it: the first write budget
counted in thousandths of a write and dropped the remainder of every refill,
so a transmitter retrying every few milliseconds could stop the budget from
ever refilling. It now counts in units that make each millisecond's refill
exact. Each finding is pinned by a test.

## Residual risk

- A compromised identity-provider signing key can revoke any user of that
  provider in its tenant, at its write budget's rate. It cannot reach
  another tenant's entries, another identity provider or another issuer's
  users, and it cannot lift anything. On a list with one capacity for every
  tenant, as the Phase 0 journal has, filling that capacity still affects
  every tenant: the list must guard its capacity per tenant (I8).
- The receiver trusts the Token Service's mapping. A mapping that differs
  from the one applied at the edge names handles no tree carries, and the
  push signal then fails silently for those users; the poll and expiry
  signals still apply. A conformance test across both services belongs with
  the Token Service.

## Amendment 2026-12-09: thirty seconds ahead, the outside-party rule (CR-18)

Decision 1 allowed an `iat` up to a minute ahead of the receiver's clock.
The federation adapters judge the same identity provider's tokens with
thirty seconds, so one provider's clock was held to two rules. Both now use
`tatarus_core::freshness::FreshnessPolicy::OUTSIDE_PARTY`: thirty seconds
ahead, no leeway on expiry, configurable up to the policy's five-minute cap
(`ReceiverConfig::with_future_skew`, whose cap is unchanged). No revocation
is lost by the change: an `iat` between thirty seconds and five and a half
minutes ahead is deferred with `503` and `Retry-After` (decision 2), and the
transmitter's retry is accepted once the receiver's clock reaches it. The
R2 test now drives a transmitter 61 s fast through a 31 s deferral to an
acceptance.
