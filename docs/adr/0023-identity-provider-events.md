# 0023. Identity-provider events are signed security event tokens, checked against pinned issuers

Status: Proposed. Put to the ledger for objection in the claim of
[7449503696](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449503696);
accepted if no objection stands. Decides the open questions IDN-Q16 and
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
   fall inside the issuer's window (one hour by default, one minute to one
   day) and at most a minute ahead (five at most). Keys are not fetched from a
   JWKS endpoint at run time; a rotation is pinned with old and new keys
   overlapping. Transport client authentication stays a deployment option:
   no event is believed without the signature.

2. **Delivery is RFC 8935.** `202` with no body only after the revocation
   entry is durable. `400` with `{"err", "description"}` for a refused token,
   with the codes of RFC 8935 section 2.4 and a fixed description that never
   quotes the token. `503` with `Retry-After: 5` when the subject mapping, the
   list or the replay store cannot answer, with nothing acknowledged, so the
   transmitter retries. `405`, `404` and `413` for a request that is not a
   delivery.

3. **The tenant comes from configuration, never from the token.** Each issuer
   is pinned to one tenant. The subject must be an RFC 9493 `iss_sub`
   identifier, or a Shared Signals complex subject whose `user` member is
   one, and its `iss` must be an identity provider the issuer is pinned to
   speak for. A subject named a second time (a JWT `sub` claim, or a `subject`
   member in the event payload) is refused rather than reconciled.

4. **Event types are an explicit list per issuer, matched as exact URIs**,
   each mapped to a cause (session revoked, user disabled, user deleted).
   Anything else is refused with `400`, never acknowledged and dropped,
   because a misspelt URI must show as an error and not as a terminated user
   who keeps running. A token carries exactly one event.

5. **SCIM lifecycle hooks are accepted only as signed tokens (RFC 9967).** A
   raw SCIM request carries no signature and is not read.

6. **Revocation only.** No event lifts an entry; lifting remains a two-person
   act. Every cause revokes all the user's trees, as the specification says
   for a revoked session.

7. **Replay.** The receiver keys its memory on the issuer and the `jti`, and
   compares the digest of the signed bytes, not the token's text (an ES256
   signature has a second spelling). A repeat is answered `202` and writes
   nothing; a `jti` reused for other bytes is refused. The store is consulted
   before the write and updated only after it, so a failed write leaves the
   retry to be processed in full.

8. **Ports, not links.** The receiver reaches the Token Service's subject
   mapping through `SubjectResolver` and the list through `RevocationSink`.
   It reads no clock and holds no private key.

9. **No personal data at rest.** Neither the token nor the identity
   provider's subject is stored or logged. The replay store keeps digests,
   the outcome carries the opaque handle, and `IdpSubject` prints its
   subject's length only.

## Consequences

- An identity provider that cannot sign its events, or cannot name the user
  by issuer and subject, cannot use this endpoint. That is the intent: an
  unsigned or loosely named event is a lever to revoke any user, or a way to
  miss one.
- A key rotation at an identity provider needs a configuration change before
  the provider switches keys. A rotation not pinned in time shows as
  `invalid_key` refusals at the transmitter, and the user's trees still end
  by the other two signals.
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
- **Honouring `exp`.** Security event tokens report events that have
  happened; the window on `iat` bounds age, and an `exp` in the past must not
  turn a late but authentic revocation away.

## Not verified when this was written

The environment this was built in refuses `openid.net` and
`www.rfc-editor.org` (proxy `403`). RFC 8417, RFC 8935 and RFC 9493 were
applied from the author's reading. These were not read in their final text
and are listed for a session with access to confirm:

| Item | Used here | To confirm |
| --- | --- | --- |
| CAEP 1.0 session revoked | `https://schemas.openid.net/secevent/caep/event-type/session-revoked` | The URI, and that the payload carries no subject |
| RISC 1.0 account disabled and purged | `https://schemas.openid.net/secevent/risc/event-type/account-disabled`, `.../account-purged` | Both URIs |
| SSF 1.0 complex subject | `"format": "complex"` with a `user` member | The shape of the final text |
| SSF 1.0 required claims | `sub_id` required, `sub` absent, one event per token | The final rules |
| RFC 9967 deactivation | `urn:ietf:params:scim:event:prov:deactivate` | The URI (from the RFC's contents), and the subject format: if RFC 9967 names a SCIM resource rather than an `iss_sub`, this receiver refuses its events and a profile is needed |

None of these is accepted by default: each is a constant that configuration
must list for an issuer.

## Residual risk

- A compromised identity-provider signing key can revoke any user of that
  provider in its tenant. It cannot reach another tenant, another identity
  provider or another issuer's users, and it cannot lift anything.
- The receiver trusts the Token Service's mapping. A mapping that differs
  from the one applied at the edge names handles no tree carries, and the
  push signal then fails silently for those users; the poll and expiry
  signals still apply. A conformance test across both services belongs with
  the Token Service.
