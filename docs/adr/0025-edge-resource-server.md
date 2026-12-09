# 0025. The edge is an OAuth 2.1 resource server: pinned RFC 9068 tokens, DPoP when offered, sessions held to DPoP

Status: Accepted, pending confirmation of decision 5 (merged in PR #143 at
`953f604` after ledger notice in
[7450105070](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7450105070);
IDN-Q13 open). Answers the open question IDN-Q4 of the
register for `requireDpop` and `maxAuthAge`, and reads identity rule 3 for
sessions in one way noted for maintainer confirmation (decision 5). Leaves
IDN-Q13 open (decision 10).

## Context

Two rows of the gate table cover a user's request at the edge. Gate 1:
"validate the user's OIDC token at the edge, with a DPoP proof when offered",
answered with "401". Gate 2: "Check the token type (at+jwt), signature,
issuer, single audience, expiry and key binding". The principals table says
of the user: "DPoP is accepted when offered, and a session that has used it
cannot fall back to a bearer token. A route can require DPoP (requireDpop) or
a recent sign-in (maxAuthAge)". Identity rule 3: "The edge checks DPoP proofs
against a replay cache, exchanges the token at once and never forwards it. A
session that has presented a DPoP proof is held to that key from then on, so
its token cannot be replayed as a bearer token." *MCP authorization*: the
gateway "is an OAuth 2.1 resource server for every MCP endpoint it exposes. It
publishes protected resource metadata (RFC 9728) with a resource value fixed
in configuration, requires the resource parameter (RFC 8707), accepts only
tokens issued for its own audience". The deployment section adds that "while
the replay cache is unreachable, a proof or signed message that needs it is
refused with 503. After a failover or a rebuild, one created before that
moment is refused".

The register holds these as LIFE-014, LIFE-018, IDN-017 to IDN-020, IDN-041,
IDN-043 and IDN-099 to IDN-101, all Phase 1. IDN-Q4 records that
`requireDpop` and `maxAuthAge` have no type, default or refusal; IDN-Q13 that
Entra rejects the resource parameter the edge requires.

## Decision

The gates are the crate `tatarus-edge-auth`, a library the edge enforcement
point calls with the request's method and header values. It reads no clock,
opens no socket and holds no private key. The pinned-key types of ADR 0023
move to `tatarus-crypto` (`pinned::{IssuerKey, PinnedKey, KeySelection}`), so
that the edge and the event receiver check identity-provider signatures with
one implementation.

1. **An access token is an RFC 9068 JWT, checked against keys configuration
   pins per issuer.** Configuration pins up to 16 authorization servers, each
   with its exact `iss` and one to eight keys (RS256 or ES256, ADR 0004; a
   `kid` on each when there is more than one). The unauthenticated `iss` and
   `kid` only choose a key; the signature under it, with the key's own
   algorithm, decides, and the authenticated `iss` must be the one that
   chose. The authenticated header must type the token `at+jwt` (or
   `application/at+jwt`, in any case), so that an ID token or any other JWT
   from the same keys cannot pass. `aud` must hold exactly one value, the
   configured resource, compared as an exact string (the "single audience" of
   gate 2, and RFC 8707). `iss`, `sub`, `client_id`, `jti`, `iat` and `exp`
   are required; `exp` and `nbf` hold, and `iat` and `auth_time` are not
   ahead, within a leeway (60 s by default, at most 5 min); `exp - iat` may
   not exceed the issuer's maximum lifetime (24 hours by default, one minute
   to one week). *Amended under ledger item CR-09: the leeway applies to a
   clock that runs ahead only (`iat`, `nbf`, `auth_time`); `exp` has no
   leeway by default and at most 30 s by configuration; the maximum lifetime
   is one hour by default and at most one day. Known limit E8 records the
   change.* Keys are not fetched at run time. A token whose `kid` names
   no pinned key is refused: unlike the event receiver, the edge defers
   nothing, since a user's client cannot wait out a rotation.

2. **A binding is a DPoP key thumbprint or nothing.** A `cnf` claim must be
   exactly `{"jkt": "<43 characters>"}`. A token bound in a way the edge
   cannot check (a certificate thumbprint, a JWK, two methods, an empty
   object) is refused rather than accepted as unbound.

3. **A DPoP proof is checked as RFC 9449 section 4.3 asks.** One `DPoP` header;
   `typ` `dpop+jwt`; a public P-256 or Ed25519 key in `jwk` (no private
   member; the algorithms published in the metadata are ES256 and EdDSA);
   the signature under that key and its algorithm; `jti`, `htm`, `htu` and
   `iat` present; `htm` the request's method; `htu` the route's configured
   endpoint, compared in RFC 3986 normal form and ignoring query and
   fragment; `iat` at most 60 s old and at most 10 s ahead of the clock; `ath`
   the hash of the presented token. The replay cache keys the proof on its
   key's thumbprint and its `jti`, remembers it until its window closes, and
   is consulted only after every other check has passed, so a forged or
   refused request never takes a place in it. After a restart, a failover or
   a rebuild, a proof that a lost copy could have accepted is refused: one
   whose `iat`, less the 10 s it may be ahead, is before the moment the
   cache's memory begins. Bounding how far ahead a proof may be dated is what
   makes that rule exact; it costs clients 10 s of refused proofs after each
   restart, and a client whose clock runs more than 10 s fast. One key may
   hold at most 10,000 live proofs in the in-memory cache (about 140 requests
   a second); beyond that its requests get `429` and other keys are
   unaffected.

4. **Presentation follows RFC 9449 section 7.** The `DPoP` scheme needs a
   token bound to a key and a proof from that key. A bound token presented as
   `Bearer` is refused. A `DPoP` header sent with the `Bearer` scheme is a
   malformed request (`400`), not a proof to ignore. Server nonces (RFC 9449
   section 8) are not used.

5. **A session that has used DPoP is held to DPoP; each token is held to its
   key.** The session is the identity provider's (`iss` and `sid`) when the
   token names one, else the user and the client (`iss`, `sub`,
   `client_id`), stored as a framed digest. When a request passes with a
   proof, both its session and its user and client are held to DPoP for
   `sessionHold` after it (24 hours by default, one hour to 30 days); while
   either is held, a bearer request is refused. *Amended under CR-09: the
   in-memory session store takes its restart guard at construction and has
   no unguarded form, so after a restart an unseen session is a dependency
   failure, not an admission, until the guard window lapses.* Holding both means a token
   that names its session differently, or not at all, cannot step around the
   hold. "Held to that key" is enforced per
   token: a token usable with DPoP is bound by its issuer to one key, and only
   proofs from that key are accepted with it. The edge does not refuse a
   second token of the same session that its issuer bound to another key.
   Two instances of one client share a session at the identity provider
   (single sign-on reuses `sid`, and without `sid` the session is the user and
   the client), each with its own key; refusing the second key would lock one
   of them out for as long as the other keeps working. Getting a token bound
   to a new key needs the identity provider to authenticate the client, which
   is the trust the edge places in the provider anyway. This reads rule 3's
   "held to that key" as the token's key; the register's verification for
   IDN-018 (the same token without a proof, and with a proof from another
   key, are both refused) holds under it.

6. **`requireDpop` is a boolean per route, off by default (IDN-Q4).** On a
   route that sets it, a request without a valid DPoP proof is refused with
   `401` and `invalid_token`, and only the `DPoP` challenge is sent.

7. **`maxAuthAge` is whole seconds per route, unset by default, one second to
   30 days (IDN-Q4).** On a route that sets it, a token whose `auth_time` is
   older, or that has none, is refused with RFC 9470's step-up challenge:
   `401`, `insufficient_user_authentication` and `max_age`.

8. **The answers.**
   - `401` with `WWW-Authenticate` challenges: `Bearer` and `DPoP` (the latter
     with `algs`), each naming the metadata document (`resource_metadata`, RFC
     9728 section 5.1). Only `DPoP` when only DPoP can succeed: the route
     requires it, the token is bound, or the session is held.
   - The error goes on the challenge of the scheme presented: `invalid_token`
     or `invalid_dpop_proof`, or `insufficient_user_authentication`. No error
     code when no credentials were presented (RFC 6750 section 3.1).
   - `400` with `invalid_request` for credentials that are malformed: two
     `Authorization` headers, a scheme without one token, or a proof with
     `Bearer`.
   - `503` with `Retry-After: 1` and no challenge when the replay cache or the
     session store cannot answer, or is full of live entries. Nothing is
     admitted on a guess. `429` with `Retry-After: 1` when one key has used
     its share of the replay cache.
   - The description is fixed per error code. The caller learns neither which
     check failed nor anything quoted from its request; the precise reason is
     returned to the caller of the library, for the operator's log.

9. **The metadata document is made from configuration alone (IDN-100).** It
   holds `resource`, `authorization_servers` (the configured issuers, in
   order), `bearer_methods_supported` (`header`),
   `dpop_signing_alg_values_supported` and
   `dpop_bound_access_tokens_required`. Its URL is derived from the resource
   as RFC 9728 section 3.1 describes. The resource must be configured in RFC
   3986 normal form, so that it has one spelling in the metadata, in tokens
   and in comparisons; a resource with no path may be written without its
   `/` (`https://gate.example`), the form MCP recommends, and is then
   compared and published exactly so.

10. **IDN-Q13 stays open.** The edge accepts a token only if its audience is
    the configured resource. An identity provider that cannot put the
    resource in `aud` (Entra, which rejects the parameter) cannot be used at
    the edge until the maintainer decides whether a configured per-issuer
    audience may stand in for it. No such setting exists, so none can be
    misused.

11. **No personal data or credentials at rest or in logs.** The stores keep
    digests and key thumbprints. `Debug` of a verified token or of an
    admitted request prints the subject's length, not the subject, and no
    session digest (without `sid` it is an unkeyed hash of the subject, which
    a guess would confirm). `Debug` of the request types prints the lengths of
    the token and the headers, not their text. A refusal quotes nothing.

## Consequences

- An identity provider that cannot issue `at+jwt` tokens, or cannot put the
  resource in `aud`, cannot be used at the edge as it stands. Okta's custom
  authorization servers and Keycloak can be configured to do both; Entra
  cannot (decision 10, LIFE-018).
- A key rotation at an identity provider needs a configuration change before
  the provider switches keys, or its users get `401` until it is made.
- The replay cache and the session store are ports with an in-memory
  implementation. With several edge replicas they must be shared, or a proof
  replayed at another replica is not seen and a held session can use a
  bearer token at another replica. On a process restart, an unguarded
  in-memory session store forgets active DPoP holds and would admit unbound
  bearer tokens on optional-DPoP routes until the original hold window would
  have expired (`CCA-028`). Production deployments must therefore back
  `DpopSessions` with a durable/shared store (or construct
  `MemoryDpopSessions::with_restart_guard` so unknown bearer requests fail
  closed with `503` for one `session_hold` window after restart). The
  specification puts replay caches in the volatile Valkey instance.
- The edge hands the caller the verified token's issuer, subject, client,
  session and expiry. Exchanging the token at the Token Service, and never
  forwarding it, are the enforcement point's and the Token Service's
  (IDN-021), implemented in `crates/tatarus-token-service`.
- `Admitted::expires_at` is the expiry of the token the session presented,
  which the third identity-provider signal (ADR 0024) bounds a tree by.

## Alternatives not taken

- **Accepting proofs dated up to 60 s ahead, as they may be 60 s old.** The
  restart rule must then refuse every proof for a minute after each restart,
  or let a proof the lost cache had seen be replayed (R1).
- **Holding a session to the first key it used, literally.** It locks a
  second instance of the same client out of a shared session, and an
  instance whose key changed out of its own, for the length of the hold,
  while it adds nothing against an attacker who cannot get a bound token from
  the identity provider (decision 5).
- **Accepting an unbound token with the `DPoP` scheme and binding it through
  the session.** RFC 9449 section 7.1 checks the proof's key against the key
  the token is bound to; a token bound to nothing has nothing to check
  against.
- **Ignoring a `cnf` the edge cannot check.** A token bound to a certificate
  would then work as a bearer token at the edge, which is the downgrade the
  binding exists to prevent.
- **Fetching the issuers' JWKS.** As in ADR 0023: the issuer's web server and
  DNS would join the trust path, and a compromised endpoint could add a key
  silently.
- **Error descriptions per check.** They help a developer, and an attacker
  probing which check a forged token fails, equally. The operator has the
  precise reason.

## Not verified when this was written

The environment this was built in refuses `www.rfc-editor.org` and the IETF
mirrors (proxy `403` or no route). RFC 6750, 7519, 7800, 8707, 9068, 9449,
9470 and 9728 were applied from the author's reading. To confirm against the
final texts: the `WWW-Authenticate` parameters of RFC 9449 section 7.1
(`algs`) and RFC 9470 section 3 (`max_age`, quoted here); whether RFC 9449
section 7.2 says anything of a `DPoP` header sent with the `Bearer` scheme;
and the metadata member names of RFC 9728 section 2.

## Review

An adversarial read by a separate agent of the authoring session (not an
independent session's review) found no way to be admitted without a pinned
signature, with a token for another audience or of another type, expired or
encrypted, and no parser differential (escaped duplicate members, a byte
order mark, trailing data, deep nesting, extreme numbers) that changes a
decision. Its findings and what was done:

| # | Severity | Finding | Done |
| --- | --- | --- | --- |
| R1 | Medium | The restart rule compared the proof's `iat`, but a proof dated up to 60 s ahead was acceptable before its `iat`, so a proof the lost cache had seen could be replayed after a restart | Proofs may be at most 10 s ahead, and the rule refuses a proof acceptable before the memory began (decision 3) |
| R2 | Medium | One signed-in client could fill the shared replay cache with its own proofs, after which every user's DPoP request got `503`; a full cache also walked every entry under its lock on each request | A share per key (`429` beyond it), retention bounded by the 10 s, and a sweep at most once a second |
| R3 | Low | The hold was on `(iss, sid)` when the token had a `sid`, else on `(iss, sub, client_id)`, so a bearer token of the same user and client that named its session differently stepped around it | Both are held and both are checked (decision 5) |
| R4 | Info | Rule 3 and IDN-018 say "held to that key"; a second token of the session bound to another key is admitted | Kept, with its reasons (decision 5), for the maintainer to confirm. The review adds that a stolen refresh token of a confidential client could get such a token; that also needs the client's credentials |
| R5 | Low | A resource without a path, the form MCP recommends, could not be configured | Allowed, compared and published exactly as written (decision 9) |
| R6 | Info | `Debug` of an admitted request printed the session digest, an unkeyed hash of the subject when there is no `sid` | Not printed (decision 11) |
| R7 | Low | `Debug` of `ProofRequest` and `EdgeRequest` printed the access token and the header bytes; `Debug` of the gate printed every stored digest under the lock | Lengths only; the stores print their limits only |

Each finding is pinned by a test in `tests/suite/review.rs`, with the
attacks that held.

## Residual risk

- A stolen bearer token of a session that has never used DPoP works until it
  expires, at any route that does not require DPoP. That is the
  specification's choice ("DPoP is accepted when offered").
- A compromised client can make proofs ahead of time: without server nonces,
  a proof is good for 60 s around its `iat`, and nothing bounds how many a
  holder of the key makes.
- After a restart, every proof is refused for 10 s, and a client whose clock
  runs more than 10 s fast is refused until it corrects it (known limit E2).

## Amendment 2026-12-09: the edge's leeway is the outside-party rule (CR-18)

The leeway for `iat`, `nbf` and `auth_time` falls from 60 s to 30 s by
default: `tatarus_core::freshness::FreshnessPolicy::OUTSIDE_PARTY`, the rule
the federation adapters and the security event receiver apply to the same
identity providers. A token whose `iat` is 31 to 60 s ahead was taken at the
edge and refused by federation; one provider is now judged by one rule. The
cap (5 min) and the expiry leeway (none by default, at most 30 s) are
unchanged. An adversarial review found the mismatch.

