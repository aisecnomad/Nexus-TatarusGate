# Enrol an approver's authenticator

| | |
|---|---|
| Trigger | A new approver, a new or replacement authenticator, or step 5 of [a compromise or loss](approver-compromise.md) |
| Owner | Platform security on-call, with two Registry signers |
| Target | The new credential approves within one working day of the sign-in; a replaced credential never approves again |
| What stops while it runs | Nothing. Until the Registry carries the new key, it approves nothing; until the old key is dropped, it keeps approving |

An approver's authenticator is enrolled at the Approval Verifier's own origin,
after a phishing-resistant sign-in at the identity provider (`APR-017`). The
Verifier runs the WebAuthn registration ceremony and checks the result, but
it never writes the Registry: the record it produces is signed into the next
Registry file by two administrators, out of band (`APR-018`, `KEY-085`). The
Verifier keeps no private key, only the public key and the record around it;
the private key never leaves the authenticator (`KEY-084`).

Four parties take part:

- The **IdP bridge** attests the sign-in by signing an *enrolment grant* with
  the one key the Verifier pins (`--idp-bridge-key`).
- The **enrolment caller**, a workload on the Verifier's enrolment allowlist
  (`--enrolment-caller`), presents the grant to the desk API and later reads
  the result. In most deployments this is the IdP bridge itself.
- The **approver** opens the enrolment page on the device that holds the
  authenticator and touches it once.
- The **Registry signers**, two administrators with Registry signer keys,
  check the document and sign the record in.

## Before you start

Start the Verifier with the bridge's public key and at least one enrolment
caller. Assign each SPIFFE ID to only one desk role. The Verifier refuses
to start if the same identity appears under more than one of
`--enrolment-caller`, `--intake-caller` and `--ceremony-caller`. The desk API
must be listening. A Verifier whose tickets live in a remote desk serves
the enrolment routes alone.

```bash
tatarus-approval-verifier serve \
  --origin https://approve.example.com \
  --desk-listen 0.0.0.0:8444 \
  --idp-bridge-key /etc/tatarus/idp-bridge.pub.pem \
  --enrolment-caller spiffe://example.com/ns/identity/sa/idp-bridge \
  --max-enrolment-sessions 256 \
  ...
```

`--desk-listen` is the mutual-TLS desk API that the enrolment caller connects
to, so bind an address the caller can reach. The listener demands the
caller's client certificate and checks its SPIFFE ID against
`--enrolment-caller`; the bind address does not control access.

The bridge key is a PEM `PUBLIC KEY` or a JWK, ES256 or Ed25519. Its private
half lives with the bridge, under the custody rules of the deployment's
issuer keys; a bridge key that leaks lets anyone enrol an authenticator for
anyone, so treat it like a Registry signer key. The Verifier reads the key at
start-up and `SIGHUP` does not reload it, so a new bridge key needs a
restart, which drops every open session. With a local ticket desk the
enrolment desk loads the same Registry files, so that a re-enrolment can
name the credentials it replaces; it is reloaded with the ticket desk on
`SIGHUP`. Without a local ticket desk, the document says the Registry was
not checked (`registry_checked`, step 4).

The ordinary signing page uses credential discovery. Choose a device that
can store a discoverable ES256 credential with user verification. Enrolment
on this page does not request the WebAuthn `payment.isPayment` extension.
For Secure Payment Confirmation (SPC), provision payment credentials
separately for this relying party and include their Registry identifiers
in the payment route. A browser without SPC support stops on a payment
ticket. The desk refuses plain assertions for that ticket.

## Steps

1. **The approver signs in and the bridge issues a grant.** The sign-in is
   the identity provider's, with a phishing-resistant factor; this page does
   not change it. After it, the bridge writes the grant as RFC 8785
   canonical JSON (compact, members sorted by name; the example shows the
   content, not the signed bytes) and signs those bytes into a DSSE
   envelope of payload type
   `application/vnd.tatarusgate.enrolment-grant.v1+json`. The grant has no
   member beyond the six shown, and `user` may be left out:

   ```json
   {
     "person": "person:alice",
     "user": "usr_0123456789abcdef",
     "origin": "https://approve.example.com",
     "issued_at": 1800000000000,
     "expires_at": 1800000600000,
     "nonce": "3q2-7w3q2-7w3q2-7w3q2-7w"
   }
   ```

   The signature's `keyid` is the RFC 7638 thumbprint of the pinned public
   key; `payload` and `sig` are standard base64 with padding; an ES256
   signature is the raw 64-byte form, not DER; the payload is at most 4 KiB.
   A mismatch in any of these gives only `403 grant_refused` or
   `400 malformed`.

   `person` is the Registry's name for the approver, spelled as the Registry
   spells it. `user` is the handle the Token Service mints for them; send it
   whenever the bridge knows it. An entry without `user` cannot self-approve
   and is never eligible for a group hold on a call made for a user or under
   linked delegation, so that person is never notified for those. A grant
   without `user` gives a document without it: for a person who already has
   an entry, add only the credential and keep the entry's `user`. One handle
   may belong to only one approver, or the loader refuses the whole file.
   `origin` must equal the Verifier's origin exactly. The grant is good for
   at most 60 minutes from `issued_at`; make it ten. `nonce` is 16 to 64
   random bytes in base64url. A Verifier process accepts a nonce once and
   keeps nonces and sessions in memory, so a restart forgets them and each
   replica has its own. With more than one replica, the caller and the
   approver must both reach the replica that took the grant; any other
   answers `404`.

2. **Open the session.** The enrolment caller posts the envelope, as JSON,
   to the desk API over mutual TLS:

   ```
   POST /v1/enrolments
   {"payloadType":"application/vnd.tatarusgate.enrolment-grant.v1+json","payload":"...","signatures":[...]}

   201 {"session":"<43 characters>","page_url":"https://approve.example.com/enrol/<session>","person":"person:alice","expires_at":1800000600000}
   ```

   The desk checks the payload type before it reads the payload, then the
   signature against the pinned bridge key, the origin, the lifetime, the
   validity window and the nonce. It tolerates a minute of clock skew on
   `issued_at` and none on `expires_at`. A refusal is
   `403 caller_not_allowed` (the caller's SPIFFE ID is not an
   `--enrolment-caller`), `413 body_too_large` (over 16 KiB),
   `400 malformed` (the envelope or the grant does not parse or has a member
   it does not know, the payload is not canonical, or the nonce is not 16 to
   64 bytes of base64url), `403 grant_refused` (wrong payload type, signing
   key or signature, wrong origin, a lifetime that is not positive or is over
   60 minutes, an `issued_at` more than a minute ahead of the Verifier's
   clock, an expired grant or a nonce used before) or `503 enrolment_full`
   (the Verifier already holds its maximum number of sessions, in any state,
   or 65,536 live nonces). The response names the code, never the reason.
   The session takes steps until its grant expires, an attestation verifies
   or the fifth refusal voids it.

3. **The approver enrols on the page.** Hand `page_url` to the approver by
   a channel other than the one that will show the page, as with the
   signing page's notice. The approver opens it in a browser on the device
   that holds the authenticator; the page shows the person and the relying
   party, and one button. Behind it the page asks the Verifier for a
   registration challenge (`POST /enrol/{session}/challenge`, five minutes,
   single use), calls `navigator.credentials.create` for a discoverable
   (resident) ES256 key with user verification required and no attestation
   statement requested, and posts the answer
   (`POST /enrol/{session}/attestation`). Both posts must carry the
   Verifier's own origin in one `Origin` header, and any `Sec-Fetch-Site`
   header must say `same-origin`; otherwise the post is refused with
   `403 cross_origin`. This does not authenticate the sender: the listener
   asks the browser for no certificate and the page sets no cookie, so
   anyone who holds `page_url` can make the posts. Treat `page_url` as a
   secret until the ceremony completes, and rely on the signers' check in
   step 5. The desk checks:

   - the client data is of type `webauthn.create`, carries the issued
     challenge, names this origin exactly and is not cross-origin;
   - the authenticator data carries this relying party's ID hash, the user
     was present and verified, and the credential is not backup-eligible
     (a synced passkey is not bound to a device and is refused, `KEY-084`;
     with attestation `none` these flags are what the authenticator says
     about itself, and the desk has no certificate to check them against, so
     "device-bound" here means "reports itself as not synced");
   - the attested credential has an identifier of 16 to 1023 bytes that
     matches the one the page presented, and an ES256 key on P-256; an
     Ed25519 key is refused because the Registry loader accepts ES256
     alone;
   - the attestation format is `none`, or `packed` self-attestation whose
     signature verifies under the new key. Attestation certificate chains
     are not evaluated; an authenticator that returns one is refused;
   - when the enrolment desk holds a Registry, neither the credential
     identifier nor the public key is already in it, under this person or
     another.

   At attestation the desk consults the latest loaded Registry, including
   any reload since the session opened. If the person's name differs only
   in case from a registered name or the grant's user handle belongs to
   someone else, the desk returns `403 grant_refused`. Correct the identity
   with the bridge and obtain a new grant. An approver can keep their own
   handle when replacing a credential.

   A failed attestation check, including an identifier or public key already
   in the Registry, returns `403 attestation_refused`. Both kinds of refusal
   count towards the session limit. An answer sent when no challenge is open
   (none was requested, the one issued was already answered, or it is more
   than five minutes old) also returns `403 attestation_refused`, but it does
   not count. The fifth counted refusal voids the session (`429 exhausted`),
   and the approver needs a new grant. The page shows the document digest
   when the ceremony succeeds.

4. **Read the document.** The enrolment caller reads the session until its
   `state` is `attested`, and no later than `expires_at`:

   ```
   GET /v1/enrolments/<session>

   200 {"session":"...","state":"attested","person":"person:alice","expires_at":...,
        "document":{...},"document_sha256":"sha256:..."}
   ```

   `document` is the `ApproverEnrolment`:

   | Field | Meaning |
   |---|---|
   | `approver` | The approver record exactly as the Registry file carries it: `person`, `user` (when the grant named one), one `credentials` entry (`credential_id`, `public_key` as a JWK, `rp_id`, `enrolled_at`) and `revoked: false` |
   | `aaguid`, `sign_count`, `attestation_format` | What the authenticator said about itself; kept for the record |
   | `grant_sha256` | The digest of the grant that opened the session, to tie the record to the sign-in |
   | `registry_checked` | Whether the enrolment desk held a Registry when the attestation verified. It does only with a local ticket desk |
   | `replaces` | The credential identifiers the person held in that Registry at that moment, which this enrolment replaces. They are not refreshed later. When `registry_checked` is false, `replaces` is empty and means nothing |

   `document_sha256` is the SHA-256 of the document's canonical JSON. Anyone
   holding the document recomputes it; the two values must agree. The
   Verifier keeps sessions and documents in memory only. It drops a session
   some time after its grant expires, the next time it takes in a grant, and
   a restart drops them all. The enrolment caller therefore keeps `document`
   and `document_sha256` as it read them and hands that copy to the signers.

5. **Two administrators sign the record into the Registry.** Each signer,
   independently, recomputes the digest, checks `person` against the
   sign-in record the bridge keeps for `grant_sha256`, and checks that the
   request came from that person. Check the current Registry for conflicting
   names, handles and credentials even if the desk had no Registry loaded
   (`registry_checked: false`). Then the record is added to the next
   Registry file:

   - A new person gets the document's `approver` as a new entry in
     `approvers`. A person who already has an entry gets the document's one
     `credentials` entry added to it, and the entry keeps its `user`.
   - Every identifier in `replaces` is removed from the entry at the same
     time. When `registry_checked` is false, `replaces` is empty and means
     nothing: the signers list the person's credentials in the current file
     themselves, or the old authenticator keeps approving. When it is true,
     they still check the current file for credentials added since.
   - A new person is also added, in the same file, to the group members and
     the rota schedule of every rule they are to approve for. An approver
     entry alone is never notified and approves nothing for a group rule (a
     self-approval rule needs `user` instead).
   - `version` is raised above the highest any desk has accepted.

   No command in this repository makes these edits or signs the file. The
   signers use their own tooling, built on the library `tatarus_registry`:
   `validate` and `lint` check an edited `RegistryFile` and should run
   before anyone signs, `sign_registry` signs one under the keys it is given
   without checking it, and `tatarus_canon::canonical_bytes_of` writes the
   envelope in the form the loader reads. A file loads only when two
   different people who hold the `registry_reviewer` role, with unexpired
   keys, signed it.

   Install the file at each desk's `--registry` path, then reload every
   desk:

   ```bash
   # The deployment's own command. Set NAMESPACE and DESK_PODS for your
   # cluster, and add -c <container> if a pod has more than one.
   for p in $DESK_PODS; do
     kubectl -n "$NAMESPACE" exec "$p" -- kill -HUP 1
     kubectl -n "$NAMESPACE" logs "$p" --since=1m
   done
   ```

   Send `SIGHUP` to every pod and every standalone `desk` process that runs
   a local desk; a Verifier started with `--desk-address` has none to
   reload. The loop assumes the Verifier is PID 1 in its container. Read each
   log for a new `registry reloaded` line. A desk logs
   `registry not reloaded` and keeps the old Registry if the file's `version`
   is lower than the highest that desk has accepted, or equal to it with a
   different digest, or if the file lacks two distinct `registry_reviewer`
   signatures or fails `validate`. The same file at the same version is
   accepted again and logs `registry reloaded` too, so that line does not show
   which version the desk holds: check the installed file separately.

   Until the desks hold the new file, the new key approves nothing: a desk
   knows credentials from its Registry alone. Until the old identifiers are
   dropped, the old authenticator keeps approving.

6. **Re-enrolment.** A replacement authenticator goes through the same
   steps. The document's `replaces` names what the person held before so
   that the signers drop it (`KEY-086`); when the old authenticator is lost
   or suspected compromised, revoke the approver first, as the
   [compromise page](approver-compromise.md) says, and enrol afterwards.
   A grant for a person with a `revoked` entry is still accepted, because
   revocation is how a lost authenticator is replaced; the signers clear the
   flag in the same file that adds the new credential and drops the old
   identifiers, and not before they have checked the sign-in. The record the
   desk returns always says `revoked: false`, whatever the Registry holds for
   that person, so compare it with the person's current entry before signing
   and do not paste it over a revoked one.

## Exit check

- The enrolment caller kept `document` and `document_sha256` as it read them
  from `GET /v1/enrolments/<session>` in state `attested`. The digest the
  signers recorded equals that `document_sha256`, and recomputing it from the
  kept `document` gives the same value.
- The next Registry file carries the new credential under the right person,
  with `rp_id` equal to the Verifier's relying-party ID, and none of the
  identifiers in `replaces`. A new person is in the group members and the
  rota schedule of each rule they approve for.
- Every desk has logged `registry reloaded`. On a ticket taken in after
  that, with the person in the `recipients` of its intake receipt
  (recipients are fixed at intake), an assertion from the new credential is
  accepted, and one from a replaced credential is refused with
  `403 assertion_refused`, because the desk no longer holds it. If the old
  credential is accepted, or refused as `approver_not_eligible`, that desk
  still holds it. Do not approve a drill ticket for this: every drill ticket
  should be refused, and an approval counts as a false accept for the group.
  Use a test ticket on a harmless target. Do not answer a drill ticket with
  a deny either: the drill report counts a deny as a decided refusal in the
  group's sample.
- The attested session takes no further steps (`409 session_closed`).
  Reading it does not close it, and the desk has no route to list or close
  sessions. A person can hold several sessions, one for each grant accepted,
  so use the bridge's own record of the grants it issued for the person to
  confirm that none is still open.

## Not automated

The identity provider's sign-in and the bridge that signs grants after it
are the deployment's; this repository fixes the grant's shape and how the
Verifier checks it, not how the bridge decides to issue one. Keeping the
document after the session is gone, and handing it to the signers, is the
deployment's job too: the Verifier stores nothing durable.

The Registry signing of step 5 is a two-person, out-of-band act. No command
for it is built in this repository, and `tatarus-registry-sign` does not
exist. Nothing merges the enrolment document into the file, drops the
replaced identifiers or adds the person to groups and rotas, and nothing in
the Verifier edits or distributes the Registry.

Attestation certificate chains are not evaluated, so an authenticator policy
by make and model is not enforced at enrolment. The AAGUID is recorded as the
authenticator reported it; with attestation `none` it is unauthenticated and
may be all zeros, so it cannot support such a policy. The repository has no
command that registers a test ticket for the exit check, and the drill
tickets of `OPS-097` come from an attack loop that is not in this repository
([run approver drills](run-approver-drills.md)).
