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
Verifier keeps the public key alone; the private key never leaves the
authenticator (`KEY-084`).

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
  --desk-listen 127.0.0.1:8444 \
  --idp-bridge-key /etc/tatarus/idp-bridge.pub.pem \
  --enrolment-caller spiffe://example.com/ns/identity/sa/idp-bridge \
  --max-enrolment-sessions 256 \
  ...
```

The bridge key is a PEM `PUBLIC KEY` or a JWK, ES256 or Ed25519. Its private
half lives with the bridge, under the custody rules of the deployment's
issuer keys; a bridge key that leaks lets anyone enrol an authenticator for
anyone, so treat it like a Registry signer key. With a local ticket desk the
enrolment desk loads the same Registry files, so that a re-enrolment can
name the credentials it replaces; it is reloaded with the ticket desk on
`SIGHUP`.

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
   canonical JSON and signs it into a DSSE envelope of payload type
   `application/vnd.tatarusgate.enrolment-grant.v1+json`:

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

   `person` is the Registry's name for the approver and `user` the handle
   the Token Service mints for them, when the bridge knows it; it goes into
   the approver record so that self-approval rules can be decided. `origin`
   must equal the Verifier's origin exactly. The grant is good for at most
   60 minutes from `issued_at`; make it ten. `nonce` is 16 to 64 random
   bytes in base64url, and a nonce is accepted once.

2. **Open the session.** The enrolment caller posts the envelope, as JSON,
   to the desk API over mutual TLS:

   ```
   POST /v1/enrolments
   {"payloadType":"application/vnd.tatarusgate.enrolment-grant.v1+json","payload":"...","signatures":[...]}

   201 {"session":"<43 characters>","page_url":"https://approve.example.com/enrol/<session>","person":"person:alice","expires_at":1800000600000}
   ```

   The desk checks the payload type before it reads the payload, the
   signature against the pinned bridge key, the origin, the lifetime, the
   validity window (a minute of clock skew is tolerated) and the nonce. A
   refusal is `400 malformed` (the envelope or the grant does not parse, or
   the payload is not canonical), `403 grant_refused` (wrong key, origin,
   validity or a replayed nonce) or `503 enrolment_full` (as many sessions
   as the Verifier keeps are open). The session lives exactly as long as the
   grant.

3. **The approver enrols on the page.** Hand `page_url` to the approver by
   a channel other than the one that will show the page, as with the
   signing page's notice. The approver opens it in a browser on the device
   that holds the authenticator; the page shows the person and the relying
   party, and one button. Behind it the page asks the Verifier for a
   registration challenge (`POST /enrol/{session}/challenge`, five minutes,
   single use), calls `navigator.credentials.create` for a discoverable
   (resident) ES256 key with user verification required and no attestation
   statement requested, and posts the answer
   (`POST /enrol/{session}/attestation`). Both posts carry the page's own
   origin; nothing else may make them. The desk checks:

   - the client data is of type `webauthn.create`, carries the issued
     challenge, names this origin exactly and is not cross-origin;
   - the authenticator data carries this relying party's ID hash, the user
     was present and verified, and the credential is not backup-eligible
     (a synced passkey is not bound to a device and is refused, `KEY-084`);
   - the attested credential has an identifier of 16 to 1023 bytes that
     matches the one the page presented, and an ES256 key on P-256; an
     Ed25519 key is refused because the Registry loader accepts ES256
     alone;
   - the attestation format is `none`, or `packed` self-attestation whose
     signature verifies under the new key. Attestation certificate chains
     are not evaluated; an authenticator that returns one is refused.

   At attestation the desk consults the latest loaded Registry, including
   any reload since the session opened. If the person's name differs only
   in case from a registered name or the grant's user handle belongs to
   someone else, the desk returns `403 grant_refused`. Correct the identity
   with the bridge and obtain a new grant. An approver can keep their own
   handle when replacing a credential.

   A failed attestation check, including an identifier or public key already
   in the Registry, returns `403 attestation_refused`. Both kinds of refusal
   count towards the session limit. The fifth voids the session
   (`429 exhausted`), and the approver needs a new grant. The page shows the
   document digest when the ceremony succeeds.

4. **Read the document.** The enrolment caller reads the session:

   ```
   GET /v1/enrolments/<session>

   200 {"session":"...","state":"attested","person":"person:alice","expires_at":...,
        "document":{...},"document_sha256":"sha256:..."}
   ```

   `document` is the `ApproverEnrolment`:

   | Field | Meaning |
   |---|---|
   | `approver` | The approver record exactly as the Registry file carries it: `person`, `user`, one `credentials` entry (`credential_id`, `public_key` as a JWK, `rp_id`, `enrolled_at`) and `revoked: false` |
   | `aaguid`, `sign_count`, `attestation_format` | What the authenticator said about itself; kept for the record |
   | `grant_sha256` | The digest of the grant that opened the session, to tie the record to the sign-in |
   | `registry_checked` | Whether the Verifier had a Registry to look the person up in |
   | `replaces` | The credential identifiers the person already holds in that Registry, which this enrolment replaces |

   `document_sha256` is the SHA-256 of the document's canonical JSON. Anyone
   holding the document recomputes it; the two values must agree.

5. **Two administrators sign the record into the Registry.** Each signer,
   independently, recomputes the digest, checks `person` against the
   sign-in record the bridge keeps for `grant_sha256`, and checks that the
   request came from that person. Check the current Registry for conflicting
   names, handles and credentials even if the desk had no Registry loaded
   (`registry_checked: false`). Then the record is added to the next
   Registry file: as a new approver entry when the person is new, or as a
   new credential on the existing entry when they are not. Every identifier
   in `replaces` is removed from the entry at the same time, unless the
   person is meant to hold two authenticators. The file is signed by both
   signer keys and distributed; every desk reloads it on `SIGHUP` and
   refuses to downgrade the version.

   ```bash
   tatarus-registry-sign --input "$REGISTRY_DIR/registry.json" \
     --add-credential "$ENROLMENT_DIR/document.json" --drop-replaced \
     --signer-key "$SIGNER_A" --cosigner-key "$SIGNER_B" --output "$REGISTRY_DIR/registry.v$NEXT.dsse"
   kubectl -n tatarus-approval exec deploy/tatarus-approval-verifier -- kill -HUP 1
   ```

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
   flag when they add the new credential, and not before they have checked
   the sign-in.

## Exit check

- `GET /v1/enrolments/<session>` says `attested`, and the digest the signers
  recorded equals `document_sha256`.
- The next Registry file carries the new credential under the right person,
  with `rp_id` equal to the Verifier's relying-party ID, and none of the
  identifiers in `replaces`.
- After each desk reloads, verify that the new credential can approve a
  drill ticket. On a separate drill ticket, an assertion from a credential
  removed from the Registry returns `assertion_refused`.
- The attested session accepts no further enrolment steps. Reading its
  document leaves it available until the desk reclaims it after expiry.

## Not automated

The identity provider's sign-in and the bridge that signs grants after it
are the deployment's; this repository fixes the grant's shape and how the
Verifier checks it, not how the bridge decides to issue one. The Registry
signing of step 5 is a two-person, out-of-band act: `tatarus-registry-sign`
stands for the two-signer envelope tool, which exists as the
`tatarus_registry::sign` library and not as a command, and nothing in the
Verifier edits or distributes the Registry. Attestation certificate chains
are not evaluated, so an authenticator policy by make and model is not
enforced at enrolment; the AAGUID is recorded for the signers to read. The
drill in the exit check uses the drill tickets of `OPS-097`.
