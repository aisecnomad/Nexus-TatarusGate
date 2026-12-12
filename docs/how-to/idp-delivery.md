# Deliver signed identity-provider events

For RMP-033, the Revocation service must revoke the very same tenant and
user handle that the Token Service minted. Deploy this only with the Token
Service's authenticated mapping endpoint and a tested enrollment directory.
The listener is optional. The default network configuration exposes only
the existing read interface. The private Unix operator socket stays private.

## Trust and deployment order

1. Keep the subject-map key on the Token Service. Implement `SubjectResolver`
   using its existing mint derivation and trusted SCIM directory. Resolve
   SCIM by tenant, pinned transmitter and exact enrolled relative path.
   Never fetch that path. Independently compare the resulting opaque handle
   with a mint for that subject. A mismatched handle leaves access active.
2. Issue a signed, versioned policy to both services. Pin its trust roots
   independently. Keep each service's version guard on durable storage.
   Start the Token Service's private listener using
   `tatarus_revocation_api::events::serve_event_mapper`. Supply its pod-bound
   TLS credentials, an authenticated clock, the resolver and the result of
   `EventPolicy::verify` against the expected cluster and Revocation identity.
   This is an embedding API. The token daemon must host it before enabling
   delivery. Restrict the listener to the Revocation workload.
3. Add the following member to the [server network configuration](../phase-0.md)
   supplied to `tatarusctl serve --network-config FILE`. Choose distinct
   listener ports. The signed policy pins the mapper identity regardless of
   the configured address. Restart the authority. An invalid policy prevents
   startup. A missing mapper makes deliveries retryable.

   ```json
   {
     "idp_events": {
       "bind": "127.0.0.1:9444",
       "policy": "/run/revocation/idp-policy.dsse.json",
       "mapper_host": "token-service.internal",
       "mapper_port": 9445
     }
   }
   ```

4. Allow only the enrolled relay to forward the original compact SET over
   mutual TLS to `POST /v1/revocations/idp-events` as
   `application/secevent+jwt`. Limit the body to 16 KiB. Keep durable
   delivery and retries at the transmitter. The relay cannot set a tenant,
   user handle, journal origin or cutoff. No principal should log tokens,
   raw event bodies or provider subjects.

## Signed policy

Sign canonical JSON with a current platform administrator key using DSSE
type `application/vnd.tatarusgate.idp-delivery.v1+json`. Use a monotonic
`version`, the exact `cluster`, three distinct SPIFFE IDs in the pinned
trust domain (`authority`, `relay`, `mapper`), `expires_at` in Unix
milliseconds, receiver `audience` and a nonempty `issuers` array.

Each issuer needs a unique `name`, exact `issuer`, fixed `tenant`,
`subject_issuers`, `keys` and allowed `events`. Use public JWKs only.
Each key has `algorithm` (ES256 or RS256), `jwk` and a distinct `kid`
during rotation. Use the exact event URIs from
[tatarus-idp-events](../../crates/tatarus-idp-events/src/lib.rs). Optional
`max_age_seconds` defaults to 86400 and `writes_per_minute` to 600.
See the [signed example in the transport test](../../crates/tatarus-revocation-api/tests/events.rs).
A CAEP session event covers sessions at or before the cutoff, including
unknown start times. Account disablement, purge and enrolled SCIM
deactivation are persistent. A later session event cannot undo one.

## Verify and recover

- In a test tenant send one valid event and confirm an empty 202, a signed
  automated journal entry, propagation to every serving replica and denial
  at mint and renewal. Repeat with the same event after a restart. Require
  the same effective record and no duplicate append. Check the same opaque
  handle in another tenant remains unaffected.
- Send a wrong-issuer event and attempt delivery as an ordinary reader.
  Require 400 and 403 respectively with no journal change. Fail the mapper
  and require 503 and Retry-After. Retry the identical signed event.
  A timeout can race a successful commit. The journal deduplicates already
  covered revocations even when the in-memory replay cache has been lost.
- Monitor delivery age against the accepted age window, policy expiry,
  503s, automated quota alerts, physical journal space and replica lag.
  Every automated append spends one physical row, including a later
  cutoff. Check `remaining_operator_slots` on existing journals before
  rollout. If older writers already consumed the reserve, preserve the
  signed history, stop intake and escalate for a witnessed journal
  migration. Do not roll back to a writer without physical reserve checks.
  A 202 confirms local durable coverage. It does not guarantee fleet-wide
  denial. Keep session checks and bounded expiry active throughout an outage.
- Rotate by signing a higher version with overlapping keys and installing
  it on both sides. During policy digest disagreement, expect 503 and
  retry. To revert use another higher version. Never delete the version
  state, truncate the journal or restore a less restrictive snapshot. If
  stopping intake, retain the sender queue and use an authorized operator
  kill for urgent containment.

```sh
cargo test --locked -p tatarus-revocation-api --test events
cargo test --locked -p tatarusctl network::tests
```
