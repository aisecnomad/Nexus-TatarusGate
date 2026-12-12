# Integrating the signing origin

Keep one `tatarus_approval::verifier::Handler` per ticket on the Token Service.
Give `Handler::new` a freshly registered ticket, trusted display inputs for that
request and the pinned signing RP. Serialize requests to that instance. Remove
any parallel route to the low-level ticket methods for these tickets.

1. Authenticate the signing service over mTLS. On every same-origin HTTPS POST
   validate the IdP session, require a single Origin header and build `Login`
   from server-side identity, expiry and session binding. Never accept these
   fields in the browser payload. Resolve `Context` with current Registry,
   exclusions, service time and the tenant's daily entry key on the Token Service.
2. Call `open` with the holding rule. Implement `Notifier` on a separate
   authenticated channel. Resolve the destination by tenant and recipient
   in the trusted directory. Return the exact delivery identity including
   dispatch nonce and confirmed delivery time only after verified delivery.
   Return `None` for timeouts, queue acceptance or ambiguous responses.
   Keep notices and keys off the signing service.
3. Return only the resulting `Page` to the signed-in origin. Render its fields as
   escaped text with framing and caching disabled. Use the supplied challenge,
   allowed credentials and pinned payment display for WebAuthn or SPC.
   Call `submit` with the challenge ID, assertion and user-entered code,
   or `deny` with the challenge ID to reject the ticket.
4. Back `Counters` with a shared, durable compare-and-set store. A valid
   signature consumes the page even if the counter write fails. A counter may
   advance before a later code or expiry failure. Check `ticket().state()`
   before retrying. Open a fresh page only for pending tickets. Invalidate
   interrupted flows if process-local handler state is lost.
5. Consume the handler with `into_approved` only after full approval. Pass the
   returned ticket through normal mint and retry validation. Monitor denials
   and delivery failures without logging codes, assertions or session data.

The library implements the application logic. The host supplies the transport,
identity provider, independent delivery service and durable store.
