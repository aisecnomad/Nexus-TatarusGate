# 0012. Approval is a WebAuthn signature over a digest every component recomputes

Status: Accepted

## Context

An approval must bind a person to one exact request. The agent that asked is
assumed hostile: it may try to show the approver one thing and send another,
forge the approval channel, or reuse an approval. The specification answers
with a digest H of the request, a WebAuthn signature over a challenge derived
from H, an approval origin the agent cannot write to, an independent notice,
and a short code that defeats a signing page that lies.

## Decision

- **H** is the SHA-256 of the canonical JSON of one object with a type tag
  and fixed member names: the tool and its backend, the tool definition's
  pin, the final arguments, the idempotency key, the target, the user, the
  actor chain, the tree, the policy versions, the rules that hold the call,
  the ticket's nonce, the expiry and the preview digest. One function in
  `tatarus-approval` computes it. The Engine, the Token Service and the
  Approval Verifier each call that function on their own copy of the inputs
  and compare. None takes another's H on trust.
- **The challenge** is `SHA-256(domain tag ‖ 0x00 ‖ fresh random ‖ H)`. The
  Token Service keeps the random value and refuses a challenge older than
  five minutes. The ticket also stores the holding rule each challenge was
  issued for, outside the signed bytes, and refuses an assertion that names a
  different rule.
- **The assertion** is verified as WebAuthn Level 2 prescribes, with nothing
  optional: type `webauthn.get`, the exact approval origin, no cross-origin
  or framed use, the relying-party ID hash, user presence **and** user
  verification, and an ES256 signature under a credential key that comes
  from the Registry, never from the request.
- **Codes.** In entry mode the approver types an eight-character code that
  is shown only in the independent notice. It is an HMAC of H under a key
  only the Token Service holds, so a page that renders a different request
  cannot know it. Entry mode is required for financial and destructive calls
  and whenever a second approver is needed.
- **Eligibility.** A group approver may not be the requesting user, nor the
  owner of any agent in the actor chain, nor either of those for a linked
  tree. Two approvers are two distinct people, and that holds across the
  group rules of one ticket: a person who approved one group rule cannot
  approve another, unless the ticket is registered with
  `distinct_person_across_rules` set to false. Person identifiers that
  differ only in ASCII letter case name one person: the Registry refuses to
  enrol both as approvers, and every eligibility, duplicate and revocation
  check compares identifiers that way. A ticket is registered only
  if the people on duty are enough to give every approval of every group
  rule to a different person, so a shortage is refused at registration and
  not at the second signature. A user approving several self-approval rules
  is one consent and is not affected. At redemption the
  Registry must still bind the credential that signed to the same unrevoked
  person and key. An approval whose credential was removed, re-enrolled to
  someone else or re-keyed is withdrawn and the ticket returns to Pending.
- **Single use.** A ticket moves Pending → Approved → Redeemed, and is
  marked redeemed in the same transaction that mints the token carrying H.
  Nothing leads out of Redeemed, Denied, Expired or Void.
- **Display.** The signing page and the notice are built by one function
  from the stored ticket alone. The annotations they show are checked and
  frozen when the ticket is registered. Every character shown is printable
  ASCII: any other code point is written as a visible `\uXXXX` escape, and an
  argument name is shown as a quoted JSON string. Each field therefore reads
  back exactly as the signed text, and two different signed texts never look
  alike, right-to-left, confusable and canonically equivalent spellings
  included. That holds for a template that shows each field whole, in a fixed
  slot, left to right, in a monospace font whose ASCII glyphs can be told
  apart. Nothing is truncated: a request whose text, notice or annotations
  exceed the display bounds, or are mostly escapes, is refused when it is
  registered.

## Limitations of this release

- The Approval Verifier serves a signing page reachable by its ticket link.
  The link is a bearer capability to **view** the request. Approving still
  needs the registered authenticator with user verification. The
  specification's sign-in at the Verifier through the identity provider is
  not built.
- Delivery of the independent notice is an interface (`Notifier`). No
  integration with a chat or paging system is built, so in this release the
  notice is whatever the deployer's implementation makes it. With no
  independent channel, entry mode gives no protection, and the documentation
  says so.
- Secure Payment Confirmation is not built.
- Tested with a software authenticator, and with a browser's virtual
  authenticator where the end-to-end suite runs. Not tested with hardware
  security keys.

## Consequences

An agent that controls the conversation, the request and even the page
content cannot obtain an approval for a request other than the one the
approver's authenticator signed, and cannot use one approval twice.
