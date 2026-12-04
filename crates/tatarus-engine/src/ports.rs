//! What the Engine depends on, as traits. Each enforcement point wires real
//! services; tests wire fakes. Every port answers with an explicit
//! "unavailable" so the Engine can turn an outage into a 503 instead of a
//! decision.

use tatarus_canon::Value;
use tatarus_crypto::Sha256Digest;
use tatarus_receipt::{DispatchIntent, MintHold, Outcome, ReceiptFields};

use crate::spend::Spending;

/// Fast-path inspection verdict (spec: *Inspection*, fast path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastVerdict {
    /// Nothing found.
    Clean,
    /// Refuse.
    Block,
    /// Not sure: a person decides (request) or the content counts as
    /// untrusted (response).
    Unsure,
    /// Redacted or tokenised: the new body replaces the old one. A modified
    /// request goes back to gate 4 once, so the decision is made on the
    /// request actually sent.
    Modified(Vec<u8>),
    /// Late or absent.
    Unavailable,
}

/// What inspection is looking at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// A request leaving for a backend.
    Request,
    /// A response coming back.
    Response,
}

/// Fast-path inspection (classifiers, DLP, secrets).
pub trait FastPath {
    /// Scans canonical bytes of a request or response to `tool`.
    fn scan(&mut self, direction: Direction, tool: &str, canonical: &[u8]) -> FastVerdict;
}

/// The audit WAL could not record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("audit write-ahead log unavailable")]
pub struct WalUnavailable;

/// Receipt write-ahead log. `append` returns only after the receipt is
/// durable; for high-impact calls the Engine does not dispatch until then.
pub trait AuditWal {
    /// Appends one receipt and returns its hash.
    ///
    /// # Errors
    /// [`WalUnavailable`] when the receipt is not durable.
    fn append(&mut self, fields: &ReceiptFields) -> Result<String, WalUnavailable>;
}

/// An opaque call handle or token from the Token Service. Never logged,
/// never put in a receipt, never shown to the model.
#[derive(Clone, PartialEq, Eq)]
pub struct CallHandle(pub String);

impl std::fmt::Debug for CallHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallHandle(<redacted>)")
    }
}

/// The Token Service's answer to a mint request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintAnswer {
    /// Minted against the intent's op id.
    Minted(CallHandle),
    /// Held: an earlier operation toward this target is unresolved.
    Held(MintHold),
    /// Refused (approval signatures, taint watermark, cumulative limits).
    Refused,
    /// Unavailable or late.
    Unavailable,
}

/// An approval presented at the mint (specification, Delegation rule 11).
///
/// The Token Service looks the ticket up by its nonce. In the same
/// transaction as the mint it recomputes `H` from the ticket it stored and
/// from the dispatch intent, checks every assertion, and marks the ticket
/// used (`tatarus_approval::Ticket::redeem_at_mint`). The ticket store, not
/// any one node, is what makes an approval single use. `h` is the Engine's
/// own recomputation: the Token Service compares it and never takes it as
/// proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintApproval<'a> {
    /// The ticket's nonce, which identifies the ticket.
    pub ticket_nonce: &'a [u8; 32],
    /// `H` as the Engine recomputed it over the request about to be sent.
    pub h: &'a Sha256Digest,
    /// The rules the approvals satisfy.
    pub rules: &'a [String],
}

/// The Token Service, as gate 7 sees it.
pub trait TokenService {
    /// Verifies approvals and the taint watermark, reserves cumulative
    /// limits and mints, in one transaction. `approval` is present exactly
    /// when policy held the call and the approval was accepted at gate 7. A
    /// Token Service that cannot redeem it must answer
    /// [`MintAnswer::Refused`].
    fn mint(&mut self, intent: &DispatchIntent, approval: Option<&MintApproval<'_>>) -> MintAnswer;
    /// [`TokenService::mint`] for a call that may spend against a cumulative
    /// limit. `spending` is the amount the Engine read from the canonical
    /// request it will forward ([`crate::SpendRule`]). The Token Service
    /// holds the limit itself and reserves the amount in the mint's
    /// transaction; a request never names its own cap.
    ///
    /// The default refuses every call that names an amount, so a Token
    /// Service that cannot reserve never mints one. With no amount it is
    /// [`TokenService::mint`].
    fn mint_spending(
        &mut self,
        intent: &DispatchIntent,
        approval: Option<&MintApproval<'_>>,
        spending: Option<&Spending>,
    ) -> MintAnswer {
        match spending {
            None => self.mint(intent, approval),
            Some(_) => MintAnswer::Refused,
        }
    }
    /// Reports the outcome of a minted operation (closes it in the txn record).
    fn report(&mut self, op_id: &str, outcome: Outcome);
}

/// What came back from a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendAnswer {
    /// A response: the call committed.
    Response(Vec<u8>),
    /// The backend refused the call (for example a JSON-RPC error): it did
    /// not take effect. The payload is still inspected at gate 8.
    Rejected(Vec<u8>),
    /// Connection failed before the request was sent.
    NotSent,
    /// Sent, and no answer within the deadline.
    NoAnswer,
}

/// The backend connection, after the vault has attached the credential.
pub trait Backend {
    /// Sends `canonical_request` byte-for-byte to `target`.
    fn send(
        &mut self,
        target: &str,
        canonical_request: &[u8],
        handle: &CallHandle,
    ) -> BackendAnswer;
}

/// Helper: an object value's string member.
pub(crate) fn str_member<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.as_object()?.get(key)?.as_str()
}
