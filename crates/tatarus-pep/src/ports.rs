//! The answers an adapter collects from the rest of the system.
//!
//! Each dependency of the enforcement point reaches this crate as a
//! [`Port`]: either its answer or a [`PortFailure`]. The adapter decides how
//! to reach the dependency and how long to wait. This crate decides what
//! each result means.

use std::fmt;

use tatarus_core::{OperationId, Refusal, Sha256Digest, Subject, TicketId, Txn};

use crate::call::{Call, EchoedTag, Target};
use crate::pipeline::Admitted;
pub use tatarus_revocation::RevocationView;

/// Why a dependency gave no usable answer.
///
/// What a failure turns into depends on what the dependency was asked:
///
/// | Dependency | Down or late | Unusable answer |
/// |---|---|---|
/// | Token verifier | outage, `dependency_unavailable` | deny, `invalid_token` |
/// | Revocation copy | outage, `stale_freshness` | outage, `stale_freshness` |
/// | Admission | outage, `dependency_unavailable` | outage, `dependency_unavailable` |
/// | Route rules | outage, `dependency_unavailable` | deny, `route_forbidden` |
/// | Engine, on the request | outage, `dependency_unavailable` | deny, `policy_error` |
/// | Revocation copy, read again after an allow | outage, `stale_freshness` | outage, `stale_freshness` |
/// | Engine, on the response to a call whose outcome must be resolved | `outcome_unknown` | `outcome_unknown` |
/// | Engine, on the response to any other call | outage, `dependency_unavailable` | deny, `response_withheld` |
///
/// A dependency that is down or late is always an outage, which the caller
/// may retry. A decision that could not be computed is a deny. The two
/// exceptions are state: an unreadable revocation copy or admission counter
/// is not a decision, so it stays an outage. Once a call that can change
/// state, or a high-impact call, has been sent, neither a retry nor a denial
/// is honest, and the caller is told the outcome is unknown. None of the
/// sixteen cells forwards the call or delivers the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortFailure {
    /// The dependency could not be reached.
    Unavailable,
    /// The dependency did not answer within its deadline.
    DeadlineExceeded,
    /// The dependency answered, and the answer could not be read or made no
    /// sense.
    Malformed,
}

/// The result of asking a dependency.
pub type Port<T> = Result<T, PortFailure>;

/// What a verified delegation token says that the later gates need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenFacts {
    /// The delegation tree the token belongs to.
    pub txn: Txn,
    /// The user the tree acts for.
    pub subject: Subject,
    /// Immutable timestamp when the root session / delegation tree started,
    /// used to decide V23 `SessionCutoff` revocation without relying on a
    /// renewed child token's `iat` (`NTG-SWARM-003`).
    pub session_started_at: Option<tatarus_core::UnixMillis>,
    /// Optional authenticated workload SPIFFE ID echoed from the verified token
    /// (`act.sub` / audience binding), cross-checked against [`crate::Caller::Workload`]
    /// at gate 2 to reject misdirected verifier answers (`TG-AUD-081`).
    pub actor: Option<tatarus_core::SpiffeId>,
}

impl TokenFacts {
    /// The facts of a token the verifier accepted.
    #[must_use]
    pub const fn new(txn: Txn, subject: Subject) -> Self {
        Self {
            txn,
            subject,
            session_started_at: None,
            actor: None,
        }
    }

    /// Attaches the root session / delegation-tree start timestamp (`NTG-SWARM-003`).
    #[must_use]
    pub const fn with_session_started_at(mut self, started_at: tatarus_core::UnixMillis) -> Self {
        self.session_started_at = Some(started_at);
        self
    }

    /// Binds these verified token facts to the presenting workload's SPIFFE ID (`TG-AUD-081`).
    #[must_use]
    pub fn with_actor(mut self, actor: tatarus_core::SpiffeId) -> Self {
        self.actor = Some(actor);
        self
    }
}

/// The token verifier's answer at gate 2.
///
/// The verifier has checked the token type, signature, issuer, single
/// audience, expiry and key binding against the caller in the [`Call`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenAnswer {
    /// Every check passed.
    Valid(TokenFacts),
    /// A check failed. The cases are deliberately not told apart.
    Invalid,
    /// The route needs a proof of possession bound to this request and none,
    /// or an unusable one, was presented.
    ProofRequired,
    /// The delegation tree has reached the end of its life.
    TreeExpired,
}

/// A budget reservation made at gate 3. The value is the adapter's own
/// handle; this crate only carries it to whoever must settle or release it.
///
/// Adapters MUST mint unpredictable, non-sequential capability handles (never
/// bare counters) and validate tenant/subject ownership on settle/release
/// (`TG-AUD-094`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reservation(pub u64);

/// The answer of admission control at gate 3.
///
/// A limit that refuses may say when it lifts. `retry_after_secs` is that
/// time, in seconds, and becomes the caller's `Retry-After`:
///
/// - `None`, or `Some(0)`, means the limiter does not say. The caller gets
///   the default of one second.
/// - Anything above five minutes is cut to five minutes, as for a delay
///   from the Engine, so that one wrong answer cannot park a caller for
///   years.
///
/// Say it when you know it. A token bucket knows when the next token comes.
/// A budget window knows when it ends. A tree's call cap lifts only when the
/// tree ends, so a limiter that does not say how long that is leaves the
/// caller retrying every second until then: a waste of load, though never a
/// way past the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionAnswer {
    /// Within every limit. Budget for the call is reserved.
    Admitted(Reservation),
    /// Over a rate limit.
    RateLimited {
        /// Seconds until the limit lifts, if the limiter knows.
        retry_after_secs: Option<u32>,
    },
    /// The delegation tree has made all the calls it may make.
    CallBudgetExhausted {
        /// Seconds until the limit lifts, if the limiter knows.
        retry_after_secs: Option<u32>,
    },
    /// Over a spend or usage budget.
    BudgetExhausted {
        /// Seconds until the limit lifts, if the limiter knows.
        retry_after_secs: Option<u32>,
    },
    /// Shed under load.
    Overloaded {
        /// Seconds until the load is expected to ease, if the limiter knows.
        retry_after_secs: Option<u32>,
    },
}

/// The result of the route's require rules at gate 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRules {
    /// Every require rule holds for this caller.
    Pass,
    /// A require rule does not hold.
    Fail,
}

/// A call held for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// What the caller is told. Its reason must be one that means "held for
    /// approval".
    pub refusal: Refusal,
    /// The approval ticket to retry with.
    pub ticket: TicketId,
}

/// A call the Engine allowed.
///
/// `P` supplies the canonical wire bytes. Gate 7 freezes them and checks
/// their digest against the Engine's decision before creating a forward.
#[derive(Clone, PartialEq, Eq)]
pub struct Allowed<P> {
    /// SHA-256 of the exact request bytes evaluated by the Engine.
    pub request_digest: Sha256Digest,
    /// SHA-256 of the canonical map of the permit's policy bundle versions.
    pub policy_version: Sha256Digest,
    /// The signed Registry snapshot that resolved the target.
    pub registry_version: u64,
    /// Names the call in the dispatch intent, the mint log and the receipt.
    pub operation: OperationId,
    /// What the call is addressed to, as the Engine resolved it from the
    /// validated request. The freshness ladder is applied to this before the
    /// call is sent.
    ///
    /// For a model request that enables a registered provider-hosted tool,
    /// the Engine resolves this to [`TargetKind::Tool`](crate::TargetKind::Tool).
    /// The target carries the combined classes of the route and every
    /// enabled hosted tool, with the most consequential of their effects.
    /// The ladder relies on the Engine to supply these Registry facts.
    pub target: Target,
    /// What to send.
    pub payload: P,
}

impl<P> fmt::Debug for Allowed<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Allowed")
            .field("operation", &self.operation)
            .field("target", &self.target)
            .field("payload", &"<redacted>")
            .finish()
    }
}

/// The Engine's answer on a request, covering gates 4 to 7.
#[derive(Clone, PartialEq, Eq)]
pub enum EngineAnswer<P> {
    /// Every gate allowed the call.
    Allow(Allowed<P>),
    /// A gate refused the call.
    Refuse(Refusal),
    /// The call is held for approval.
    Pause(Pending),
}

impl<P> fmt::Debug for EngineAnswer<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow(allowed) => f.debug_tuple("Allow").field(allowed).finish(),
            Self::Refuse(refusal) => f.debug_tuple("Refuse").field(refusal).finish(),
            Self::Pause(pending) => f.debug_tuple("Pause").field(pending).finish(),
        }
    }
}

/// The Engine's answer on a request, with the tag of the call it is about.
#[derive(Clone, PartialEq, Eq)]
pub struct EngineReply<P> {
    /// The tag field of the Engine's reply. The request carried
    /// [`Admitted::tag`]; a reply about this call carries the same value
    /// back.
    pub tag: EchoedTag,
    /// The answer.
    pub answer: EngineAnswer<P>,
}

impl<P> fmt::Debug for EngineReply<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineReply")
            .field("tag", &self.tag)
            .field("answer", &self.answer)
            .finish()
    }
}

/// The Engine's answer on a backend response, at gate 8.
///
/// `R` is the response as the Engine releases it: masked, with disallowed
/// links stripped and tokenised data restored where the policy allows. It is
/// the only response an adapter may return to the caller, and it is never
/// printed.
#[derive(Clone, PartialEq, Eq)]
pub enum ResponseAnswer<R> {
    /// This response may be returned to the caller.
    Release(R),
    /// Nothing may reach the caller. The Engine has recorded why.
    Withhold,
}

impl<R> fmt::Debug for ResponseAnswer<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Release(_) => f.write_str("Release(<redacted>)"),
            Self::Withhold => f.write_str("Withhold"),
        }
    }
}

/// The Engine's answer on a response, with the call and the operation it is
/// about.
///
/// The crate cannot tell a response the Engine released from the bytes the
/// backend sent: both are an `R`. The adapter must build
/// [`ResponseAnswer::Release`] from the Engine's reply and from nothing
/// else.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseReply<R> {
    /// The tag field of the Engine's reply. The request to inspect the
    /// response carried [`Answered::tag`](crate::Answered::tag). An
    /// operation that is sent again keeps its ID, so the operation alone
    /// does not say which send a reply is about.
    pub tag: EchoedTag,
    /// The operation whose response the Engine inspected. An answer about any
    /// other operation is not an answer about this call.
    pub operation: OperationId,
    /// The answer.
    pub answer: ResponseAnswer<R>,
}

impl<R> fmt::Debug for ResponseReply<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseReply")
            .field("tag", &self.tag)
            .field("operation", &self.operation)
            .field("answer", &self.answer)
            .finish()
    }
}

/// The dependencies of the request side, for [`decide`](crate::decide).
///
/// Each method is called at most once per call, in declaration order, and a
/// method is called only if every method before it allowed the call.
pub trait Ports<P> {
    /// Gate 2: verify the token in `call`. Called only when the caller is a
    /// workload that presented one.
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer>;

    /// Gate 2: look the call up in the node's revocation copy. `token` holds
    /// the delegation tree and the user of a verified token; the workload,
    /// the pod instance and the route are in `call`.
    fn revocation(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<RevocationView>;

    /// Gate 3: apply bulkheads and rate limits and reserve budget. An
    /// answer that reserved and is then lost leaks the reservation: see
    /// [`Verified::admit`](crate::Verified::admit).
    fn admit(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<AdmissionAnswer>;

    /// Gate 3: evaluate the route's require rules.
    fn route_rules(&mut self, call: &Call<'_>) -> Port<RouteRules>;

    /// Gates 4 to 7: ask the Engine, once. `admitted` holds what the request
    /// must carry: the call's tag, the verified token facts, the freshness
    /// state gate 2 saw and whether the tree counts as live. The request is
    /// not sent a second time on a transport error: see
    /// [`Admitted::tag`](crate::Admitted::tag).
    fn engine(&mut self, call: &Call<'_>, admitted: &Admitted<'_>) -> Port<EngineReply<P>>;

    /// Check the verified caller and the operation's resolved dispatch
    /// target against the current revocation copy. An unavailable or
    /// unverifiable lookup stops dispatch.
    fn revocation_at_dispatch(
        &mut self,
        call: &Call<'_>,
        token: Option<&TokenFacts>,
        operation: &OperationId,
        target: &Target,
    ) -> Port<RevocationView>;
}
