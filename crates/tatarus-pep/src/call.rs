//! What an adapter knows about a call before any gate has run.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use tatarus_core::{ActionClasses, Effect, PodUid, RouteId, SpiffeId, Subject, TraceId};

/// Names one call among the calls this process is handling.
///
/// [`authenticate`](crate::authenticate) mints one for every call. The
/// adapter sends it to the Engine with the request, and the Engine's reply
/// must carry it back: a reply with any other tag is an answer about a
/// different call and is refused. The tag is not a secret and means nothing
/// outside the process that minted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallTag(u64);

impl CallTag {
    /// A tag no other call in this process has.
    pub(crate) fn mint() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    /// The tag an Engine reply carried, as read off the wire.
    #[must_use]
    pub const fn echoed(value: u64) -> Self {
        Self(value)
    }

    /// The value to send to the Engine.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.0
    }
}

/// Who the transport proved the caller to be.
///
/// Both forms come from something the enforcement point verified itself: a
/// mutual TLS session or a user sign-in validated at the edge. Nothing in a
/// header or a body can produce one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A workload on mutual TLS.
    Workload {
        /// The SPIFFE ID in the peer certificate.
        id: SpiffeId,
        /// The pod instance bound into the certificate, when it carries one.
        instance: Option<PodUid>,
    },
    /// A person whose sign-in the edge validated. Such a caller starts a
    /// delegation tree and so holds no delegation token yet.
    EdgeUser {
        /// The subject of the validated sign-in.
        subject: Subject,
    },
}

/// A delegation token as it arrived, before anything has checked it.
///
/// The token is a bearer secret until its key binding is verified, so this
/// type does not print it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PresentedToken<'a>(&'a str);

impl<'a> PresentedToken<'a> {
    /// Wraps the compact token text.
    #[must_use]
    pub const fn new(compact: &'a str) -> Self {
        Self(compact)
    }

    /// The token text, for the verifier.
    #[must_use]
    pub const fn expose(&self) -> &'a str {
        self.0
    }
}

impl fmt::Debug for PresentedToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresentedToken(<redacted>)")
    }
}

/// What kind of thing a call is addressed to. The kind comes from the
/// Registry entry of the route's backend, never from the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetKind {
    /// A model route.
    Model,
    /// A tool on a plain tool server. Calling it spends no hop.
    Tool,
    /// An agent, or a tool server registered as agentic. Calling it is a new
    /// delegation and spends a hop.
    Agent,
}

/// The Registry facts about a target that the freshness ladder and the
/// unknown-outcome rule depend on.
///
/// A call has two of these. The adapter supplies one in the [`Call`], from
/// what it can tell before the body is validated; gate 2 applies the ladder
/// to it. The Engine supplies the other with its allow, after gate 4 has
/// validated the body; the ladder is applied to that one again before
/// anything is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// What the call is addressed to.
    pub kind: TargetKind,
    /// The action classes the Registry approved for it.
    pub classes: ActionClasses,
    /// The effect the Registry approved for it.
    pub effect: Effect,
}

impl Target {
    /// The reading of a target the adapter could not look up: an agent, in
    /// every high-impact class, with a destructive effect. Every rule in this
    /// crate treats it as the most dangerous call there is.
    #[must_use]
    pub fn unknown() -> Self {
        Self {
            kind: TargetKind::Agent,
            classes: ActionClasses::most_dangerous(),
            effect: Effect::MOST_DANGEROUS,
        }
    }

    /// Whether the call starts a delegation to another agent.
    #[must_use]
    pub const fn is_new_delegation(&self) -> bool {
        matches!(self.kind, TargetKind::Agent)
    }

    /// Whether a call to the target can change state. A call that can is the
    /// one whose outcome must be established before it is tried again.
    #[must_use]
    pub const fn is_state_changing(&self) -> bool {
        match self.kind {
            TargetKind::Model => false,
            TargetKind::Tool | TargetKind::Agent => !matches!(self.effect, Effect::ReadOnly),
        }
    }

    /// Whether the target is in a high-impact action class.
    ///
    /// A model route is not high-impact by this test, whatever classes the
    /// Registry records for it. The specification's ladder lists "model
    /// routes" among what still runs in every state and also lists external
    /// models under the external-sink class; this crate reads the ladder row
    /// as the more specific of the two. The Engine applies the route's own
    /// rules to a model call.
    #[must_use]
    pub fn is_high_impact(&self) -> bool {
        match self.kind {
            TargetKind::Model => false,
            TargetKind::Tool | TargetKind::Agent => self.classes.is_high_impact(),
        }
    }
}

/// One call, as the adapter hands it to gate 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call<'a> {
    /// The trace the call belongs to, validated or minted by the adapter.
    pub trace_id: TraceId,
    /// The route the call arrived on.
    pub route: RouteId,
    /// Who the transport proved the caller to be, if anyone.
    pub caller: Option<Caller>,
    /// The delegation token the caller presented, if any.
    pub token: Option<PresentedToken<'a>>,
    /// The Registry facts about the target. Use [`Target::unknown`] when the
    /// lookup did not succeed.
    pub target: Target,
}
