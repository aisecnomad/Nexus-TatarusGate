//! What an adapter knows about a call before any gate has run.

use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use tatarus_core::{
    ActionClasses, Effect, OperationId, PodUid, ResourceUri, RouteId, Sha256Digest, SpiffeId,
    Subject, TraceId,
};

/// Names one call among the calls this process is handling.
///
/// [`authenticate`](crate::authenticate) mints one for every call. The
/// adapter sends [`CallTag::wire`] to the Engine with the request and again
/// with the response, and each reply must carry it back as an
/// [`EchoedTag`]: a reply with any other tag is an answer about a different
/// call and is refused.
///
/// A tag is a random number chosen once per process and a counter. A reply
/// meant for another replica, or for an earlier run of this process, does
/// not match. The tag is not a secret.
///
/// On Unix the random number also depends on the process id, so a child
/// made by `fork` does not continue its parent's tags, even though it
/// inherits the parent's memory. Two children of one parent could share
/// tags only if the system gave the second the process id of the first.
///
/// Two processes restored from one snapshot of a running process are not
/// covered: they hold the same random number and may have the same process
/// id. That is harmless while no reply is routed from one process to
/// another, which no adapter does today.
///
/// A tag names one request to the Engine. See [`Admitted::tag`](crate::Admitted::tag)
/// for why that request is sent once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CallTag {
    boot: u64,
    seq: u64,
}

impl CallTag {
    /// A tag no other call in this process has.
    pub(crate) fn mint() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self {
            boot: boot_nonce(),
            seq: NEXT.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// The value to send to the Engine. It is never zero, so a reply whose
    /// tag field was left at its default matches no call.
    #[must_use]
    pub fn wire(self) -> u128 {
        (u128::from(self.boot) << 64) | u128::from(self.seq)
    }

    /// Whether `echoed` is this tag come back.
    pub(crate) fn is_echoed_by(self, echoed: EchoedTag) -> bool {
        echoed.0 == self.wire()
    }
}

/// The random half of every tag this process mints.
///
/// It is a keyed hash of the process id. The key is random and chosen at
/// first use. A forked child inherits the key and has another process id.
///
/// That makes tags unique among the processes that grew from one start by
/// forking, and not among copies of one memory image: two processes
/// restored from the same snapshot after the key was chosen hold the same
/// key, can have the same process id, and then mint the same tags. Nothing
/// routes an Engine reply from one process to another today, so the tags
/// of two processes never meet. A design that does route replies between
/// processes has to add its own node identity to the match.
fn boot_nonce() -> u64 {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    nonce_for(KEY.get_or_init(RandomState::new), process_id())
}

/// The random half of the tags of process `id` under `key`.
fn nonce_for(key: &RandomState, id: u32) -> u64 {
    never_zero(key.hash_one(id))
}

/// This process's id, where a process can be forked.
#[cfg(unix)]
fn process_id() -> u32 {
    std::process::id()
}

/// Elsewhere a process cannot be forked, and some targets have no process
/// id to ask for.
#[cfg(not(unix))]
const fn process_id() -> u32 {
    0
}

/// `random` with its top bit set, so that it is never zero.
const fn never_zero(random: u64) -> u64 {
    random | (1_u64 << 63)
}

/// The tag an Engine reply carried, as the adapter read it off the wire.
///
/// It is a different type from [`CallTag`] on purpose. The check that a
/// reply is about this call is only as good as where this value came from:
/// it must be parsed from the Engine's reply. An adapter that builds it from
/// the call's own tag has switched the check off, and has to write that out
/// to do it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EchoedTag(u128);

impl EchoedTag {
    /// The tag field of an Engine reply.
    #[must_use]
    pub const fn from_wire(value: u128) -> Self {
        Self(value)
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
    /// A model route, for a request that enables no provider-hosted tool.
    /// One that does is a [`TargetKind::Tool`]: see
    /// [`Allowed::target`](crate::Allowed::target).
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

    /// Whether the outcome of a call to the target has to be established
    /// before the call is tried again: the call can change state, or it is
    /// in a high-impact action class.
    ///
    /// The Token Service keeps the mint of a high-impact call open until its
    /// outcome is reported and holds the tree's further calls to the target
    /// while that outcome is unknown. A caller told to retry such a call
    /// would only meet that hold, so it is told the outcome is unknown.
    ///
    /// This includes a prompt sent to an external model. After an unknown
    /// outcome, establish the result before sending it to any provider again.
    #[must_use]
    pub fn outcome_must_be_resolved(&self) -> bool {
        !matches!(self.effect, Effect::ReadOnly) || self.is_high_impact()
    }

    /// Whether any of the Registry's recorded classes for this target is
    /// high-impact. The same classes govern model routes, tools and agents.
    #[must_use]
    pub fn is_high_impact(&self) -> bool {
        self.classes.is_high_impact()
    }
}

/// An opaque authorization binding that ties the Engine's allow decision to
/// the final dispatch: the authorized payload bytes, the destination identity
/// (audience), the operation, and the policy version under which the decision
/// was made.
///
/// The transport receives one `AuthorizedDispatch` and no separate body or
/// destination parameter. A property this important — that the bytes sent are
/// the bytes the Engine authorized, to the audience the Registry binds — is
/// enforced by the interface, not by each adapter following a documented rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedDispatch {
    /// The operation the Engine authorized.
    operation: OperationId,
    /// The final bytes the Engine authorized for dispatch.
    payload_digest: Sha256Digest,
    /// The destination identity (audience) from the Registry, not from the
    /// request's headers.
    audience: ResourceUri,
    /// The resolved PEP target the Engine decided on.
    target: Target,
    /// The version of the policy bundle the Engine evaluated.
    policy_version: u64,
    /// The version of the Registry entry the Engine resolved.
    registry_version: u64,
}

impl AuthorizedDispatch {
    /// Construct a new authorized dispatch binding.
    #[must_use]
    pub fn new(
        operation: OperationId,
        payload_digest: Sha256Digest,
        audience: ResourceUri,
        target: Target,
        policy_version: u64,
        registry_version: u64,
    ) -> Self {
        Self {
            operation,
            payload_digest,
            audience,
            target,
            policy_version,
            registry_version,
        }
    }

    /// The operation this dispatch is for.
    #[must_use]
    pub fn operation(&self) -> &OperationId {
        &self.operation
    }

    /// The digest of the authorized payload.
    #[must_use]
    pub fn payload_digest(&self) -> &Sha256Digest {
        &self.payload_digest
    }

    /// The audience the Engine resolved from the Registry.
    #[must_use]
    pub fn audience(&self) -> &ResourceUri {
        &self.audience
    }

    /// The resolved target.
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }

    /// The policy version under which the decision was made.
    #[must_use]
    pub fn policy_version(&self) -> u64 {
        self.policy_version
    }

    /// The Registry version under which the decision was made.
    #[must_use]
    pub fn registry_version(&self) -> u64 {
        self.registry_version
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_random_half_of_a_tag_is_never_zero() {
        assert_eq!(never_zero(0), 1 << 63);
        assert_eq!(never_zero(5), (1 << 63) | 5);
        assert_eq!(never_zero(u64::MAX), u64::MAX);
        assert_eq!(boot_nonce(), boot_nonce());
        assert_eq!(boot_nonce() >> 63, 1);
    }

    #[test]
    fn a_process_with_another_id_gets_another_random_half() {
        let key = RandomState::new();
        let mine = process_id();
        assert_eq!(nonce_for(&key, mine), nonce_for(&key, mine));
        // What a forked child would mint: the same key, another id.
        let mut seen = std::collections::HashSet::new();
        for id in 1_u32..=4_096 {
            let nonce = nonce_for(&key, id);
            assert_eq!(nonce >> 63, 1, "{id}");
            assert!(seen.insert(nonce), "process {id} repeats a random half");
        }
        // Another run of the same process id: another key.
        assert_ne!(nonce_for(&RandomState::new(), mine), nonce_for(&key, mine));
    }

    #[cfg(unix)]
    #[test]
    fn the_random_half_depends_on_this_process() {
        assert_eq!(process_id(), std::process::id());
    }

    #[test]
    fn a_tag_on_the_wire_is_the_random_half_then_the_counter() {
        let tag = CallTag {
            boot: 0x8000_0000_0000_00aa,
            seq: 7,
        };
        assert_eq!(tag.wire(), 0x8000_0000_0000_00aa_0000_0000_0000_0007);
        assert!(tag.is_echoed_by(EchoedTag::from_wire(tag.wire())));
        for other in [
            0,
            7,
            tag.wire() ^ 1,
            tag.wire() ^ (1 << 64),
            tag.wire() ^ (1 << 127),
        ] {
            assert!(!tag.is_echoed_by(EchoedTag::from_wire(other)), "{other:#x}");
        }
    }
}
