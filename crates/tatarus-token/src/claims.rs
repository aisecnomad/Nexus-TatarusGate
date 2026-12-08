//! The claims of a delegation token.

use tatarus_core::{
    BackendName, Jti, PodUid, ResourceUri, Sha256Digest, SpiffeId, Subject, Txn, UnixMillis,
};

use crate::{Confirmation, Scope};

/// The longest actor chain a token may carry: the current actor and seven
/// before it.
///
/// The hop budget is at most 3 and only an agent or an agentic tool server
/// exchanges again, so a chain built by these rules stays far shorter. The
/// bound keeps a token, and the work of reading one, small whatever a parent
/// says.
pub const MAX_ACTOR_DEPTH: usize = 8;

/// The actor chain (`act`): who acts now, then who acted before, nearest
/// first.
///
/// Policy decides on the current actor only. The earlier actors are evidence
/// for audit, which is how RFC 8693 defines the nested claim.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ActorChain {
    current: SpiffeId,
    earlier: Vec<SpiffeId>,
}

impl ActorChain {
    /// A chain of one actor.
    #[must_use]
    pub fn new(current: SpiffeId) -> Self {
        Self {
            current,
            earlier: Vec::new(),
        }
    }

    /// A chain from its actors, nearest first, as a verified token lists them.
    /// `None` for no actors or more than [`MAX_ACTOR_DEPTH`].
    #[must_use]
    pub fn from_actors(actors: Vec<SpiffeId>) -> Option<Self> {
        if actors.len() > MAX_ACTOR_DEPTH {
            return None;
        }
        let mut actors = actors.into_iter();
        let current = actors.next()?;
        Some(Self {
            current,
            earlier: actors.collect(),
        })
    }

    /// The current actor: the verified SPIFFE ID of the caller that asked for
    /// the token.
    #[must_use]
    pub fn current(&self) -> &SpiffeId {
        &self.current
    }

    /// The actors before the current one, nearest first.
    #[must_use]
    pub fn earlier(&self) -> &[SpiffeId] {
        &self.earlier
    }

    /// How many actors the chain holds.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.earlier.len().saturating_add(1)
    }

    /// Every actor, nearest first.
    pub fn actors(&self) -> impl Iterator<Item = &SpiffeId> {
        std::iter::once(&self.current).chain(self.earlier.iter())
    }

    /// The chain of a token that `actor` asked for while holding a token with
    /// this chain: `actor` in front, this chain nested unchanged behind it.
    /// `None` when that would pass [`MAX_ACTOR_DEPTH`].
    #[must_use]
    pub fn nest_under(&self, actor: SpiffeId) -> Option<Self> {
        if self.depth() >= MAX_ACTOR_DEPTH {
            return None;
        }
        let mut earlier = Vec::with_capacity(self.depth());
        earlier.push(self.current.clone());
        earlier.extend(self.earlier.iter().cloned());
        Some(Self {
            current: actor,
            earlier,
        })
    }
}

/// The claims of a delegation token: a JWT access token of type `at+jwt`
/// (RFC 9068), as the specification's *The token* lists them.
///
/// The fields are public because claims are data: a value of this type
/// carries no trust of its own. Trust comes from the signature over them:
/// [`crate::sign`] makes it after a mint commits, and [`crate::exchange`]
/// takes a parent only as a [`crate::VerifiedToken`], which [`crate::verify`]
/// alone produces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationClaims {
    /// `iss`: the Token Service.
    pub iss: ResourceUri,
    /// `sub`: the originating principal. It never changes down the tree. For
    /// work a user started it is an opaque handle, never an e-mail address or
    /// a name.
    pub sub: Subject,
    /// `client_id`: the Registry entry of the actor that asked for the token.
    pub client_id: BackendName,
    /// `aud`: exactly one backend, as its canonical resource URI.
    pub aud: ResourceUri,
    /// `iat`, in whole seconds since the Unix epoch.
    pub iat: i64,
    /// `exp`, in whole seconds since the Unix epoch. At most 60 seconds after
    /// `iat`, and never after the tree's end.
    pub exp: i64,
    /// `jti`.
    pub jti: Jti,
    /// `txn`: the root delegation ID, copied unchanged down the tree. The key
    /// the kill switch revokes.
    pub txn: Txn,
    /// `scope`: what this hop may do at `aud`, and nowhere else.
    pub scope: Scope,
    /// `hops_left`: how many more delegations to an agent are allowed.
    pub hops_left: u8,
    /// `pod_uid`: the pod instance of the actor that asked for the token, as
    /// SPIRE attested it.
    pub pod_uid: PodUid,
    /// `cnf`: the key the presenter must prove.
    pub cnf: Confirmation,
    /// `act`: the actor chain. Absent only on the root token, which the edge
    /// asks for on a user's behalf; every exchanged token has one.
    pub act: Option<ActorChain>,
    /// `approval`: the digest H an approver signed, on a token minted for an
    /// approved call. This crate never sets it yet.
    pub approval: Option<Sha256Digest>,
    /// `session_started_at`: immutable Unix timestamp (whole seconds) when the
    /// originating user session / delegation tree started, propagated unchanged
    /// down every exchange and renewal so gateways enforce V23 `SessionCutoff`
    /// revocations without trusting a renewed child token's `iat` (`NTG-SWARM-003`).
    pub session_started_at: Option<i64>,
}

impl DelegationClaims {
    /// Returns [`Self::session_started_at`] converted to milliseconds since the
    /// Unix epoch when present and positive, or `None` otherwise.
    #[must_use]
    pub fn session_started_at_millis(&self) -> Option<UnixMillis> {
        self.session_started_at
            .filter(|&secs| secs > 0)
            .and_then(|secs| secs.checked_mul(1000))
            .map(UnixMillis)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(name: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://prod.corp.example/ns/agents/sa/{name}")).unwrap()
    }

    #[test]
    fn nesting_puts_the_new_actor_in_front_and_keeps_the_rest_unchanged() {
        let chain = ActorChain::new(actor("coordinator"));
        let nested = chain.nest_under(actor("reconciler")).unwrap();
        assert_eq!(nested.current(), &actor("reconciler"));
        assert_eq!(nested.earlier(), [actor("coordinator")].as_slice());
        let again = nested.nest_under(actor("filer")).unwrap();
        let order: Vec<_> = again.actors().map(SpiffeId::as_str).collect();
        assert_eq!(
            order,
            [
                actor("filer").as_str(),
                actor("reconciler").as_str(),
                actor("coordinator").as_str()
            ]
        );
    }

    #[test]
    fn a_chain_never_passes_the_maximum_depth() {
        let mut chain = ActorChain::new(actor("a0"));
        for i in 1..MAX_ACTOR_DEPTH {
            chain = chain.nest_under(actor(&format!("a{i}"))).unwrap();
        }
        assert_eq!(chain.depth(), MAX_ACTOR_DEPTH);
        assert_eq!(chain.nest_under(actor("one-more")), None);
    }

    #[test]
    fn a_chain_from_actors_is_bounded_and_never_empty() {
        assert_eq!(ActorChain::from_actors(Vec::new()), None);
        let too_many: Vec<_> = (0..=MAX_ACTOR_DEPTH)
            .map(|i| actor(&format!("a{i}")))
            .collect();
        assert_eq!(ActorChain::from_actors(too_many.clone()), None);
        let fits = too_many.get(..MAX_ACTOR_DEPTH).unwrap().to_vec();
        let chain = ActorChain::from_actors(fits.clone()).unwrap();
        assert_eq!(chain.actors().cloned().collect::<Vec<_>>(), fits);
    }
}
