//! The delegation tree's record at the Token Service.

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_core::limits::delegation::{
    CALLS_PER_TREE, HOPS_CEILING, HOPS_DEFAULT, RENEWAL_WINDOW, TREE_DEFAULT_TTL, TREE_MAX_TTL,
};
use tatarus_core::{ResourceUri, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::{frame_fields, sha256};

use crate::Scope;

/// The most targets one tree may name.
pub const MAX_TARGETS: usize = 64;

/// The domain of a ceiling digest, so that it is not the digest of anything
/// else this workspace hashes.
const CEILING_DIGEST_DOMAIN: &[u8] = b"tatarusgate/token/tree-ceiling/v1";

/// What a tree is opened with.
#[derive(Debug, Clone)]
pub struct TreeSpec {
    /// The root delegation ID, minted once at entry.
    pub txn: Txn,
    /// The tree's owner: the user, or for scheduled work the owning service.
    pub sub: Subject,
    /// When the user's session ends. Required for a tree a user started: such
    /// a tree never outlives the session. A service's tree has none.
    pub session_ends_at: Option<UnixMillis>,
    /// How long the tree lives. Fifteen minutes unless the root asks for
    /// less; never more than eight hours.
    pub lifetime: Option<Duration>,
    /// The targets the tree may reach and the most scope at each. Fixed now;
    /// they can only shrink.
    pub targets: BTreeMap<ResourceUri, Scope>,
    /// Delegations to an agent the tree may make. Two unless set; never more
    /// than three.
    pub hop_budget: Option<u8>,
    /// Calls the tree may make. Two hundred unless set; never more.
    pub call_budget: Option<u32>,
}

/// Why a tree could not be opened or changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TreeError {
    /// The tree names no target.
    #[error("no targets")]
    NoTargets,
    /// The tree names more than [`MAX_TARGETS`] targets.
    #[error("too many targets")]
    TooManyTargets,
    /// The lifetime asked for is zero, or longer than eight hours.
    #[error("lifetime out of range")]
    LifetimeOutOfRange,
    /// The hop budget asked for is above the ceiling.
    #[error("hop budget above the ceiling")]
    HopBudgetTooHigh,
    /// The call budget asked for is zero, or above the platform's.
    #[error("call budget out of range")]
    CallBudgetOutOfRange,
    /// A user's tree was opened without the end of the user's session.
    #[error("a user's tree needs the session's end")]
    SessionRequired,
    /// The session has already ended.
    #[error("the session has ended")]
    SessionEnded,
    /// A change would widen what the tree may reach.
    #[error("a tree's targets can only shrink")]
    WouldWiden,
}

/// The tree's state at the Token Service: the bounds every token in the tree
/// is minted within.
///
/// A record is built only by [`TreeRecord::open`] and changed only by its own
/// methods, each of which can only narrow it. Its bounds therefore always hold:
/// a lifetime of at most eight hours, a hop budget of at most three, a call
/// budget of at most two hundred, and targets that never grow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRecord {
    txn: Txn,
    sub: Subject,
    opened_at: UnixMillis,
    expires_at: UnixMillis,
    session_ends_at: Option<UnixMillis>,
    targets: BTreeMap<ResourceUri, Scope>,
    hop_budget: u8,
    call_budget: u32,
    calls_made: u32,
    suspended: bool,
    last_agent_proof_at: UnixMillis,
}

impl TreeRecord {
    /// Opens a tree at `now`. The renewal window opens with it.
    ///
    /// # Errors
    /// [`TreeError`] for a spec outside the platform's bounds. Nothing is
    /// clamped: a request for more than the platform allows is refused.
    pub fn open(spec: TreeSpec, now: UnixMillis) -> Result<Self, TreeError> {
        let lifetime = spec.lifetime.unwrap_or(TREE_DEFAULT_TTL);
        if lifetime.is_zero() || lifetime > TREE_MAX_TTL {
            return Err(TreeError::LifetimeOutOfRange);
        }
        if spec.targets.is_empty() {
            return Err(TreeError::NoTargets);
        }
        if spec.targets.len() > MAX_TARGETS {
            return Err(TreeError::TooManyTargets);
        }
        let hop_budget = spec.hop_budget.unwrap_or(HOPS_DEFAULT);
        if hop_budget > HOPS_CEILING {
            return Err(TreeError::HopBudgetTooHigh);
        }
        let call_budget = spec.call_budget.unwrap_or(CALLS_PER_TREE);
        if call_budget == 0 || call_budget > CALLS_PER_TREE {
            return Err(TreeError::CallBudgetOutOfRange);
        }
        match (&spec.sub, spec.session_ends_at) {
            (Subject::User(_), None) => return Err(TreeError::SessionRequired),
            (_, Some(end)) if end <= now => return Err(TreeError::SessionEnded),
            (Subject::User(_) | Subject::Service(_), _) => {}
        }
        Ok(Self {
            txn: spec.txn,
            sub: spec.sub,
            opened_at: now,
            expires_at: now.plus(lifetime),
            session_ends_at: spec.session_ends_at,
            targets: spec.targets,
            hop_budget,
            call_budget,
            calls_made: 0,
            suspended: false,
            last_agent_proof_at: now,
        })
    }

    /// The root delegation ID.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        &self.txn
    }

    /// The tree's owner.
    #[must_use]
    pub fn sub(&self) -> &Subject {
        &self.sub
    }

    /// When the tree was opened.
    #[must_use]
    pub fn opened_at(&self) -> UnixMillis {
        self.opened_at
    }

    /// When the tree's own lifetime ends.
    #[must_use]
    pub fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }

    /// When the user's session ends, for a user's tree.
    #[must_use]
    pub fn session_ends_at(&self) -> Option<UnixMillis> {
        self.session_ends_at
    }

    /// The end of the tree: its expiry or the end of the session, whichever
    /// comes first. No token outlives it.
    #[must_use]
    pub fn ends_at(&self) -> UnixMillis {
        self.session_ends_at
            .map_or(self.expires_at, |end| end.min(self.expires_at))
    }

    /// Whether the tree is suspended after repeated denials.
    #[must_use]
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Whether anything may still be minted for the tree at `now`.
    #[must_use]
    pub fn is_live(&self, now: UnixMillis) -> bool {
        !self.suspended && now < self.ends_at()
    }

    /// Whether the Token Service may still take an enforcement point's word
    /// for who the actor is (default mode). The window opens at the root and
    /// reopens whenever the agent proves possession itself.
    #[must_use]
    pub fn renewal_window_open(&self, now: UnixMillis) -> bool {
        now < self.last_agent_proof_at.plus(RENEWAL_WINDOW)
    }

    /// The hop budget the root token starts with.
    #[must_use]
    pub fn hop_budget(&self) -> u8 {
        self.hop_budget
    }

    /// How many calls the tree has made.
    #[must_use]
    pub fn calls_made(&self) -> u32 {
        self.calls_made
    }

    /// How many more calls the tree may make.
    #[must_use]
    pub fn remaining_calls(&self) -> u32 {
        self.call_budget.saturating_sub(self.calls_made)
    }

    /// The most scope the tree may ever hold at `target`, or `None` when the
    /// tree may not reach it.
    #[must_use]
    pub fn ceiling(&self, target: &ResourceUri) -> Option<&Scope> {
        self.targets.get(target)
    }

    /// The targets the tree may reach, with the most scope at each.
    pub fn targets(&self) -> impl Iterator<Item = (&ResourceUri, &Scope)> {
        self.targets.iter()
    }

    /// Narrows the ceiling at `target` to `scope`, or removes the target when
    /// `scope` is `None`.
    ///
    /// # Errors
    /// [`TreeError::WouldWiden`] when `target` is not one the tree may reach,
    /// or `scope` is not within the current ceiling there. The record is
    /// unchanged.
    pub fn narrow_target(
        &mut self,
        target: &ResourceUri,
        scope: Option<Scope>,
    ) -> Result<(), TreeError> {
        let Some(current) = self.targets.get(target) else {
            return Err(TreeError::WouldWiden);
        };
        match scope {
            None => {
                self.targets.remove(target);
            }
            Some(narrower) if narrower.is_within(current) => {
                self.targets.insert(target.clone(), narrower);
            }
            Some(_) => return Err(TreeError::WouldWiden),
        }
        Ok(())
    }

    /// Records that the user's session ended at `at`, as the identity provider
    /// reported. The end only ever moves earlier.
    pub fn end_session(&mut self, at: UnixMillis) {
        self.session_ends_at = Some(self.session_ends_at.map_or(at, |end| end.min(at)));
    }

    /// Suspends the tree. Nothing more is minted for it.
    pub fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Charges one call, and reopens the renewal window when the agent proved
    /// possession itself. Called only by [`crate::exchange`], after every rule
    /// has passed and the budget has been checked.
    pub(crate) fn record_exchange(&mut self, now: UnixMillis, agent_proven: bool) {
        self.calls_made = self.calls_made.saturating_add(1);
        if agent_proven {
            self.last_agent_proof_at = self.last_agent_proof_at.max(now);
        }
    }
}

/// What a tree may reach as the Token Service opened it: every audience,
/// with the most scope at each.
///
/// The root token names its [`TreeCeiling::digest`] as the `ceiling` claim,
/// and every child copies it. A verifier that holds the ceiling, from the
/// Token Service's record of the tree or from the Registry, checks it
/// against that digest before it bounds an attenuation block by it
/// (ADR 0029). The ceiling is the one the tree was opened with: a tree whose
/// targets were narrowed since has another, and its tokens can no longer be
/// attenuated against the old one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeCeiling {
    targets: BTreeMap<ResourceUri, Scope>,
}

impl TreeCeiling {
    /// The ceiling of `targets`.
    ///
    /// # Errors
    /// [`TreeError::NoTargets`] for none and [`TreeError::TooManyTargets`]
    /// for more than [`MAX_TARGETS`], as [`TreeRecord::open`] refuses them.
    pub fn new(targets: BTreeMap<ResourceUri, Scope>) -> Result<Self, TreeError> {
        if targets.is_empty() {
            return Err(TreeError::NoTargets);
        }
        if targets.len() > MAX_TARGETS {
            return Err(TreeError::TooManyTargets);
        }
        Ok(Self { targets })
    }

    /// The ceiling `record` holds now: what it was opened with, less any
    /// target narrowed since.
    #[must_use]
    pub fn of(record: &TreeRecord) -> Self {
        Self {
            targets: record.targets.clone(),
        }
    }

    /// The most scope the tree may hold at `audience`, or `None` when the
    /// tree may not reach it.
    #[must_use]
    pub fn at(&self, audience: &ResourceUri) -> Option<&Scope> {
        self.targets.get(audience)
    }

    /// The audiences, each with its scope, in a fixed order.
    pub fn targets(&self) -> impl Iterator<Item = (&ResourceUri, &Scope)> {
        self.targets.iter()
    }

    /// SHA-256 over the ceiling domain, then each audience and its scope
    /// claim in the map's order, each framed by its length. Two ceilings
    /// share a digest only if they are the same map.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        let claims: Vec<(&str, String)> = self
            .targets
            .iter()
            .map(|(audience, scope)| (audience.as_str(), scope.to_claim()))
            .collect();
        let mut fields: Vec<&[u8]> =
            Vec::with_capacity(claims.len().saturating_mul(2).saturating_add(1));
        fields.push(CEILING_DIGEST_DOMAIN);
        for (audience, scope) in &claims {
            fields.push(audience.as_bytes());
            fields.push(scope.as_bytes());
        }
        sha256(&frame_fields(&fields))
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{SpiffeId, UserHandle};

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);

    fn spec() -> TreeSpec {
        let target = ResourceUri::parse("https://erp-billing.tools.corp.example/mcp").unwrap();
        TreeSpec {
            txn: Txn::parse("del-99481a0c-3e12-4b77-88c1-0029a8f71c44").unwrap(),
            sub: Subject::User(UserHandle::parse("usr_7c1f3a9e5b2d4f08").unwrap()),
            session_ends_at: Some(NOW.plus(Duration::from_secs(3600))),
            lifetime: None,
            targets: BTreeMap::from([(target, Scope::parse("ledger:read").unwrap())]),
            hop_budget: None,
            call_budget: None,
        }
    }

    #[test]
    fn a_ceiling_digest_names_one_map() {
        let tree = TreeRecord::open(spec(), NOW).unwrap();
        let ceiling = TreeCeiling::of(&tree);
        let same = TreeCeiling::new(spec().targets).unwrap();
        assert_eq!(ceiling, same);
        assert_eq!(ceiling.digest(), same.digest());

        // Another scope at the same audience, another audience with the same
        // scope, and one more audience each give another digest.
        let target = spec().targets.keys().next().unwrap().clone();
        let other = ResourceUri::parse("https://ledger.tools.corp.example/mcp").unwrap();
        let wider = TreeCeiling::new(BTreeMap::from([(
            target.clone(),
            Scope::parse("ledger:read ledger:write").unwrap(),
        )]))
        .unwrap();
        let moved = TreeCeiling::new(BTreeMap::from([(
            other.clone(),
            Scope::parse("ledger:read").unwrap(),
        )]))
        .unwrap();
        let more = TreeCeiling::new(BTreeMap::from([
            (target, Scope::parse("ledger:read").unwrap()),
            (other, Scope::parse("ledger:read").unwrap()),
        ]))
        .unwrap();
        for different in [&wider, &moved, &more] {
            assert_ne!(different.digest(), ceiling.digest(), "{different:?}");
        }

        assert_eq!(TreeCeiling::new(BTreeMap::new()), Err(TreeError::NoTargets));
        let too_many: BTreeMap<_, _> = (0..=MAX_TARGETS)
            .map(|n| {
                (
                    ResourceUri::parse(&format!("https://t{n}.tools.corp.example/mcp")).unwrap(),
                    Scope::parse("ledger:read").unwrap(),
                )
            })
            .collect();
        assert_eq!(TreeCeiling::new(too_many), Err(TreeError::TooManyTargets));
    }

    #[test]
    fn defaults_are_the_specifications() {
        // The numbers are written out rather than read from tatarus-core, so a
        // change to a constant there that broke the specification fails here.
        let tree = TreeRecord::open(spec(), NOW).unwrap();
        assert_eq!(tree.expires_at(), NOW.plus(Duration::from_secs(15 * 60)));
        assert_eq!(tree.hop_budget(), 2);
        assert_eq!(tree.remaining_calls(), 200);
        assert!(tree.renewal_window_open(NOW.plus(Duration::from_secs(15 * 60 - 1))));
        assert!(!tree.renewal_window_open(NOW.plus(Duration::from_secs(15 * 60))));
    }

    #[test]
    fn bounds_are_refused_not_clamped() {
        let eight_hours = Duration::from_secs(8 * 60 * 60);
        let mut s = spec();
        s.lifetime = Some(eight_hours);
        s.hop_budget = Some(3);
        s.call_budget = Some(200);
        let tree = TreeRecord::open(s, NOW).unwrap();
        assert_eq!(tree.expires_at(), NOW.plus(eight_hours));
        assert_eq!(tree.hop_budget(), 3);
        assert_eq!(tree.remaining_calls(), 200);

        for lifetime in [Duration::ZERO, eight_hours + Duration::from_millis(1)] {
            let mut s = spec();
            s.lifetime = Some(lifetime);
            assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::LifetimeOutOfRange));
        }
        let mut s = spec();
        s.hop_budget = Some(4);
        assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::HopBudgetTooHigh));
        for calls in [0, 201] {
            let mut s = spec();
            s.call_budget = Some(calls);
            assert_eq!(
                TreeRecord::open(s, NOW),
                Err(TreeError::CallBudgetOutOfRange)
            );
        }
        let mut s = spec();
        s.targets.clear();
        assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::NoTargets));
        let mut s = spec();
        let read = Scope::parse("ledger:read").unwrap();
        for i in 0..=MAX_TARGETS {
            let target =
                ResourceUri::parse(&format!("https://t{i}.tools.corp.example/mcp")).unwrap();
            s.targets.insert(target, read.clone());
        }
        assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::TooManyTargets));
    }

    #[test]
    fn a_users_tree_needs_a_live_session_and_never_outlives_it() {
        let mut s = spec();
        s.session_ends_at = None;
        assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::SessionRequired));
        let mut s = spec();
        s.session_ends_at = Some(NOW);
        assert_eq!(TreeRecord::open(s, NOW), Err(TreeError::SessionEnded));
        let mut s = spec();
        s.session_ends_at = Some(NOW.plus(Duration::from_secs(60)));
        let tree = TreeRecord::open(s, NOW).unwrap();
        assert_eq!(tree.ends_at(), NOW.plus(Duration::from_secs(60)));
    }

    #[test]
    fn a_services_tree_has_no_session() {
        let mut s = spec();
        s.sub = Subject::Service(
            SpiffeId::parse("spiffe://prod.corp.example/ns/batch/sa/nightly").unwrap(),
        );
        s.session_ends_at = None;
        let tree = TreeRecord::open(s, NOW).unwrap();
        assert_eq!(tree.ends_at(), tree.expires_at());
    }

    #[test]
    fn the_session_end_only_moves_earlier() {
        let mut tree = TreeRecord::open(spec(), NOW).unwrap();
        tree.end_session(NOW.plus(Duration::from_secs(10)));
        tree.end_session(NOW.plus(Duration::from_secs(7200)));
        assert_eq!(
            tree.session_ends_at(),
            Some(NOW.plus(Duration::from_secs(10)))
        );
        assert!(tree.is_live(NOW.plus(Duration::from_secs(9))));
        assert!(!tree.is_live(NOW.plus(Duration::from_secs(10))));
    }

    #[test]
    fn targets_only_shrink() {
        let mut s = spec();
        let target = s.targets.keys().next().unwrap().clone();
        s.targets.insert(
            target.clone(),
            Scope::parse("ledger:read ledger:write").unwrap(),
        );
        let mut tree = TreeRecord::open(s, NOW).unwrap();
        let wider = Scope::parse("ledger:read ledger:write ledger:delete").unwrap();
        assert_eq!(
            tree.narrow_target(&target, Some(wider)),
            Err(TreeError::WouldWiden)
        );
        let other = ResourceUri::parse("https://hr.tools.corp.example/mcp").unwrap();
        let read = Scope::parse("ledger:read").unwrap();
        assert_eq!(
            tree.narrow_target(&other, Some(read.clone())),
            Err(TreeError::WouldWiden)
        );
        tree.narrow_target(&target, Some(read.clone())).unwrap();
        assert_eq!(tree.ceiling(&target), Some(&read));
        tree.narrow_target(&target, None).unwrap();
        assert_eq!(tree.ceiling(&target), None);
    }

    #[test]
    fn suspension_stops_the_tree() {
        let mut tree = TreeRecord::open(spec(), NOW).unwrap();
        tree.suspend();
        assert!(tree.is_suspended());
        assert!(!tree.is_live(NOW));
    }
}
