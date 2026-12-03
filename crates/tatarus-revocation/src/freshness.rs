//! Freshness heartbeat and degradation ladder (spec: *Revocation and kill
//! switch*, "Degradation ladder" and "Time authenticated"; *Enforcement
//! modes*, staleness budgets; principle 9, "stale freshness stops
//! high-impact").
//!
//! The Revocation service signs a heartbeat every second naming the newest
//! list number and policy bundle version. An enforcement point that cannot
//! show a recent, verified heartbeat — and a list at least as new as the one
//! the heartbeat names — cannot prove that no kill is waiting for it, so it
//! narrows what it will do as the evidence ages:
//!
//! | level      | what still runs                                               |
//! |------------|---------------------------------------------------------------|
//! | Fresh      | everything policy allows                                      |
//! | Warning    | everything (alert raised)                                     |
//! | Restricted | model routes, read-only tools, additive internal writes on live trees |
//! | Paged      | as Restricted; on-call paged (sustained partition)            |
//! | Contained  | model routes and read-only tools on live trees only           |

use std::collections::{HashMap, VecDeque};

use tatarus_canon::{Value, canonical_bytes};
use tatarus_crypto::{Ed25519PublicKey, Ed25519Signer};

use crate::RevocationError;
use crate::wire::{num, object, opt_num};

const HEARTBEAT_SIGNING_PREFIX: &[u8] = b"tatarusgate/freshness-heartbeat/v1\n";
const HEARTBEAT_SCHEMA: &str = "tatarusgate/freshness-heartbeat/v1";

/// Largest tolerated difference between the node clock and the signed
/// heartbeat time. Beyond it the node marks itself stale.
pub const MAX_CLOCK_SKEW_MS: u64 = 500;
/// A heartbeat naming a newer policy bundle than the node holds makes the
/// node stale once the bundle has been published this long.
pub const BUNDLE_ROLLOUT_WINDOW_MS: u64 = 15 * 60 * 1000;
/// Accepted heartbeats remembered to measure how long the held list has been
/// behind (about 17 minutes at one per second, past every limit).
const HISTORY: usize = 1024;

/// How an enforcement point receives the list, which fixes its budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnforcementPointKind {
    /// Gateway or boundary sidecar on the push stream (plus 1 s pull).
    StreamingBoundary,
    /// Boundary sidecar that pulls every 10 s.
    PullingSidecar,
    /// Framework middleware or coding-agent hook daemon pulling every 10 s.
    /// Past its limit it denies where it would otherwise ask.
    Cooperative,
}

/// Staleness thresholds in milliseconds (age at which a level starts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessBudget {
    /// Raise a warning alert.
    pub alert_ms: u64,
    /// Refuse high-impact calls and new delegations.
    pub restrict_ms: u64,
    /// Page on-call (sustained partition).
    pub page_ms: Option<u64>,
    /// Contain: only model routes and read-only tools.
    pub contain_ms: Option<u64>,
}

impl EnforcementPointKind {
    /// The spec's budget for this kind.
    #[must_use]
    pub const fn budget(self) -> FreshnessBudget {
        match self {
            Self::StreamingBoundary => FreshnessBudget {
                alert_ms: 2_500,
                restrict_ms: 5_000,
                page_ms: Some(30_000),
                contain_ms: Some(15 * 60 * 1000),
            },
            Self::PullingSidecar => FreshnessBudget {
                alert_ms: 30_000,
                restrict_ms: 60_000,
                page_ms: None,
                contain_ms: Some(15 * 60 * 1000),
            },
            Self::Cooperative => FreshnessBudget {
                alert_ms: 7 * 60 * 1000 + 30 * 1000,
                restrict_ms: 15 * 60 * 1000,
                page_ms: None,
                contain_ms: None,
            },
        }
    }
}

/// Position on the degradation ladder. Ordered from most to least capable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FreshnessLevel {
    /// Evidence is current.
    Fresh,
    /// Alert raised; nothing refused yet.
    Warning,
    /// High-impact calls and new delegations refused.
    Restricted,
    /// As restricted, and on-call paged.
    Paged,
    /// Only model routes and read-only tools on live trees.
    Contained,
}

impl FreshnessLevel {
    /// Hook daemons and middleware deny instead of asking once restricted.
    #[must_use]
    pub fn deny_instead_of_ask(self) -> bool {
        self >= Self::Restricted
    }
}

/// What a request would do, as far as the ladder cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionClass {
    /// A call to a model route.
    ModelRoute,
    /// A read-only tool call.
    ReadOnlyTool,
    /// An additive write to an internal record, on a live tree.
    AdditiveInternalWrite,
    /// Any other write that is not high-impact.
    Write,
    /// A call in a high-impact action class.
    HighImpact,
    /// Starting a new tree or minting a new delegation.
    NewDelegation,
}

/// Whether the ladder lets `class` run at `level`. Anything not listed for a
/// level is refused (fail closed).
#[must_use]
pub fn permits(level: FreshnessLevel, class: ActionClass) -> bool {
    match level {
        FreshnessLevel::Fresh | FreshnessLevel::Warning => true,
        FreshnessLevel::Restricted | FreshnessLevel::Paged => matches!(
            class,
            ActionClass::ModelRoute
                | ActionClass::ReadOnlyTool
                | ActionClass::AdditiveInternalWrite
        ),
        FreshnessLevel::Contained => {
            matches!(class, ActionClass::ModelRoute | ActionClass::ReadOnlyTool)
        }
    }
}

/// The signed one-second heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    /// List identifier.
    pub list: String,
    /// Signing time (Unix ms), also the node's authenticated time check.
    pub time_ms: u64,
    /// Newest list sequence number committed.
    pub newest_seq: u64,
    /// Newest policy bundle version published.
    pub newest_bundle_version: u64,
    /// When that bundle version was published (Unix ms).
    pub bundle_published_at_ms: u64,
    /// Global-tier sequence reached by this cluster, when a global tier exists.
    pub global_seq_reached: Option<u64>,
}

impl Heartbeat {
    fn signing_message(&self) -> Result<Vec<u8>, RevocationError> {
        let body = Value::Object(object([
            ("schema", Value::from(HEARTBEAT_SCHEMA)),
            ("list", Value::from(self.list.as_str())),
            ("time_ms", num(self.time_ms)?),
            ("newest_seq", num(self.newest_seq)?),
            ("newest_bundle_version", num(self.newest_bundle_version)?),
            ("bundle_published_at_ms", num(self.bundle_published_at_ms)?),
            ("global_seq_reached", opt_num(self.global_seq_reached)?),
        ])?);
        let mut message = HEARTBEAT_SIGNING_PREFIX.to_vec();
        message.extend_from_slice(
            &canonical_bytes(&body).map_err(|_| RevocationError::Invalid("too deep"))?,
        );
        Ok(message)
    }
}

/// A heartbeat with the freshness key's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeartbeat {
    /// The heartbeat.
    pub heartbeat: Heartbeat,
    /// Freshness key id.
    pub key_id: String,
    /// Ed25519 signature.
    pub signature: [u8; 64],
}

/// The Revocation service's freshness key (separate from the list key).
#[derive(Debug)]
pub struct HeartbeatSigner {
    key: Ed25519Signer,
}

impl HeartbeatSigner {
    /// Wraps the freshness key.
    #[must_use]
    pub fn new(key: Ed25519Signer) -> Self {
        Self { key }
    }

    /// The public key monitors pin.
    #[must_use]
    pub fn public_key(&self) -> Ed25519PublicKey {
        self.key.public_key()
    }

    /// Signs a heartbeat.
    ///
    /// # Errors
    /// [`RevocationError::Invalid`] for out-of-range numbers.
    pub fn sign(&self, heartbeat: Heartbeat) -> Result<SignedHeartbeat, RevocationError> {
        let signature = self.key.sign(&heartbeat.signing_message()?);
        Ok(SignedHeartbeat {
            key_id: self.key.public_key().key_id(),
            signature,
            heartbeat,
        })
    }
}

/// What the node holds right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeldVersions {
    /// Last list number applied in order ([`crate::RevocationSet::last_seq`]).
    pub list_seq: u64,
    /// Whether the list has a gap or no baseline
    /// ([`crate::RevocationSet::needs_snapshot`]).
    pub list_needs_snapshot: bool,
    /// Policy bundle version the Engine is running.
    pub bundle_version: u64,
}

/// What [`FreshnessMonitor::observe`] did with a heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatVerdict {
    /// Accepted as fresh evidence.
    Accepted,
    /// Not newer than the last accepted heartbeat; ignored.
    Replayed,
    /// Node clock disagrees with the signed time by more than 500 ms; the
    /// node marks itself stale until a heartbeat agrees again.
    ClockSkew,
    /// Names an older list than the node holds (rollback or replay); the
    /// node marks itself stale until a consistent heartbeat arrives.
    OlderList,
}

/// Tracks heartbeats for one enforcement point and computes its level.
#[derive(Debug, Clone)]
pub struct FreshnessMonitor {
    kind: EnforcementPointKind,
    list: String,
    keys: HashMap<String, Ed25519PublicKey>,
    started_at_ms: u64,
    last: Option<Heartbeat>,
    /// (newest_seq named, local receive time) of accepted heartbeats.
    history: VecDeque<(u64, u64)>,
    self_stale: bool,
}

impl FreshnessMonitor {
    /// A monitor for `list` that trusts the given freshness keys. Until the
    /// first heartbeat is accepted the node is at least Restricted.
    #[must_use]
    pub fn new(
        kind: EnforcementPointKind,
        list: &str,
        keys: &[Ed25519PublicKey],
        now_ms: u64,
    ) -> Self {
        Self {
            kind,
            list: list.to_owned(),
            keys: keys.iter().map(|k| (k.key_id(), *k)).collect(),
            started_at_ms: now_ms,
            last: None,
            history: VecDeque::new(),
            self_stale: false,
        }
    }

    /// Verifies and records a heartbeat.
    ///
    /// # Errors
    /// [`RevocationError::BadSignature`] or [`RevocationError::WrongList`];
    /// a refused heartbeat changes nothing.
    pub fn observe(
        &mut self,
        signed: &SignedHeartbeat,
        held: HeldVersions,
        now_ms: u64,
    ) -> Result<HeartbeatVerdict, RevocationError> {
        let hb = &signed.heartbeat;
        self.keys
            .get(&signed.key_id)
            .ok_or(RevocationError::BadSignature)?
            .verify(&hb.signing_message()?, &signed.signature)
            .map_err(|_| RevocationError::BadSignature)?;
        if hb.list != self.list {
            return Err(RevocationError::WrongList);
        }
        if hb.time_ms.abs_diff(now_ms) > MAX_CLOCK_SKEW_MS {
            self.self_stale = true;
            return Ok(HeartbeatVerdict::ClockSkew);
        }
        if self.last.as_ref().is_some_and(|l| hb.time_ms <= l.time_ms) {
            return Ok(HeartbeatVerdict::Replayed);
        }
        if hb.newest_seq < held.list_seq {
            self.self_stale = true;
            return Ok(HeartbeatVerdict::OlderList);
        }
        self.self_stale = false;
        if self.history.len() >= HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((hb.newest_seq, now_ms));
        self.last = Some(hb.clone());
        Ok(HeartbeatVerdict::Accepted)
    }

    /// Age of the evidence that the held list is current: time since the
    /// latest accepted heartbeat naming a list no newer than the one held.
    /// A list that lags the heartbeats ages as if no heartbeat arrived.
    #[must_use]
    pub fn evidence_age_ms(&self, held: HeldVersions, now_ms: u64) -> u64 {
        if self.last.is_none() {
            return now_ms.saturating_sub(self.started_at_ms);
        }
        self.history
            .iter()
            .rev()
            .find(|(seq, _)| *seq <= held.list_seq)
            .map_or(u64::MAX, |(_, received)| now_ms.saturating_sub(*received))
    }

    /// The node's level on the ladder now.
    #[must_use]
    pub fn level(&self, held: HeldVersions, now_ms: u64) -> FreshnessLevel {
        let budget = self.kind.budget();
        let age = self.evidence_age_ms(held, now_ms);
        let mut level = if budget.contain_ms.is_some_and(|t| age >= t) {
            FreshnessLevel::Contained
        } else if budget.page_ms.is_some_and(|t| age >= t) {
            FreshnessLevel::Paged
        } else if age >= budget.restrict_ms {
            FreshnessLevel::Restricted
        } else if age >= budget.alert_ms {
            FreshnessLevel::Warning
        } else {
            FreshnessLevel::Fresh
        };
        let bundle_behind = self.last.as_ref().is_some_and(|hb| {
            held.bundle_version < hb.newest_bundle_version
                && now_ms.saturating_sub(hb.bundle_published_at_ms) >= BUNDLE_ROLLOUT_WINDOW_MS
        });
        let forced =
            self.last.is_none() || self.self_stale || held.list_needs_snapshot || bundle_behind;
        if forced {
            level = level.max(FreshnessLevel::Restricted);
        }
        level
    }

    /// Shorthand for [`permits`] at the current level.
    #[must_use]
    pub fn permits(&self, held: HeldVersions, class: ActionClass, now_ms: u64) -> bool {
        permits(self.level(held, now_ms), class)
    }
}
