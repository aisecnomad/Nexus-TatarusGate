//! The Engine's side of the boundary sidecar's egress authority.
//!
//! The boundary sidecar (`tatarus-sidecar`) lets a destination through its
//! compiled allowlist and then asks the Engine, over a Unix socket, whether
//! this egress may proceed: the destination host and port, whether the agent
//! asked for a `CONNECT` tunnel or a plain HTTP request, and the uid the
//! agent runs as. This module is the decision behind that answer and nothing
//! else. It opens no socket and reads no clock; `tatarus-engined` does the
//! I/O and hands this module the request, the destination table from its
//! configuration, and the delegation tree's state through [`EgressState`].
//!
//! # What is decided
//!
//! An [`EgressAuthority`] evaluates an [`EgressQuery`] with these inputs:
//!
//! - **The destination class**, from a configured, bounded
//!   [`DestinationTable`] of host suffix and port to [`DestinationClass`]. A
//!   destination the table does not list is `Blocked`: the default is deny.
//! - **The delegation tree** the request's agent uid maps to, through
//!   [`EgressState::snapshot`]. The sidecar's request carries only the uid, so the
//!   daemon that serves this module maps uid to tree from its configuration.
//!   A uid with no tree is denied; a killed tree is denied.
//! - **The freshness ladder** ([`Freshness`], shared with the gateway through
//!   `tatarus-revocation`), from the same snapshot as the tree. From
//!   `Restricted` onward an external sink is refused and only internal-record
//!   reads on live trees run; an `Unverified` node runs nothing.
//! - **The static taint floor**: a tainted tree reaching an [`ExternalSink`]
//!   is denied. A tree whose taint is [`TaintView::Unknown`] or
//!   [`TaintView::Assumed`] is tainted (`TaintView::effective`): missing
//!   means tainted.
//! - **Tunnels**: a `CONNECT` tunnel to an external sink from a tainted or
//!   unknown tree is denied under its own reason, because bytes in a tunnel
//!   are never inspected.
//!
//! # The order of the rules
//!
//! 1. A uid with no tree: deny ([`ReasonCode::UnknownAgent`]).
//! 2. A killed tree: deny ([`ReasonCode::TreeKilled`]).
//! 3. A destination the table does not list, or lists as `Blocked`: deny
//!    ([`ReasonCode::DestinationUnknown`], [`ReasonCode::DestinationBlocked`]).
//! 4. The freshness ladder refuses the operation: deny
//!    ([`ReasonCode::StaleFreshness`]).
//! 5. A `CONNECT` tunnel to an external sink from a tainted tree: deny
//!    ([`ReasonCode::TunnelTaintFloor`]).
//! 6. Any request to an external sink from a tainted tree: deny
//!    ([`ReasonCode::TaintFloor`]).
//! 7. Otherwise allow.
//!
//! There is no branch that allows by default. Every deny carries a reason of
//! at most [`MAX_REASON_BYTES`], which is what the sidecar keeps, and every
//! evaluation produces an [`EgressDecisionRecord`] for the audit path that
//! names the destination, the class, the tree and the reason code, and never
//! an argument value.
//!
//! [`ExternalSink`]: DestinationClass::ExternalSink

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::{TaintView, Txn};
use tatarus_revocation::{Freshness, Operation};

/// The longest deny reason the sidecar keeps. A longer reason is cut here,
/// on a character boundary, so that what is recorded on both sides agrees.
pub const MAX_REASON_BYTES: usize = 256;

/// The most rules a [`DestinationTable`] holds. A table is configuration
/// read at start-up; a larger one is a mistake, not a deployment.
pub const MAX_DESTINATIONS: usize = 4096;

/// The longest host name, in bytes, that a rule or a request may carry
/// (RFC 1035 section 2.3.4).
pub const MAX_HOST_BYTES: usize = 253;

/// The longest DNS label.
const MAX_LABEL_BYTES: usize = 63;

/// What a destination is to the delegation tree's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationClass {
    /// A system of record inside the organisation's boundary: reading it does
    /// not move data out, and the freshness ladder lets reads continue on
    /// live trees while the node is stale.
    InternalRecord,
    /// Anything outside the boundary. Data sent there has left; the static
    /// taint floor applies.
    ExternalSink,
    /// A destination that is never reached, whatever the tree's state.
    Blocked,
}

impl DestinationClass {
    /// The stable name used in records and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InternalRecord => "internal_record",
            Self::ExternalSink => "external_sink",
            Self::Blocked => "blocked",
        }
    }
}

impl fmt::Display for DestinationClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the agent asked the sidecar to do, as the sidecar reports it.
///
/// The serde shape is the one the sidecar's `RequestKind` has on the wire:
/// a `kind` tag of `connect` or `http`, and a `method` member with `http`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EgressKind {
    /// A `CONNECT` tunnel: bytes are relayed and never inspected.
    Connect,
    /// A plain HTTP request to an absolute URI.
    Http {
        /// The request method, a validated HTTP token.
        method: String,
    },
}

impl EgressKind {
    /// Whether this is a request that only reads, as far as its method says.
    /// A tunnel is not: nothing is known about what goes through it.
    #[must_use]
    pub fn is_read(&self) -> bool {
        match self {
            Self::Connect => false,
            Self::Http { method } => {
                method.eq_ignore_ascii_case("GET")
                    || method.eq_ignore_ascii_case("HEAD")
                    || method.eq_ignore_ascii_case("OPTIONS")
            }
        }
    }
}

impl fmt::Display for EgressKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("CONNECT"),
            Self::Http { method } => write!(f, "HTTP {method}"),
        }
    }
}

/// One egress request as the Engine decides it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EgressQuery {
    /// The destination host as the sidecar validated it: a DNS name.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// Tunnel or plain request.
    pub kind: EgressKind,
    /// The uid the agent runs as, from the sidecar's configuration.
    pub agent_uid: u32,
}

/// One row of a [`DestinationTable`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationRule {
    /// A lowercase DNS name. It matches a host that equals it or that ends
    /// with it at a label boundary: `example.com` matches `api.example.com`
    /// and not `evilexample.com`.
    pub suffix: String,
    /// The destination port the rule is for. A rule matches one port.
    pub port: u16,
    /// What a matching destination is.
    pub class: DestinationClass,
}

/// Why a [`DestinationTable`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DestinationTableError {
    /// More rules than [`MAX_DESTINATIONS`].
    #[error("the destination table has {count} rules; the limit is {limit}")]
    TooMany {
        /// How many rules were given.
        count: usize,
        /// The limit.
        limit: usize,
    },
    /// A rule's suffix is not a lowercase DNS name.
    #[error("destination rule {index} has a suffix that is not a lowercase DNS name")]
    InvalidSuffix {
        /// The position of the rule in the input.
        index: usize,
    },
    /// A rule names port zero, which no destination has.
    #[error("destination rule {index} names port 0")]
    InvalidPort {
        /// The position of the rule in the input.
        index: usize,
    },
    /// Two rules name the same suffix and port. Their classes could differ,
    /// and the table would then depend on their order.
    #[error("destination rule {index} repeats the suffix and port of an earlier rule")]
    Duplicate {
        /// The position of the later rule in the input.
        index: usize,
    },
}

/// The bounded table that classifies destinations.
///
/// The most specific rule wins: of the rules whose suffix matches the host
/// and whose port matches, the one with the longest suffix. Two rules with
/// the same suffix and port are refused when the table is built, so the
/// answer does not depend on the order of the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DestinationTable {
    /// Sorted by suffix length, longest first, then by suffix and port, so
    /// that the first match is the most specific and the order is total.
    rules: Vec<DestinationRule>,
}

impl DestinationTable {
    /// Builds a table from `rules`, validating each.
    ///
    /// # Errors
    /// Returns [`DestinationTableError`] when there are too many rules, a
    /// suffix is not a lowercase DNS name, a port is zero, or two rules name
    /// the same suffix and port.
    pub fn new(rules: Vec<DestinationRule>) -> Result<Self, DestinationTableError> {
        if rules.len() > MAX_DESTINATIONS {
            return Err(DestinationTableError::TooMany {
                count: rules.len(),
                limit: MAX_DESTINATIONS,
            });
        }
        for (index, rule) in rules.iter().enumerate() {
            if !is_dns_name(&rule.suffix) {
                return Err(DestinationTableError::InvalidSuffix { index });
            }
            if rule.port == 0 {
                return Err(DestinationTableError::InvalidPort { index });
            }
            let repeated = rules
                .iter()
                .take(index)
                .any(|earlier| earlier.suffix == rule.suffix && earlier.port == rule.port);
            if repeated {
                return Err(DestinationTableError::Duplicate { index });
            }
        }
        let mut rules = rules;
        rules.sort_by(|a, b| {
            b.suffix
                .len()
                .cmp(&a.suffix.len())
                .then_with(|| a.suffix.cmp(&b.suffix))
                .then_with(|| a.port.cmp(&b.port))
        });
        Ok(Self { rules })
    }

    /// A table with no rules: every destination is unknown.
    #[must_use]
    pub const fn empty() -> Self {
        Self { rules: Vec::new() }
    }

    /// How many rules the table holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Whether the table holds no rule.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The rules, most specific first.
    #[must_use]
    pub fn rules(&self) -> &[DestinationRule] {
        &self.rules
    }

    /// The class of `host:port`, or `None` when no rule matches.
    ///
    /// The host is compared in lowercase and without a trailing dot. A host
    /// that is not a DNS name of at most [`MAX_HOST_BYTES`] matches nothing.
    #[must_use]
    pub fn lookup(&self, host: &str, port: u16) -> Option<DestinationClass> {
        let host = normalise_host(host)?;
        self.rules
            .iter()
            .find(|rule| rule.port == port && suffix_matches(&host, &rule.suffix))
            .map(|rule| rule.class)
    }
}

/// Lowercases `host`, drops one trailing dot, and refuses what is not a DNS
/// name.
fn normalise_host(host: &str) -> Option<String> {
    if host.len() > MAX_HOST_BYTES.saturating_add(1) {
        return None;
    }
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    let lower = trimmed.to_ascii_lowercase();
    is_dns_name(&lower).then_some(lower)
}

/// Whether `host` equals `suffix` or ends with `.suffix`.
fn suffix_matches(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// Whether `name` is a lowercase DNS name: one to 253 bytes of labels of one
/// to 63 bytes each, made of lowercase letters, digits and hyphens, with no
/// label starting or ending in a hyphen, joined by single dots.
fn is_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HOST_BYTES {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// What the Engine knows about the delegation tree an agent uid serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeState {
    /// The root delegation ID of the tree.
    pub txn: Txn,
    /// The tree's taint as the reader knows it. `Unknown` and `Assumed` are
    /// fully tainted for every decision here.
    pub taint: TaintView,
    /// Whether a verified kill covers the tree.
    pub killed: bool,
}

/// The port through which the authority reads the delegation tree's state
/// and the node's revocation freshness.
///
/// A tree the state returns is one the node has seen under its last verified
/// heartbeat and so is *live* in the ladder's sense, unless it is killed.
/// An implementation that cannot read its source returns `None` for every
/// uid and [`Freshness::Unverified`]: both end in a deny.
pub trait EgressState: Send + Sync {
    /// Read the tree and the freshness of its heartbeat in one snapshot.
    /// A reload must never pair an earlier tree with a later heartbeat.
    fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness);

    /// The tree alone, for inspecting a uid outside a decision.
    fn tree(&self, agent_uid: u32) -> Option<TreeState> {
        self.snapshot(agent_uid).0
    }

    /// The node's place on the freshness ladder outside a decision.
    fn freshness(&self) -> Freshness;
}

impl<S: EgressState + ?Sized> EgressState for &S {
    fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness) {
        (**self).snapshot(agent_uid)
    }

    fn freshness(&self) -> Freshness {
        (**self).freshness()
    }
}

impl<S: EgressState + ?Sized> EgressState for std::sync::Arc<S> {
    fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness) {
        (**self).snapshot(agent_uid)
    }

    fn freshness(&self) -> Freshness {
        (**self).freshness()
    }
}

/// Why a request was decided the way it was. One code per rule, for the
/// record and the logs; the text of a reason is for the sidecar's record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// No rule refused the request.
    Allowed,
    /// No delegation tree is served for the agent uid.
    UnknownAgent,
    /// A verified kill covers the tree.
    TreeKilled,
    /// The destination table has no rule for the destination.
    DestinationUnknown,
    /// The destination table lists the destination as blocked.
    DestinationBlocked,
    /// The freshness ladder refuses the operation at the node's state.
    StaleFreshness,
    /// A `CONNECT` tunnel to an external sink from a tainted tree.
    TunnelTaintFloor,
    /// A request to an external sink from a tainted tree.
    TaintFloor,
}

impl ReasonCode {
    /// The stable name used in records and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::UnknownAgent => "unknown_agent",
            Self::TreeKilled => "tree_killed",
            Self::DestinationUnknown => "destination_unknown",
            Self::DestinationBlocked => "destination_blocked",
            Self::StaleFreshness => "stale_freshness",
            Self::TunnelTaintFloor => "tunnel_taint_floor",
            Self::TaintFloor => "taint_floor",
        }
    }
}

impl fmt::Display for ReasonCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The authority's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// The request may proceed.
    Allow,
    /// The request is refused.
    Deny {
        /// Which rule refused it.
        code: ReasonCode,
        /// Why, for the sidecar's record. At most [`MAX_REASON_BYTES`].
        reason: String,
    },
}

impl EgressDecision {
    /// Whether the request may proceed.
    #[must_use]
    pub const fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// The reason code: [`ReasonCode::Allowed`] for an allow.
    #[must_use]
    pub const fn code(&self) -> ReasonCode {
        match self {
            Self::Allow => ReasonCode::Allowed,
            Self::Deny { code, .. } => *code,
        }
    }

    fn deny(code: ReasonCode, reason: String) -> Self {
        Self::Deny {
            code,
            reason: bounded_reason(reason),
        }
    }
}

/// Allow or deny, for the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The request was allowed.
    Allow,
    /// The request was denied.
    Deny,
}

/// What the audit path records for one evaluation. It names the destination,
/// the class the table gave it, the tree, and the rule that decided; it
/// carries no argument value and no request body, because the authority
/// never sees one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EgressDecisionRecord {
    /// The destination host as the sidecar reported it.
    pub host: String,
    /// The destination port.
    pub port: u16,
    /// Tunnel or plain request.
    pub kind: EgressKind,
    /// The class the table gave the destination. A destination the table does
    /// not list is recorded as [`DestinationClass::Blocked`].
    pub class: DestinationClass,
    /// The tree's root delegation ID, when the agent uid maps to a tree.
    pub txn: Option<Txn>,
    /// Allow or deny.
    pub decision: Verdict,
    /// The rule that decided.
    pub reason_code: ReasonCode,
}

/// One evaluation: the decision for the sidecar and the record for the
/// audit path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluated {
    /// The answer to send.
    pub decision: EgressDecision,
    /// What to record.
    pub record: EgressDecisionRecord,
}

/// The egress authority: a destination table and a view of the trees.
///
/// It is deterministic: the same query against the same table and the same
/// state gives the same answer, and nothing in [`EgressAuthority::decide`]
/// reads a clock, a file or a socket.
#[derive(Debug, Clone)]
pub struct EgressAuthority<S> {
    table: DestinationTable,
    state: S,
}

impl<S: EgressState> EgressAuthority<S> {
    /// An authority over `table` that reads tree state from `state`.
    #[must_use]
    pub const fn new(table: DestinationTable, state: S) -> Self {
        Self { table, state }
    }

    /// The destination table.
    #[must_use]
    pub const fn table(&self) -> &DestinationTable {
        &self.table
    }

    /// The state port.
    #[must_use]
    pub const fn state(&self) -> &S {
        &self.state
    }

    /// Decides `query`. See the module documentation for the rules and
    /// their order.
    #[must_use]
    pub fn decide(&self, query: &EgressQuery) -> Evaluated {
        let (tree, freshness) = self.state.snapshot(query.agent_uid);
        let listed = self.table.lookup(&query.host, query.port);
        let class = listed.unwrap_or(DestinationClass::Blocked);
        let decision = Self::rule(query, tree.as_ref(), freshness, listed);
        let record = EgressDecisionRecord {
            host: query.host.clone(),
            port: query.port,
            kind: query.kind.clone(),
            class,
            txn: tree.map(|tree| tree.txn),
            decision: if decision.is_allow() {
                Verdict::Allow
            } else {
                Verdict::Deny
            },
            reason_code: decision.code(),
        };
        Evaluated { decision, record }
    }

    fn rule(
        query: &EgressQuery,
        tree: Option<&TreeState>,
        freshness: Freshness,
        listed: Option<DestinationClass>,
    ) -> EgressDecision {
        // 1. The uid must serve a tree the node knows.
        let Some(tree) = tree else {
            return EgressDecision::deny(
                ReasonCode::UnknownAgent,
                "no delegation tree is served for this agent uid".to_owned(),
            );
        };
        // 2. A killed tree does nothing.
        if tree.killed {
            return EgressDecision::deny(
                ReasonCode::TreeKilled,
                "the delegation tree is killed".to_owned(),
            );
        }
        // 3. The destination must be listed, and not as blocked.
        let class = match listed {
            None => {
                return EgressDecision::deny(
                    ReasonCode::DestinationUnknown,
                    "the destination is not in the egress table: default deny".to_owned(),
                );
            }
            Some(DestinationClass::Blocked) => {
                return EgressDecision::deny(
                    ReasonCode::DestinationBlocked,
                    "the destination is blocked by the egress table".to_owned(),
                );
            }
            Some(class @ (DestinationClass::InternalRecord | DestinationClass::ExternalSink)) => {
                class
            }
        };
        // 4. The freshness ladder. The tree is live: the node knows it and
        //    no kill covers it. Once the heartbeat is stale nothing is
        //    written and nothing leaves; an unverified node runs nothing.
        let operation = operation_of(class, &query.kind);
        if !freshness.permits_without_stale_writes(operation, true) {
            return EgressDecision::deny(
                ReasonCode::StaleFreshness,
                format!(
                    "revocation freshness is {}: only internal-record reads on live trees run",
                    freshness_label(freshness)
                ),
            );
        }
        // 5 and 6. The static taint floor on external sinks. A tunnel is
        //    named separately: nothing in it is inspected.
        let tainted = tree.taint.effective().is_tainted();
        if class == DestinationClass::ExternalSink && tainted {
            return match query.kind {
                EgressKind::Connect => EgressDecision::deny(
                    ReasonCode::TunnelTaintFloor,
                    "static taint floor: a CONNECT tunnel to an external sink is not inspected \
                     and the tree is tainted or its taint is unknown"
                        .to_owned(),
                ),
                EgressKind::Http { .. } => EgressDecision::deny(
                    ReasonCode::TaintFloor,
                    "static taint floor: a tainted tree may not reach an external sink".to_owned(),
                ),
            };
        }
        EgressDecision::Allow
    }
}

/// What the revocation ladder sees in a request: anything to an external
/// sink is treated as the highest-impact class because data leaves; a read
/// method on an internal record is a read; anything else on an internal
/// record, a tunnel included, is a write whose effect is not known.
fn operation_of(class: DestinationClass, kind: &EgressKind) -> Operation {
    match class {
        DestinationClass::ExternalSink | DestinationClass::Blocked => Operation::HighImpact,
        DestinationClass::InternalRecord => {
            if kind.is_read() {
                Operation::ReadOnly
            } else {
                Operation::AdditiveInternalWrite
            }
        }
    }
}

/// The stable name of a ladder state, for reasons and logs.
#[must_use]
pub const fn freshness_label(freshness: Freshness) -> &'static str {
    match freshness {
        Freshness::Fresh => "fresh",
        Freshness::Warning => "warning",
        Freshness::Restricted => "restricted",
        Freshness::SustainedPartition => "sustained_partition",
        Freshness::Contained => "contained",
        Freshness::Unverified => "unverified",
    }
}

/// Cuts a reason to [`MAX_REASON_BYTES`] on a character boundary.
#[must_use]
pub fn bounded_reason(mut reason: String) -> String {
    if reason.len() > MAX_REASON_BYTES {
        let mut cut = MAX_REASON_BYTES;
        while !reason.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        reason.truncate(cut);
    }
    reason
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tatarus_core::TaintFlags;

    use super::*;

    /// A state with a fixed freshness and a uid-to-tree map.
    struct Fixed {
        freshness: Freshness,
        trees: BTreeMap<u32, TreeState>,
    }

    impl EgressState for Fixed {
        fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness) {
            (self.trees.get(&agent_uid).cloned(), self.freshness)
        }

        fn freshness(&self) -> Freshness {
            self.freshness
        }
    }

    const CLEAN_UID: u32 = 20_001;
    const TAINTED_UID: u32 = 20_002;
    const UNKNOWN_TAINT_UID: u32 = 20_003;
    const ASSUMED_UID: u32 = 20_004;
    const KILLED_UID: u32 = 20_005;
    const NO_TREE_UID: u32 = 20_099;

    fn txn(n: u8) -> Txn {
        Txn::from_random([n; 16])
    }

    fn tree(n: u8, taint: TaintView, killed: bool) -> TreeState {
        TreeState {
            txn: txn(n),
            taint,
            killed,
        }
    }

    fn state(freshness: Freshness) -> Fixed {
        let mut trees = BTreeMap::new();
        trees.insert(
            CLEAN_UID,
            tree(1, TaintView::Known(TaintFlags::CLEAN), false),
        );
        trees.insert(
            TAINTED_UID,
            tree(
                2,
                TaintView::Known(TaintFlags {
                    untrusted_content: true,
                    sensitive_data: false,
                }),
                false,
            ),
        );
        trees.insert(UNKNOWN_TAINT_UID, tree(3, TaintView::Unknown, false));
        trees.insert(ASSUMED_UID, tree(4, TaintView::Assumed, false));
        trees.insert(
            KILLED_UID,
            tree(5, TaintView::Known(TaintFlags::CLEAN), true),
        );
        Fixed { freshness, trees }
    }

    fn table() -> DestinationTable {
        DestinationTable::new(vec![
            DestinationRule {
                suffix: "records.internal".to_owned(),
                port: 443,
                class: DestinationClass::InternalRecord,
            },
            DestinationRule {
                suffix: "api.example.com".to_owned(),
                port: 443,
                class: DestinationClass::ExternalSink,
            },
            DestinationRule {
                suffix: "example.com".to_owned(),
                port: 443,
                class: DestinationClass::Blocked,
            },
        ])
        .unwrap()
    }

    fn authority(freshness: Freshness) -> EgressAuthority<Fixed> {
        EgressAuthority::new(table(), state(freshness))
    }

    fn get(host: &str, uid: u32) -> EgressQuery {
        EgressQuery {
            host: host.to_owned(),
            port: 443,
            kind: EgressKind::Http {
                method: "GET".to_owned(),
            },
            agent_uid: uid,
        }
    }

    fn post(host: &str, uid: u32) -> EgressQuery {
        EgressQuery {
            kind: EgressKind::Http {
                method: "POST".to_owned(),
            },
            ..get(host, uid)
        }
    }

    fn connect(host: &str, uid: u32) -> EgressQuery {
        EgressQuery {
            kind: EgressKind::Connect,
            ..get(host, uid)
        }
    }

    fn code(evaluated: &Evaluated) -> ReasonCode {
        assert_eq!(
            evaluated.record.reason_code,
            evaluated.decision.code(),
            "the record and the decision disagree"
        );
        assert_eq!(
            evaluated.record.decision,
            if evaluated.decision.is_allow() {
                Verdict::Allow
            } else {
                Verdict::Deny
            }
        );
        evaluated.decision.code()
    }

    #[test]
    fn an_internal_record_read_on_a_clean_live_tree_is_allowed() {
        let evaluated = authority(Freshness::Fresh).decide(&get("db.records.internal", CLEAN_UID));
        assert_eq!(evaluated.decision, EgressDecision::Allow);
        assert_eq!(code(&evaluated), ReasonCode::Allowed);
        assert_eq!(evaluated.record.class, DestinationClass::InternalRecord);
        assert_eq!(evaluated.record.txn, Some(txn(1)));
        assert_eq!(evaluated.record.host, "db.records.internal");
        assert_eq!(evaluated.record.port, 443);
    }

    #[test]
    fn an_unknown_destination_is_denied_by_default() {
        let evaluated = authority(Freshness::Fresh).decide(&get("elsewhere.net", CLEAN_UID));
        assert_eq!(code(&evaluated), ReasonCode::DestinationUnknown);
        assert_eq!(evaluated.record.class, DestinationClass::Blocked);
        let empty = EgressAuthority::new(DestinationTable::empty(), state(Freshness::Fresh));
        assert_eq!(
            code(&empty.decide(&get("db.records.internal", CLEAN_UID))),
            ReasonCode::DestinationUnknown
        );
    }

    #[test]
    fn a_blocked_destination_is_denied() {
        let evaluated = authority(Freshness::Fresh).decide(&get("www.example.com", CLEAN_UID));
        assert_eq!(code(&evaluated), ReasonCode::DestinationBlocked);
        assert_eq!(evaluated.record.class, DestinationClass::Blocked);
    }

    #[test]
    fn a_uid_with_no_tree_is_denied_before_anything_else() {
        let evaluated =
            authority(Freshness::Fresh).decide(&get("db.records.internal", NO_TREE_UID));
        assert_eq!(code(&evaluated), ReasonCode::UnknownAgent);
        assert_eq!(evaluated.record.txn, None);
        // The destination is still classified for the record.
        assert_eq!(evaluated.record.class, DestinationClass::InternalRecord);
    }

    #[test]
    fn a_killed_tree_is_denied_whatever_the_destination() {
        let authority = authority(Freshness::Fresh);
        for query in [
            get("db.records.internal", KILLED_UID),
            get("api.example.com", KILLED_UID),
            get("nowhere.example.net", KILLED_UID),
            connect("api.example.com", KILLED_UID),
        ] {
            let evaluated = authority.decide(&query);
            assert_eq!(code(&evaluated), ReasonCode::TreeKilled, "{query:?}");
            assert_eq!(evaluated.record.txn, Some(txn(5)));
        }
    }

    #[test]
    fn a_clean_tree_reaches_an_external_sink_while_fresh() {
        let authority = authority(Freshness::Fresh);
        assert_eq!(
            code(&authority.decide(&get("api.example.com", CLEAN_UID))),
            ReasonCode::Allowed
        );
        assert_eq!(
            code(&authority.decide(&post("api.example.com", CLEAN_UID))),
            ReasonCode::Allowed
        );
        assert_eq!(
            code(&authority.decide(&connect("api.example.com", CLEAN_UID))),
            ReasonCode::Allowed
        );
    }

    #[test]
    fn the_taint_floor_denies_a_tainted_tree_an_external_sink_and_names_itself() {
        let evaluated = authority(Freshness::Fresh).decide(&get("api.example.com", TAINTED_UID));
        assert_eq!(code(&evaluated), ReasonCode::TaintFloor);
        let EgressDecision::Deny { reason, .. } = &evaluated.decision else {
            panic!("allowed");
        };
        assert!(reason.contains("static taint floor"), "{reason}");
        assert_eq!(evaluated.record.class, DestinationClass::ExternalSink);
        assert_eq!(evaluated.record.txn, Some(txn(2)));
    }

    #[test]
    fn unknown_and_assumed_taint_are_tainted() {
        let authority = authority(Freshness::Fresh);
        for uid in [UNKNOWN_TAINT_UID, ASSUMED_UID] {
            assert_eq!(
                code(&authority.decide(&post("api.example.com", uid))),
                ReasonCode::TaintFloor
            );
        }
    }

    #[test]
    fn a_tainted_tree_still_reads_an_internal_record() {
        let authority = authority(Freshness::Fresh);
        for uid in [TAINTED_UID, UNKNOWN_TAINT_UID, ASSUMED_UID] {
            assert_eq!(
                code(&authority.decide(&get("db.records.internal", uid))),
                ReasonCode::Allowed
            );
            assert_eq!(
                code(&authority.decide(&post("db.records.internal", uid))),
                ReasonCode::Allowed
            );
        }
    }

    #[test]
    fn a_tunnel_to_an_external_sink_from_a_tainted_or_unknown_tree_is_denied_as_a_tunnel() {
        let authority = authority(Freshness::Fresh);
        for uid in [TAINTED_UID, UNKNOWN_TAINT_UID, ASSUMED_UID] {
            let evaluated = authority.decide(&connect("api.example.com", uid));
            assert_eq!(code(&evaluated), ReasonCode::TunnelTaintFloor);
            let EgressDecision::Deny { reason, .. } = &evaluated.decision else {
                panic!("allowed");
            };
            assert!(reason.contains("tunnel"), "{reason}");
            assert!(reason.contains("static taint floor"), "{reason}");
        }
    }

    #[test]
    fn a_tunnel_to_an_internal_record_is_a_write_for_the_ladder() {
        assert_eq!(
            code(&authority(Freshness::Fresh).decide(&connect("db.records.internal", CLEAN_UID))),
            ReasonCode::Allowed
        );
        assert_eq!(
            code(
                &authority(Freshness::Restricted)
                    .decide(&connect("db.records.internal", CLEAN_UID))
            ),
            ReasonCode::StaleFreshness
        );
    }

    #[test]
    fn fresh_and_warning_permit_everything_the_other_rules_permit() {
        for freshness in [Freshness::Fresh, Freshness::Warning] {
            let authority = authority(freshness);
            assert_eq!(
                code(&authority.decide(&post("db.records.internal", CLEAN_UID))),
                ReasonCode::Allowed
            );
            assert_eq!(
                code(&authority.decide(&post("api.example.com", CLEAN_UID))),
                ReasonCode::Allowed
            );
        }
    }

    #[test]
    fn from_restricted_onward_an_external_sink_is_refused_and_only_internal_reads_run() {
        for freshness in [
            Freshness::Restricted,
            Freshness::SustainedPartition,
            Freshness::Contained,
        ] {
            let authority = authority(freshness);
            let label = freshness_label(freshness);
            // A clean tree: the ladder, not the taint floor, refuses.
            let sink = authority.decide(&get("api.example.com", CLEAN_UID));
            assert_eq!(code(&sink), ReasonCode::StaleFreshness, "{label}");
            let EgressDecision::Deny { reason, .. } = &sink.decision else {
                panic!("allowed");
            };
            assert!(reason.contains(label), "{reason}");
            assert_eq!(
                code(&authority.decide(&connect("api.example.com", CLEAN_UID))),
                ReasonCode::StaleFreshness,
                "{label}"
            );
            // Internal reads on live trees run.
            assert_eq!(
                code(&authority.decide(&get("db.records.internal", CLEAN_UID))),
                ReasonCode::Allowed,
                "{label}"
            );
            assert_eq!(
                code(&authority.decide(&get("db.records.internal", TAINTED_UID))),
                ReasonCode::Allowed,
                "{label}"
            );
            // Internal writes do not.
            assert_eq!(
                code(&authority.decide(&post("db.records.internal", CLEAN_UID))),
                ReasonCode::StaleFreshness,
                "{label}"
            );
        }
    }

    #[test]
    fn an_unverified_node_runs_nothing() {
        let authority = authority(Freshness::Unverified);
        assert_eq!(
            code(&authority.decide(&get("db.records.internal", CLEAN_UID))),
            ReasonCode::StaleFreshness
        );
        assert_eq!(
            code(&authority.decide(&get("api.example.com", CLEAN_UID))),
            ReasonCode::StaleFreshness
        );
        // The earlier rules still come first.
        assert_eq!(
            code(&authority.decide(&get("db.records.internal", KILLED_UID))),
            ReasonCode::TreeKilled
        );
        assert_eq!(
            code(&authority.decide(&get("nowhere.example.net", CLEAN_UID))),
            ReasonCode::DestinationUnknown
        );
    }

    #[test]
    fn read_methods_are_the_three_safe_ones_case_insensitively() {
        for method in ["GET", "get", "HEAD", "OPTIONS"] {
            assert!(
                EgressKind::Http {
                    method: method.to_owned()
                }
                .is_read(),
                "{method}"
            );
        }
        for method in ["POST", "PUT", "DELETE", "PATCH", "TRACE", "PROPFIND", ""] {
            assert!(
                !EgressKind::Http {
                    method: method.to_owned()
                }
                .is_read(),
                "{method}"
            );
        }
        assert!(!EgressKind::Connect.is_read());
    }

    #[test]
    fn the_most_specific_suffix_wins_and_matches_only_at_a_label_boundary() {
        let table = table();
        assert_eq!(
            table.lookup("api.example.com", 443),
            Some(DestinationClass::ExternalSink)
        );
        assert_eq!(
            table.lookup("v2.api.example.com", 443),
            Some(DestinationClass::ExternalSink)
        );
        assert_eq!(
            table.lookup("www.example.com", 443),
            Some(DestinationClass::Blocked)
        );
        assert_eq!(
            table.lookup("example.com", 443),
            Some(DestinationClass::Blocked)
        );
        assert_eq!(table.lookup("evilexample.com", 443), None);
        assert_eq!(
            table.lookup("notapi.example.com", 443),
            Some(DestinationClass::Blocked)
        );
        assert_eq!(table.lookup("api.example.com", 8443), None);
        assert_eq!(table.lookup("api.example.com", 80), None);
    }

    #[test]
    fn hosts_are_compared_lowercase_without_a_trailing_dot_and_must_be_dns_names() {
        let table = table();
        assert_eq!(
            table.lookup("API.Example.COM", 443),
            Some(DestinationClass::ExternalSink)
        );
        assert_eq!(
            table.lookup("api.example.com.", 443),
            Some(DestinationClass::ExternalSink)
        );
        assert_eq!(table.lookup("api.example.com..", 443), None);
        assert_eq!(table.lookup("", 443), None);
        assert_eq!(table.lookup("api.example.com/x", 443), None);
        assert_eq!(table.lookup("api example.com", 443), None);
        assert_eq!(table.lookup("-api.example.com", 443), None);
        assert_eq!(table.lookup("api..example.com", 443), None);
        let long = format!("{}.example.com", "a".repeat(250));
        assert_eq!(table.lookup(&long, 443), None);
        let label = format!("{}.example.com", "a".repeat(64));
        assert_eq!(table.lookup(&label, 443), None);
    }

    #[test]
    fn the_table_is_bounded_and_validated() {
        let rule = |suffix: &str, port: u16| DestinationRule {
            suffix: suffix.to_owned(),
            port,
            class: DestinationClass::InternalRecord,
        };
        let many: Vec<_> = (0..=MAX_DESTINATIONS)
            .map(|i| rule(&format!("h{i}.internal"), 443))
            .collect();
        assert!(matches!(
            DestinationTable::new(many),
            Err(DestinationTableError::TooMany { .. })
        ));
        assert!(matches!(
            DestinationTable::new(vec![rule("Example.com", 443)]),
            Err(DestinationTableError::InvalidSuffix { index: 0 })
        ));
        assert!(matches!(
            DestinationTable::new(vec![rule("example.com.", 443)]),
            Err(DestinationTableError::InvalidSuffix { index: 0 })
        ));
        assert!(matches!(
            DestinationTable::new(vec![rule("", 443)]),
            Err(DestinationTableError::InvalidSuffix { index: 0 })
        ));
        assert!(matches!(
            DestinationTable::new(vec![rule("ok.internal", 443), rule("x.internal", 0)]),
            Err(DestinationTableError::InvalidPort { index: 1 })
        ));
        assert!(matches!(
            DestinationTable::new(vec![
                rule("ok.internal", 443),
                rule("other.internal", 443),
                rule("ok.internal", 443),
            ]),
            Err(DestinationTableError::Duplicate { index: 2 })
        ));
        // The same suffix on two ports is two rules.
        let two = DestinationTable::new(vec![rule("ok.internal", 443), rule("ok.internal", 8443)])
            .unwrap();
        assert_eq!(two.len(), 2);
        assert!(!two.is_empty());
        assert!(DestinationTable::empty().is_empty());
    }

    #[test]
    fn the_table_order_does_not_change_the_answer() {
        let mut rules = table().rules().to_vec();
        rules.reverse();
        let reversed = DestinationTable::new(rules).unwrap();
        for host in [
            "api.example.com",
            "www.example.com",
            "example.com",
            "db.records.internal",
            "evilexample.com",
        ] {
            assert_eq!(
                reversed.lookup(host, 443),
                table().lookup(host, 443),
                "{host}"
            );
        }
    }

    #[test]
    fn every_reason_is_bounded() {
        let long = "é".repeat(MAX_REASON_BYTES);
        let cut = bounded_reason(long);
        assert!(cut.len() <= MAX_REASON_BYTES);
        assert!(cut.chars().all(|c| c == 'é'));
        assert_eq!(bounded_reason("short".to_owned()), "short");

        let ladder = [
            Freshness::Fresh,
            Freshness::Warning,
            Freshness::Restricted,
            Freshness::SustainedPartition,
            Freshness::Contained,
            Freshness::Unverified,
        ];
        for freshness in ladder {
            let authority = authority(freshness);
            for uid in [
                CLEAN_UID,
                TAINTED_UID,
                UNKNOWN_TAINT_UID,
                ASSUMED_UID,
                KILLED_UID,
                NO_TREE_UID,
            ] {
                for host in [
                    "db.records.internal",
                    "api.example.com",
                    "www.example.com",
                    "x.net",
                ] {
                    for query in [get(host, uid), post(host, uid), connect(host, uid)] {
                        if let EgressDecision::Deny { reason, .. } =
                            authority.decide(&query).decision
                        {
                            assert!(reason.len() <= MAX_REASON_BYTES, "{query:?}");
                            assert!(!reason.is_empty(), "{query:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_decision_is_deterministic() {
        let authority = authority(Freshness::Restricted);
        let query = post("api.example.com", TAINTED_UID);
        let first = authority.decide(&query);
        for _ in 0..8 {
            assert_eq!(authority.decide(&query), first);
        }
    }

    #[test]
    fn a_decision_uses_one_snapshot_across_a_reload() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // The first read sees a live tree with a stale heartbeat. The next
        // document has a fresh heartbeat but records a kill for that tree.
        struct Reloading(AtomicBool);

        impl EgressState for Reloading {
            fn snapshot(&self, agent_uid: u32) -> (Option<TreeState>, Freshness) {
                assert_eq!(agent_uid, CLEAN_UID);
                let killed = self.0.swap(true, Ordering::SeqCst);
                let freshness = if killed {
                    Freshness::Fresh
                } else {
                    Freshness::Restricted
                };
                (
                    Some(tree(1, TaintView::Known(TaintFlags::CLEAN), killed)),
                    freshness,
                )
            }

            fn freshness(&self) -> Freshness {
                if self.0.load(Ordering::SeqCst) {
                    Freshness::Fresh
                } else {
                    Freshness::Restricted
                }
            }
        }

        let shared = Arc::new(Reloading(AtomicBool::new(false)));
        let authority = EgressAuthority::new(table(), &shared);
        let query = post("api.example.com", CLEAN_UID);
        assert_eq!(code(&authority.decide(&query)), ReasonCode::StaleFreshness);
        assert_eq!(code(&authority.decide(&query)), ReasonCode::TreeKilled);
    }

    #[test]
    fn the_state_port_is_usable_through_references_and_arcs() {
        let shared = std::sync::Arc::new(state(Freshness::Fresh));
        let through_arc = EgressAuthority::new(table(), std::sync::Arc::clone(&shared));
        let through_ref = EgressAuthority::new(table(), &*shared);
        let query = get("db.records.internal", CLEAN_UID);
        assert_eq!(through_arc.decide(&query), through_ref.decide(&query));
        assert_eq!(through_arc.table().len(), 3);
        assert_eq!(through_arc.state().freshness(), Freshness::Fresh);
    }

    #[test]
    fn kinds_and_classes_serialise_as_the_sidecar_spells_them() {
        let connect = serde_json::to_value(EgressKind::Connect).unwrap();
        assert_eq!(connect, serde_json::json!({ "kind": "connect" }));
        let http = serde_json::to_value(EgressKind::Http {
            method: "GET".to_owned(),
        })
        .unwrap();
        assert_eq!(http, serde_json::json!({ "kind": "http", "method": "GET" }));
        assert_eq!(
            serde_json::to_value(DestinationClass::InternalRecord).unwrap(),
            "internal_record"
        );
        assert_eq!(
            serde_json::to_value(ReasonCode::TunnelTaintFloor).unwrap(),
            "tunnel_taint_floor"
        );
        assert_eq!(ReasonCode::TaintFloor.to_string(), "taint_floor");
        assert_eq!(DestinationClass::ExternalSink.to_string(), "external_sink");
        assert_eq!(EgressKind::Connect.to_string(), "CONNECT");
        assert_eq!(
            EgressKind::Http {
                method: "PUT".to_owned()
            }
            .to_string(),
            "HTTP PUT"
        );
    }

    #[test]
    fn the_record_carries_no_reason_text_and_serialises() {
        let evaluated = authority(Freshness::Fresh).decide(&post("api.example.com", TAINTED_UID));
        let json = serde_json::to_value(&evaluated.record).unwrap();
        assert_eq!(json["reason_code"], "taint_floor");
        assert_eq!(json["decision"], "deny");
        assert_eq!(json["class"], "external_sink");
        assert_eq!(json["kind"]["kind"], "http");
        assert_eq!(json["kind"]["method"], "POST");
        assert_eq!(json["host"], "api.example.com");
        assert!(json.get("reason").is_none());
    }
}
