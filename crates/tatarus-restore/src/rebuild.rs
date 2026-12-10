//! Rebuilding the running totals of cumulative limits from verified records
//! (`DEP-081`).
//!
//! A running total is the sum of the reservations the Token Service made in
//! its mint transactions. A store restored from a backup holds the totals as
//! of the backup, so spend since then is missing and a call that is over the
//! ceiling can pass. The rebuild reads the reservations again from what the
//! Receipt WAL recorded, and nothing the backup says is believed.
//!
//! # What a reservation is made of
//!
//! - **That it exists.** An exchange mint record for an operation. A token
//!   leaves only after its mint is charged and recorded, so a call that spent
//!   has one. An outcome of `committed` or `unknown` with no mint record is
//!   counted too, because a call that may have spent is never forgotten.
//! - **Who it is for, and what limit.** The dispatch intent's user,
//!   workload and target, looked up in the Registry as it stands.
//! - **How much.** The Token Service reads the amount from the canonical
//!   bytes of the request, and the intent records the digest of those bytes.
//!   No record carries the amount itself. The rebuild asks a
//!   [`RequestArchive`] for the bytes named by the digest, checks them
//!   against it, and reads the amount the way the mint does
//!   ([`tatarus_token::ToolLimit::amount`]). Bytes that were not kept hold the
//!   limit.
//! - **Where it stands.** The outcomes of the operation, applied in order by
//!   [`tatarus_token::Standing::after`]. Outcomes that contradict each other
//!   leave the reservation counting.
//!
//! # What holds a limit
//!
//! A reservation that cannot be rebuilt leaves its limit's total unknown, and
//! a total that may be too low fails open. The specification does not say how
//! a rebuild treats such a gap (`DEP-Q14`); this crate **holds the limit**: no
//! high-impact call under it is served until a later run, with more records,
//! has no hold. The alternative named by the question, charging the worst
//! case, is not built. A record that cannot be attributed to any limit holds
//! all of them.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{
    BackendName, Namespace, OperationId, Outcome, Sha256Digest, SpiffeId, ToolName, UnixMillis,
};
use tatarus_crypto::sha256;
use tatarus_token::{Limit, LimitId, Reservation, SpendError, Standing, ToolLimit, TotalKey};
use tatarus_wal::reconcile::Attested;
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome};

use crate::evidence::{Coverage, Evidence, Operation};

/// A store the rebuild reads could not answer. The restore stays closed and
/// is tried again; it is an outage and never a decision about a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a store the rebuild reads could not answer")]
pub struct Unavailable;

/// Where the canonical bytes of a high-impact request are kept.
///
/// The Token Service reads the amount a call spends from these bytes, and the
/// dispatch intent records their SHA-256 digest. Nothing in this crate keeps
/// them. How long they are kept is not stated by the specification; a limit
/// whose window is longer holds when they are gone.
pub trait RequestArchive {
    /// The bytes whose digest is `digest`, or `None` when none are kept.
    ///
    /// The rebuild checks the digest of what it gets, so an archive that
    /// answers wrongly holds a limit and cannot change a total.
    ///
    /// # Errors
    /// [`Unavailable`] when the archive cannot answer.
    fn canonical_request(&self, digest: &Sha256Digest) -> Result<Option<Vec<u8>>, Unavailable>;
}

/// The cumulative limit the Registry puts on one tool of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolLimitSpec {
    /// The tool.
    pub tool: ToolName,
    /// The argument of the call whose values are summed.
    pub argument: String,
    /// The ceiling of each running total, in minor units.
    pub ceiling: u64,
    /// How far back each running total reaches.
    pub window: Duration,
}

/// What the Registry holds for one backend that matters to a rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryLimits {
    /// The backend's entry.
    pub backend: BackendName,
    /// The tenant: the namespace of the entry.
    pub namespace: Namespace,
    /// The version of the entry as it stands. A dispatch intent names the
    /// version its decision used; an intent for a newer version than this one
    /// means the Registry in hand is older than the calls to account for.
    pub version: u64,
    /// The first version from which the argument and the window of every
    /// tool in [`EntryLimits::tools`] are the ones given here, never later
    /// than `version`. The amount of a call is read from its request under the
    /// argument of the limit, so a call decided under an older version than
    /// this one cannot be read under these limits: its limits are held. Give
    /// `0` when the limits have never changed, and `version` when it is not
    /// known, which holds the limits of every call decided before this
    /// version.
    pub limits_unchanged_since: u64,
    /// The tools of the backend that have a cumulative limit.
    pub tools: Vec<ToolLimitSpec>,
}

/// Why a [`RegistrySnapshot`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// Two entries were given for one backend.
    #[error("two entries for one backend")]
    DuplicateBackend(BackendName),
    /// Two limits were given for one tool of a backend.
    #[error("two limits for one tool")]
    DuplicateTool {
        /// The backend.
        backend: BackendName,
        /// The tool.
        tool: ToolName,
    },
    /// A limit's name or window is not one a limit can have.
    #[error("a limit's name or window is invalid")]
    InvalidLimit {
        /// The backend.
        backend: BackendName,
        /// The tool.
        tool: ToolName,
    },
    /// Two Registry entries were given for one workload.
    #[error("two entries for one workload")]
    DuplicateAgent(SpiffeId),
    /// An entry says its limits are unchanged since a version it has not
    /// reached.
    #[error("an entry's limits cannot be unchanged since a version after the entry's own")]
    LimitsChangeAfterVersion(BackendName),
}

/// A tool with a limit, with the limit's two running totals made once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LimitedTool {
    tool: ToolName,
    window: Duration,
    id: LimitId,
    /// The user's limit and the agent's, which share one name.
    limits: [Limit; 2],
    argument: String,
    ceiling: u64,
    namespace: Namespace,
    backend: BackendName,
}

impl LimitedTool {
    fn new(
        namespace: &Namespace,
        backend: &BackendName,
        spec: ToolLimitSpec,
    ) -> Result<Self, SnapshotError> {
        let invalid = || SnapshotError::InvalidLimit {
            backend: backend.clone(),
            tool: spec.tool.clone(),
        };
        let limits = ToolLimit {
            namespace,
            backend,
            tool: &spec.tool,
            argument: &spec.argument,
            ceiling: spec.ceiling,
            window: spec.window,
        }
        .limits()
        .map_err(|_| invalid())?;
        let [user, _] = &limits;
        let id = user.id().clone();
        Ok(Self {
            tool: spec.tool,
            window: spec.window,
            id,
            limits,
            argument: spec.argument,
            ceiling: spec.ceiling,
            namespace: namespace.clone(),
            backend: backend.clone(),
        })
    }

    fn limit(&self) -> ToolLimit<'_> {
        ToolLimit {
            namespace: &self.namespace,
            backend: &self.backend,
            tool: &self.tool,
            argument: &self.argument,
            ceiling: self.ceiling,
            window: self.window,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SnapshotEntry {
    version: u64,
    limits_unchanged_since: u64,
    tools: Vec<LimitedTool>,
}

enum Lookup<'a> {
    NoEntry,
    EntryOlder {
        have: u64,
    },
    /// The limits of the entry are not the ones the call was decided under.
    LimitsChanged {
        since: u64,
        limited: &'a [LimitedTool],
    },
    NotLimited,
    Limited(&'a LimitedTool),
}

/// The Registry's cumulative limits, and which Registry entry each workload
/// is, as a restore reads them.
///
/// The Registry is itself kept in the store that was restored, so a snapshot
/// taken from the restored store is as old as the backup. Each entry says its
/// version, and the rebuild refuses to account for a call decided under a
/// newer version of an entry than the snapshot holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrySnapshot {
    entries: BTreeMap<BackendName, SnapshotEntry>,
    agents: BTreeMap<SpiffeId, BackendName>,
}

impl RegistrySnapshot {
    /// A snapshot of `entries`, and of which Registry entry each workload in
    /// `agents` is: the holder of the agent total of a call it makes.
    ///
    /// # Errors
    /// [`SnapshotError`] for a repeated backend, tool or workload, and for a
    /// limit that [`ToolLimit::limits`] refuses.
    pub fn new(
        entries: Vec<EntryLimits>,
        agents: impl IntoIterator<Item = (SpiffeId, BackendName)>,
    ) -> Result<Self, SnapshotError> {
        let mut built: BTreeMap<BackendName, SnapshotEntry> = BTreeMap::new();
        for entry in entries {
            if built.contains_key(&entry.backend) {
                return Err(SnapshotError::DuplicateBackend(entry.backend));
            }
            if entry.limits_unchanged_since > entry.version {
                return Err(SnapshotError::LimitsChangeAfterVersion(entry.backend));
            }
            let mut tools: Vec<LimitedTool> = Vec::with_capacity(entry.tools.len());
            for spec in entry.tools {
                if tools.iter().any(|t| t.tool == spec.tool) {
                    return Err(SnapshotError::DuplicateTool {
                        backend: entry.backend,
                        tool: spec.tool,
                    });
                }
                tools.push(LimitedTool::new(&entry.namespace, &entry.backend, spec)?);
            }
            built.insert(
                entry.backend,
                SnapshotEntry {
                    version: entry.version,
                    limits_unchanged_since: entry.limits_unchanged_since,
                    tools,
                },
            );
        }
        let mut by_agent: BTreeMap<SpiffeId, BackendName> = BTreeMap::new();
        for (workload, backend) in agents {
            if by_agent.contains_key(&workload) {
                return Err(SnapshotError::DuplicateAgent(workload));
            }
            by_agent.insert(workload, backend);
        }
        Ok(Self {
            entries: built,
            agents: by_agent,
        })
    }

    fn lookup(&self, backend: &BackendName, tool: &ToolName, needed_version: u64) -> Lookup<'_> {
        let Some(entry) = self.entries.get(backend) else {
            return Lookup::NoEntry;
        };
        if entry.version < needed_version {
            return Lookup::EntryOlder {
                have: entry.version,
            };
        }
        if needed_version < entry.limits_unchanged_since {
            return Lookup::LimitsChanged {
                since: entry.limits_unchanged_since,
                limited: &entry.tools,
            };
        }
        match entry.tools.iter().find(|limited| &limited.tool == tool) {
            Some(limited) => Lookup::Limited(limited),
            None => Lookup::NotLimited,
        }
    }

    fn limited_tools(&self) -> impl Iterator<Item = &LimitedTool> {
        self.entries.values().flat_map(|entry| entry.tools.iter())
    }

    /// The longest window of any limit in the snapshot, or none when it has
    /// no limit.
    fn longest_window(&self) -> Duration {
        self.limited_tools()
            .map(|tool| tool.window)
            .max()
            .unwrap_or(Duration::ZERO)
    }
}

/// How the amount of a call could not be read from its request. The same
/// reasons as [`tatarus_token::SpendError`], which is not ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AmountFault {
    /// The bytes are not the canonical form of one JSON value.
    NotCanonical,
    /// The request is not a call of the limited tool.
    NotThisTool,
    /// The call names its amount more than once.
    Ambiguous,
    /// The call names no amount.
    NoAmount,
    /// The amount is not a positive whole number of minor units.
    NotAnAmount,
}

impl From<SpendError> for AmountFault {
    fn from(error: SpendError) -> Self {
        match error {
            SpendError::NotCanonical => Self::NotCanonical,
            SpendError::NotThisTool => Self::NotThisTool,
            SpendError::Ambiguous => Self::Ambiguous,
            SpendError::NoAmount => Self::NoAmount,
            SpendError::NotAnAmount => Self::NotAnAmount,
        }
    }
}

/// Why a total could not be rebuilt, and so why calls under it are not
/// served.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum HoldReason {
    /// The records do not reach back to the start of the limit's window.
    CoverageStartsTooLate {
        /// Where the records start.
        covered_from: UnixMillis,
        /// Where the window starts.
        needed_from: UnixMillis,
    },
    /// The canonical bytes of the operation's request were not kept.
    RequestNotKept {
        /// The operation.
        operation: OperationId,
    },
    /// The archive gave bytes that are not the ones the intent names.
    RequestDoesNotMatch {
        /// The operation.
        operation: OperationId,
    },
    /// The amount cannot be read from the request.
    AmountUnreadable {
        /// The operation.
        operation: OperationId,
        /// Why.
        fault: AmountFault,
    },
    /// The workload that made the call is not a Registry entry in the
    /// snapshot, so the holder of the agent total is unknown.
    AgentUnknown {
        /// The operation.
        operation: OperationId,
    },
    /// The mint record and the intent are not about the same call.
    RecordsDisagree {
        /// The operation.
        operation: OperationId,
    },
    /// A mint or an outcome that may have spent has no intent, so no limit
    /// can be named for it.
    RecordsWithoutIntent {
        /// The operation.
        operation: OperationId,
    },
    /// Two different intents, or two different mints, were recorded for one
    /// operation.
    ConflictingRecords {
        /// The operation.
        operation: OperationId,
    },
    /// The call's backend is not in the snapshot.
    RegistryEntryMissing {
        /// The operation.
        operation: OperationId,
        /// The backend.
        backend: BackendName,
    },
    /// The limits of the snapshot's entry are not the ones the call was
    /// decided under: its argument or window changed since. The amount is
    /// read from the request under the argument of the limit, so reading an
    /// old call under a new one could give a smaller amount than the Token
    /// Service reserved.
    RegistryLimitsChanged {
        /// The operation.
        operation: OperationId,
        /// The backend.
        backend: BackendName,
        /// The version the intent names.
        decided_under: u64,
        /// The first version from which the limits are the snapshot's.
        unchanged_since: u64,
    },
    /// The snapshot's entry is older than the one the call was decided under.
    RegistryEntryOlder {
        /// The operation.
        operation: OperationId,
        /// The backend.
        backend: BackendName,
        /// The version the snapshot holds.
        have: u64,
        /// The version the intent names.
        needed: u64,
    },
}

/// The reservations the records show, and the limits whose totals they make
/// whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rebuilt {
    as_of: UnixMillis,
    windows: BTreeMap<LimitId, Duration>,
    reservations: BTreeMap<TotalKey, Vec<Reservation>>,
    served: BTreeSet<LimitId>,
    held: BTreeMap<LimitId, BTreeSet<HoldReason>>,
    held_all: BTreeSet<HoldReason>,
    contradicted: BTreeSet<OperationId>,
}

impl Rebuilt {
    /// The time the windows were read at.
    #[must_use]
    pub const fn as_of(&self) -> UnixMillis {
        self.as_of
    }

    /// How far back the running totals of a limit the snapshot names reach.
    #[must_use]
    pub fn window(&self, limit: &LimitId) -> Option<Duration> {
        self.windows.get(limit).copied()
    }

    /// The reservations under each running total of a limit that is not
    /// held, in the order they were made, those released by an outcome
    /// included. A reservation whose window had passed at
    /// [`Rebuilt::as_of`] is left out.
    #[must_use]
    pub const fn reservations(&self) -> &BTreeMap<TotalKey, Vec<Reservation>> {
        &self.reservations
    }

    /// The limits whose totals are rebuilt in full. Nothing else is served
    /// after the restore: a limit the Registry snapshot does not name, such
    /// as one a policy rule sets, is not rebuilt here and stays closed.
    #[must_use]
    pub const fn served(&self) -> &BTreeSet<LimitId> {
        &self.served
    }

    /// The limits that could not be rebuilt, with why.
    #[must_use]
    pub const fn held(&self) -> &BTreeMap<LimitId, BTreeSet<HoldReason>> {
        &self.held
    }

    /// The reasons that hold every limit, because a record could not be
    /// attributed to any one. When there are any, nothing is served.
    #[must_use]
    pub const fn held_all(&self) -> &BTreeSet<HoldReason> {
        &self.held_all
    }

    /// The operations whose outcomes contradict each other. Each one counts
    /// as unknown.
    #[must_use]
    pub const fn contradicted(&self) -> &BTreeSet<OperationId> {
        &self.contradicted
    }
}

struct Builder {
    now: UnixMillis,
    longest_window: Duration,
    reservations: BTreeMap<TotalKey, Vec<Reservation>>,
    held: BTreeMap<LimitId, BTreeSet<HoldReason>>,
    held_all: BTreeSet<HoldReason>,
    contradicted: BTreeSet<OperationId>,
}

/// Rebuilds the reservations under each running total from `evidence`.
///
/// The windows are read at the earlier of `now` and the end of the records'
/// coverage ([`Evidence::coverage`]). The records say nothing of what
/// happened after their coverage, so a total read at a later time would be a
/// guess made of the records of an earlier one. That also makes
/// [`Rebuilt::as_of`], and the age of a plan made from it, the age of the
/// records and not of the call to this function: records read six hours ago
/// give a plan six hours old however recently it was made. A `now` that is
/// ahead of the truth cannot age reservations out before the records say
/// they ended.
///
/// The result says which limits are whole ([`Rebuilt::served`]) and which are
/// held and why.
///
/// # Errors
/// [`Unavailable`] when `archive` cannot answer. Nothing is rebuilt then, and
/// the restore stays closed.
pub fn rebuild(
    evidence: &Evidence,
    registry: &RegistrySnapshot,
    archive: &dyn RequestArchive,
    now: UnixMillis,
) -> Result<Rebuilt, Unavailable> {
    let read_at = now.min(evidence.coverage().through());
    let mut builder = Builder {
        now: read_at,
        longest_window: registry.longest_window(),
        reservations: BTreeMap::new(),
        held: BTreeMap::new(),
        held_all: BTreeSet::new(),
        contradicted: BTreeSet::new(),
    };
    builder.check_coverage(evidence.coverage(), registry);
    for (operation, record) in evidence.operations() {
        builder.operation(operation, record, registry, archive)?;
    }
    Ok(builder.finish(registry))
}

impl Builder {
    fn hold(&mut self, limit: &LimitId, reason: HoldReason) {
        self.held.entry(limit.clone()).or_default().insert(reason);
    }

    fn hold_all(&mut self, reason: HoldReason) {
        self.held_all.insert(reason);
    }

    fn check_coverage(&mut self, coverage: Coverage, registry: &RegistrySnapshot) {
        for tool in registry.limited_tools() {
            let needed_from = self.now.minus(tool.window);
            if coverage.from() > needed_from {
                self.hold(
                    &tool.id,
                    HoldReason::CoverageStartsTooLate {
                        covered_from: coverage.from(),
                        needed_from,
                    },
                );
            }
        }
    }

    fn operation(
        &mut self,
        id: &OperationId,
        record: &Operation,
        registry: &RegistrySnapshot,
        archive: &dyn RequestArchive,
    ) -> Result<(), Unavailable> {
        // Records all older than every window cannot count under any limit.
        let Some(latest) = record.latest_time() else {
            return Ok(());
        };
        if self.now.since(latest) >= self.longest_window {
            return Ok(());
        }
        let may_have_spent = !record.mints.is_empty()
            || record
                .outcomes
                .iter()
                .any(|o| matches!(o.statement().outcome, Outcome::Committed | Outcome::Unknown));
        let intent_record = match record.intents.as_slice() {
            [] => {
                if may_have_spent {
                    self.hold_all(HoldReason::RecordsWithoutIntent {
                        operation: id.clone(),
                    });
                }
                return Ok(());
            }
            [only] => only,
            _ => {
                self.hold_all(HoldReason::ConflictingRecords {
                    operation: id.clone(),
                });
                return Ok(());
            }
        };
        let intent = intent_record.statement();
        // Only a high-impact call is under a cumulative limit.
        if !intent.high_impact {
            return Ok(());
        }
        let mint = match record.mints.as_slice() {
            [] => None,
            [only] => Some(only.statement()),
            _ => {
                self.hold_all(HoldReason::ConflictingRecords {
                    operation: id.clone(),
                });
                return Ok(());
            }
        };
        // No token was minted and nothing is said to have been sent: the
        // call spent nothing, whatever it reserved before it failed.
        if mint.is_none() && !may_have_spent {
            return Ok(());
        }
        let tool = match registry.lookup(&intent.backend, &intent.tool, intent.registry_version) {
            Lookup::NoEntry => {
                self.hold_all(HoldReason::RegistryEntryMissing {
                    operation: id.clone(),
                    backend: intent.backend.clone(),
                });
                return Ok(());
            }
            Lookup::EntryOlder { have } => {
                self.hold_all(HoldReason::RegistryEntryOlder {
                    operation: id.clone(),
                    backend: intent.backend.clone(),
                    have,
                    needed: intent.registry_version,
                });
                return Ok(());
            }
            Lookup::LimitsChanged { since, limited } => {
                // Which of the entry's limits the call was under, or whether
                // it was under one the entry no longer has, is not known.
                for tool in limited {
                    self.hold(
                        &tool.id,
                        HoldReason::RegistryLimitsChanged {
                            operation: id.clone(),
                            backend: intent.backend.clone(),
                            decided_under: intent.registry_version,
                            unchanged_since: since,
                        },
                    );
                }
                return Ok(());
            }
            Lookup::NotLimited => return Ok(()),
            Lookup::Limited(tool) => tool,
        };
        if let Some(mint) = mint {
            let same_call = mint.txn == intent.txn
                && mint.sub == intent.sub
                && mint.actor == intent.actor
                && mint.request_digest == Some(intent.request_digest);
            if !same_call {
                self.hold(
                    &tool.id,
                    HoldReason::RecordsDisagree {
                        operation: id.clone(),
                    },
                );
                return Ok(());
            }
        }
        // With no mint record the reservation may have been made at any time
        // up to the call's deadline, and the later it was made the longer it
        // counts. The latest time it could have been made, no later than now.
        let at = mint.map_or_else(
            || intent.call_deadline.min(self.now).max(intent.time),
            |m| m.time,
        );
        // A reservation counts while less than the window has passed since it
        // was made, and one stamped later than now still counts.
        if self.now.since(at) >= tool.window {
            return Ok(());
        }
        let Some(agent) = registry.agents.get(&intent.actor) else {
            self.hold(
                &tool.id,
                HoldReason::AgentUnknown {
                    operation: id.clone(),
                },
            );
            return Ok(());
        };
        let Some(bytes) = archive.canonical_request(&intent.request_digest)? else {
            self.hold(
                &tool.id,
                HoldReason::RequestNotKept {
                    operation: id.clone(),
                },
            );
            return Ok(());
        };
        if sha256(&bytes) != intent.request_digest {
            self.hold(
                &tool.id,
                HoldReason::RequestDoesNotMatch {
                    operation: id.clone(),
                },
            );
            return Ok(());
        }
        let amount = match tool.limit().amount(&bytes) {
            Ok(amount) => amount,
            Err(error) => {
                self.hold(
                    &tool.id,
                    HoldReason::AmountUnreadable {
                        operation: id.clone(),
                        fault: error.into(),
                    },
                );
                return Ok(());
            }
        };
        let (standing, contradicted) = standing_of(intent_record, &record.outcomes);
        if contradicted {
            self.contradicted.insert(id.clone());
        }
        let reservation = Reservation {
            operation: id.clone(),
            amount,
            at,
            standing,
        };
        for limit in &tool.limits {
            let key = limit.key(&intent.sub, agent);
            self.reservations
                .entry(key)
                .or_default()
                .push(reservation.clone());
        }
        Ok(())
    }

    fn finish(mut self, registry: &RegistrySnapshot) -> Rebuilt {
        let served: BTreeSet<LimitId> = if self.held_all.is_empty() {
            registry
                .limited_tools()
                .map(|tool| tool.id.clone())
                .filter(|id| !self.held.contains_key(id))
                .collect()
        } else {
            BTreeSet::new()
        };
        self.reservations
            .retain(|key, _| served.contains(&key.limit));
        for list in self.reservations.values_mut() {
            list.sort_by(|a, b| (a.at, &a.operation).cmp(&(b.at, &b.operation)));
        }
        let windows = registry
            .limited_tools()
            .map(|tool| (tool.id.clone(), tool.window))
            .collect();
        Rebuilt {
            as_of: self.now,
            windows,
            reservations: self.reservations,
            served,
            held: self.held,
            held_all: self.held_all,
            contradicted: self.contradicted,
        }
    }
}

/// Where a reservation stands after `outcomes`, and whether they contradict
/// each other or the writer of the intent.
///
/// The outcomes are applied in the order they were recorded, ties broken by
/// digest. Two kinds of outcome are not applied, and each is a
/// contradiction:
///
/// - one that cannot follow the standing before it;
/// - one signed by another instance than the one that signed the intent, and
///   that is not a person's decision. The instance that dispatched a call
///   says how the dispatch ended. The Receipt WAL's own reconciliation
///   (`OutcomeNodeDisagreement`) holds such an outcome to close nothing and
///   resolve nothing, so a stolen or faulty key of another enrolled instance
///   cannot release a reservation by writing one.
///
/// A person's decision is written by the resolver's workload, which the
/// records were already held to ([`VerifiedRecords::from_verified`]), and may
/// stand alone: where the instance that dispatched the call is gone, it never
/// recorded how the dispatch ended, and a person decides.
///
/// A contradiction never lowers a total: a standing that counts stays, and a
/// released one becomes unknown, which counts.
///
/// [`VerifiedRecords::from_verified`]: tatarus_wal::reconcile::VerifiedRecords::from_verified
fn standing_of(
    intent: &Attested<DispatchIntent>,
    outcomes: &[Attested<DispatchOutcome>],
) -> (Standing, bool) {
    let mut ordered: Vec<&Attested<DispatchOutcome>> = outcomes.iter().collect();
    ordered.sort_by_key(|o| (o.statement().time, o.digest()));
    let mut standing = Standing::Reserved;
    let mut contradicted = false;
    for outcome in ordered {
        let statement = outcome.statement();
        let from_the_dispatcher =
            statement.is_persons_decision() || outcome.writer() == intent.writer();
        let next = if from_the_dispatcher {
            standing.after(statement.outcome)
        } else {
            None
        };
        match next {
            Some(next) => standing = next,
            None => contradicted = true,
        }
    }
    if contradicted && !standing.counts() {
        standing = Standing::Unknown;
    }
    (standing, contradicted)
}
