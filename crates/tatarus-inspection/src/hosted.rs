//! Provider-hosted tools (`MED-189..206`).
//!
//! A model request can ask the provider to run web search, URL fetch, code
//! execution, file search or a remote MCP connector on the provider's side.
//! No enforcement point sees those calls, so the rules are applied to the
//! request that enables the tool and to the response that follows it.
//!
//! This module decides three things and sends nothing:
//!
//! 1. [`HostedPlan::for_request`]: which hosted tools of a request are in the
//!    Registry, which are stripped, and whether the request is refused
//!    outright. It also fixes the taint each kept tool is decided on.
//! 2. [`HostedPlan::resolve`]: given policy's answer for each kept tool, which
//!    tools leave with the request, which are stripped, and whether the whole
//!    request waits for approval.
//! 3. [`HostedDisposition::after_response`]: what the response owes when a
//!    hosted tool ran. It is scanned as Zone 3, it taints the tree, the tool
//!    is listed for the auditor, and the next tool call may be held
//!    ([`HostedHoldTable`]).
//!
//! The caller parses the provider's format, looks each tool up in the
//! Registry, asks policy, rewrites the request and writes the taint. None of
//! that is here.
//!
//! # A verdict here only restricts
//!
//! Nothing in this module allows a tool. A tool leaves with the request only
//! if policy answered [`HostedPolicyAnswer::Allow`] for it, or the whole
//! request is marked as needing approval. A tool that policy was not asked
//! about cannot be kept: [`HostedPlan::resolve`] asks about every one.
//!
//! # Where the specification leaves a choice
//!
//! - **`MED-Q36`, a connector to an unregistered server.** The request is
//!   denied (`MED-190`), not sent on without the connector. A connector that
//!   policy allows by name still needs a hosted-tool record of its own;
//!   without one the request is refused.
//! - **`MED-Q30`, strip or approve.** The route chooses with
//!   [`ApprovalChoice`]. The default strips the tool, so nothing waits and
//!   the provider never receives a tool that needed approval.
//! - **`MED-Q30`, the scope of the hold.** One hold per tree. The first tool
//!   call of the tree to arrive after the response takes it, on the node
//!   that holds the table. A deployment with several nodes needs the hold in
//!   the tree's shared record; this table is one process.
//! - **Labels are counted before the read, as Zone 3 intake is.** `MED-198`
//!   names Zone 3 intake only. A hosted tool whose Registry labels say its
//!   results are sensitive data is counted the same way: every hosted tool
//!   in that request is decided as if the tree already held sensitive data,
//!   because the provider can read and then send within the one request.
//! - **The rules are applied to the request as it arrived.** Stripping a
//!   Zone 3 source does not undo the taint the other hosted tools of that
//!   request were decided on.
//! - **Whether a hosted tool ran.** The only witness is the provider's own
//!   response. [`HostedUse::Reported`] takes its word; a route that does not
//!   passes [`HostedUse::CannotTell`], and every tool that left with the
//!   request is then counted as used.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use tatarus_core::{
    ActionClass, ActionClasses, DataZone, TaintFlags, TaintView, ToolName, Txn, UnixMillis,
};
use thiserror::Error;

use crate::router::ReadSourceSummary;

/// Hosted tools one model request may name. A request that names more is
/// refused: the plan and its receipt stay bounded whatever the body holds.
pub const MAX_HOSTED_TOOLS_PER_REQUEST: usize = 64;

/// Trees that can have a hold armed at once.
pub const MAX_HOSTED_HOLDS: usize = 65_536;

/// Prefix of a hosted tool's entry among what the agent has read.
pub const HOSTED_SOURCE_PREFIX: &str = "hosted:";

/// The flag every response that follows a hosted tool raises (`MED-203`).
const UNTRUSTED: TaintFlags = TaintFlags {
    untrusted_content: true,
    sensitive_data: false,
};

/// What a provider-side tool does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HostedToolKind {
    /// The provider searches the web.
    WebSearch,
    /// The provider fetches a URL.
    UrlFetch,
    /// The provider runs code.
    CodeExecution,
    /// The provider searches files it holds.
    FileSearch,
    /// The provider calls a remote MCP server.
    Connector,
}

impl HostedToolKind {
    /// Whether a tool of this kind is an external sink whatever its record
    /// says (`MED-194`): a fetch or a connector sends what it is given.
    #[must_use]
    pub const fn is_always_external_sink(self) -> bool {
        matches!(self, Self::UrlFetch | Self::Connector)
    }
}

/// The Registry's record of a hosted tool (`MED-193`).
///
/// Build the fields with the fail-closed readers of `tatarus-core`: a record
/// with no class is [`ActionClasses::most_dangerous`], and one with no source
/// zone is [`DataZone::from_recorded`]`(None)`, Zone 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedToolRecord {
    /// The tool's Registry name.
    pub name: ToolName,
    /// What it does.
    pub kind: HostedToolKind,
    /// Its action classes.
    pub classes: ActionClasses,
    /// The zone of what it reads.
    pub source_zone: DataZone,
    /// Its taint labels: the flags its results raise.
    pub raises: TaintFlags,
}

impl HostedToolRecord {
    /// Whether the tool is decided under the rules for external sinks.
    #[must_use]
    pub fn is_external_sink(&self) -> bool {
        self.kind.is_always_external_sink() || self.classes.contains(ActionClass::ExternalSink)
    }

    /// Whether the tool is a Zone 3 source.
    #[must_use]
    pub fn is_zone3_source(&self) -> bool {
        self.source_zone == DataZone::Zone3
    }

    /// The classes the tool is decided on: its recorded ones, and
    /// `external_sink` for a fetch or a connector whose record left it out.
    #[must_use]
    pub fn decided_classes(&self) -> ActionClasses {
        if self.kind.is_always_external_sink() && !self.classes.contains(ActionClass::ExternalSink)
        {
            let mut all: Vec<ActionClass> = self.classes.iter().collect();
            all.push(ActionClass::ExternalSink);
            ActionClasses::from_recorded(Some(&all))
        } else {
            self.classes.clone()
        }
    }
}

/// One hosted tool a model request names, as the caller resolved it against
/// the Registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestedHostedTool {
    /// A hosted tool with a Registry record.
    Registered(HostedToolRecord),
    /// A hosted tool the Registry does not hold. `name` is the request's own
    /// text and is kept only for the receipt.
    Unregistered {
        /// The name the request used.
        name: String,
    },
    /// A provider-side connector to a remote MCP server.
    Connector {
        /// The server the request names.
        server: String,
        /// Whether that server is in the Registry as an MCP backend.
        server_registered: bool,
        /// Whether policy allows this server, by name, as a provider-side
        /// connector.
        allowed_by_name: bool,
        /// The connector's own hosted-tool record, if the Registry has one.
        record: Option<HostedToolRecord>,
    },
}

/// Why a whole model request is refused before policy is asked.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HostedRefusal {
    /// The request names a remote server that is not in the Registry
    /// (`MED-190`).
    #[error("the request names a remote MCP server that is not registered")]
    UnregisteredRemoteServer,
    /// The request names a registered server as a provider-side connector
    /// and policy does not allow that server by name (`MED-192`).
    #[error(
        "a registered MCP server is named as a provider-side connector without a rule that allows it by name"
    )]
    ConnectorNotAllowed,
    /// Policy allows the connector by name but it has no hosted-tool record,
    /// so it has no class and no labels to be decided on.
    #[error("the connector has no hosted-tool record")]
    ConnectorWithoutRecord,
    /// The same registered tool is named more than once.
    #[error("a hosted tool is named more than once")]
    DuplicateTool,
    /// More hosted tools than [`MAX_HOSTED_TOOLS_PER_REQUEST`].
    #[error("the request names too many hosted tools")]
    TooManyTools,
}

/// A kept hosted tool, as policy is asked about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedToolQuestion {
    /// The tool's Registry name.
    pub tool: ToolName,
    /// The classes it is decided on.
    pub classes: ActionClasses,
    /// Whether it is decided under the rules for external sinks.
    pub external_sink: bool,
    /// The taint it is decided on (`MED-198`): the tree's, with what the
    /// hosted tools of this request may read counted in already.
    pub taint: TaintView,
}

/// Policy's answer for one hosted tool on the request that enables it
/// (`MED-195`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedPolicyAnswer {
    /// A call of this tool would be allowed.
    Allow,
    /// A call of this tool would need approval.
    NeedsApproval,
    /// A call of this tool would be denied.
    Deny,
}

/// What a route does with a hosted tool that would need approval
/// (`MED-197`, `MED-199`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalChoice {
    /// Remove the tool and send the request without it.
    #[default]
    StripTool,
    /// Keep the tool and hold the whole request for approval.
    ApproveRequest,
}

/// The route option `hostedToolResults` (`MED-205`, `MED-206`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostedToolResults {
    /// Leave what follows the response to the taint rules.
    #[default]
    Taint,
    /// The first tool call after the response needs approval, whatever its
    /// class.
    HoldNextCall,
}

/// Why a hosted tool does not leave with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StripReason {
    /// It is not in the Registry (`MED-189`).
    Unregistered,
    /// Policy denies it for this caller (`MED-195`).
    PolicyDenied,
    /// A call of its class would need approval (`MED-197`).
    NeedsApproval,
    /// It is an external sink, and the tree holds sensitive data while the
    /// request enables a Zone 3 source (`MED-199`).
    SinkOnSensitiveTree,
}

/// A hosted tool that was removed from the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedTool {
    /// The Registry name, or for an unregistered tool the request's own text.
    pub name: String,
    /// Why it was removed.
    pub reason: StripReason,
}

/// Why the whole request waits for approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalCause {
    /// The hosted tool that caused it.
    pub tool: ToolName,
    /// The rule: [`StripReason::NeedsApproval`] or
    /// [`StripReason::SinkOnSensitiveTree`].
    pub reason: StripReason,
}

/// The hosted tools of one model request, checked against the Registry and
/// ready for policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPlan {
    kept: Vec<HostedToolRecord>,
    stripped: Vec<StrippedTool>,
    tree: TaintView,
    decide_on: TaintView,
    enables_zone3_source: bool,
}

impl HostedPlan {
    /// Checks the hosted tools a request names.
    ///
    /// `tree` is the tree's taint as read from the store.
    ///
    /// # Errors
    /// Returns a [`HostedRefusal`] when the request must be denied as a
    /// whole. Nothing reaches the provider then.
    pub fn for_request(
        requested: Vec<RequestedHostedTool>,
        tree: TaintView,
    ) -> Result<Self, HostedRefusal> {
        if requested.len() > MAX_HOSTED_TOOLS_PER_REQUEST {
            return Err(HostedRefusal::TooManyTools);
        }
        let mut kept: Vec<HostedToolRecord> = Vec::new();
        let mut stripped = Vec::new();
        let mut names = BTreeSet::new();
        for tool in requested {
            let record = match tool {
                RequestedHostedTool::Registered(record) => record,
                RequestedHostedTool::Unregistered { name } => {
                    stripped.push(StrippedTool {
                        name,
                        reason: StripReason::Unregistered,
                    });
                    continue;
                }
                RequestedHostedTool::Connector {
                    server_registered: false,
                    ..
                } => return Err(HostedRefusal::UnregisteredRemoteServer),
                RequestedHostedTool::Connector {
                    allowed_by_name: false,
                    ..
                } => return Err(HostedRefusal::ConnectorNotAllowed),
                RequestedHostedTool::Connector { record: None, .. } => {
                    return Err(HostedRefusal::ConnectorWithoutRecord);
                }
                RequestedHostedTool::Connector {
                    record: Some(record),
                    ..
                } => HostedToolRecord {
                    // Whatever the record calls it, a connector is decided
                    // as one.
                    kind: HostedToolKind::Connector,
                    ..record
                },
            };
            // Two entries under one name could be read differently here and
            // at the provider.
            if !names.insert(record.name.clone()) {
                return Err(HostedRefusal::DuplicateTool);
            }
            kept.push(record);
        }

        let enables_zone3_source = kept.iter().any(HostedToolRecord::is_zone3_source);
        let counted = kept.iter().fold(TaintFlags::CLEAN, |flags, record| {
            let intake = if record.is_zone3_source() {
                UNTRUSTED
            } else {
                TaintFlags::CLEAN
            };
            flags.join(intake).join(record.raises)
        });
        Ok(Self {
            kept,
            stripped,
            tree,
            decide_on: tree.combine(TaintView::Known(counted)),
            enables_zone3_source,
        })
    }

    /// The taint the model call itself is decided on: the tree's flags as
    /// they stand (`MED-200`).
    #[must_use]
    pub const fn model_call_taint(&self) -> TaintView {
        self.tree
    }

    /// The taint every hosted tool of the request is decided on (`MED-198`).
    #[must_use]
    pub const fn hosted_tool_taint(&self) -> TaintView {
        self.decide_on
    }

    /// The tools policy is asked about, in the request's order.
    #[must_use]
    pub fn questions(&self) -> Vec<HostedToolQuestion> {
        self.kept
            .iter()
            .map(|record| self.question(record))
            .collect()
    }

    /// The unregistered tools already removed.
    #[must_use]
    pub fn stripped(&self) -> &[StrippedTool] {
        &self.stripped
    }

    fn question(&self, record: &HostedToolRecord) -> HostedToolQuestion {
        HostedToolQuestion {
            tool: record.name.clone(),
            classes: record.decided_classes(),
            external_sink: record.is_external_sink(),
            taint: self.decide_on,
        }
    }

    /// Settles the request from policy's answer for each kept tool.
    ///
    /// `policy` is asked once about every kept tool. A tool leaves with the
    /// request only on [`HostedPolicyAnswer::Allow`], or under
    /// [`ApprovalChoice::ApproveRequest`] with the whole request held.
    pub fn resolve(
        self,
        choice: ApprovalChoice,
        results: HostedToolResults,
        mut policy: impl FnMut(&HostedToolQuestion) -> HostedPolicyAnswer,
    ) -> HostedDisposition {
        // `MED-199`: a request that can read Zone 3 content on a tree that
        // holds sensitive data must not also carry a way out.
        let sensitive_with_zone3 =
            self.enables_zone3_source && self.decide_on.effective().sensitive_data;
        let mut enabled = Vec::new();
        let mut stripped = self.stripped.clone();
        let mut approval = Vec::new();
        for record in &self.kept {
            let question = self.question(record);
            let answer = policy(&question);
            let reason = match answer {
                HostedPolicyAnswer::Deny => {
                    // Approval cannot lift a denial.
                    stripped.push(StrippedTool {
                        name: record.name.as_str().to_owned(),
                        reason: StripReason::PolicyDenied,
                    });
                    continue;
                }
                HostedPolicyAnswer::NeedsApproval => Some(StripReason::NeedsApproval),
                HostedPolicyAnswer::Allow if sensitive_with_zone3 && question.external_sink => {
                    Some(StripReason::SinkOnSensitiveTree)
                }
                HostedPolicyAnswer::Allow => None,
            };
            match (reason, choice) {
                (None, _) => enabled.push(record.clone()),
                (Some(reason), ApprovalChoice::StripTool) => stripped.push(StrippedTool {
                    name: record.name.as_str().to_owned(),
                    reason,
                }),
                (Some(reason), ApprovalChoice::ApproveRequest) => {
                    approval.push(ApprovalCause {
                        tool: record.name.clone(),
                        reason,
                    });
                    enabled.push(record.clone());
                }
            }
        }
        HostedDisposition {
            enabled,
            stripped,
            approval,
            results,
        }
    }
}

/// What happens to the hosted tools of a model request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct HostedDisposition {
    enabled: Vec<HostedToolRecord>,
    stripped: Vec<StrippedTool>,
    approval: Vec<ApprovalCause>,
    results: HostedToolResults,
}

impl HostedDisposition {
    /// The hosted tools that leave with the request, in the request's order.
    /// When [`Self::needs_approval`] is true they leave only once the request
    /// is approved.
    pub fn enabled(&self) -> impl Iterator<Item = &ToolName> + '_ {
        self.enabled.iter().map(|record| &record.name)
    }

    /// The hosted tools removed from the request, each with the rule that
    /// removed it.
    #[must_use]
    pub fn stripped(&self) -> &[StrippedTool] {
        &self.stripped
    }

    /// Whether the whole request waits for approval.
    #[must_use]
    pub fn needs_approval(&self) -> bool {
        !self.approval.is_empty()
    }

    /// The tools and rules that make the request wait.
    #[must_use]
    pub fn approval_causes(&self) -> &[ApprovalCause] {
        &self.approval
    }

    /// What the response to this request owes, given which hosted tools ran.
    /// `None` when none did.
    ///
    /// A tool the provider reports that did not leave with the request is
    /// still counted: something ran out of sight, whatever its name.
    #[must_use]
    pub fn after_response(&self, used: &HostedUse) -> Option<HostedResultDuty> {
        let mut raise = UNTRUSTED;
        let mut sources = BTreeSet::new();
        match used {
            HostedUse::Reported(names) => {
                for name in names {
                    sources.insert(name.as_str());
                    raise = raise.join(self.labels_of(name));
                }
            }
            HostedUse::CannotTell => {
                for record in &self.enabled {
                    sources.insert(record.name.as_str());
                    raise = raise.join(record.raises);
                }
            }
        }
        if sources.is_empty() {
            return None;
        }
        Some(HostedResultDuty {
            response_zone: DataZone::Zone3,
            raise,
            read_sources: sources
                .into_iter()
                .map(|name| ReadSourceSummary {
                    source: format!("{HOSTED_SOURCE_PREFIX}{name}"),
                    // The gateway never saw the result, so it is Zone 3
                    // whatever the tool's record says it reads.
                    zone: DataZone::Zone3,
                })
                .collect(),
            hold_next_call: self.results == HostedToolResults::HoldNextCall,
        })
    }

    /// The labels of a tool that left with the request. A tool that did not
    /// has no record here, so it is taken to raise everything.
    fn labels_of(&self, name: &ToolName) -> TaintFlags {
        self.enabled
            .iter()
            .find(|record| &record.name == name)
            .map_or(TaintFlags::ALL, |record| record.raises)
    }
}

/// Which hosted tools ran while the provider answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostedUse {
    /// The tools the provider's response says it ran. Empty when it says it
    /// ran none.
    Reported(Vec<ToolName>),
    /// The response does not say, or the route does not take the provider's
    /// word. Every tool that left with the request counts as used.
    CannotTell,
}

/// What the response that follows a hosted tool owes (`MED-202..205`).
///
/// The duties are in force before any of the response is released: the scan
/// runs under Zone 3 rules, the flags are written to the tree, and the hold,
/// if any, is armed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct HostedResultDuty {
    /// The zone the response is scanned under: always Zone 3 (`MED-202`).
    pub response_zone: DataZone,
    /// The flags the response raises on the tree (`MED-203`): always
    /// `untrusted_content`, and the labels of each tool that ran.
    pub raise: TaintFlags,
    /// The tools that ran, for the auditor's list of what the agent has read
    /// (`MED-204`).
    pub read_sources: Vec<ReadSourceSummary>,
    /// Whether the tree's next tool call needs approval (`MED-205`).
    pub hold_next_call: bool,
}

/// The hold table is full, so a hold could not be armed.
///
/// The response that needed the hold must not be released: without the hold
/// the route's `hold_next_call` would not be kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the hosted-tool hold table is full")]
pub struct HoldTableFull;

/// What the hold table says about a tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextToolCall {
    /// No hold is armed for the tree.
    NotHeld,
    /// This is the first tool call after a response that followed a hosted
    /// tool, on a route with `hold_next_call`: it needs approval, whatever
    /// its class.
    NeedsApproval,
}

/// Trees whose next tool call needs approval (`MED-205`).
///
/// One hold per tree. It is taken by the first tool call to ask, and it ends
/// with the tree.
#[derive(Default)]
pub struct HostedHoldTable {
    /// Armed trees, each with the instant its tree ends.
    armed: BTreeMap<Txn, UnixMillis>,
}

impl fmt::Debug for HostedHoldTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedHoldTable")
            .field("armed", &self.armed.len())
            .finish()
    }
}

impl HostedHoldTable {
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            armed: BTreeMap::new(),
        }
    }

    /// Arms the hold of `txn`, before the response is released.
    /// `tree_ends_at` is when the tree itself expires; the hold is dropped
    /// then. Arming a tree that is armed keeps the one hold.
    ///
    /// # Errors
    /// Returns [`HoldTableFull`] when [`MAX_HOSTED_HOLDS`] trees are armed.
    pub fn arm(
        &mut self,
        now: UnixMillis,
        txn: &Txn,
        tree_ends_at: UnixMillis,
    ) -> Result<(), HoldTableFull> {
        if let Some(ends_at) = self.armed.get_mut(txn) {
            *ends_at = (*ends_at).max(tree_ends_at);
            return Ok(());
        }
        if self.armed.len() >= MAX_HOSTED_HOLDS {
            self.armed.retain(|_, ends_at| *ends_at > now);
            if self.armed.len() >= MAX_HOSTED_HOLDS {
                return Err(HoldTableFull);
            }
        }
        self.armed.insert(txn.clone(), tree_ends_at);
        Ok(())
    }

    /// Asks about a tool call of `txn` and takes the tree's hold if one is
    /// armed. Model requests do not ask: the hold is for a tool call.
    pub fn on_tool_call(&mut self, txn: &Txn) -> NextToolCall {
        // A hold is not checked against its tree's end here. A call on a
        // tree that has ended is refused elsewhere, and holding it too
        // loses nothing.
        if self.armed.remove(txn).is_some() {
            NextToolCall::NeedsApproval
        } else {
            NextToolCall::NotHeld
        }
    }

    /// Whether a hold is armed for `txn`.
    #[must_use]
    pub fn is_armed(&self, txn: &Txn) -> bool {
        self.armed.contains_key(txn)
    }

    /// Trees with a hold armed, ended trees not yet dropped included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.armed.len()
    }

    /// Whether no hold is armed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.armed.is_empty()
    }
}
