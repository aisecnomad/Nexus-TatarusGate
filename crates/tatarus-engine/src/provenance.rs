//! Per-value provenance in the Engine (`CR-20`): the label-based sink check
//! and the opt-in that lets a tree recover from coarse taint.
//!
//! The Engine derives a [`Provenance`] label for every declared argument from
//! the tree's `ArgZoneIndex` (the zone Cedar reads in `arg_zones` is
//! [`Provenance::zone`], so the two never disagree). Two checks read the
//! labels, both after Cedar and the advisor have spoken and before any budget
//! is reserved:
//!
//! - **The sink check.** A tool's sinks are its Registry action classes, plus
//!   [`SinkClass::Agent`] when the backend is an agent. An argument whose label
//!   does not allow one of them is refused with the fixed reason
//!   [`SINK_DENIAL_REASON`] at [`Stage::Authorize`](tatarus_core::Stage), whatever
//!   the tree's taint booleans say. Which sinks a label allows comes from the
//!   bundle's [`SinkPolicy`]; a verified human approval for this exact request
//!   releases the arguments instead, and the release is recorded as a
//!   [`DeclassificationRecord`].
//! - **The coarse check.** The tree's `tree_taint` stays the upper bound Cedar
//!   reads. With [`CoarseTaintCheck::Required`], the default, it is passed
//!   through unchanged. With [`CoarseTaintCheck::PerValueWhenTrusted`], a
//!   bundle's opt-in, a known `untrusted_content` flag is cleared for Cedar
//!   when every argument the call carries has a trusted label, so a call made
//!   of values the user supplied is not held merely because an earlier call
//!   read a web page. The relaxation is recorded as a declassification by the
//!   bundle. An unknown taint view, a call with no arguments and the
//!   `sensitive_data` flag are never relaxed.
//!
//! # Configuration and default
//!
//! [`ProvenanceRules::default`] is Cedar-only sinks and the coarse check
//! required: every decision is what it was before this module existed. A
//! deployment opts a bundle in by building the request's
//! [`EngineCallRequest::provenance`](crate::EngineCallRequest::provenance)
//! from the bundle's declared option; `tatarus-policy` does not yet carry the
//! option in the signed bundle, so the adapter is where it is read today.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tatarus_core::provenance::{
    Approver, DeclassificationRecord, Provenance, SinkClass, SinkPolicy, SinkSet,
};
use tatarus_core::{Namespace, Reason, TaintFlags, TaintView};
use tatarus_policy::{Tool, VerifiedApprovals};

/// The fixed reason an argument's label refuses a sink: a policy denial, the
/// same the Cedar rules over `arg_zones` give, so a caller cannot tell which
/// of the two checks refused it.
pub const SINK_DENIAL_REASON: Reason = Reason::PolicyDenied;

/// Whether the tree's coarse taint flags are passed to Cedar as they are, or
/// may be relaxed for a call whose arguments all carry trusted labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoarseTaintCheck {
    /// The tree's flags reach Cedar unchanged. The default: a tree that has
    /// read untrusted content stays so for every later call.
    #[default]
    Required,
    /// When the view is known, its `untrusted_content` flag is set, the call
    /// has at least one projected argument and every argument's label is
    /// trusted, Cedar sees the flag cleared and the record carries the
    /// declassification. `sensitive_data` is never relaxed.
    PerValueWhenTrusted,
}

/// What a bundle says about per-value provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceRules {
    /// Which sinks each trust class may reach.
    pub sinks: SinkPolicy,
    /// Whether the coarse taint flags may be relaxed for trusted-only calls.
    pub coarse_taint: CoarseTaintCheck,
}

impl Default for ProvenanceRules {
    /// Cedar-only sinks and the coarse check required: the behaviour before
    /// per-value provenance, until a bundle opts in.
    fn default() -> Self {
        Self {
            sinks: SinkPolicy::cedar_only(),
            coarse_taint: CoarseTaintCheck::Required,
        }
    }
}

impl ProvenanceRules {
    /// The fail-closed opt-in: [`SinkPolicy::strict`] and
    /// [`CoarseTaintCheck::PerValueWhenTrusted`].
    #[must_use]
    pub fn strict_per_value() -> Self {
        Self {
            sinks: SinkPolicy::strict(),
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
        }
    }
}

/// An argument whose label refused the tool's sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDenial {
    /// The argument, by its declared name.
    pub argument: String,
    /// The first sink of the tool, in label order, the label does not allow.
    pub sink: SinkClass,
    /// The argument's label.
    pub label: Provenance,
}

/// What the Engine recorded about provenance for one evaluation. Everything in
/// it is safe for a receipt: labels carry no value text.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    /// The label of each projected argument, after the bundle's sink policy.
    /// Empty when the call was refused before labels were derived.
    pub arguments: BTreeMap<String, Provenance>,
    /// The declassification that cleared `untrusted_content` for Cedar, when
    /// the bundle opted in and the call qualified.
    pub coarse_taint_relaxed: Option<DeclassificationRecord>,
    /// The declassification a verified approval made when a label would
    /// otherwise have refused the sink.
    pub sink_declassification: Option<DeclassificationRecord>,
    /// The label that refused the sink, when the call was denied for it.
    pub sink_denial: Option<SinkDenial>,
}

/// The sinks a call to `tool` sends its arguments to: the Registry's action
/// classes, and [`SinkClass::Agent`] for an agentic backend.
#[must_use]
pub fn tool_sinks(tool: &Tool) -> SinkSet {
    let mut sinks: SinkSet = tool.classes.iter().map(SinkClass::from).collect();
    if tool.agentic {
        sinks = [SinkClass::Agent].into_iter().chain(sinks.iter()).collect();
    }
    sinks
}

/// The taint view Cedar reads, and the declassification that produced it when
/// the coarse flag was relaxed.
pub(crate) fn tree_for_policy(
    rules: &ProvenanceRules,
    tree: TaintView,
    labels: &BTreeMap<String, Provenance>,
    namespace: &Namespace,
) -> (TaintView, Option<DeclassificationRecord>) {
    let TaintView::Known(flags) = tree else {
        return (tree, None);
    };
    if rules.coarse_taint != CoarseTaintCheck::PerValueWhenTrusted
        || !flags.untrusted_content
        || labels.is_empty()
        || !labels.values().all(Provenance::is_trusted)
    {
        return (tree, None);
    }
    let record = DeclassificationRecord {
        reason: String::from(
            "coarse untrusted_content taint not applied: every argument carries a trusted label",
        ),
        approver: Approver::Bundle {
            namespace: namespace.clone(),
        },
        from_zone: tatarus_core::DataZone::Zone3,
        released_sensitive: std::collections::BTreeSet::new(),
        origins: labels
            .values()
            .flat_map(|label| label.origins().iter().cloned())
            .collect(),
    };
    let relaxed = TaintFlags {
        untrusted_content: false,
        sensitive_data: flags.sensitive_data,
    };
    (TaintView::Known(relaxed), Some(record))
}

/// Checks every argument's label against the tool's sinks. A label that
/// refuses a sink denies the call unless a verified approval covers the
/// request, in which case the arguments are released and the release is
/// returned for the record.
///
/// # Errors
/// The first argument, in name order, whose label refuses one of the sinks.
pub(crate) fn check_sinks(
    labels: &BTreeMap<String, Provenance>,
    sinks: &SinkSet,
    approvals: &VerifiedApprovals,
) -> Result<Option<DeclassificationRecord>, Box<SinkDenial>> {
    let mut refused: Option<Box<SinkDenial>> = None;
    for (argument, label) in labels {
        if let Err(sink) = label.check_sinks(sinks.iter()) {
            refused = Some(Box::new(SinkDenial {
                argument: argument.clone(),
                sink,
                label: label.clone(),
            }));
            break;
        }
    }
    let Some(denial) = refused else {
        return Ok(None);
    };
    let rules: std::collections::BTreeSet<_> = approvals.iter().cloned().collect();
    if rules.is_empty() {
        return Err(denial);
    }
    Ok(Some(DeclassificationRecord {
        reason: format!(
            "verified human approval for this exact request released argument {} to sink {}",
            denial.argument,
            denial.sink.as_str()
        ),
        approver: Approver::VerifiedApproval { rules },
        from_zone: denial.label.zone(),
        released_sensitive: denial.label.sensitive().clone(),
        origins: labels
            .values()
            .flat_map(|label| label.origins().iter().cloned())
            .collect(),
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use tatarus_core::provenance::Origin;
    use tatarus_core::{
        ActionClass, ActionClasses, BackendName, DataZone, Effect, RuleId, ToolName, TrustTier,
    };

    use super::*;

    fn namespace() -> Namespace {
        Namespace::parse("payments").unwrap()
    }

    fn opt_in() -> ProvenanceRules {
        ProvenanceRules {
            coarse_taint: CoarseTaintCheck::PerValueWhenTrusted,
            ..ProvenanceRules::default()
        }
    }

    fn tainted() -> TaintView {
        TaintView::Known(TaintFlags {
            untrusted_content: true,
            sensitive_data: true,
        })
    }

    fn trusted_labels() -> BTreeMap<String, Provenance> {
        let mut labels = BTreeMap::new();
        labels.insert("memo".to_owned(), Provenance::trusted(Origin::User));
        labels.insert("amount".to_owned(), Provenance::from_zone(DataZone::Zone2));
        labels
    }

    #[test]
    fn the_coarse_flag_is_relaxed_only_under_the_opt_in_and_only_for_trusted_arguments() {
        let labels = trusted_labels();
        let (view, record) = tree_for_policy(&opt_in(), tainted(), &labels, &namespace());
        assert_eq!(
            view,
            TaintView::Known(TaintFlags {
                untrusted_content: false,
                sensitive_data: true,
            })
        );
        let record = record.unwrap();
        assert_eq!(
            record.approver,
            Approver::Bundle {
                namespace: namespace()
            }
        );
        assert!(record.origins.contains(&Origin::User));

        // Default rules: unchanged.
        assert_eq!(
            tree_for_policy(
                &ProvenanceRules::default(),
                tainted(),
                &labels,
                &namespace()
            ),
            (tainted(), None)
        );
        // No arguments: nothing carries trusted provenance, unchanged.
        assert_eq!(
            tree_for_policy(&opt_in(), tainted(), &BTreeMap::new(), &namespace()),
            (tainted(), None)
        );
        // Unknown view: unchanged.
        assert_eq!(
            tree_for_policy(&opt_in(), TaintView::Unknown, &labels, &namespace()),
            (TaintView::Unknown, None)
        );
        // One sensitive argument: unchanged.
        let mut sensitive = labels.clone();
        sensitive
            .get_mut("memo")
            .unwrap()
            .mark_sensitive(tatarus_core::provenance::SensitiveClass::Secret);
        assert_eq!(
            tree_for_policy(&opt_in(), tainted(), &sensitive, &namespace()),
            (tainted(), None)
        );
        // A clean tree has nothing to relax.
        let clean = TaintView::Known(TaintFlags::CLEAN);
        assert_eq!(
            tree_for_policy(&opt_in(), clean, &labels, &namespace()),
            (clean, None)
        );
    }

    #[test]
    fn the_sink_check_names_the_first_refusing_argument_and_an_approval_releases_it() {
        let mut labels = trusted_labels();
        let mut web = Provenance::from_zone(DataZone::Zone3);
        web.apply_sink_policy(&SinkPolicy::strict());
        labels.insert("body".to_owned(), web);
        let sinks: SinkSet = [SinkClass::ExternalSink, SinkClass::InternalRecord]
            .into_iter()
            .collect();
        let denial = check_sinks(&labels, &sinks, &VerifiedApprovals::none()).unwrap_err();
        assert_eq!(denial.argument, "body");
        assert_eq!(denial.sink, SinkClass::ExternalSink);

        let rule = RuleId::parse("payments::release").unwrap();
        let approvals = VerifiedApprovals::from_verified_assertions([rule.clone()]);
        let released = check_sinks(&labels, &sinks, &approvals).unwrap().unwrap();
        assert_eq!(
            released.approver,
            Approver::VerifiedApproval {
                rules: [rule].into_iter().collect()
            }
        );
        assert_eq!(released.from_zone, DataZone::Zone3);

        // Nothing to refuse: no release is recorded even with an approval.
        let internal: SinkSet = [SinkClass::InternalRecord].into_iter().collect();
        assert_eq!(check_sinks(&labels, &internal, &approvals), Ok(None));
    }

    #[test]
    fn tool_sinks_are_the_classes_plus_agent_for_an_agent() {
        let mut tool = Tool {
            namespace: namespace(),
            backend: BackendName::parse("stripe-mcp").unwrap(),
            name: ToolName::parse("issue_refund").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::Additive,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        };
        let sinks = tool_sinks(&tool);
        assert!(sinks.contains(SinkClass::FinancialTransaction));
        assert!(!sinks.contains(SinkClass::Agent));
        tool.agentic = true;
        assert!(tool_sinks(&tool).contains(SinkClass::Agent));
        // A tool with no recorded class is in every high-impact sink.
        tool.classes = ActionClasses::from_recorded(None);
        let sinks = tool_sinks(&tool);
        for class in ActionClass::HIGH_IMPACT {
            assert!(sinks.contains(SinkClass::from(class)));
        }
    }
}
