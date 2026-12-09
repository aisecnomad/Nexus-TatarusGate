//! Per-value provenance in the Engine (`CR-20`): the label-based sink check
//! and the opt-in that lets a tree recover from coarse taint.
//!
//! The Engine derives a [`Provenance`] label for every top-level argument from
//! the tree's `ArgZoneIndex`, the names of nested members included, and a value
//! the index has not seen is untrusted content on a tree whose taint says it
//! has read some. A member that policy reads also gets the zone Cedar reads in
//! `arg_zones`, which is [`Provenance::zone`] of its label, so the two never
//! disagree; a declared member that policy cannot read gets a label and no
//! zone. Two checks read the labels, both after Cedar and the advisor have
//! spoken and before any budget is reserved:
//!
//! - **The sink check.** A call's sinks are the action classes of the target
//!   the Engine forwards it to (the Registry's, and any the enforcement point
//!   added), plus [`SinkClass::Agent`] when that target is an agent. An
//!   argument whose label does not allow one of them is refused with the fixed
//!   reason [`SINK_DENIAL_REASON`] at [`Stage::Authorize`](tatarus_core::Stage),
//!   whatever the tree's taint booleans say. Which sinks a label allows comes
//!   from the bundle's [`SinkPolicy`]; a verified human approval for this exact
//!   request releases the arguments instead, and the release is recorded as a
//!   [`DeclassificationRecord`] that names every argument it released. On a
//!   tree with untrusted content, or for a subject that is not a user, only an
//!   approval the Engine can show a group gave releases anything: the user's
//!   own approval does not (open question C-5).
//! - **The coarse check.** The tree's `tree_taint` stays what policy is given.
//!   With [`CoarseTaintCheck::Required`], the default, the rules read it as it
//!   is. With [`CoarseTaintCheck::PerValueWhenTrusted`], a bundle's opt-in, the
//!   rules read a known `untrusted_content` flag cleared when every argument
//!   the call carries has a trusted label, so a call made of values the user
//!   supplied is not held merely because an earlier call read a web page. The
//!   relaxation is recorded as a declassification by the bundle. An unknown
//!   taint view, a call with no arguments and the `sensitive_data` flag are
//!   never relaxed, and the relaxation reaches the rules alone: the input
//!   policy, the advisor and the permit see carries the tree's own taint, and
//!   whether the user in `sub` may approve is decided from it (C-5).
//!
//! # Configuration and default
//!
//! [`ProvenanceRules::default`] is Cedar-only sinks and the coarse check
//! required: every decision is what it was before this module existed. A
//! deployment opts a bundle in by building the request's
//! [`EngineCallRequest::provenance`](crate::EngineCallRequest::provenance)
//! from the bundle's declared option; `tatarus-policy` does not yet carry the
//! option in the signed bundle, so the adapter is where it is read today.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_core::provenance::{
    Approver, DeclassificationRecord, Provenance, SinkClass, SinkPolicy, SinkSet,
};
use tatarus_core::{DataZone, Namespace, Reason, RuleId, TaintView};
use tatarus_pep::{Target, TargetKind};
use tatarus_policy::Tool;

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

/// An argument whose label refused one of the call's sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkDenial {
    /// The argument, by its declared name.
    pub argument: String,
    /// The first sink of the call, in label order, the label does not allow.
    pub sink: SinkClass,
    /// Every sink of the call the label does not allow; `sink` is the first.
    #[serde(default)]
    pub refused_sinks: SinkSet,
    /// The argument's label.
    pub label: Provenance,
}

/// What the Engine recorded about provenance for one evaluation. Everything in
/// it is safe for a receipt: labels carry no value text.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    /// The label of every top-level argument the call carries, after the
    /// bundle's sink policy: those policy reads, which also have a zone in
    /// `arg_zones`, and the declared members policy does not read, which have
    /// none. Empty when the call was refused before labels were derived.
    pub arguments: BTreeMap<String, Provenance>,
    /// The declassification that cleared `untrusted_content` for the rules,
    /// when the bundle opted in and the call qualified.
    pub coarse_taint_relaxed: Option<DeclassificationRecord>,
    /// The declassification a verified approval made when labels would
    /// otherwise have refused the call's sinks. It names every argument it
    /// released.
    pub sink_declassification: Option<DeclassificationRecord>,
    /// The first label, in argument name order, that refused a sink, when the
    /// call was denied for it.
    pub sink_denial: Option<SinkDenial>,
    /// Every argument whose label refused one of the call's sinks, in name
    /// order, whether the call was denied for them or an approval released
    /// them. Empty when no label refused a sink.
    #[serde(default)]
    pub sink_refusals: Vec<SinkDenial>,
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

/// The sinks a call forwarded to `target` sends its arguments to: the
/// target's action classes, plus [`SinkClass::Agent`] for an agent and
/// [`SinkClass::Model`] for a model.
///
/// The Engine checks the target it forwards, whose classes are the
/// Registry's merged with any the enforcement point added, and whose kind may
/// be stricter than the Registry's, together with [`tool_sinks`]: a label is
/// checked against every sink the arguments can reach.
#[must_use]
pub fn target_sinks(target: &Target) -> SinkSet {
    let kind = match target.kind {
        TargetKind::Agent => Some(SinkClass::Agent),
        TargetKind::Model => Some(SinkClass::Model),
        TargetKind::Tool => None,
    };
    kind.into_iter()
        .chain(target.classes.iter().map(SinkClass::from))
        .collect()
}

/// The declassification that lets the rules read `untrusted_content` cleared,
/// or `None` when the coarse flag stays as the tree's record has it.
///
/// It is made only under [`CoarseTaintCheck::PerValueWhenTrusted`], for a
/// known view whose `untrusted_content` flag is set, and for a call that
/// carries at least one argument and whose every argument, read by policy or
/// not, has a trusted label.
pub(crate) fn coarse_taint_relaxation(
    rules: &ProvenanceRules,
    tree: TaintView,
    labels: &BTreeMap<String, Provenance>,
    namespace: &Namespace,
) -> Option<DeclassificationRecord> {
    let TaintView::Known(flags) = tree else {
        return None;
    };
    if rules.coarse_taint != CoarseTaintCheck::PerValueWhenTrusted
        || !flags.untrusted_content
        || labels.is_empty()
        || !labels.values().all(Provenance::is_trusted)
    {
        return None;
    }
    Some(DeclassificationRecord {
        reason: String::from(
            "coarse untrusted_content taint not applied: every argument carries a trusted label",
        ),
        approver: Approver::Bundle {
            namespace: namespace.clone(),
        },
        from_zone: DataZone::Zone3,
        released_sensitive: BTreeSet::new(),
        origins: labels
            .values()
            .flat_map(|label| label.origins().iter().cloned())
            .collect(),
    })
}

/// What the sink check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SinkCheck {
    /// No label refuses a sink of the call.
    Clear,
    /// Labels refused sinks and a verified approval released every argument
    /// they refused, as the record says.
    Released {
        /// Every refusing argument, in name order.
        refusals: Vec<SinkDenial>,
        /// The release.
        record: DeclassificationRecord,
    },
    /// Labels refused sinks and nothing released them. Never empty.
    Denied(Vec<SinkDenial>),
}

/// Checks every argument's label against the call's sinks. A label that
/// refuses a sink denies the call unless `approvals`, the verified approvals
/// the caller lets release a value, is not empty: then every refusing
/// argument is released, and the release names each of them.
pub(crate) fn check_sinks(
    labels: &BTreeMap<String, Provenance>,
    sinks: &SinkSet,
    approvals: &BTreeSet<RuleId>,
) -> SinkCheck {
    let refusals: Vec<SinkDenial> = labels
        .iter()
        .filter_map(|(argument, label)| {
            let sink = label.check_sinks(sinks.iter()).err()?;
            let refused_sinks = sinks.iter().filter(|s| !label.allows_sink(*s)).collect();
            Some(SinkDenial {
                argument: argument.clone(),
                sink,
                refused_sinks,
                label: label.clone(),
            })
        })
        .collect();
    if refusals.is_empty() {
        return SinkCheck::Clear;
    }
    if approvals.is_empty() {
        return SinkCheck::Denied(refusals);
    }
    let released: Vec<String> = refusals
        .iter()
        .map(|refusal| {
            let sinks: Vec<&str> = refusal
                .refused_sinks
                .iter()
                .map(SinkClass::as_str)
                .collect();
            format!("argument {} to {}", refusal.argument, sinks.join(", "))
        })
        .collect();
    let record = DeclassificationRecord {
        reason: format!(
            "verified human approval for this exact request released {}",
            released.join("; ")
        ),
        approver: Approver::VerifiedApproval {
            rules: approvals.clone(),
        },
        from_zone: refusals.iter().fold(DataZone::Zone1, |zone, refusal| {
            zone.combine(refusal.label.zone())
        }),
        released_sensitive: refusals
            .iter()
            .flat_map(|refusal| refusal.label.sensitive().iter().copied())
            .collect(),
        origins: labels
            .values()
            .flat_map(|label| label.origins().iter().cloned())
            .collect(),
    };
    SinkCheck::Released { refusals, record }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use tatarus_core::provenance::{Origin, SensitiveClass};
    use tatarus_core::{
        ActionClass, ActionClasses, BackendName, DataZone, Effect, TaintFlags, ToolName, TrustTier,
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

    fn rules(ids: &[&str]) -> BTreeSet<RuleId> {
        ids.iter().map(|id| RuleId::parse(id).unwrap()).collect()
    }

    #[test]
    fn the_coarse_flag_is_relaxed_only_under_the_opt_in_and_only_for_trusted_arguments() {
        let labels = trusted_labels();
        let record = coarse_taint_relaxation(&opt_in(), tainted(), &labels, &namespace()).unwrap();
        assert_eq!(
            record.approver,
            Approver::Bundle {
                namespace: namespace()
            }
        );
        assert!(record.origins.contains(&Origin::User));

        // Default rules: unchanged.
        assert_eq!(
            coarse_taint_relaxation(
                &ProvenanceRules::default(),
                tainted(),
                &labels,
                &namespace()
            ),
            None
        );
        // No arguments: nothing carries trusted provenance, unchanged.
        assert_eq!(
            coarse_taint_relaxation(&opt_in(), tainted(), &BTreeMap::new(), &namespace()),
            None
        );
        // Unknown view: unchanged.
        assert_eq!(
            coarse_taint_relaxation(&opt_in(), TaintView::Unknown, &labels, &namespace()),
            None
        );
        // One sensitive argument: unchanged.
        let mut sensitive = labels.clone();
        sensitive
            .get_mut("memo")
            .unwrap()
            .mark_sensitive(SensitiveClass::Secret);
        assert_eq!(
            coarse_taint_relaxation(&opt_in(), tainted(), &sensitive, &namespace()),
            None
        );
        // A clean tree has nothing to relax.
        let clean = TaintView::Known(TaintFlags::CLEAN);
        assert_eq!(
            coarse_taint_relaxation(&opt_in(), clean, &labels, &namespace()),
            None
        );
    }

    #[test]
    fn the_sink_check_names_every_refusing_argument_and_an_approval_releases_them_all() {
        let mut labels = trusted_labels();
        let mut web = Provenance::from_zone(DataZone::Zone3);
        web.apply_sink_policy(&SinkPolicy::strict());
        labels.insert("body".to_owned(), web);
        let mut secret = Provenance::trusted(Origin::User);
        secret.mark_sensitive(SensitiveClass::Secret);
        secret.apply_sink_policy(&SinkPolicy::strict());
        labels.insert("to".to_owned(), secret);
        let sinks: SinkSet = [SinkClass::ExternalSink, SinkClass::InternalRecord]
            .into_iter()
            .collect();
        let SinkCheck::Denied(refusals) = check_sinks(&labels, &sinks, &BTreeSet::new()) else {
            panic!("expected a denial");
        };
        let refused: Vec<(&str, SinkClass)> = refusals
            .iter()
            .map(|refusal| (refusal.argument.as_str(), refusal.sink))
            .collect();
        assert_eq!(
            refused,
            [
                ("body", SinkClass::ExternalSink),
                ("to", SinkClass::ExternalSink)
            ]
        );
        assert_eq!(
            refusals[0].refused_sinks,
            [SinkClass::ExternalSink].into_iter().collect()
        );

        // Every sink a label refuses is named, not only the first.
        let wide: SinkSet = [
            SinkClass::ExternalSink,
            SinkClass::FinancialTransaction,
            SinkClass::InternalRecord,
        ]
        .into_iter()
        .collect();
        let SinkCheck::Denied(refusals) = check_sinks(&labels, &wide, &BTreeSet::new()) else {
            panic!("expected a denial");
        };
        assert_eq!(
            refusals[0].refused_sinks,
            [SinkClass::ExternalSink, SinkClass::FinancialTransaction]
                .into_iter()
                .collect()
        );

        let approvals = rules(&["payments::release"]);
        let SinkCheck::Released { refusals, record } = check_sinks(&labels, &sinks, &approvals)
        else {
            panic!("expected a release");
        };
        assert_eq!(refusals.len(), 2);
        assert_eq!(
            record.approver,
            Approver::VerifiedApproval {
                rules: approvals.clone()
            }
        );
        // The release covers both arguments: the least trusted zone, and every
        // sensitive class any of them carried.
        assert_eq!(record.from_zone, DataZone::Zone3);
        assert!(record.released_sensitive.contains(&SensitiveClass::Secret));
        assert!(record.reason.contains("argument body to external_sink"));
        assert!(record.reason.contains("argument to to external_sink"));

        // Nothing to refuse: no release is recorded even with an approval.
        let internal: SinkSet = [SinkClass::InternalRecord].into_iter().collect();
        assert_eq!(
            check_sinks(&labels, &internal, &approvals),
            SinkCheck::Clear
        );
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

    #[test]
    fn target_sinks_are_the_forwarded_classes_plus_the_target_kind() {
        let mut target = Target {
            kind: TargetKind::Tool,
            classes: ActionClasses::from_recorded(Some(&[
                ActionClass::InternalRecord,
                ActionClass::ExternalSink,
            ])),
            effect: Effect::Additive,
        };
        let sinks = target_sinks(&target);
        assert!(sinks.contains(SinkClass::InternalRecord));
        assert!(sinks.contains(SinkClass::ExternalSink));
        assert!(!sinks.contains(SinkClass::Agent));
        target.kind = TargetKind::Agent;
        assert!(target_sinks(&target).contains(SinkClass::Agent));
        target.kind = TargetKind::Model;
        assert!(target_sinks(&target).contains(SinkClass::Model));
    }
}
