//! Semantic approval: blast-radius estimation, reversibility classification,
//! and risk-aware approval policy (T-013).
//!
//! Replaces binary approve/deny with a graduated model:
//!
//! - **Blast radius** measures how many users and resources a tool call
//!   affects, and how sensitive the data is.
//! - **Reversibility** classifies whether the operation can be undone.
//! - **Semantic policy** combines the two to decide whether a call can be
//!   auto-approved, needs standard approval, requires escalated multi-party
//!   approval, or must be denied outright.
//!
//! # Design
//!
//! No ambient I/O, no panics, no `unsafe`. Every type is `Serialize`,
//! `Deserialize`, `Debug`, `Clone`, `PartialEq`, `Eq`.

use serde::{Deserialize, Serialize};
use tatarus_core::{ActionClass, ActionClasses, Effect};

// ---------------------------------------------------------------------------
// Blast-radius scale
// ---------------------------------------------------------------------------

/// Ordered scale of how many entities an operation affects.
///
/// The ordering is `None < Single < Team < Tenant < Global`, so that
/// `max(affected_users, affected_resources)` gives the overall scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum BlastRadiusScale {
    /// No external effect (pure read, local computation).
    None = 0,
    /// One user or one resource.
    Single = 1,
    /// A team or a bounded group.
    Team = 2,
    /// An entire tenant / organisation.
    Tenant = 3,
    /// Every tenant, the platform itself.
    Global = 4,
}

impl BlastRadiusScale {
    /// All variants in ascending order, for iteration.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Single,
        Self::Team,
        Self::Tenant,
        Self::Global,
    ];
}

// ---------------------------------------------------------------------------
// Data sensitivity
// ---------------------------------------------------------------------------

/// How sensitive the data the operation touches is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DataSensitivity {
    /// Publicly available data.
    Public = 0,
    /// Internal / company-confidential but not regulated.
    Internal = 1,
    /// Confidential: PII, financial, health.
    Confidential = 2,
    /// Restricted: credentials, encryption keys, audit-critical.
    Restricted = 3,
}

// ---------------------------------------------------------------------------
// Blast radius
// ---------------------------------------------------------------------------

/// The measured blast radius of a single tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadius {
    /// How many users are affected.
    pub affected_users: BlastRadiusScale,
    /// How many resources are affected.
    pub affected_resources: BlastRadiusScale,
    /// How sensitive the data touched by the call is.
    pub data_sensitivity: DataSensitivity,
}

impl BlastRadius {
    /// The overall scope: the larger of users and resources.
    #[must_use]
    pub fn scope(&self) -> BlastRadiusScale {
        std::cmp::max(self.affected_users, self.affected_resources)
    }
}

// ---------------------------------------------------------------------------
// Reversibility
// ---------------------------------------------------------------------------

/// Whether the operation can be undone after execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reversibility {
    /// The operation can be fully undone.
    FullyReversible {
        /// How the undo is performed (e.g. "soft-delete restore", "git revert").
        undo_mechanism: String,
    },
    /// Some effects can be undone, others cannot.
    PartiallyReversible {
        /// The parts that can be rolled back.
        reversible_parts: Vec<String>,
        /// The parts that cannot.
        irreversible_parts: Vec<String>,
    },
    /// The operation cannot be undone (e.g. sent email, deleted data).
    Irreversible {
        /// Why it cannot be reversed.
        reason: String,
    },
}

impl Reversibility {
    /// Whether the operation is safe for automatic approval (fully reversible).
    #[must_use]
    pub fn is_safe_to_auto_approve(&self) -> bool {
        matches!(self, Self::FullyReversible { .. })
    }
}

// ---------------------------------------------------------------------------
// Approval requirement (the output of policy evaluation)
// ---------------------------------------------------------------------------

/// What the semantic policy decided for a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalRequirement {
    /// Low blast radius + fully reversible → no human approval needed.
    AutoApprove,
    /// Normal approval flow.
    StandardApproval {
        /// How many distinct approvers are needed.
        approvers_needed: u8,
    },
    /// High blast radius or irreversible: extra approvers and justification.
    EscalatedApproval {
        /// How many distinct approvers are needed.
        approvers_needed: u8,
        /// Why escalation was triggered.
        reason: String,
    },
    /// Too dangerous even with approval.
    DenyWithoutApproval {
        /// Why the operation is denied outright.
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Semantic approval policy
// ---------------------------------------------------------------------------

/// A configurable policy that maps blast radius + reversibility to an
/// [`ApprovalRequirement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticApprovalPolicy {
    /// Auto-approve operations whose scope is at most this AND that are fully
    /// reversible.
    pub auto_approve_threshold: BlastRadiusScale,
    /// Escalate operations whose scope exceeds this (require extra approvers).
    pub escalation_threshold: BlastRadiusScale,
}

impl SemanticApprovalPolicy {
    /// A conservative default: auto-approve only scope-None, escalate from
    /// Tenant upward.
    ///
    /// The escalation threshold is exclusive (see
    /// [`evaluate`](Self::evaluate)), so "from Tenant upward" is the value
    /// `Team`: a scope above Team escalates.
    pub const DEFAULT: Self = Self {
        auto_approve_threshold: BlastRadiusScale::None,
        escalation_threshold: BlastRadiusScale::Team,
    };

    /// Evaluate a request against this policy.
    #[must_use]
    pub fn evaluate(
        &self,
        blast_radius: &BlastRadius,
        reversibility: &Reversibility,
    ) -> ApprovalRequirement {
        let scope = blast_radius.scope();

        // Restricted data touching Global scope is too dangerous.
        if scope >= BlastRadiusScale::Global
            && blast_radius.data_sensitivity >= DataSensitivity::Restricted
        {
            return ApprovalRequirement::DenyWithoutApproval {
                reason: "global scope on restricted data".into(),
            };
        }

        // Auto-approve: low scope + fully reversible + not restricted data.
        if scope <= self.auto_approve_threshold
            && reversibility.is_safe_to_auto_approve()
            && blast_radius.data_sensitivity < DataSensitivity::Restricted
        {
            return ApprovalRequirement::AutoApprove;
        }

        // Escalated: scope beyond threshold, or irreversible, or restricted data.
        if scope > self.escalation_threshold
            || matches!(reversibility, Reversibility::Irreversible { .. })
            || blast_radius.data_sensitivity >= DataSensitivity::Restricted
        {
            let reason = if scope > self.escalation_threshold {
                format!(
                    "scope {scope:?} exceeds escalation threshold {:?}",
                    self.escalation_threshold
                )
            } else if matches!(reversibility, Reversibility::Irreversible { .. }) {
                "operation is irreversible".into()
            } else {
                "restricted data sensitivity".into()
            };
            let base_approvers: u8 = if scope >= BlastRadiusScale::Global {
                3
            } else {
                2
            };
            return ApprovalRequirement::EscalatedApproval {
                approvers_needed: base_approvers,
                reason,
            };
        }

        // Standard approval.
        ApprovalRequirement::StandardApproval {
            approvers_needed: 1,
        }
    }
}

// ---------------------------------------------------------------------------
// Blast-radius estimator trait + default implementation
// ---------------------------------------------------------------------------

/// Estimates the blast radius and reversibility of a tool call from its
/// metadata.
pub trait BlastRadiusEstimator {
    /// Estimate the blast radius given tool name, action classes, and arguments.
    fn estimate(
        &self,
        tool: &str,
        action_classes: &[String],
        arguments: &serde_json::Value,
    ) -> (BlastRadius, Reversibility);
}

/// The default estimator.
///
/// [`DefaultEstimator::estimate_registered`] is the entry to use: it reads the
/// action classes and the effect that the Registry signed for the tool. The
/// [`BlastRadiusEstimator`] implementation takes class names as text, for a
/// caller that has no more than that, and reads them in this order:
///
/// 1. A name spelled exactly as a Registry action class (`financial_transaction`,
///    `external_sink`, ...) is that class, with no effect stated.
/// 2. Any other name is read by keyword: what it says about the effect
///    (`read`, `write`, `delete`, `admin`, `global`, ...) and about the data
///    (`credential`, `pii`, `internal`, ...).
/// 3. A name that says neither, and a list in which nothing states an effect,
///    is not known to be harmless.
///
/// Whatever is not stated is read as the dangerous case, as everywhere else
/// in the workspace (`tatarus_core::action`): an unstated effect is
/// destructive, and an unrecognised class reaches a whole tenant and
/// restricted data. An estimate
/// is therefore never "read-only" because a name was not understood.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultEstimator;

/// What one class contributes to an estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClassReading {
    /// How far a write in this class reaches.
    scale: BlastRadiusScale,
    /// The data the class touches.
    sensitivity: DataSensitivity,
    /// What the class says the call does. `None` only for a name that
    /// describes the data and not the effect (`pii`, `internal`): such a name
    /// has no say in the effect.
    effect: Option<Effect>,
    /// Whether a write in this class leaves the system and cannot be called
    /// back by undoing a record: money moved, a message sent, code run.
    escapes: bool,
}

/// The reading of a class nobody described: it reaches the tenant and
/// restricted data, and its effect, not being stated, is the most dangerous
/// one.
///
/// This is no more lenient than any Registry class in any respect, because
/// the Registry reads a tool with no recorded class as every high-impact
/// class ([`ActionClasses::most_dangerous`]). A name this estimator does not
/// know must not earn a lighter requirement than `code_execution` would.
const UNRECOGNISED: ClassReading = ClassReading {
    scale: BlastRadiusScale::Tenant,
    sensitivity: DataSensitivity::Restricted,
    effect: Some(Effect::MOST_DANGEROUS),
    escapes: true,
};

/// The Registry's six classes, by the names the Registry signs.
const REGISTRY_CLASSES: [ActionClass; 6] = [
    ActionClass::CodeExecution,
    ActionClass::FinancialTransaction,
    ActionClass::ProductionFilesystem,
    ActionClass::ProductionDatabase,
    ActionClass::ExternalSink,
    ActionClass::InternalRecord,
];

impl DefaultEstimator {
    /// How far a write in a Registry class reaches and what data it touches.
    const fn registered(class: ActionClass) -> ClassReading {
        let (scale, sensitivity, escapes) = match class {
            // Code that runs can reach whatever its runtime can, credentials
            // included, and cannot be un-run.
            ActionClass::CodeExecution => {
                (BlastRadiusScale::Tenant, DataSensitivity::Restricted, true)
            }
            ActionClass::FinancialTransaction => (
                BlastRadiusScale::Single,
                DataSensitivity::Confidential,
                true,
            ),
            ActionClass::ProductionFilesystem | ActionClass::ProductionDatabase => {
                (BlastRadiusScale::Team, DataSensitivity::Confidential, false)
            }
            ActionClass::ExternalSink => (
                BlastRadiusScale::Single,
                DataSensitivity::Confidential,
                true,
            ),
            ActionClass::InternalRecord => {
                (BlastRadiusScale::Single, DataSensitivity::Internal, false)
            }
        };
        ClassReading {
            scale,
            sensitivity,
            effect: None,
            escapes,
        }
    }

    /// Reads one class name. `None` when the name says nothing this estimator
    /// understands.
    fn read_name(class: &str) -> Option<ClassReading> {
        if let Some(registered) = REGISTRY_CLASSES.iter().find(|c| c.as_str() == class) {
            // A class name carries no effect. Not stated is destructive.
            return Some(ClassReading {
                effect: Some(Effect::MOST_DANGEROUS),
                ..Self::registered(*registered)
            });
        }
        let lower = class.to_ascii_lowercase();
        // A keyword that makes the estimate stricter is matched anywhere in
        // the name. The one that makes it laxer, `read`, must be a whole word:
        // `thread_pool` and `spreadsheet_export` do not say "read-only".
        let says_read = lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "read" || word == "readonly");
        let wide = lower.contains("admin") || lower.contains("global");
        let destroys = lower.contains("delete") || lower.contains("destroy");
        let writes =
            lower.contains("write") || lower.contains("update") || lower.contains("create");
        let effect = if wide || destroys {
            Some(Effect::Destructive)
        } else if writes {
            Some(Effect::Additive)
        } else if says_read {
            Some(Effect::ReadOnly)
        } else {
            None
        };
        let sensitivity = if lower.contains("secret")
            || lower.contains("credential")
            || lower.contains("key")
        {
            Some(DataSensitivity::Restricted)
        } else if lower.contains("pii") || lower.contains("personal") || lower.contains("health") {
            Some(DataSensitivity::Confidential)
        } else if lower.contains("internal") {
            Some(DataSensitivity::Internal)
        } else {
            None
        };
        if effect.is_none() && sensitivity.is_none() {
            return None;
        }
        let scale = if lower.contains("global") {
            BlastRadiusScale::Global
        } else if lower.contains("admin") {
            BlastRadiusScale::Tenant
        } else {
            BlastRadiusScale::Single
        };
        Some(ClassReading {
            scale,
            sensitivity: sensitivity.unwrap_or(DataSensitivity::Public),
            effect,
            escapes: false,
        })
    }

    fn estimate_scope_from_arguments(arguments: &serde_json::Value) -> BlastRadiusScale {
        // Heuristic: if arguments contain array fields, the scope may be wider.
        if let Some(obj) = arguments.as_object() {
            for (_key, val) in obj {
                if let Some(arr) = val.as_array()
                    && arr.len() > 10
                {
                    return BlastRadiusScale::Team;
                }
            }
        }
        BlastRadiusScale::Single
    }

    /// Puts the readings of a tool's classes together under one effect.
    fn combine(
        readings: &[ClassReading],
        effect: Effect,
        arguments: &serde_json::Value,
    ) -> (BlastRadius, Reversibility) {
        let sensitivity = readings
            .iter()
            .map(|r| r.sensitivity)
            .max()
            .unwrap_or(DataSensitivity::Restricted);
        if !effect.is_write() {
            return (
                BlastRadius {
                    affected_users: BlastRadiusScale::None,
                    affected_resources: BlastRadiusScale::None,
                    data_sensitivity: sensitivity,
                },
                Reversibility::FullyReversible {
                    undo_mechanism: "read-only, no mutation".into(),
                },
            );
        }
        let class_scale = readings
            .iter()
            .map(|r| r.scale)
            .max()
            .unwrap_or(BlastRadiusScale::Tenant);
        let scale = std::cmp::max(class_scale, Self::estimate_scope_from_arguments(arguments));
        let reversibility = if effect == Effect::Destructive {
            Reversibility::Irreversible {
                reason: "the call removes or overwrites state, or its effect is not stated".into(),
            }
        } else if readings.iter().any(|r| r.escapes) {
            Reversibility::Irreversible {
                reason: "the effect leaves the system and cannot be called back".into(),
            }
        } else {
            Reversibility::PartiallyReversible {
                reversible_parts: vec!["data mutation".into()],
                irreversible_parts: vec!["side effects (notifications, logs)".into()],
            }
        };
        (
            BlastRadius {
                affected_users: scale,
                affected_resources: scale,
                data_sensitivity: sensitivity,
            },
            reversibility,
        )
    }

    /// Estimates a call to a tool from what the Registry signed for it: its
    /// action classes and its effect.
    ///
    /// Build both with [`ActionClasses::from_recorded`] and
    /// [`Effect::from_recorded`], which read a missing value as the dangerous
    /// one. A read-only call affects nothing and can be undone trivially. A
    /// write reaches as far as its widest class, and is irreversible when the
    /// effect is destructive or when one of its classes moves money, sends
    /// data out or runs code.
    #[must_use]
    pub fn estimate_registered(
        classes: &ActionClasses,
        effect: Effect,
        arguments: &serde_json::Value,
    ) -> (BlastRadius, Reversibility) {
        let readings: Vec<ClassReading> = classes.iter().map(Self::registered).collect();
        Self::combine(&readings, effect, arguments)
    }
}

impl BlastRadiusEstimator for DefaultEstimator {
    fn estimate(
        &self,
        _tool: &str,
        action_classes: &[String],
        arguments: &serde_json::Value,
    ) -> (BlastRadius, Reversibility) {
        let mut readings = Vec::with_capacity(action_classes.len().max(1));
        for class in action_classes {
            readings.push(Self::read_name(class).unwrap_or(UNRECOGNISED));
        }
        if readings.is_empty() {
            // No class at all is a tool nobody classified.
            readings.push(UNRECOGNISED);
        }
        // The most dangerous effect that any class states. One unrecognised
        // name, or one Registry class (whose effect a name cannot carry),
        // among names that say "read" is enough to make the call a write. A
        // list in which no class states an effect is read the same way.
        let stated = |effect: Effect| readings.iter().any(|r| r.effect == Some(effect));
        let effect = if stated(Effect::Destructive) {
            Effect::Destructive
        } else if stated(Effect::Additive) {
            Effect::Additive
        } else if stated(Effect::ReadOnly) {
            Effect::ReadOnly
        } else {
            Effect::MOST_DANGEROUS
        };
        Self::combine(&readings, effect, arguments)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blast_radius_scale_ordering() {
        assert!(BlastRadiusScale::None < BlastRadiusScale::Single);
        assert!(BlastRadiusScale::Single < BlastRadiusScale::Team);
        assert!(BlastRadiusScale::Team < BlastRadiusScale::Tenant);
        assert!(BlastRadiusScale::Tenant < BlastRadiusScale::Global);
    }

    #[test]
    fn data_sensitivity_ordering() {
        assert!(DataSensitivity::Public < DataSensitivity::Internal);
        assert!(DataSensitivity::Internal < DataSensitivity::Confidential);
        assert!(DataSensitivity::Confidential < DataSensitivity::Restricted);
    }

    #[test]
    fn blast_radius_scope_takes_maximum() {
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Single,
            affected_resources: BlastRadiusScale::Team,
            data_sensitivity: DataSensitivity::Public,
        };
        assert_eq!(br.scope(), BlastRadiusScale::Team);

        let br2 = BlastRadius {
            affected_users: BlastRadiusScale::Tenant,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Public,
        };
        assert_eq!(br2.scope(), BlastRadiusScale::Tenant);
    }

    #[test]
    fn reversibility_auto_approve_only_fully_reversible() {
        let fully = Reversibility::FullyReversible {
            undo_mechanism: "undo".into(),
        };
        assert!(fully.is_safe_to_auto_approve());

        let partial = Reversibility::PartiallyReversible {
            reversible_parts: vec!["a".into()],
            irreversible_parts: vec!["b".into()],
        };
        assert!(!partial.is_safe_to_auto_approve());

        let irreversible = Reversibility::Irreversible {
            reason: "gone".into(),
        };
        assert!(!irreversible.is_safe_to_auto_approve());
    }

    #[test]
    fn policy_auto_approves_low_scope_reversible() {
        let policy = SemanticApprovalPolicy {
            auto_approve_threshold: BlastRadiusScale::Single,
            escalation_threshold: BlastRadiusScale::Tenant,
        };
        let br = BlastRadius {
            affected_users: BlastRadiusScale::None,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Public,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "restore".into(),
        };
        assert_eq!(policy.evaluate(&br, &rev), ApprovalRequirement::AutoApprove);
    }

    #[test]
    fn policy_standard_approval_for_mid_scope() {
        let policy = SemanticApprovalPolicy::DEFAULT;
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Team,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Internal,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "rollback".into(),
        };
        assert_eq!(
            policy.evaluate(&br, &rev),
            ApprovalRequirement::StandardApproval {
                approvers_needed: 1
            }
        );
    }

    #[test]
    fn policy_escalates_beyond_threshold() {
        let policy = SemanticApprovalPolicy {
            auto_approve_threshold: BlastRadiusScale::None,
            escalation_threshold: BlastRadiusScale::Team,
        };
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Tenant,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Public,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "revert".into(),
        };
        let result = policy.evaluate(&br, &rev);
        assert!(matches!(
            result,
            ApprovalRequirement::EscalatedApproval {
                approvers_needed: 2,
                ..
            }
        ));
    }

    #[test]
    fn policy_escalates_irreversible_operations() {
        let policy = SemanticApprovalPolicy::DEFAULT;
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Single,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Public,
        };
        let rev = Reversibility::Irreversible {
            reason: "email sent".into(),
        };
        let result = policy.evaluate(&br, &rev);
        assert!(matches!(
            result,
            ApprovalRequirement::EscalatedApproval {
                approvers_needed: 2,
                ..
            }
        ));
    }

    #[test]
    fn policy_denies_global_restricted() {
        let policy = SemanticApprovalPolicy::DEFAULT;
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Global,
            affected_resources: BlastRadiusScale::Global,
            data_sensitivity: DataSensitivity::Restricted,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "n/a".into(),
        };
        let result = policy.evaluate(&br, &rev);
        assert!(matches!(
            result,
            ApprovalRequirement::DenyWithoutApproval { .. }
        ));
    }

    #[test]
    fn policy_does_not_auto_approve_restricted_data() {
        let policy = SemanticApprovalPolicy {
            auto_approve_threshold: BlastRadiusScale::Global,
            escalation_threshold: BlastRadiusScale::Global,
        };
        let br = BlastRadius {
            affected_users: BlastRadiusScale::None,
            affected_resources: BlastRadiusScale::None,
            data_sensitivity: DataSensitivity::Restricted,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "restore".into(),
        };
        let result = policy.evaluate(&br, &rev);
        // Restricted data should escalate, not auto-approve.
        assert!(!matches!(result, ApprovalRequirement::AutoApprove));
    }

    #[test]
    fn default_estimator_read_only_is_safe() {
        let est = DefaultEstimator;
        let (br, rev) = est.estimate(
            "get_user",
            &["read-only".into()],
            &serde_json::json!({"id": 1}),
        );
        assert_eq!(br.scope(), BlastRadiusScale::None);
        assert!(rev.is_safe_to_auto_approve());
    }

    #[test]
    fn default_estimator_delete_is_irreversible() {
        let est = DefaultEstimator;
        let (br, rev) = est.estimate(
            "delete_records",
            &["delete".into()],
            &serde_json::json!({"ids": [1, 2, 3]}),
        );
        assert!(br.scope() >= BlastRadiusScale::Single);
        assert!(!rev.is_safe_to_auto_approve());
        assert!(matches!(rev, Reversibility::Irreversible { .. }));
    }

    #[test]
    fn default_estimator_admin_is_high_scope() {
        let est = DefaultEstimator;
        let (br, rev) = est.estimate(
            "set_global_policy",
            &["admin".into()],
            &serde_json::json!({}),
        );
        assert!(br.scope() >= BlastRadiusScale::Tenant);
        assert!(matches!(rev, Reversibility::Irreversible { .. }));
    }

    #[test]
    fn default_estimator_write_is_partially_reversible() {
        let est = DefaultEstimator;
        let (_br, rev) = est.estimate(
            "update_profile",
            &["write".into()],
            &serde_json::json!({"name": "new"}),
        );
        assert!(matches!(rev, Reversibility::PartiallyReversible { .. }));
    }

    #[test]
    fn default_estimator_large_array_bumps_scope() {
        let est = DefaultEstimator;
        let ids: Vec<i32> = (0..20).collect();
        let (br, _rev) = est.estimate(
            "batch_update",
            &["write".into()],
            &serde_json::json!({"targets": ids}),
        );
        assert!(br.scope() >= BlastRadiusScale::Team);
    }

    #[test]
    fn default_estimator_credential_class_is_restricted() {
        let est = DefaultEstimator;
        let (br, _rev) = est.estimate(
            "rotate_key",
            &["write".into(), "credential".into()],
            &serde_json::json!({}),
        );
        assert_eq!(br.data_sensitivity, DataSensitivity::Restricted);
    }

    #[test]
    fn policy_global_scope_gets_three_approvers() {
        let policy = SemanticApprovalPolicy {
            auto_approve_threshold: BlastRadiusScale::None,
            escalation_threshold: BlastRadiusScale::Team,
        };
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Global,
            affected_resources: BlastRadiusScale::Global,
            data_sensitivity: DataSensitivity::Confidential,
        };
        let rev = Reversibility::FullyReversible {
            undo_mechanism: "revert".into(),
        };
        let result = policy.evaluate(&br, &rev);
        assert!(matches!(
            result,
            ApprovalRequirement::EscalatedApproval {
                approvers_needed: 3,
                ..
            }
        ));
    }

    #[test]
    fn serde_round_trip_blast_radius() {
        let br = BlastRadius {
            affected_users: BlastRadiusScale::Team,
            affected_resources: BlastRadiusScale::Tenant,
            data_sensitivity: DataSensitivity::Confidential,
        };
        let json = serde_json::to_string(&br).expect("serialize");
        let back: BlastRadius = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(br, back);
    }

    #[test]
    fn serde_round_trip_reversibility() {
        let cases = vec![
            Reversibility::FullyReversible {
                undo_mechanism: "git revert".into(),
            },
            Reversibility::PartiallyReversible {
                reversible_parts: vec!["data".into()],
                irreversible_parts: vec!["notifications".into()],
            },
            Reversibility::Irreversible {
                reason: "email sent".into(),
            },
        ];
        for rev in cases {
            let json = serde_json::to_string(&rev).expect("serialize");
            let back: Reversibility = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(rev, back);
        }
    }

    #[test]
    fn serde_round_trip_policy() {
        let policy = SemanticApprovalPolicy::DEFAULT;
        let json = serde_json::to_string(&policy).expect("serialize");
        let back: SemanticApprovalPolicy = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(policy, back);
    }
    // ----- T-013 review findings (PR #233) -----

    fn names(classes: &[&str]) -> Vec<String> {
        classes.iter().map(|c| (*c).to_owned()).collect()
    }

    fn decide(classes: &[&str]) -> ApprovalRequirement {
        let (radius, reversibility) =
            DefaultEstimator.estimate("tool", &names(classes), &serde_json::json!({}));
        SemanticApprovalPolicy::DEFAULT.evaluate(&radius, &reversibility)
    }

    // The estimator matched keywords and none of the Registry's own class
    // names contains one, so every registered tool was "read-only": a refund
    // and an outbound message were approved with no human.
    #[test]
    fn no_registry_action_class_is_auto_approved_by_name() {
        for class in REGISTRY_CLASSES {
            let decision = decide(&[class.as_str()]);
            assert!(
                !matches!(decision, ApprovalRequirement::AutoApprove),
                "{class}: {decision:?}"
            );
        }
        for class in ActionClass::HIGH_IMPACT {
            assert!(
                matches!(
                    decide(&[class.as_str()]),
                    ApprovalRequirement::EscalatedApproval { .. }
                ),
                "{class}"
            );
        }
    }

    #[test]
    fn the_registry_class_list_is_every_action_class() {
        // `HIGH_IMPACT` and the one class that is not: a seventh class added
        // to `ActionClass` must be given a reading here.
        let mut all: Vec<ActionClass> = ActionClass::HIGH_IMPACT.to_vec();
        all.push(ActionClass::InternalRecord);
        all.sort();
        let mut listed = REGISTRY_CLASSES.to_vec();
        listed.sort();
        assert_eq!(listed, all);
    }

    #[test]
    fn an_unrecognised_class_or_no_class_is_never_auto_approved() {
        for classes in [
            &[][..],
            &["frobnicate"],
            &[""],
            &["Financial_Transaction"],
            &["read", "frobnicate"],
            &["read", "external_sink"],
            // Says what the data is and nothing about the effect.
            &["pii"],
        ] {
            let (radius, reversibility) =
                DefaultEstimator.estimate("tool", &names(classes), &serde_json::json!({}));
            assert!(
                matches!(reversibility, Reversibility::Irreversible { .. }),
                "{classes:?}"
            );
            assert!(radius.scope() >= BlastRadiusScale::Single, "{classes:?}");
            assert!(
                matches!(
                    SemanticApprovalPolicy::DEFAULT.evaluate(&radius, &reversibility),
                    ApprovalRequirement::EscalatedApproval { .. }
                ),
                "{classes:?}"
            );
        }
        let (radius, _) =
            DefaultEstimator.estimate("tool", &names(&["frobnicate"]), &serde_json::json!({}));
        assert_eq!(radius.scope(), BlastRadiusScale::Tenant);
    }

    /// The Registry reads a tool with no class as every high-impact class. A
    /// name the estimator does not know is the same case reached by text, so
    /// its reading may not be lighter than any Registry class in any respect.
    #[test]
    fn an_unrecognised_class_is_read_no_more_leniently_than_any_registry_class() {
        for class in REGISTRY_CLASSES {
            let known = DefaultEstimator::registered(class);
            assert!(UNRECOGNISED.scale >= known.scale, "{class:?}");
            assert!(UNRECOGNISED.sensitivity >= known.sensitivity, "{class:?}");
            assert!(UNRECOGNISED.escapes || !known.escapes, "{class:?}");
        }
        assert_eq!(UNRECOGNISED.effect, Some(Effect::MOST_DANGEROUS));
    }

    /// An unknown class beside a global one is decided as `code_execution`
    /// beside it would be: restricted data at global scope is denied, not
    /// sent to three approvers.
    #[test]
    fn an_unrecognised_class_at_global_scope_is_denied_as_code_execution_is() {
        let with_known = decide(&["global_write", "code_execution"]);
        assert!(matches!(
            with_known,
            ApprovalRequirement::DenyWithoutApproval { .. }
        ));
        for unknown in ["frobnicate", "", "Code_Execution"] {
            assert_eq!(
                decide(&["global_write", unknown]),
                with_known,
                "{unknown:?}"
            );
        }
        let (radius, _) =
            DefaultEstimator.estimate("tool", &names(&["frobnicate"]), &serde_json::json!({}));
        assert_eq!(radius.data_sensitivity, DataSensitivity::Restricted);
    }

    /// A name that says both how far a call reaches and that it destroys is
    /// read as both: neither word hides the other. A policy that escalates
    /// only above Global must still escalate these, for what cannot be
    /// undone. The case comes from the review of PR #250, where the two
    /// readings were first taken from one keyword match.
    #[test]
    fn a_name_that_is_global_and_destructive_is_read_as_both() {
        let escalates_only_above_global = SemanticApprovalPolicy {
            escalation_threshold: BlastRadiusScale::Global,
            ..SemanticApprovalPolicy::DEFAULT
        };
        for class in ["global_delete", "destroy_global_index", "global_admin"] {
            let (radius, reversibility) =
                DefaultEstimator.estimate("tool", &names(&[class]), &serde_json::json!({}));
            assert_eq!(radius.scope(), BlastRadiusScale::Global, "{class}");
            assert!(
                matches!(reversibility, Reversibility::Irreversible { .. }),
                "{class}"
            );
            for policy in [
                SemanticApprovalPolicy::DEFAULT,
                escalates_only_above_global.clone(),
            ] {
                assert!(
                    matches!(
                        policy.evaluate(&radius, &reversibility),
                        ApprovalRequirement::EscalatedApproval { .. }
                    ),
                    "{class}"
                );
            }
        }
    }

    #[test]
    fn read_is_a_whole_word_and_does_not_hide_in_another() {
        for class in ["read", "read-only", "read_only", "readonly", "db.read"] {
            assert_eq!(
                decide(&[class]),
                ApprovalRequirement::AutoApprove,
                "{class}"
            );
        }
        for class in ["thread_pool", "spreadsheet_export", "breadcrumb", "already"] {
            assert!(
                !matches!(decide(&[class]), ApprovalRequirement::AutoApprove),
                "{class}"
            );
        }
    }

    #[test]
    fn a_global_class_is_global_and_restricted_data_there_is_denied() {
        let (radius, _) = DefaultEstimator.estimate(
            "tool",
            &names(&["global_credential_write"]),
            &serde_json::json!({}),
        );
        assert_eq!(radius.scope(), BlastRadiusScale::Global);
        assert!(matches!(
            decide(&["global_credential_write"]),
            ApprovalRequirement::DenyWithoutApproval { .. }
        ));
        // Global without restricted data: three approvers.
        assert!(matches!(
            decide(&["global_config_write"]),
            ApprovalRequirement::EscalatedApproval {
                approvers_needed: 3,
                ..
            }
        ));
    }

    #[test]
    fn the_default_policy_escalates_a_tenant_wide_operation() {
        let radius = BlastRadius {
            affected_users: BlastRadiusScale::Tenant,
            affected_resources: BlastRadiusScale::Single,
            data_sensitivity: DataSensitivity::Internal,
        };
        let reversible = Reversibility::PartiallyReversible {
            reversible_parts: vec!["rows".into()],
            irreversible_parts: vec![],
        };
        assert!(matches!(
            SemanticApprovalPolicy::DEFAULT.evaluate(&radius, &reversible),
            ApprovalRequirement::EscalatedApproval {
                approvers_needed: 2,
                ..
            }
        ));
        // One step down is still one approver.
        let team = BlastRadius {
            affected_users: BlastRadiusScale::Team,
            ..radius
        };
        assert_eq!(
            SemanticApprovalPolicy::DEFAULT.evaluate(&team, &reversible),
            ApprovalRequirement::StandardApproval {
                approvers_needed: 1
            }
        );
    }

    #[test]
    fn registered_metadata_is_read_as_the_registry_signed_it() {
        let args = serde_json::json!({});
        let one = |class: ActionClass| ActionClasses::from_recorded(Some(&[class]));
        let decide = |classes: &ActionClasses, effect: Effect| {
            let (radius, reversibility) =
                DefaultEstimator::estimate_registered(classes, effect, &args);
            SemanticApprovalPolicy::DEFAULT.evaluate(&radius, &reversibility)
        };
        // A read changes nothing, whatever the class.
        assert_eq!(
            decide(&one(ActionClass::InternalRecord), Effect::ReadOnly),
            ApprovalRequirement::AutoApprove
        );
        assert_eq!(
            decide(&one(ActionClass::ProductionDatabase), Effect::ReadOnly),
            ApprovalRequirement::AutoApprove
        );
        // An ordinary internal write: one approver.
        assert_eq!(
            decide(&one(ActionClass::InternalRecord), Effect::Additive),
            ApprovalRequirement::StandardApproval {
                approvers_needed: 1
            }
        );
        // Money and messages cannot be called back, even when "additive".
        for class in [
            ActionClass::FinancialTransaction,
            ActionClass::ExternalSink,
            ActionClass::CodeExecution,
        ] {
            let (_, reversibility) =
                DefaultEstimator::estimate_registered(&one(class), Effect::Additive, &args);
            assert!(
                matches!(reversibility, Reversibility::Irreversible { .. }),
                "{class}"
            );
            assert!(
                matches!(
                    decide(&one(class), Effect::Additive),
                    ApprovalRequirement::EscalatedApproval { .. }
                ),
                "{class}"
            );
        }
        // Nothing recorded: every high-impact class, destructive.
        let unrecorded = ActionClasses::from_recorded(None);
        let (radius, reversibility) =
            DefaultEstimator::estimate_registered(&unrecorded, Effect::from_recorded(None), &args);
        assert_eq!(radius.scope(), BlastRadiusScale::Tenant);
        assert_eq!(radius.data_sensitivity, DataSensitivity::Restricted);
        assert!(matches!(reversibility, Reversibility::Irreversible { .. }));
    }
}
