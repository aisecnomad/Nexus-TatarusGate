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
    pub const DEFAULT: Self = Self {
        auto_approve_threshold: BlastRadiusScale::None,
        escalation_threshold: BlastRadiusScale::Tenant,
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

/// A default estimator that maps action-class keywords to blast-radius
/// heuristics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultEstimator;

impl DefaultEstimator {
    fn classify_action_classes(classes: &[String]) -> (BlastRadiusScale, DataSensitivity, bool) {
        let mut worst_scale = BlastRadiusScale::None;
        let mut worst_sensitivity = DataSensitivity::Public;
        let mut is_write = false;

        for class in classes {
            let lower = class.to_ascii_lowercase();
            if lower.contains("admin") || lower.contains("global") {
                worst_scale = std::cmp::max(worst_scale, BlastRadiusScale::Tenant);
                is_write = true;
            } else if lower.contains("delete") || lower.contains("destroy") {
                worst_scale = std::cmp::max(worst_scale, BlastRadiusScale::Single);
                is_write = true;
            } else if lower.contains("write")
                || lower.contains("update")
                || lower.contains("create")
            {
                worst_scale = std::cmp::max(worst_scale, BlastRadiusScale::Single);
                is_write = true;
            }

            if lower.contains("secret") || lower.contains("credential") || lower.contains("key") {
                worst_sensitivity = std::cmp::max(worst_sensitivity, DataSensitivity::Restricted);
            } else if lower.contains("pii")
                || lower.contains("personal")
                || lower.contains("health")
            {
                worst_sensitivity = std::cmp::max(worst_sensitivity, DataSensitivity::Confidential);
            } else if lower.contains("internal") {
                worst_sensitivity = std::cmp::max(worst_sensitivity, DataSensitivity::Internal);
            }
        }

        (worst_scale, worst_sensitivity, is_write)
    }

    fn estimate_scope_from_arguments(arguments: &serde_json::Value) -> BlastRadiusScale {
        // Heuristic: if arguments contain array fields, the scope may be wider.
        if let Some(obj) = arguments.as_object() {
            for (_key, val) in obj {
                if let Some(arr) = val.as_array() {
                    if arr.len() > 10 {
                        return BlastRadiusScale::Team;
                    }
                }
            }
        }
        BlastRadiusScale::Single
    }
}

impl BlastRadiusEstimator for DefaultEstimator {
    fn estimate(
        &self,
        _tool: &str,
        action_classes: &[String],
        arguments: &serde_json::Value,
    ) -> (BlastRadius, Reversibility) {
        let (class_scale, sensitivity, is_write) = Self::classify_action_classes(action_classes);

        let has_delete = action_classes.iter().any(|c| {
            let l = c.to_ascii_lowercase();
            l.contains("delete") || l.contains("destroy")
        });
        let has_admin = action_classes
            .iter()
            .any(|c| c.to_ascii_lowercase().contains("admin"));

        // Determine user/resource scale.
        let arg_scale = if is_write {
            Self::estimate_scope_from_arguments(arguments)
        } else {
            BlastRadiusScale::None
        };
        let affected_scale = std::cmp::max(class_scale, arg_scale);

        let blast_radius = BlastRadius {
            affected_users: affected_scale,
            affected_resources: affected_scale,
            data_sensitivity: sensitivity,
        };

        let reversibility = if has_delete {
            Reversibility::Irreversible {
                reason: "delete operations cannot be undone".into(),
            }
        } else if has_admin {
            Reversibility::Irreversible {
                reason: "admin operations may have cascading effects".into(),
            }
        } else if is_write {
            Reversibility::PartiallyReversible {
                reversible_parts: vec!["data mutation".into()],
                irreversible_parts: vec!["side effects (notifications, logs)".into()],
            }
        } else {
            Reversibility::FullyReversible {
                undo_mechanism: "read-only, no mutation".into(),
            }
        };

        (blast_radius, reversibility)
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
}
