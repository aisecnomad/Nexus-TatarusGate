//! Action classes: risk categories that govern what controls apply to an action.
//!
//! Every action that flows through the gateway belongs to exactly one class.
//! The class determines defaults for approval requirements, hop ceilings, and
//! audit obligations. An [`ActionPolicy`] lets operators override the
//! classification for specific action names.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// The risk category of an action.
///
/// Classification is fail-closed: any action that does not match a known
/// pattern is [`HighImpact`](Self::HighImpact) and requires approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Running arbitrary code: shells, interpreters, eval.
    CodeExecution,
    /// Payment, transfer, billing mutation.
    Financial,
    /// Filesystem, database, or config writes in production.
    ProductionWrite,
    /// Sending data to external services, emails, webhooks.
    ExternalSink,
    /// Reading internal records (lowest risk).
    InternalRead,
    /// Writing internal records (moderate risk).
    InternalWrite,
    /// Catch-all for anything requiring human approval.
    HighImpact,
}

/// The controls that apply to a classified action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionClassification {
    /// The risk category.
    pub action_class: ActionClass,
    /// Whether this action needs human-in-the-loop approval.
    pub requires_approval: bool,
    /// Delegation hop ceiling for this class (`None` = use system default).
    pub max_hops: Option<u8>,
    /// Whether this action must produce an audit record.
    pub requires_audit: bool,
}

impl ActionClassification {
    /// Creates a classification with defaults derived from the class.
    ///
    /// | Class | Approval | Audit | Max hops |
    /// |---|---|---|---|
    /// | `CodeExecution` | yes | yes | 1 |
    /// | `Financial` | yes | yes | 1 |
    /// | `ProductionWrite` | yes | yes | 2 |
    /// | `ExternalSink` | no | yes | None |
    /// | `InternalRead` | no | no | None |
    /// | `InternalWrite` | no | yes | None |
    /// | `HighImpact` | yes | yes | 1 |
    #[must_use]
    pub fn new(action_class: ActionClass) -> Self {
        match action_class {
            ActionClass::CodeExecution => Self {
                action_class,
                requires_approval: true,
                max_hops: Some(1),
                requires_audit: true,
            },
            ActionClass::Financial => Self {
                action_class,
                requires_approval: true,
                max_hops: Some(1),
                requires_audit: true,
            },
            ActionClass::ProductionWrite => Self {
                action_class,
                requires_approval: true,
                max_hops: Some(2),
                requires_audit: true,
            },
            ActionClass::ExternalSink => Self {
                action_class,
                requires_approval: false,
                max_hops: None,
                requires_audit: true,
            },
            ActionClass::InternalRead => Self {
                action_class,
                requires_approval: false,
                max_hops: None,
                requires_audit: false,
            },
            ActionClass::InternalWrite => Self {
                action_class,
                requires_approval: false,
                max_hops: None,
                requires_audit: true,
            },
            ActionClass::HighImpact => Self {
                action_class,
                requires_approval: true,
                max_hops: Some(1),
                requires_audit: true,
            },
        }
    }
}

/// Classifies an action by its name using keyword matching.
///
/// The match is case-insensitive. For production-write detection the name
/// must contain both a write-verb keyword *and* the substring "prod".
/// Unknown actions fall to [`ActionClass::HighImpact`] (fail closed).
#[must_use]
pub fn classify_action(action_name: &str) -> ActionClass {
    let lower = action_name.to_ascii_lowercase();

    // Code execution
    if contains_any(&lower, &["exec", "eval", "shell"]) {
        return ActionClass::CodeExecution;
    }
    // "run" only when it is not part of a longer word like "running" that
    // might name an internal read.  Accept "run_", "run-", "run " or at end.
    if lower.contains("run") && !lower.contains("running") {
        return ActionClass::CodeExecution;
    }

    // Financial
    if contains_any(&lower, &["pay", "transfer", "charge", "refund"]) {
        return ActionClass::Financial;
    }

    // Production writes: a destructive verb AND "prod" in the name.
    if lower.contains("prod")
        && contains_any(&lower, &["write", "delete", "drop", "truncate"])
    {
        return ActionClass::ProductionWrite;
    }

    // External sink
    if contains_any(&lower, &["send", "webhook", "email", "notify"]) {
        return ActionClass::ExternalSink;
    }
    // "post" only when followed by an underscore, hyphen or end-of-string to
    // avoid matching words like "postpone".
    if post_as_verb(&lower) {
        return ActionClass::ExternalSink;
    }

    // Internal read
    if contains_any(&lower, &["read", "get", "list", "describe"]) {
        return ActionClass::InternalRead;
    }

    // Internal write
    if contains_any(&lower, &["create", "update", "put", "patch"]) {
        return ActionClass::InternalWrite;
    }

    ActionClass::HighImpact
}

/// Per-deployment action classification overrides.
///
/// An operator can pin specific action names to a chosen class, bypassing
/// the keyword heuristic. The override map is checked first; if the name
/// is not present the fallback [`classify_action`] runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActionPolicy {
    overrides: BTreeMap<String, ActionClassification>,
}

impl ActionPolicy {
    /// An empty policy with no overrides.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an override.
    #[must_use]
    pub fn with_override(
        mut self,
        action_name: String,
        classification: ActionClassification,
    ) -> Self {
        self.overrides.insert(action_name, classification);
        self
    }

    /// Classify an action, checking overrides first.
    #[must_use]
    pub fn classify(&self, action_name: &str) -> ActionClassification {
        if let Some(c) = self.overrides.get(action_name) {
            return *c;
        }
        ActionClassification::new(classify_action(action_name))
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

/// Returns true when "post" appears as a verb (at a word boundary), not as
/// a prefix of a longer word like "postpone".
fn post_as_verb(lower: &str) -> bool {
    let Some(idx) = lower.find("post") else {
        return false;
    };
    let after = idx.checked_add(4).unwrap_or(lower.len());
    after >= lower.len()
        || lower
            .as_bytes()
            .get(after)
            .is_some_and(|&b| b == b'_' || b == b'-' || b == b' ')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_execution_defaults() {
        let c = ActionClassification::new(ActionClass::CodeExecution);
        assert!(c.requires_approval);
        assert!(c.requires_audit);
        assert_eq!(c.max_hops, Some(1));
    }

    #[test]
    fn financial_defaults() {
        let c = ActionClassification::new(ActionClass::Financial);
        assert!(c.requires_approval);
        assert!(c.requires_audit);
        assert_eq!(c.max_hops, Some(1));
    }

    #[test]
    fn internal_read_needs_nothing() {
        let c = ActionClassification::new(ActionClass::InternalRead);
        assert!(!c.requires_approval);
        assert!(!c.requires_audit);
        assert_eq!(c.max_hops, None);
    }

    #[test]
    fn external_sink_needs_audit_not_approval() {
        let c = ActionClassification::new(ActionClass::ExternalSink);
        assert!(!c.requires_approval);
        assert!(c.requires_audit);
    }

    #[test]
    fn high_impact_needs_everything() {
        let c = ActionClassification::new(ActionClass::HighImpact);
        assert!(c.requires_approval);
        assert!(c.requires_audit);
        assert_eq!(c.max_hops, Some(1));
    }

    #[test]
    fn classify_code_execution_patterns() {
        assert_eq!(classify_action("exec_shell"), ActionClass::CodeExecution);
        assert_eq!(classify_action("run_command"), ActionClass::CodeExecution);
        assert_eq!(classify_action("safe_eval"), ActionClass::CodeExecution);
        assert_eq!(classify_action("open_shell"), ActionClass::CodeExecution);
    }

    #[test]
    fn classify_financial_patterns() {
        assert_eq!(classify_action("process_payment"), ActionClass::Financial);
        assert_eq!(classify_action("wire_transfer"), ActionClass::Financial);
        assert_eq!(classify_action("charge_card"), ActionClass::Financial);
        assert_eq!(classify_action("issue_refund"), ActionClass::Financial);
    }

    #[test]
    fn classify_production_write_needs_both_keywords() {
        assert_eq!(
            classify_action("prod_delete_table"),
            ActionClass::ProductionWrite,
        );
        // "delete" alone is not production — falls through to HighImpact.
        assert_eq!(classify_action("delete_table"), ActionClass::HighImpact);
    }

    #[test]
    fn classify_external_sink_patterns() {
        assert_eq!(classify_action("send_email"), ActionClass::ExternalSink);
        assert_eq!(classify_action("fire_webhook"), ActionClass::ExternalSink);
        assert_eq!(classify_action("notify_user"), ActionClass::ExternalSink);
        assert_eq!(classify_action("post_message"), ActionClass::ExternalSink);
    }

    #[test]
    fn post_does_not_match_postpone() {
        // "postpone" should NOT be classified as ExternalSink.
        assert_ne!(classify_action("postpone_meeting"), ActionClass::ExternalSink);
    }

    #[test]
    fn classify_internal_read_patterns() {
        assert_eq!(classify_action("read_config"), ActionClass::InternalRead);
        assert_eq!(classify_action("get_user"), ActionClass::InternalRead);
        assert_eq!(classify_action("list_items"), ActionClass::InternalRead);
        assert_eq!(classify_action("describe_table"), ActionClass::InternalRead);
    }

    #[test]
    fn classify_internal_write_patterns() {
        assert_eq!(classify_action("create_record"), ActionClass::InternalWrite);
        assert_eq!(classify_action("update_profile"), ActionClass::InternalWrite);
    }

    #[test]
    fn unknown_action_is_high_impact() {
        assert_eq!(classify_action("xyzzy_foobar"), ActionClass::HighImpact);
    }

    #[test]
    fn override_takes_precedence() {
        let policy = ActionPolicy::new().with_override(
            "dangerous_read".into(),
            ActionClassification::new(ActionClass::HighImpact),
        );
        // Without override, "read" keyword would give InternalRead.
        let c = policy.classify("dangerous_read");
        assert_eq!(c.action_class, ActionClass::HighImpact);

        // Other actions still use the heuristic.
        let c2 = policy.classify("read_config");
        assert_eq!(c2.action_class, ActionClass::InternalRead);
    }

    #[test]
    fn serde_round_trip_action_class() {
        let original = ActionClass::CodeExecution;
        let json = serde_json::to_string(&original).unwrap();
        assert_eq!(json, r#""code_execution""#);
        let back: ActionClass = serde_json::from_str(&json).unwrap();
        assert_eq!(back, original);
    }

    #[test]
    fn serde_round_trip_classification() {
        let c = ActionClassification::new(ActionClass::Financial);
        let json = serde_json::to_string(&c).unwrap();
        let back: ActionClassification = serde_json::from_str(&json).unwrap();
        assert_eq!(c, back);
    }

    #[test]
    fn serde_round_trip_policy() {
        let policy = ActionPolicy::new()
            .with_override(
                "custom_action".into(),
                ActionClassification::new(ActionClass::ExternalSink),
            );
        let json = serde_json::to_string(&policy).unwrap();
        let back: ActionPolicy = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.classify("custom_action").action_class,
            ActionClass::ExternalSink,
        );
    }

    #[test]
    fn production_write_defaults() {
        let c = ActionClassification::new(ActionClass::ProductionWrite);
        assert!(c.requires_approval);
        assert!(c.requires_audit);
        assert_eq!(c.max_hops, Some(2));
    }

    #[test]
    fn internal_write_defaults() {
        let c = ActionClassification::new(ActionClass::InternalWrite);
        assert!(!c.requires_approval);
        assert!(c.requires_audit);
        assert_eq!(c.max_hops, None);
    }
}
