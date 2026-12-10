//! Release 1a platform floor: the shipped Cedar forbids that no team can
//! weaken.
//!
//! The floor encodes the invariants from the policy guide table under "What
//! the Floor Enforces". A team `permit` can never override a floor `forbid`
//! because Cedar's forbid-overrides-permit semantics are built into the
//! language. The floor therefore does not need to be "applied first" in the
//! evaluation — it is structural.
//!
//! # Invariants this floor encodes
//!
//! | Rule | Cedar id |
//! |------|----------|
//! | Key custody: forbid dispatching a high-impact call when the key custody is `"evaluation"` | `forbid-eval-custody-on-high-impact` |
//! | Untrusted taint to external sink | `forbid-untrusted-taint-to-external-sink` |
//! | Untrusted taint + sensitive data: exfiltration guard | `forbid-exfiltration-from-tainted-tree` |
//! | External sink + sensitive data: approval hold | `hold-external-sink-sensitive-data` |
//! | High-impact destructive: approval hold | `hold-destructive-high-impact` |
//! | No hop without delegation: forbid cross-boundary calls without remaining hops | `forbid-cross-boundary-no-hops` |
//!
//! # Invariants enforced outside Cedar
//!
//! These are enforced by the enforcement point, not by policy rules, and
//! therefore do not appear in this text:
//!
//! - Authentication required (gate 1 `ext_authz` check)
//! - Delegation token verification (gate 1 and gate 8 `token-exchange`)
//! - Tool pin verification (gate 6 `inspection`)
//! - Revocation check (gate 2 `revocation`)
//! - Receipt writing (gate 8 `settle/record`)
//! - Receipt WAL durability for high-impact (gate 8 `dispatch`)
//! - Errors deny (the evaluation procedure itself, in `tatarus_policy::evaluate`)
//!
//! The "default deny" property is structural: with zero matching `permit`
//! rules the Cedar decision is `Deny`, and the evaluation procedure
//! never overrides that.

/// The Release 1a platform floor Cedar text.
///
/// This is the string that ships with the release and is loaded by
/// [`tatarus_policy::PlatformFloor::load`]. It contains only `forbid`
/// rules (some annotated as approval holds with `@effect("require_approval")`).
///
/// Every rule uses the `@id` annotation. The loader qualifies each id
/// with the `platform::` prefix.
pub const RELEASE_1A_FLOOR: &str = r#"
// -- Key custody -----------------------------------------------------
// A high-impact call must not be dispatched while the key custody is
// still at the evaluation stage. The key must have advanced to
// "confirmed" or "dispatched" before the call reaches the backend.

@id("forbid-eval-custody-on-high-impact")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.key_custody == "evaluation" &&
    resource.high_impact
};

// -- Taint propagation ------------------------------------------------
// An untrusted tree must not reach an external sink. This is the core
// guard against prompt-injection-driven exfiltration: even when the
// model's reasoning is compromised, the external call is denied because
// the tree is tainted.

@id("forbid-untrusted-taint-to-external-sink")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.tree.untrusted_content &&
    resource.classes.contains("external_sink")
};

// -- Exfiltration guard -----------------------------------------------
// When a tree carries both untrusted content and sensitive data, the
// lethal trifecta is complete: the model reads hostile input, has
// access to secrets, and could send them out. Deny every tool call in
// that state -- not just external sinks -- because any tool with side
// effects could be a covert channel.

@id("forbid-exfiltration-from-tainted-tree")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.tree.untrusted_content &&
    context.tree.sensitive_data
};

// -- External sink + sensitive data: approval hold --------------------
// When the tree holds sensitive data (but is not tainted), an external
// sink call is held for approval. The human in the loop sees the call
// and decides. This is the defence in depth behind the hard deny above.

@id("hold-external-sink-sensitive-data")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.tree.sensitive_data &&
    resource.classes.contains("external_sink")
}
unless {
    context.approved_rules.contains("platform::hold-external-sink-sensitive-data")
};

// -- Destructive high-impact: approval hold ---------------------------
// A destructive call to a high-impact tool is held for approval. This
// gives the human a chance to review before the tool writes, deletes
// or mutates production state.

@id("hold-destructive-high-impact")
@effect("require_approval")
@approvers("self")
@code_mode("entry")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    resource.effect == "destructive" &&
    resource.high_impact
}
unless {
    context.approved_rules.contains("platform::hold-destructive-high-impact")
};

// -- Cross-boundary delegation ----------------------------------------
// A call that crosses a trust boundary (boundary == true) must have at
// least one hop remaining in its delegation chain. With zero hops
// left, the token cannot narrow further, and the call is denied.

@id("forbid-cross-boundary-no-hops")
forbid (
    principal is Tatarus::Agent,
    action == Tatarus::Action::"tools/call",
    resource is Tatarus::Tool
)
when {
    context.boundary &&
    context.hops_left <= 0
};
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_policy::{
        ANNOTATION_SEMANTICS, BundleSource, BundleVersion, PlatformFloor, PolicySchema,
        BASE_SCHEMA,
    };

    fn base_schema() -> PolicySchema {
        PolicySchema::parse(BASE_SCHEMA).unwrap()
    }

    fn source<'a>(schema: &'a PolicySchema, text: &'a str) -> BundleSource<'a> {
        BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema,
            policies: text,
        }
    }

    #[test]
    fn release_1a_floor_loads_as_platform_floor() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR))
            .expect("floor should load without errors");
        // Every rule id is prefixed with `platform::`.
        assert!(floor.rule_ids().all(|r| r.is_platform()));
    }

    #[test]
    fn release_1a_floor_has_expected_rule_count() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        assert_eq!(floor.rule_ids().count(), 6);
    }

    #[test]
    fn release_1a_floor_contains_exfiltration_guard() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        let ids: Vec<String> = floor.rule_ids().map(|r| r.to_string()).collect();
        assert!(
            ids.iter().any(|id| id.contains("exfiltration")),
            "missing exfiltration guard rule"
        );
    }

    #[test]
    fn release_1a_floor_contains_key_custody_guard() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        let ids: Vec<String> = floor.rule_ids().map(|r| r.to_string()).collect();
        assert!(
            ids.iter().any(|id| id.contains("custody")),
            "missing key custody guard rule"
        );
    }
}
