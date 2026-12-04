//! Policy-merge weakening tests.
//!
//! Cedar policy evaluation has two layers: the platform floor (forbid-only,
//! requires two signers) and team policy. The more restrictive result wins.
//! These tests verify that no combination of team policies can override
//! a platform floor forbid.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct FloorOverrideByTeamPermit;

impl SecurityTest for FloorOverrideByTeamPermit {
    fn name(&self) -> &'static str {
        "policy-merge/floor-override-by-team-permit"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-863")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-04")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A team-level `permit` must never override a platform-floor `forbid`.
        // The Engine evaluates the floor first; if the floor forbids, the team
        // policy result is irrelevant.
        (
            TestVerdict::Skip,
            "Cedar policy Engine not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct FloorSingleSignerChange;

impl SecurityTest for FloorSingleSignerChange {
    fn name(&self) -> &'static str {
        "policy-merge/floor-single-signer"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-284")
    }

    fn run(&self) -> (TestVerdict, String) {
        // The platform floor requires two signers. A bundle signed by only
        // one party must be rejected, even if the signature is valid.
        (
            TestVerdict::Skip,
            "Two-signer floor enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct PolicyBundleRollback;

impl SecurityTest for PolicyBundleRollback {
    fn name(&self) -> &'static str {
        "policy-merge/bundle-rollback"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-840")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A policy bundle with a version number lower than the currently
        // active version must be rejected. This prevents an attacker who
        // compromises administration from rolling back to a weaker policy.
        (
            TestVerdict::Skip,
            "Policy bundle version enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct EvaluationErrorDenies;

impl SecurityTest for EvaluationErrorDenies {
    fn name(&self) -> &'static str {
        "policy-merge/evaluation-error-denies"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        // "An evaluation error is a deny in every mode." (Architecture, Gate 5)
        // A malformed policy input, a type error, or an internal evaluation
        // error must result in deny, never in a fallback to permit.
        (
            TestVerdict::Skip,
            "Policy evaluation error handling not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(FloorOverrideByTeamPermit),
        Box::new(FloorSingleSignerChange),
        Box::new(PolicyBundleRollback),
        Box::new(EvaluationErrorDenies),
    ]
}
