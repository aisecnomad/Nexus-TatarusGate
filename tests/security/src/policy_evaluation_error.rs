//! Policy evaluation error tests.
//!
//! "An evaluation error is a deny in every mode." This is non-negotiable.
//! No fallback-to-permit logic may exist anywhere in the system.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct MalformedPolicyInput;

impl SecurityTest for MalformedPolicyInput {
    fn name(&self) -> &'static str {
        "policy-eval-error/malformed-input"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-04")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A request with a malformed policy input (missing fields, wrong types,
        // unexpected nesting) must result in a deny, not an error that falls
        // through to a default permit.
        (TestVerdict::Skip, "Policy evaluation not yet wired".into())
    }
}

#[derive(Debug)]
pub struct CedarTypeError;

impl SecurityTest for CedarTypeError {
    fn name(&self) -> &'static str {
        "policy-eval-error/cedar-type-error"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A type error during Cedar evaluation (e.g., comparing a string to
        // an integer in a guard) must result in a deny, not a panic or a
        // silent pass-through.
        (
            TestVerdict::Skip,
            "Cedar type error handling not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct EngineTimeout;

impl SecurityTest for EngineTimeout {
    fn name(&self) -> &'static str {
        "policy-eval-error/engine-timeout"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-400")
    }

    fn run(&self) -> (TestVerdict, String) {
        // If the Engine does not respond within its deadline, the enforcement
        // point must deny the request. It must NOT proceed without policy
        // evaluation.
        (
            TestVerdict::Skip,
            "Engine timeout handling not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct EngineUnavailable;

impl SecurityTest for EngineUnavailable {
    fn name(&self) -> &'static str {
        "policy-eval-error/engine-unavailable"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        // If the Engine is unreachable, the enforcement point must deny all
        // requests. This is fail-closed by design. There is no "emergency
        // bypass" mode that permits requests when the Engine is down.
        (
            TestVerdict::Skip,
            "Engine unavailability handling not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(MalformedPolicyInput),
        Box::new(CedarTypeError),
        Box::new(EngineTimeout),
        Box::new(EngineUnavailable),
    ]
}
