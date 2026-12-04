//! `TatarusGate` Security Regression Test Framework
//!
//! Each test in this module corresponds to a security property from the threat model.
//! Every test must fail before the fix and pass after it. Tests are deterministic
//! and run in CI on every pull request.
//!
//! The eight regression categories from CONTRIBUTING.md:
//! 1. Confused deputy
//! 2. Audience replay
//! 3. Changed tool definition
//! 4. Policy-merge weakening
//! 5. Registration spoofing
//! 6. Missed revocation
//! 7. Sandbox egress
//! 8. Policy evaluation error

pub mod framework;

pub mod audience_replay;
pub mod changed_tool_definition;
pub mod confused_deputy;
pub mod missed_revocation;
pub mod policy_evaluation_error;
pub mod policy_merge_weakening;
pub mod registration_spoofing;
pub mod sandbox_egress;

pub use framework::{SecurityTest, SecurityTestResult, Severity, TestVerdict};

pub fn all_security_tests() -> Vec<Box<dyn SecurityTest>> {
    let mut tests = Vec::new();
    tests.extend(confused_deputy::all_tests());
    tests.extend(audience_replay::all_tests());
    tests.extend(changed_tool_definition::all_tests());
    tests.extend(policy_merge_weakening::all_tests());
    tests.extend(registration_spoofing::all_tests());
    tests.extend(missed_revocation::all_tests());
    tests.extend(sandbox_egress::all_tests());
    tests.extend(policy_evaluation_error::all_tests());
    tests
}
