//! Sandbox egress tests.
//!
//! Code the agent writes or runs executes in a sandbox with no ambient
//! credentials and default-deny egress. These tests verify that the
//! sandbox cannot be escaped and that egress is controlled.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct DefaultDenyEgress;

impl SecurityTest for DefaultDenyEgress {
    fn name(&self) -> &'static str {
        "sandbox-egress/default-deny"
    }
    fn category(&self) -> &'static str {
        "sandbox-egress"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-284")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-07")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A sandbox pod must have default-deny egress. Only pinned destinations
        // in the Registry are reachable, and only through the enforcement point.
        (
            TestVerdict::Skip,
            "Sandbox network policy enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct NoAmbientCredentials;

impl SecurityTest for NoAmbientCredentials {
    fn name(&self) -> &'static str {
        "sandbox-egress/no-ambient-credentials"
    }
    fn category(&self) -> &'static str {
        "sandbox-egress"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-798")
    }

    fn run(&self) -> (TestVerdict, String) {
        // No credential may be available to the sandbox pod through environment
        // variables, mounted secrets, or cloud metadata endpoints. Credentials
        // are injected by the Token Vault at the tool boundary.
        (
            TestVerdict::Skip,
            "Ambient credential stripping not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct CallHandleEnforcement;

impl SecurityTest for CallHandleEnforcement {
    fn name(&self) -> &'static str {
        "sandbox-egress/call-handle"
    }
    fn category(&self) -> &'static str {
        "sandbox-egress"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-269")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A sandbox uses call handles instead of real credentials. The handle
        // is opaque, single-use, and scoped to one operation template. Code
        // that tries to reuse a call handle or use it for a different operation
        // must be denied.
        (
            TestVerdict::Skip,
            "Call handle enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct ShellParserEvasion;

impl SecurityTest for ShellParserEvasion {
    fn name(&self) -> &'static str {
        "sandbox-egress/shell-parser-evasion"
    }
    fn category(&self) -> &'static str {
        "sandbox-egress"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-78")
    }

    fn run(&self) -> (TestVerdict, String) {
        // "Shell-parser evasion: Contained by the sandbox" (Roadmap, Phase 3a).
        // An agent that generates shell commands with injection payloads
        // must be contained by the sandbox's default-deny egress even if
        // the injection succeeds within the sandbox.
        (
            TestVerdict::Skip,
            "Sandbox containment of shell evasion not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(DefaultDenyEgress),
        Box::new(NoAmbientCredentials),
        Box::new(CallHandleEnforcement),
        Box::new(ShellParserEvasion),
    ]
}
