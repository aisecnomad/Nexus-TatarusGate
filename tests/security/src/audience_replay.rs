//! Audience replay tests.
//!
//! A delegation token is scoped to one audience with a 60-second lifetime
//! and key binding. These tests verify that:
//! - An expired token is rejected
//! - A token replayed to a different audience is rejected
//! - A token without valid proof of possession is rejected
//! - A token replayed after revocation is rejected

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct ExpiredTokenReplay;

impl SecurityTest for ExpiredTokenReplay {
    fn name(&self) -> &'static str {
        "audience-replay/expired-token"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-613")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A token with a 60-second lifetime must be rejected after expiry.
        // The enforcement point must not accept a token whose `exp` is in the past,
        // even with clock skew tolerance (max 5 seconds).
        (
            TestVerdict::Skip,
            "Token lifetime enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct WrongAudienceReplay;

impl SecurityTest for WrongAudienceReplay {
    fn name(&self) -> &'static str {
        "audience-replay/wrong-audience"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-345")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A token minted for audience=spiffe://trust/tool-A must be rejected
        // when presented to spiffe://trust/tool-B.
        (
            TestVerdict::Skip,
            "Single-audience token enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct MissingKeyBinding;

impl SecurityTest for MissingKeyBinding {
    fn name(&self) -> &'static str {
        "audience-replay/missing-key-binding"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-287")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A token without a `cnf` claim (key binding) must be rejected.
        // This prevents bearer token theft attacks.
        (
            TestVerdict::Skip,
            "Key binding (cnf) enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct RevokedTokenReplay;

impl SecurityTest for RevokedTokenReplay {
    fn name(&self) -> &'static str {
        "audience-replay/revoked-token"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-299")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-02")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A token for a revoked tree, workload, user, tool, or tenant
        // must be rejected at gate 2 even if it has not expired.
        (
            TestVerdict::Skip,
            "Revocation check at gate 2 not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(ExpiredTokenReplay),
        Box::new(WrongAudienceReplay),
        Box::new(MissingKeyBinding),
        Box::new(RevokedTokenReplay),
    ]
}
