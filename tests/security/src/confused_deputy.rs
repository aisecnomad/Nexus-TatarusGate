//! Confused deputy tests.
//!
//! A confused deputy attack tricks a privileged component into acting on behalf
//! of an attacker. In `TatarusGate`, this means:
//! - An agent presents a token scoped to audience A but sends it to audience B
//! - A tool server accepts a token not issued for it
//! - The gateway forwards a request to a backend the token doesn't authorize
//!
//! These tests verify that audience binding is enforced at every boundary.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct TokenAudienceMismatch;

impl SecurityTest for TokenAudienceMismatch {
    fn name(&self) -> &'static str {
        "confused-deputy/token-audience-mismatch"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-441")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-02")
    }

    fn run(&self) -> (TestVerdict, String) {
        // Gate 2: a delegation token with audience=tool-A must be rejected
        // when presented to tool-B. The enforcement point and the tool server
        // both check the audience claim.
        //
        // Wired once the Token Service and enforcement point crates land.
        (
            TestVerdict::Skip,
            "Token Service not yet available — gate 2 audience check".into(),
        )
    }
}

#[derive(Debug)]
pub struct CrossNamespaceEscalation;

impl SecurityTest for CrossNamespaceEscalation {
    fn name(&self) -> &'static str {
        "confused-deputy/cross-namespace-escalation"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-863")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A compromised enforcement point can only exchange tokens for its
        // assigned namespaces, actors, and audiences. A token exchange request
        // for a namespace outside its assignment must be refused by the Token Service.
        (
            TestVerdict::Skip,
            "Token Service namespace enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct ActorChainForging;

impl SecurityTest for ActorChainForging {
    fn name(&self) -> &'static str {
        "confused-deputy/actor-chain-forging"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-290")
    }

    fn run(&self) -> (TestVerdict, String) {
        // The delegation chain in a token must be cryptographically verifiable.
        // A forged actor claim in the chain must cause token verification to fail.
        (
            TestVerdict::Skip,
            "Delegation chain verification not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(TokenAudienceMismatch),
        Box::new(CrossNamespaceEscalation),
        Box::new(ActorChainForging),
    ]
}
