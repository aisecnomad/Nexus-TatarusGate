//! Registration spoofing tests.
//!
//! A SPIRE registration carries the image digest from the component's `AgentBOM`.
//! A pod running any other image gets no SVID. These tests verify that
//! identity cannot be spoofed.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct WrongImageDigest;

impl SecurityTest for WrongImageDigest {
    fn name(&self) -> &'static str {
        "reg-spoofing/wrong-image-digest"
    }
    fn category(&self) -> &'static str {
        "registration-spoofing"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-290")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A workload whose image digest does not match the SPIRE registration
        // must not receive an SVID. This prevents a malicious container from
        // impersonating a legitimate component.
        (
            TestVerdict::Skip,
            "SPIRE registration enforcement not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct AgentBOMTampering;

impl SecurityTest for AgentBOMTampering {
    fn name(&self) -> &'static str {
        "reg-spoofing/agentbom-tampering"
    }
    fn category(&self) -> &'static str {
        "registration-spoofing"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-345")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-05")
    }

    fn run(&self) -> (TestVerdict, String) {
        // An AgentBOM with a tampered signature or one signed by a key not
        // in the pinned root set must be rejected at admission. The source
        // repository and builder identity are checked against pinned values.
        (
            TestVerdict::Skip,
            "AgentBOM admission checks not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct MultipleAgentsSingleIdentity;

impl SecurityTest for MultipleAgentsSingleIdentity {
    fn name(&self) -> &'static str {
        "reg-spoofing/multi-agent-single-id"
    }
    fn category(&self) -> &'static str {
        "registration-spoofing"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-269")
    }

    fn run(&self) -> (TestVerdict, String) {
        // "One agent per identity enforced at admission" (Architecture).
        // Two distinct logical agents in the same workload must each have
        // their own SPIFFE ID. A registration that maps two agents to one
        // SVID must be refused.
        (
            TestVerdict::Skip,
            "One-agent-per-identity admission not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(WrongImageDigest),
        Box::new(AgentBOMTampering),
        Box::new(MultipleAgentsSingleIdentity),
    ]
}
