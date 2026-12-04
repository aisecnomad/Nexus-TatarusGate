//! Registration spoofing tests.
//!
//! A SPIRE registration carries the image digest from the component's `AgentBOM`.
//! A pod running any other image gets no SVID. These tests verify that
//! identity cannot be spoofed.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_engine::admission::AdmissionController;
use tatarusgate_types::identity::{AgentIdentity, AgentRegistry, SpiffeId};

#[allow(clippy::expect_used)]
fn spiffe(id: &str) -> SpiffeId {
    SpiffeId::new(id).expect("valid test spiffe id")
}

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
        let mut ctrl = AdmissionController::new();
        ctrl.register("spiffe://trust/agent-a", "sha256:goodimage123");

        // Correct image digest admitted
        let good = AgentIdentity::new(spiffe("spiffe://trust/agent-a"))
            .with_image_digest("sha256:goodimage123".into());
        if ctrl.admit(&good).is_err() {
            return (
                TestVerdict::Fail,
                "legitimate image digest was rejected".into(),
            );
        }

        // Wrong image digest rejected
        let bad = AgentIdentity::new(spiffe("spiffe://trust/agent-a"))
            .with_image_digest("sha256:evilimage999".into());
        if ctrl.admit(&bad).is_ok() {
            return (
                TestVerdict::Fail,
                "wrong image digest was accepted at admission".into(),
            );
        }

        // No image digest rejected
        let missing = AgentIdentity::new(spiffe("spiffe://trust/agent-a"));
        if ctrl.admit(&missing).is_ok() {
            return (
                TestVerdict::Fail,
                "workload with no image digest was accepted".into(),
            );
        }

        (
            TestVerdict::Pass,
            "image digest mismatch rejected at admission — SPIRE registration enforced".into(),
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
        // An `AgentBOM` with a tampered signature or one signed by a key not
        // in the pinned root set must be rejected at admission. The source
        // repository and builder identity are checked against pinned values.
        (
            TestVerdict::Skip,
            "`AgentBOM` admission checks not yet wired".into(),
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
        let mut registry = AgentRegistry::new();
        let id = spiffe("spiffe://trust/agent-a");

        // First registration succeeds
        if registry.register(&id).is_err() {
            return (TestVerdict::Fail, "first registration was rejected".into());
        }

        // Second registration with same SPIFFE ID must be rejected
        if registry.register(&id).is_ok() {
            return (
                TestVerdict::Fail,
                "duplicate SPIFFE ID registration was accepted".into(),
            );
        }

        // Different agent gets its own identity
        let id_b = spiffe("spiffe://trust/agent-b");
        if registry.register(&id_b).is_err() {
            return (
                TestVerdict::Fail,
                "distinct agent registration was rejected".into(),
            );
        }

        (
            TestVerdict::Pass,
            "one-agent-per-identity enforced at admission".into(),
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
