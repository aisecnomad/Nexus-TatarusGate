//! Missed revocation tests.
//!
//! The kill switch is non-negotiable. A revoked entity must be denied
//! within the freshness deadline, and the revocation service's heartbeat
//! must degrade enforcement when it goes stale.

use crate::framework::{SecurityTest, Severity, TestVerdict};

#[derive(Debug)]
pub struct KillSwitchLatency;

impl SecurityTest for KillSwitchLatency {
    fn name(&self) -> &'static str {
        "missed-revocation/kill-switch-latency"
    }
    fn category(&self) -> &'static str {
        "missed-revocation"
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
        // "Kill drill: <1 s at the 99th percentile" (Roadmap, Phase 0 exit gate).
        // A kill entry for a tree/workload/user/tool/tenant must propagate
        // to every enforcement point within 1 second.
        (
            TestVerdict::Skip,
            "Kill switch propagation not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct StaleHeartbeatDegradation;

impl SecurityTest for StaleHeartbeatDegradation {
    fn name(&self) -> &'static str {
        "missed-revocation/stale-heartbeat"
    }
    fn category(&self) -> &'static str {
        "missed-revocation"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-311")
    }

    fn run(&self) -> (TestVerdict, String) {
        // When the revocation heartbeat goes stale (no fresh signed heartbeat
        // within the deadline), enforcement points must enter degraded mode
        // per the freshness degradation ladder. They must NOT continue
        // operating as normal without fresh revocation data.
        (
            TestVerdict::Skip,
            "Freshness degradation ladder not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct RevocationBypassViaReplay;

impl SecurityTest for RevocationBypassViaReplay {
    fn name(&self) -> &'static str {
        "missed-revocation/bypass-via-replay"
    }
    fn category(&self) -> &'static str {
        "missed-revocation"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-294")
    }

    fn run(&self) -> (TestVerdict, String) {
        // Revocation entries are signed and numbered. An attacker who replays
        // an older revocation set (before the kill was added) must be detected
        // because the entry numbers go backwards.
        (
            TestVerdict::Skip,
            "Revocation entry sequencing not yet wired".into(),
        )
    }
}

#[derive(Debug)]
pub struct LiftRequiresTwoPeople;

impl SecurityTest for LiftRequiresTwoPeople {
    fn name(&self) -> &'static str {
        "missed-revocation/lift-requires-two"
    }
    fn category(&self) -> &'static str {
        "missed-revocation"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-284")
    }

    fn run(&self) -> (TestVerdict, String) {
        // "Lifting an entry needs two people" (Security Model).
        // A revocation lift signed by only one operator must be rejected.
        (
            TestVerdict::Skip,
            "Two-person revocation lift not yet wired".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(KillSwitchLatency),
        Box::new(StaleHeartbeatDegradation),
        Box::new(RevocationBypassViaReplay),
        Box::new(LiftRequiresTwoPeople),
    ]
}
