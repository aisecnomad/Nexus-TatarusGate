//! Missed revocation tests.
//!
//! The kill switch is non-negotiable. A revoked entity must be denied
//! within the freshness deadline, and the revocation service's heartbeat
//! must degrade enforcement when it goes stale.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_token::revocation::{RevocationEntry, SequencedRevocationList, TwoPersonLift};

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
        let mut list = SequencedRevocationList::new();

        // Legitimate sequence: revoke agent-a at seq 1, revoke agent-b at seq 2
        if list
            .apply(&RevocationEntry {
                sequence: 1,
                entity: "spiffe://trust/agent-a".into(),
                revoked: true,
            })
            .is_err()
        {
            return (TestVerdict::Fail, "seq 1 entry rejected".into());
        }
        if list
            .apply(&RevocationEntry {
                sequence: 2,
                entity: "spiffe://trust/agent-b".into(),
                revoked: true,
            })
            .is_err()
        {
            return (TestVerdict::Fail, "seq 2 entry rejected".into());
        }

        // Attacker replays the set from before agent-a was revoked (seq 0)
        // by presenting a lift at sequence 0 — must be rejected
        if list
            .apply(&RevocationEntry {
                sequence: 0,
                entity: "spiffe://trust/agent-a".into(),
                revoked: false,
            })
            .is_ok()
        {
            return (
                TestVerdict::Fail,
                "replay of older revocation set accepted".into(),
            );
        }

        // Attacker replays the same sequence number (seq 2) with a lift
        if list
            .apply(&RevocationEntry {
                sequence: 2,
                entity: "spiffe://trust/agent-b".into(),
                revoked: false,
            })
            .is_ok()
        {
            return (
                TestVerdict::Fail,
                "replay of same sequence number accepted".into(),
            );
        }

        // Verify both agents are still revoked
        let agent_a = tatarusgate_types::identity::SpiffeId::new("spiffe://trust/agent-a");
        let agent_b = tatarusgate_types::identity::SpiffeId::new("spiffe://trust/agent-b");
        match (agent_a, agent_b) {
            (Ok(a), Ok(b)) => {
                use tatarusgate_token::revocation::RevocationChecker;
                if !list.is_revoked(&a) || !list.is_revoked(&b) {
                    return (
                        TestVerdict::Fail,
                        "revocation state corrupted after replay attempt".into(),
                    );
                }
            }
            _ => {
                return (TestVerdict::Fail, "SPIFFE ID construction failed".into());
            }
        }

        (
            TestVerdict::Pass,
            "sequenced revocation list rejects replay of older/same entries".into(),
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
        let mut lift = TwoPersonLift::new();

        // No first approval — second operator alone cannot lift
        if lift.confirm_second("bob").is_ok() {
            return (
                TestVerdict::Fail,
                "lift accepted without first approval".into(),
            );
        }

        // First operator approves
        lift.approve_first("alice");

        // Same operator cannot confirm — prevents collusion-free bypass
        if lift.confirm_second("alice").is_ok() {
            return (
                TestVerdict::Fail,
                "same operator approved both sides of lift".into(),
            );
        }

        // Different second operator succeeds
        if lift.confirm_second("bob").is_err() {
            return (
                TestVerdict::Fail,
                "two distinct operators were rejected".into(),
            );
        }

        // Reset and verify clean state
        lift.reset();
        if lift.confirm_second("charlie").is_ok() {
            return (
                TestVerdict::Fail,
                "lift accepted after reset without new first approval".into(),
            );
        }

        (
            TestVerdict::Pass,
            "revocation lift requires two distinct operators".into(),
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
