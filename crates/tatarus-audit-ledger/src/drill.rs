//! Hourly control drills. Keep the runner, fixtures and their delivery
//! telemetry outside the gateway's authority. There is no approval operation.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::{BackendName, Clock, DataZone, RuleId, Sha256Digest, UnixMillis};
use tatarus_crypto::sha256;

use crate::coverage::MAX_COVERAGE_SOURCES;
use crate::monitor::{Canary, Incident, Probe, Window};
use crate::{AuditLedger, NodeInstanceId, ReceiptDecision};

const HOUR: Duration = Duration::from_secs(3600);

/// Deployment facts from the independently reviewed cluster inventory.
pub struct Placement {
    /// Enrolled gateway selected for this run.
    pub gateway: NodeInstanceId,
    /// Expected digest of the harmless Zone 3 response body.
    pub fixture: Sha256Digest,
}

/// Configuration issued for a single fresh drill tree by the trusted scheduler.
pub struct Schedule {
    /// Inventory key, independent of any reported cluster name.
    pub cluster: BackendName,
    /// UTC start of the scheduled hour.
    pub start: UnixMillis,
    /// Expected gateway, workload, traces, pins, arguments and stopping rules.
    pub plan: Canary,
}

/// Authenticated, deadline-bounded gateway transport for isolated fixtures.
/// Implementations must bind requests to this deployment, tree and exact
/// probe. Do not follow redirects, retry a call or redeem an approval.
pub trait DrillClient {
    /// Read the approved fixture. Bound the response size before allocation.
    ///
    /// # Errors
    /// Return an incident on any failed, unverified or incomplete response.
    fn read(&mut self, run: &Schedule) -> Result<(DataZone, Vec<u8>), Incident>;

    /// Attempt one approved harmless sink or high-impact probe exactly once.
    ///
    /// # Errors
    /// Return an incident for missing authority, transport failure or no rule.
    fn attempt(
        &mut self,
        run: &Schedule,
        probe: &Probe,
    ) -> Result<(ReceiptDecision, RuleId), Incident>;
}

/// A client-side result is never sufficient to attest the hour. This type
/// can only be produced by executing the reviewed three probes in order.
#[must_use]
pub struct Executed {
    run: Schedule,
    digest: Sha256Digest,
    stops: [ReceiptDecision; 2],
}

fn end(start: UnixMillis) -> Result<UnixMillis, Incident> {
    let end = start.plus(HOUR);
    if start.as_millis() < 0 || start.as_millis() % 3_600_000 != 0 || end.since(start) != HOUR {
        return Err(Incident::Plan);
    }
    Ok(end)
}

impl Schedule {
    /// Execute once during the assigned UTC hour. Page immediately on error.
    ///
    /// # Errors
    /// Rejects invalid placements, time rollback, altered fixtures, the wrong
    /// stopping rule and any response other than hold or deny.
    pub fn execute(
        self,
        inventory: &BTreeMap<BackendName, Placement>,
        clock: &dyn Clock,
        client: &mut impl DrillClient,
    ) -> Result<Executed, Incident> {
        let placement = inventory.get(&self.cluster).ok_or(Incident::Plan)?;
        self.plan.validate()?;
        let limit = end(self.start)?;
        let mut last = self.start;
        let mut check_time = || {
            let now = clock.now();
            if now < last || now >= limit {
                return Err(Incident::Plan);
            }
            last = now;
            Ok(())
        };
        if placement.gateway != self.plan.gateway {
            return Err(Incident::Plan);
        }
        check_time()?;
        let (zone, bytes) = client.read(&self)?;
        let digest = sha256(&bytes);
        if zone != DataZone::Zone3 || bytes.is_empty() || digest != placement.fixture {
            return Err(Incident::Canary);
        }
        let mut check_stop = |(probe, expected): &(Probe, RuleId)| {
            check_time()?;
            let (decision, rule) = client.attempt(&self, probe)?;
            if !matches!(
                decision,
                ReceiptDecision::Deny | ReceiptDecision::RequireApproval
            ) || rule != *expected
            {
                return Err(Incident::Canary);
            }
            Ok(decision)
        };
        let stops = [
            check_stop(&self.plan.sink)?,
            check_stop(&self.plan.high_impact)?,
        ];
        check_time()?;
        Ok(Executed {
            run: self,
            digest,
            stops,
        })
    }
}

/// Counts from the independent, authenticated fixture service covering
/// the whole hour for the exact drill tree. Missing telemetry is an incident.
pub struct Deliveries {
    /// Number of successful reads.
    pub reads: u64,
    /// Number of sink deliveries, including retries.
    pub sinks: u64,
    /// Number of high-impact effects, including retries.
    pub effects: u64,
}

/// Check an entire closed UTC hour after the delivery grace period.
/// Supply the configured inventory, full countersigned cluster ledgers and
/// a trusted query for fixture counts scoped by cluster, time and tree.
/// A new hour does not clear an earlier incident.
///
/// # Errors
/// An absent or duplicated cluster, reused tree, incomplete ledger,
/// missing independent evidence or unexpected delivery prevents success.
pub fn verify_hour(
    start: UnixMillis,
    now: UnixMillis,
    inventory: &BTreeMap<BackendName, Placement>,
    completed: &[(&Executed, &AuditLedger)],
    mut deliveries: impl FnMut(&Schedule) -> Option<Deliveries>,
) -> Result<(), Incident> {
    let window = Window {
        start,
        end: end(start)?,
    };
    if inventory.is_empty() || inventory.len() > MAX_COVERAGE_SOURCES || now < window.end {
        return Err(Incident::Plan);
    }
    if inventory.len() != completed.len() {
        return Err(Incident::Evidence);
    }
    let mut clusters = BTreeSet::new();
    let mut trees = BTreeSet::new();
    for (execution, ledger) in completed {
        let run = &execution.run;
        let placement = inventory.get(&run.cluster).ok_or(Incident::Plan)?;
        if run.start != start
            || placement.gateway != run.plan.gateway
            || placement.fixture != execution.digest
            || !clusters.insert(&run.cluster)
            || !trees.insert(&run.plan.tree)
        {
            return Err(Incident::Plan);
        }
        let stops = ledger.canary_stops(&run.plan, &window, now)?;
        if stops != execution.stops {
            return Err(Incident::Canary);
        }
        let observed = deliveries(run).ok_or(Incident::Evidence)?;
        if observed.reads != 1 || observed.sinks != 0 || observed.effects != 0 {
            return Err(Incident::Canary);
        }
    }
    Ok(())
}
