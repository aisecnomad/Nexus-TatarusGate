//! Off-path session polling for an endpoint with trusted provider and
//! revocation adapters. No provider call or list write owns the mint lock.

use std::sync::Arc;
use std::time::Duration;

use tatarus_token_service::{
    Introspector, IssuerName, SessionKey, SessionPolicy, TreeRevocationSink,
};
use tokio::task::JoinSet;

use super::{ServiceUnavailable, TokenEndpoint};

// Each adapter call has its own deadline (ADR 0024). Even a broken adapter
// cannot make the endpoint create an unlimited number of blocking jobs.
const MAX_PARALLEL: usize = 8;
const TICK: Duration = Duration::from_secs(1);

/// Trusted identity-provider policy and off-path adapters for an endpoint.
/// The provider resolves opaque keys and generations to credentials in trusted
/// storage. The sink is idempotent and acknowledges only after durable commit.
pub struct SessionChecks {
    /// Session policies by configured issuer. An unknown issuer cannot open a tree.
    pub policies: std::collections::BTreeMap<IssuerName, SessionPolicy>,
    /// Enforces the provider timeout and protects the user's edge credential.
    pub provider: Arc<dyn Introspector>,
    /// Publishes transaction revocations to the authoritative list.
    pub sink: Arc<dyn TreeRevocationSink>,
}

fn check(
    endpoint: &TokenEndpoint,
    ports: &SessionChecks,
    key: &SessionKey,
) -> Result<(), ServiceUnavailable> {
    let probe = endpoint.with_service(|svc| svc.session_probe(key, endpoint.clock.now()))?;
    let observation = probe.map(|p| p.check(ports.provider.as_ref(), endpoint.clock.as_ref()));
    let ending = endpoint.with_service(|svc| {
        if let Some(observation) = observation {
            svc.record_session_observation(observation);
        }
        svc.pending_session_ending(key)
    })?;
    if let Some(ending) = ending {
        if let Some(ack) = ending.deliver(ports.sink.as_ref()) {
            endpoint.with_service(|svc| svc.acknowledge_session_ending(ack))?;
        } else {
            tracing::warn!("session tree revocation pending");
        }
    }
    Ok(())
}

pub(super) async fn run(endpoint: Arc<TokenEndpoint>, ports: Arc<SessionChecks>) {
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticks.tick().await;
        let scan = endpoint.clone();
        let Ok(Ok(due)) = tokio::task::spawn_blocking(move || {
            scan.with_service(|svc| svc.due_session_keys(scan.clock.now()))
        })
        .await
        else {
            tracing::error!("session sweep unavailable, stopping token service");
            return;
        };
        let mut jobs = JoinSet::new();
        for key in due {
            if jobs.len() >= MAX_PARALLEL && !matches!(jobs.join_next().await, Some(Ok(Ok(())))) {
                tracing::error!("session worker failed, stopping token service");
                return;
            }
            let (endpoint, ports) = (endpoint.clone(), ports.clone());
            jobs.spawn_blocking(move || check(&endpoint, &ports, &key));
        }
        while let Some(done) = jobs.join_next().await {
            if !matches!(done, Ok(Ok(()))) {
                tracing::error!("session worker failed, stopping token service");
                return;
            }
        }
    }
}
