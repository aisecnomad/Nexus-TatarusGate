//! Local stock Envoy timings. No baseline or deployment qualification is inferred.

use super::{Destination, Inventory, InventoryProbe, Pilot, run_read_pilot};
use crate::{
    AGENT_POD, GENEROUS, MintedToken, Outcome, READ_TOOL, TokenService, TokenServiceProcess, World,
    gateway_session, mint_credential, pod, request_in, tools_call,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tatarus_core::limits::size::MCP_RESPONSE_MAX;
use tatarus_net::{Client, read_limited_within};
use tempfile::NamedTempFile;
use tokio::time::Instant;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TATARUS_ENVOY_BIN and a new TATARUS_PILOT_REPORT path"]
async fn measure_loopback_reads() {
    run_read_pilot(Pilot::Timing).await;
}

// Each workload transaction reads its invoice once. The behaviour monitor
// correctly treats repeated identical calls within one tree as a loop.
pub(super) fn transactions(
    service: &mut TokenService,
    world: &World,
    first: &MintedToken,
) -> Vec<MintedToken> {
    std::iter::once(first.clone())
        .chain((1..100).map(|_| {
            mint_credential(
                service,
                &world.roots,
                &pod(AGENT_POD),
                world.agent_thumbprint,
            )
        }))
        .collect()
}

// With 100 observations per condition the nearest ranks are exactly 50, 95 and 99.
// Keep the samples in issue order, including the first connection.
fn summary(samples: &[u64; 100], status: StatusCode) -> Value {
    let mut sorted = *samples;
    sorted.sort_unstable();
    json!({
        "http_status": status.as_u16(),
        "samples_ns": samples.as_slice(),
        "p50_ns": sorted[49],
        "p95_ns": sorted[94],
        "p99_ns": sorted[98],
        "max_ns": sorted[99],
    })
}

pub(super) async fn measure(
    client: &Client,
    destination: &Destination,
    transactions: &[MintedToken],
    mode: &Mutex<InventoryProbe>,
    reads: &AtomicUsize,
    tokens: &TokenServiceProcess,
    world: &World,
) -> Value {
    let mut healthy = [0; 100];
    let mut unavailable = [0; 100];
    assert_eq!(transactions.len(), healthy.len());
    // The gateway holds a session to its user, agent, pod and route, so one
    // covers every transaction.
    let session = gateway_session(client, destination, &transactions[0].compact_jws).await;
    for (index, (ok, outage)) in healthy.iter_mut().zip(&mut unavailable).enumerate() {
        let count = index.checked_add(1).unwrap();
        let id = u64::try_from(count).unwrap();
        // A long run must exercise the same signed freshness check as a
        // single request. Advance the test clock and publish a new proof
        // between pairs, outside the request timing interval.
        let now = crate::NOW.plus(std::time::Duration::from_millis(id));
        world.clock.set(now);
        let tick = u64::try_from(now.0).unwrap();
        let heartbeat = world.authority.lock().unwrap().heartbeat(tick).unwrap();
        world
            .mint_view
            .apply_heartbeat(&heartbeat, tick, std::time::Instant::now())
            .unwrap();
        world
            .replica
            .lock()
            .unwrap()
            .apply_heartbeat(&heartbeat, tick, std::time::Instant::now())
            .unwrap();

        let body = tools_call(READ_TOOL, "inv-2026-001", id);
        for (scenario, sample, expected) in [
            (Inventory::Approved, ok, StatusCode::OK),
            (
                Inventory::Unavailable,
                outage,
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            mode.lock().unwrap().scenario = scenario;
            let call = request_in(&session, &body, &transactions[index].compact_jws);
            let start = Instant::now();
            let deadline = start.checked_add(GENEROUS).unwrap();
            let reply = client
                .send_until(destination, call, deadline)
                .await
                .unwrap();
            let status = reply.status();
            let payload = read_limited_within(reply.into_body(), MCP_RESPONSE_MAX, deadline)
                .await
                .unwrap();
            *sample = u64::try_from(start.elapsed().as_nanos()).unwrap();
            assert_eq!(status, expected, "pair {count}, inventory {scenario:?}");
            if status == StatusCode::OK {
                let json: Value = serde_json::from_slice(&payload).unwrap();
                assert_eq!(json["id"], id);
                assert_eq!(json["result"]["structuredContent"]["id"], "inv-2026-001");
            }
            // A 503 from an earlier gate cannot count as a measured inventory refusal.
            let outages = if matches!(scenario, Inventory::Unavailable) {
                count
            } else {
                index
            };
            assert_eq!(mode.lock().unwrap().outages, outages);
            assert_eq!(reads.load(Ordering::SeqCst), count);
            assert_eq!(tokens.records.observed.lock().unwrap().len(), count);
        }
    }
    let records = world.replicas.sorted(&world.pki.roots);
    assert_eq!(records.intents.len(), healthy.len());
    assert_eq!(records.mints.len(), healthy.len());
    assert_eq!(records.outcomes.len(), healthy.len());
    assert!(
        records
            .outcomes
            .iter()
            .all(|entry| entry.statement().outcome == Outcome::Committed)
    );
    json!({
        "schema": "tatarus.loopback-read-timing.v1",
        "scope": "loopback",
        "release_authorized": false,
        "debug_assertions": cfg!(debug_assertions),
        "concurrency": 1,
        "healthy": summary(&healthy, StatusCode::OK),
        "inventory_unavailable": summary(&unavailable, StatusCode::SERVICE_UNAVAILABLE),
    })
}

fn save(report: &Value, path: &Path) -> std::io::Result<()> {
    let mut temp = NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer(&mut temp, report)?;
    temp.write_all(b"\n")?;
    temp.persist_noclobber(path)?;
    Ok(())
}

pub(super) fn write_report(report: &Value) {
    let path = std::env::var_os("TATARUS_PILOT_REPORT").expect("set TATARUS_PILOT_REPORT");
    let path = Path::new(&path);
    assert!(path.is_absolute(), "use an absolute report path");
    save(report, path).expect("cannot create a new pilot timing report");
}

#[test]
fn percentiles_keep_the_original_order_and_the_slowest_sample() {
    let descending =
        std::array::from_fn(|i| 100_u64.checked_sub(u64::try_from(i).unwrap()).unwrap());
    let report = summary(&descending, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(report["samples_ns"], json!(descending.as_slice()));
    assert_eq!(report["http_status"], 503);
    assert_eq!(report["p50_ns"], 50);
    assert_eq!(report["p95_ns"], 95);
    assert_eq!(report["p99_ns"], 99);
    assert_eq!(report["max_ns"], 100);
}

#[test]
fn a_second_run_cannot_replace_an_earlier_measurement() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read.json");
    let original = json!({"test": 1});
    save(&original, &path).unwrap();
    assert_eq!(
        save(&json!({"test": 2}), &path).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&std::fs::read(path).unwrap()).unwrap(),
        original
    );
}
