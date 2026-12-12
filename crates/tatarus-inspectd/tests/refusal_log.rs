#![cfg(test)]

//! What the service writes to its log when a flood of requests is refused.
//!
//! This test is alone in its binary on purpose. It sets a logger for its own
//! thread, and `tracing` keeps one answer per call site for the whole
//! process: when only one logger exists and another test's thread reaches a
//! call site first, with no logger, the call site is switched off for every
//! thread and this test's logger never hears from it. A test binary that has
//! only this test has no such thread.

mod common;

use std::sync::Arc;

use common::{Options, Pki, Served, raw, spiffe};
use http::{Method, StatusCode};
use tatarus_inspectd::log::Log;

/// A log sink the test can read back.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The number after ` field=` on a log line.
fn number(line: &str, field: &str) -> u64 {
    let rest = line.split(&format!(" {field}=")).nth(1).unwrap();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap()
}

// One thread, so that the logger set for this test sees the server's tasks too.
#[tokio::test(flavor = "current_thread")]
async fn a_flood_of_refusals_is_logged_a_kind_at_a_time_and_counted_in_full() {
    let captured = Captured::default();
    let _logger = tracing::subscriber::set_default(Log::new(captured.clone()));
    let pki = Pki::new();
    let served = Served::spawn(&pki, Options::default()).await;
    let to = served.destination();
    // In the trust domain and on neither list, and the gateway, which is
    // listed, sends bodies that are not the schema and asks for a path the
    // service does not serve.
    let flooder = pki.client(&spiffe("acme", "flooder"));
    let gateway = pki.client(&pki.gateway);

    for _ in 0..40 {
        let (status, _) = raw(&flooder, &to, Method::POST, "/v1/audit", b"{}").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = raw(&flooder, &to, Method::GET, "/nowhere", b"").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = raw(&gateway, &to, Method::POST, "/v1/audit", b"not json").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = raw(&gateway, &to, Method::GET, "/nowhere", b"").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // Stopping the service writes the counts that no line has carried.
    served.stop().await;

    let written = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    let mut accounted = 0_u64;
    let mut full = 0_usize;
    for line in written.lines().filter(|line| line.contains(" suppressed=")) {
        accounted = accounted.saturating_add(number(line, "suppressed"));
        if line.contains("message=\"request refused\"") {
            accounted = accounted.saturating_add(1);
            full += 1;
        }
    }
    assert_eq!(
        accounted, 160,
        "every refusal is on a line or in a count:\n{written}"
    );
    // Four kinds of refusal, each written in full when it first happened (and
    // again only if a whole interval passed in the middle of the test).
    assert!(
        (4..=8).contains(&full),
        "{full} full lines for 160 refusals:\n{written}"
    );
    for (route, status, code) in [
        ("/v1/audit", "403", "caller_not_allowed"),
        ("other", "403", "caller_not_allowed"),
        ("/v1/audit", "400", "malformed"),
        ("other", "404", "no_such_route"),
    ] {
        let named = written.lines().any(|line| {
            line.contains("message=\"request refused\"")
                && line.contains(&format!("route=\"{route}\""))
                && line.contains(&format!("status={status}"))
                && line.contains(&format!("code=\"{code}\""))
        });
        assert!(
            named,
            "no full line for {route} {status} {code}:\n{written}"
        );
    }
    assert!(written.contains("sa/flooder"), "{written}");
}
