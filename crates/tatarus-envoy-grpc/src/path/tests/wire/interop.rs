//! The server against grpc-go.
//!
//! `interop/cmd/client` is a Go program built on grpc-go and go-control-plane's generated Envoy
//! clients. It shares no code with this crate, not the TLS stack, the HTTP/2 implementation, the
//! gRPC framing or the protobuf runtime, so what it accepts is evidence that the server speaks
//! the protocol and not only its own dialect of it. The tests above use a Rust client written by
//! the same hand as the server.
//!
//! This test starts the server over mutual TLS with a scripted assembly, writes the authority's
//! bundle and two workload identities to a directory, builds the Go program and runs it. The
//! bodies are large enough to span many HTTP/2 frames and several flow-control windows in both
//! directions, and the Go side checks them byte for byte; the Rust side then checks that the
//! assembly saw the caller's and the backend's bodies byte for byte.
//!
//! It is ignored by default because it needs a Go toolchain and the pinned modules. Run it with
//!
//! ```text
//! cargo test -p tatarus-envoy-grpc --lib interop -- --ignored
//! ```

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use tatarus_devpki::IssuedIdentity;

use super::*;

/// How long the Go client may run in all. Each of its checks has its own, shorter limit.
const RUN_LIMIT: Duration = Duration::from_secs(180);

/// The checks the Go client runs, in order. The client prints `ok <name>` for each, so a check
/// that is added to one side and not the other fails here.
const CHECKS: [&str; 11] = [
    "the_connection_is_tls13_h2_and_the_server_proves_its_spiffe_id",
    "a_check_admits_and_names_a_claim",
    "a_check_that_cannot_be_read_is_denied_in_a_way_envoy_reads_as_a_denial",
    "a_refusal_comes_back_through_process_and_nothing_else_does",
    "a_governed_call_runs_the_whole_exchange",
    "a_claim_is_good_for_one_stream",
    "a_claim_that_was_never_issued_is_refused",
    "a_workload_that_is_not_an_allowed_envoy_is_refused_on_both_methods",
    "a_check_over_the_size_cap_is_refused",
    "a_compressed_message_is_refused",
    "governed_calls_share_one_connection",
];

/// Governed calls that reach gate 8: the whole exchange once, and the concurrent ones.
const CALLS_THAT_REACH_GATE_8: usize = 1 + 8;

/// A JSON document of `size` bytes or a little more. The padding is a cycle of a prime number of
/// letters, so a chunk that is dropped, repeated or reordered anywhere in the stream changes
/// the document.
pub(super) fn document(key: &str, size: usize) -> Vec<u8> {
    let pad: String = "abcdefghijklmnopqrstuvw"
        .chars()
        .cycle()
        .take(size)
        .collect();
    format!(r#"{{"jsonrpc":"2.0","id":1,"{key}":"{pad}"}}"#).into_bytes()
}

pub(super) fn write_identity(dir: &Path, name: &str, issued: &IssuedIdentity) {
    fs::write(dir.join(format!("{name}.pem")), issued.cert_chain_pem()).unwrap();
    fs::write(dir.join(format!("{name}.key")), issued.private_key_pem()).unwrap();
}

/// Runs a command to its end, and kills it if it outlives the limit. The output goes to files, so
/// a program that writes a lot cannot fill a pipe nobody reads.
fn run_to_end(
    mut command: Command,
    dir: &Path,
    name: &str,
) -> (Option<std::process::ExitStatus>, String) {
    let out = dir.join(format!("{name}.out"));
    let err = dir.join(format!("{name}.err"));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(fs::File::create(&out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&err).unwrap()))
        .spawn()
        .unwrap_or_else(|e| panic!("could not start {name}: {e}"));
    let deadline = Instant::now().checked_add(RUN_LIMIT).unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= deadline {
            child.kill().ok();
            child.wait().ok();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut transcript = fs::read_to_string(&out).unwrap_or_default();
    transcript.push_str(&fs::read_to_string(&err).unwrap_or_default());
    (status, transcript)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a Go toolchain and the pinned Go modules; run with --ignored"]
async fn grpc_go_runs_the_whole_surface_against_the_server_over_mutual_tls() {
    let request = document("pad", 120 * 1024);
    let canonical = document("canonical", 300 * 1024);
    let backend = document("raw", 400 * 1024);
    let released = document("inspected", 500 * 1024);

    let mut scenario = Scenario::new();
    scenario.payload = canonical.clone();
    scenario.inspect = InspectScript::Release(released.clone());
    let server = Server::start(scenario).await;

    // What the client is given: the authority, an allowed Envoy, one that is not, and the bodies.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::write(path.join("ca.pem"), server.pki.ca.bundle_pem()).unwrap();
    for (name, id) in [("envoy", ENVOY), ("intruder", "ns/edge/sa/intruder")] {
        let issued = server
            .pki
            .ca
            .issue_workload(&spiffe(id), Some(&pod(1)), HOUR, server.pki.now)
            .unwrap();
        write_identity(path, name, &issued);
    }
    for (name, body) in [
        ("request", &request),
        ("canonical", &canonical),
        ("backend", &backend),
        ("released", &released),
    ] {
        fs::write(path.join(format!("{name}.json")), body).unwrap();
    }

    // Build the client where the test can see a compile error as such, and run the binary.
    let interop = Path::new(env!("CARGO_MANIFEST_DIR")).join("interop");
    let binary = path.join("client");
    let mut build = Command::new("go");
    build
        .args(["build", "-buildvcs=false", "-o"])
        .arg(&binary)
        .arg("./cmd/client")
        .current_dir(&interop)
        // The modules are pinned and hashed in go.sum, and nothing may rewrite them. The Go
        // command picks the toolchain go.mod asks for and checks any it has to fetch against
        // the checksum database, so this is not overridden.
        .env("GOFLAGS", "-mod=readonly");
    let dir_for_build = path.to_path_buf();
    let (built, transcript) =
        tokio::task::spawn_blocking(move || run_to_end(build, &dir_for_build, "build"))
            .await
            .unwrap();
    assert!(
        built.is_some_and(|status| status.success()),
        "go build failed (is a Go toolchain installed, and are the modules in its cache?):\n{transcript}"
    );

    let mut client = Command::new(&binary);
    client
        .args(["-addr", &server.addr.to_string()])
        .args(["-server-name", &pod(GATE_POD).to_dns_san()])
        .args(["-server-id", spiffe(GATE).as_str()])
        .args(["-now", &(server.pki.now.0 / 1000).to_string()])
        .args(["-minted", MINTED]);
    for (flag, file) in [
        ("-ca", "ca.pem"),
        ("-cert", "envoy.pem"),
        ("-key", "envoy.key"),
        ("-intruder-cert", "intruder.pem"),
        ("-intruder-key", "intruder.key"),
        ("-request-body", "request.json"),
        ("-canonical-body", "canonical.json"),
        ("-backend-body", "backend.json"),
        ("-released-body", "released.json"),
    ] {
        client.arg(flag).arg(path.join(file));
    }
    let dir_for_run = path.to_path_buf();
    let (status, transcript) =
        tokio::task::spawn_blocking(move || run_to_end(client, &dir_for_run, "client"))
            .await
            .unwrap();

    // Every check ran and passed, in the order the client lists them, and nothing else is said.
    assert!(
        status.is_some_and(|status| status.success()),
        "the Go client failed or did not finish:\n{transcript}"
    );
    let lines: Vec<&str> = transcript.lines().collect();
    let mut expected: Vec<String> = CHECKS.iter().map(|name| format!("ok {name}")).collect();
    expected.push(format!("checks={} failed=0", CHECKS.len()));
    assert_eq!(lines, expected, "the transcript:\n{transcript}");

    // The server saw the bodies the Go side sent, whole, and every call was settled.
    server
        .eventually("no request is left in flight", |_| {
            server.shell.pending() == 0
        })
        .await;
    let record = server.log.lock().unwrap();
    assert!(
        record.engine_bodies.len() > CALLS_THAT_REACH_GATE_8,
        "the engine ran {} times",
        record.engine_bodies.len()
    );
    assert!(
        record.engine_bodies.iter().all(|body| *body == request),
        "the engine was given a body other than the caller's"
    );
    assert_eq!(record.inspections.len(), CALLS_THAT_REACH_GATE_8);
    assert!(
        record
            .inspections
            .iter()
            .all(|(status, body)| *status == 200 && *body == backend),
        "gate 8 was given a body other than the backend's"
    );
}
