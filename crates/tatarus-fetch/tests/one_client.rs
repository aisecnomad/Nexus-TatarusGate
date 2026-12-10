//! `MED-096`: no component fetches a URL with any other client.
//!
//! The requirement asks for a build-time check that fails when code opens an
//! outbound connection other than through the hardened client. This is that
//! check, and its reach should be read plainly. It reads source text. It
//! finds every file under `crates/*/src` that names an interface able to
//! open a network connection or speak HTTP as a client, and it compares
//! that set with a reviewed list, each entry with the reason the file is
//! allowed to name one. It also reads `Cargo.lock` for HTTP client crates
//! that bring a connector, a resolver and a redirect policy of their own.
//!
//! What it catches: a new file that dials, resolves or speaks client HTTP,
//! and a new dependency on a general HTTP client. The change does not build
//! until someone adds a line here and a reviewer reads the reason.
//!
//! What it does not catch: a connection opened through a name this list
//! does not watch (a macro, a re-export from another crate, a foreign
//! function), code outside `crates/*/src`, or a file already on the list
//! that grows a second use. It is a tripwire for the honest mistake, and
//! review of the listed files remains the control.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Names that open a network connection, resolve a host name, or drive HTTP
/// from the client side.
const WATCHED: &[&str] = &[
    "TcpStream",
    "TcpSocket",
    "UdpSocket",
    "lookup_host",
    "ToSocketAddrs",
    "to_socket_addrs",
    "client::conn",
    "client::legacy",
    "tokio_postgres",
];

/// Every file under `crates/*/src` that may name one of [`WATCHED`], and why
/// it is not a second way to fetch a URL.
const REVIEWED: &[(&str, &str)] = &[
    (
        "tatarus-fetch/src/client.rs",
        "the hardened client: HTTP/1.1 over the stream its sealed dialer returned",
    ),
    (
        "tatarus-fetch/src/net.rs",
        "the hardened client: its resolver, and the one dialer, which connects to a checked address",
    ),
    (
        "tatarus-net/src/client.rs",
        "service-to-service calls to an address from configuration; the server is accepted by SPIFFE ID only and no URL is fetched",
    ),
    (
        "tatarus-net/src/server.rs",
        "accepts inbound connections; opens none",
    ),
    (
        "tatarus-net/src/uds.rs",
        "HTTP over a Unix socket on this host",
    ),
    (
        "tatarus-net/src/workload.rs",
        "the SPIFFE Workload API over a Unix socket on this host",
    ),
    (
        "tatarus-postgres-replay/src/lib.rs",
        "the Postgres wire protocol to the database address from configuration",
    ),
];

/// General HTTP client crates. Each brings its own connector, resolver,
/// proxy handling and redirect policy, none of which the hardened client's
/// checks reach.
const HTTP_CLIENT_CRATES: &[&str] = &[
    "attohttpc",
    "awc",
    "curl",
    "curl-sys",
    "http-client",
    "hyper-proxy",
    "hyper-rustls",
    "hyper-tls",
    "isahc",
    "minreq",
    "reqwest",
    "surf",
    "ureq",
];

/// The workspace's `crates` directory: the parent of this crate's own.
fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn entries(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<PathBuf>>>()?;
    entries.sort();
    Ok(entries)
}

fn rust_files(dir: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
    for path in entries(dir)? {
        if path.is_dir() {
            rust_files(&path, found)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    Ok(())
}

/// Whether the source names a watched interface outside a comment line.
fn names_a_watched_interface(source: &str) -> bool {
    source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .any(|line| WATCHED.iter().any(|name| line.contains(name)))
}

#[test]
fn every_file_that_can_open_a_connection_is_on_the_reviewed_list() {
    let crates = crates_dir();
    let mut found = BTreeSet::new();
    let members = entries(&crates).unwrap();
    assert!(members.len() > 30, "the workspace's crates were found");
    for member in members {
        let source_dir = member.join("src");
        if !source_dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&source_dir, &mut files).unwrap();
        for file in files {
            if names_a_watched_interface(&fs::read_to_string(&file).unwrap()) {
                let relative = file.strip_prefix(&crates).unwrap();
                found.insert(relative.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    let reviewed: BTreeSet<String> = REVIEWED
        .iter()
        .map(|(file, _)| (*file).to_owned())
        .collect();
    assert_eq!(reviewed.len(), REVIEWED.len(), "a file is listed twice");
    assert!(REVIEWED.iter().all(|(_, reason)| !reason.is_empty()));

    let unreviewed: Vec<&String> = found.difference(&reviewed).collect();
    assert!(
        unreviewed.is_empty(),
        "these files name an interface that can open a network connection and are not on the \
         reviewed list: {unreviewed:?}. An outbound fetch of a URL goes through tatarus-fetch \
         (MED-096). If the file does something else, add it to REVIEWED in \
         crates/tatarus-fetch/tests/one_client.rs with the reason, for a reviewer to read."
    );
    let stale: Vec<&String> = reviewed.difference(&found).collect();
    assert!(
        stale.is_empty(),
        "these files are on the reviewed list and no longer name a watched interface: {stale:?}. \
         Remove them from REVIEWED so the list stays the set that needs review."
    );
}

#[test]
fn the_check_sees_a_dial_and_ignores_a_comment() {
    assert!(names_a_watched_interface(
        "let stream = tokio::net::TcpStream::connect(address).await?;"
    ));
    assert!(names_a_watched_interface(
        "use std::net::ToSocketAddrs as _;"
    ));
    assert!(names_a_watched_interface(
        "    use hyper_util::client::legacy::Client;\n"
    ));
    assert!(names_a_watched_interface(
        "/// docs\nfn f() { tokio::net::lookup_host(host) }"
    ));
    assert!(!names_a_watched_interface(
        "// A TcpStream would be opened here.\n/// See `lookup_host`.\nfn f() {}"
    ));
    assert!(!names_a_watched_interface("use tokio::net::TcpListener;"));
}

#[test]
fn no_general_http_client_crate_is_in_the_lock_file() {
    let lock = fs::read_to_string(crates_dir().join("..").join("Cargo.lock")).unwrap();
    let locked: BTreeSet<&str> = lock
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect();
    assert!(locked.contains("tatarus-fetch"), "the lock file was read");
    assert!(locked.contains("hyper"));

    let present: Vec<&&str> = HTTP_CLIENT_CRATES
        .iter()
        .filter(|name| locked.contains(**name))
        .collect();
    assert!(
        present.is_empty(),
        "the lock file holds a general HTTP client: {present:?}. It brings its own connector, \
         resolver, proxy handling and redirect policy. Outbound fetches go through tatarus-fetch \
         (MED-096)."
    );
}
