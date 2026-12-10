//! The crate has no way to reach anything outside the process, so a
//! credential it finds cannot be tried against the service that issued it
//! (`DAT-039`), and its detection runs locally (`DAT-038`).
//!
//! These are structural checks. They read the source and the lock file; they
//! do not run an issuer endpoint and watch it. A property of source text is
//! weaker than a property of behaviour, and each check says what it would
//! miss.
#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The source with comments removed, so that documentation that says what the
/// crate does not do is not read as code that does it.
fn code_of(source: &str) -> String {
    source
        .lines()
        .map(|line| match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What source text has to hold for the crate to read a file, open a socket,
/// start a process, read the environment, sleep, read a wall clock or call
/// into code the compiler does not check.
const FORBIDDEN_IN_SOURCE: &[&str] = &[
    "std::net",
    "std::fs",
    "std::process",
    "std::env",
    "std::io",
    "std::thread",
    "std::time",
    "std::os",
    "std::ffi",
    "core::arch",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "Command::new",
    "File::open",
    "OpenOptions",
    "SystemTime",
    "Instant::now",
    "unsafe",
    "extern \"",
    "#[link",
    "include_bytes!",
    "include_str!",
    "env!(",
    "option_env!(",
    "tokio",
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    "async fn",
    ".await",
];

#[test]
fn no_source_file_has_a_way_out_of_the_process() {
    let mut files = Vec::new();
    rust_files(&crate_dir().join("src"), &mut files);
    assert!(files.len() >= 10, "found only {files:?}");
    for file in files {
        let code = code_of(&fs::read_to_string(&file).unwrap());
        for needle in FORBIDDEN_IN_SOURCE {
            assert!(
                !code.contains(needle),
                "{} uses {needle:?}",
                file.strip_prefix(crate_dir()).unwrap().display()
            );
        }
    }
}

#[test]
fn the_check_does_see_what_it_looks_for() {
    // A scanner that finds nothing proves nothing until it is shown to find
    // something: each needle is found in a line that uses it, and a comment
    // that mentions it is skipped.
    for needle in FORBIDDEN_IN_SOURCE {
        let line = format!("let x = {needle}::something();");
        assert!(code_of(&line).contains(needle), "{needle}");
        let comment = format!("// {needle} is not used here");
        assert!(!code_of(&comment).contains(needle), "{needle}");
    }
}

/// The names in `[dependencies]` or `[dev-dependencies]` of this crate.
fn declared(section: &str) -> BTreeSet<String> {
    let manifest = fs::read_to_string(crate_dir().join("Cargo.toml")).unwrap();
    let mut inside = false;
    let mut names = BTreeSet::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == format!("[{section}]");
            continue;
        }
        if inside
            && !line.is_empty()
            && !line.starts_with('#')
            && let Some((name, _)) = line.split_once('=')
        {
            names.insert(name.trim().trim_end_matches(".workspace").to_owned());
        }
    }
    names
}

#[test]
fn the_crate_declares_the_dependencies_it_has_and_no_more() {
    // A new dependency is supply-chain surface. Adding one means changing
    // this list in the same change, where a reviewer sees it.
    assert_eq!(
        declared("dependencies"),
        [
            "serde_json",
            "tatarus-core",
            "tatarus-inspection",
            "thiserror"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    assert_eq!(
        declared("dev-dependencies"),
        ["proptest"].into_iter().map(str::to_owned).collect()
    );
}

/// The packages of the workspace's lock file and what each depends on.
fn lock_graph() -> BTreeMap<String, Vec<String>> {
    let lock = fs::read_to_string(crate_dir().join("../../Cargo.lock")).unwrap();
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_dependencies = false;
    for line in lock.lines() {
        if line == "[[package]]" {
            current = None;
            in_dependencies = false;
        } else if let Some(name) = line.strip_prefix("name = \"") {
            let name = name.trim_end_matches('"').to_owned();
            graph.entry(name.clone()).or_default();
            current = Some(name);
        } else if line.starts_with("dependencies = [") {
            in_dependencies = true;
        } else if in_dependencies {
            if line.starts_with(']') {
                in_dependencies = false;
            } else if let (Some(package), Some(dep)) = (&current, line.trim().strip_prefix('"')) {
                let dep = dep.trim_end_matches(',').trim_end_matches('"');
                // "name" or "name 1.2.3".
                let dep = dep.split(' ').next().unwrap().to_owned();
                graph.entry(package.clone()).or_default().push(dep);
            }
        }
    }
    graph
}

/// Everything the crate's normal dependencies reach, itself included.
fn closure(
    graph: &BTreeMap<String, Vec<String>>,
    root: &str,
    skip: &BTreeSet<&str>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    while let Some(name) = stack.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        for dep in graph.get(&name).into_iter().flatten() {
            if !skip.contains(dep.as_str()) {
                stack.push(dep.clone());
            }
        }
    }
    seen
}

/// Crates that open sockets, speak a network protocol or run an async
/// runtime. None is reachable from this crate. (`libc` and the other
/// operating-system bindings are not listed: they are what a crate such as a
/// random number generator needs, and they open nothing by themselves.)
const NETWORK_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "h2",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "surf",
    "attohttpc",
    "minreq",
    "awc",
    "tokio",
    "async-std",
    "smol",
    "mio",
    "socket2",
    "rustls",
    "native-tls",
    "openssl",
    "openssl-sys",
    "tungstenite",
    "tonic",
    "quinn",
    "trust-dns-resolver",
    "hickory-resolver",
];

#[test]
fn no_network_client_or_runtime_is_reachable_from_the_crate() {
    let graph = lock_graph();
    assert!(
        graph.contains_key("tatarus-data-protection"),
        "the lock file lists the crate"
    );
    // `proptest` is a dev-dependency of this crate: the lock file lists the
    // dev-dependencies too, so it and what it pulls in are left out of the
    // closure of what the library links.
    let skip: BTreeSet<&str> = ["proptest"].into_iter().collect();
    let reached = closure(&graph, "tatarus-data-protection", &skip);
    for name in NETWORK_CRATES {
        assert!(!reached.contains(*name), "{name} is reachable: {reached:?}");
    }
    // The lock file does not say which of a package's dependencies are only
    // for its tests, so the closure over-reports: a crate in it may be a
    // dev-dependency of a crate this one depends on. A false alarm is the
    // direction to be wrong in; the check cannot miss a crate that is linked.
    assert!(reached.contains("tatarus-inspection"));
    assert!(reached.contains("serde_json"));
}

#[test]
fn the_graph_reader_does_reach_what_the_crate_depends_on() {
    // A reader that returned an empty graph would pass the check above.
    let graph = lock_graph();
    let direct = &graph["tatarus-data-protection"];
    for dep in [
        "serde_json",
        "tatarus-core",
        "tatarus-inspection",
        "thiserror",
        "proptest",
    ] {
        assert!(direct.iter().any(|d| d == dep), "{dep} not in {direct:?}");
    }
}
