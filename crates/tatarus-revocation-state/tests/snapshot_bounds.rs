//! The largest snapshot the authority can sign is one a replica can read.
//!
//! `MAX_SNAPSHOT_BYTES` and `SNAPSHOT_LIMITS` are derived from the largest
//! signed record and `MAX_ENTRIES`. These tests build the largest record and
//! the largest snapshot envelope from the wire format, pin their sizes below
//! the published bounds, and parse a snapshot of `MAX_ENTRIES` of the largest
//! records with the replica's limits. Before the bound was derived, a snapshot
//! of about 5,600 such records was signed and served, compacted into an
//! anchor, and then refused by every reader, including the authority's own
//! restart.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use anyhow::Result;
use serde_json::{Value, json};
use tatarus_canon::{canonical_bytes_of, parse_as};
use tatarus_revocation_state::revocation::{
    Authority, Kill, Kind, MAX_ENTRIES, MAX_KILL_RECORD_BYTES, MAX_SNAPSHOT_BYTES, Record, Replica,
    SNAPSHOT_ENVELOPE_BYTES, SNAPSHOT_LIMITS, Selector, Snapshot, read_snapshot_file, unix_ms,
};
use tatarus_revocation_state::signing_key_from_seed;

/// The largest integer every JSON reader represents exactly: sixteen digits.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// The identifier limit (`validate_id`).
const MAX_ID: usize = 256;

fn id(fill: char) -> String {
    fill.to_string().repeat(MAX_ID)
}

fn hex(len: usize) -> String {
    "f".repeat(len)
}

/// The largest record of each shape a kill can take; their sizes depend only
/// on the lengths of the fields, so the hashes and signature are placeholders
/// of the right length.
fn largest_records() -> Vec<Value> {
    let payloads = [
        // A tree kill: the longest kind that may carry a bound, and the bound.
        json!({
            "selector": {"tenant": id('t'), "kind": "transaction", "value": id('v')},
            "owner": id('o'), "reason_code": id('r'), "origin": "automated",
            "effective_until_unix_ms": MAX_SAFE_INTEGER,
        }),
        // A session cutoff.
        json!({
            "selector": {"tenant": id('t'), "kind": "user", "value": id('v')},
            "owner": id('o'), "reason_code": id('r'), "origin": "automated",
            "session_cutoff_unix_ms": MAX_SAFE_INTEGER,
        }),
        // A persistent kill of the longest kind.
        json!({
            "selector": {"tenant": id('t'), "kind": "logical_agent", "value": id('v')},
            "owner": id('o'), "reason_code": id('r'), "origin": "automated",
        }),
    ];
    payloads
        .into_iter()
        .map(|payload| {
            json!({
                "body": {
                    "domain": "nexus-tatarusgate/revocation-entry/v1",
                    "stream": id('c'),
                    "sequence": MAX_SAFE_INTEGER,
                    "previous_hash": hex(64),
                    "payload": payload,
                },
                "hash": hex(64),
                "signature": hex(128),
            })
        })
        .collect()
}

fn snapshot_with(entries: Vec<Value>) -> Value {
    json!({
        "body": {
            "domain": "nexus-tatarusgate/revocation-snapshot/v1",
            "cluster": id('c'),
            "head": {"sequence": MAX_SAFE_INTEGER, "hash": hex(64)},
            "issued_unix_ms": MAX_SAFE_INTEGER,
            "key_id": hex(64),
            "entries": entries,
        },
        "signature": hex(128),
    })
}

/// Values as `tatarus_canon` counts them: one per scalar, array and object,
/// and one more per object member.
fn nodes(value: &Value) -> usize {
    match value {
        Value::Array(items) => items.iter().map(nodes).fold(1, usize::saturating_add),
        Value::Object(members) => members
            .values()
            .map(|member| nodes(member).saturating_add(1))
            .fold(1, usize::saturating_add),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => 1,
    }
}

/// Nesting as `tatarus_canon` counts it: a scalar is at depth 0.
fn depth(value: &Value) -> usize {
    let deepest = match value {
        Value::Array(items) => items.iter().map(depth).max(),
        Value::Object(members) => members.values().map(depth).max(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => return 0,
    };
    deepest.unwrap_or(0).saturating_add(1)
}

#[test]
fn the_largest_record_and_envelope_fit_the_published_bounds() -> Result<()> {
    let mut largest_record = 0;
    let mut largest_nodes = 0;
    let mut largest_depth = 0;
    for value in largest_records() {
        // Every shape is a record the wire format accepts.
        let record: Record<Kill> = serde_json::from_value(value.clone())?;
        largest_record = largest_record.max(canonical_bytes_of(&record)?.len());
        largest_nodes = largest_nodes.max(nodes(&value));
        largest_depth = largest_depth.max(depth(&value));
    }
    assert_eq!(largest_record, 1_840);
    assert!(largest_record <= MAX_KILL_RECORD_BYTES);
    let envelope_value = snapshot_with(Vec::new());
    let envelope: Snapshot = serde_json::from_value(envelope_value.clone())?;
    let envelope_bytes = canonical_bytes_of(&envelope)?.len();
    assert!(
        envelope_bytes <= SNAPSHOT_ENVELOPE_BYTES,
        "{envelope_bytes}"
    );

    // The arithmetic of the bound: every record at its largest, a comma between each
    // two, and the envelope.
    let worst = MAX_ENTRIES * largest_record + (MAX_ENTRIES - 1) + envelope_bytes;
    assert!(
        worst <= MAX_SNAPSHOT_BYTES,
        "{worst} > {MAX_SNAPSHOT_BYTES}"
    );
    assert_eq!(
        MAX_SNAPSHOT_BYTES,
        MAX_ENTRIES * (MAX_KILL_RECORD_BYTES + 1) + SNAPSHOT_ENVELOPE_BYTES
    );
    // The margin over the worst case is the margin on the record bound, about 11%.
    assert!(MAX_SNAPSHOT_BYTES - worst < MAX_SNAPSHOT_BYTES / 8);

    // The parser bounds: the records nest inside the envelope's entries array.
    assert_eq!(largest_nodes, 33);
    let worst_nodes = nodes(&envelope_value) + MAX_ENTRIES * largest_nodes;
    assert!(worst_nodes <= SNAPSHOT_LIMITS.max_nodes, "{worst_nodes}");
    let worst_depth = depth(&snapshot_with(vec![largest_records().remove(0)]));
    assert_eq!(worst_depth, 7);
    assert!(worst_depth <= SNAPSHOT_LIMITS.max_depth);

    // A real record with every identifier at its limit is no larger.
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let mut authority = Authority::open(
        &path,
        &id('c'),
        signing_key_from_seed(&[1; 32])?,
        signing_key_from_seed(&[2; 32])?,
    )?;
    let record = authority.kill(Kill::tree(
        id('t'),
        id('v'),
        id('o'),
        id('r'),
        unix_ms()? + 60_000,
    ))?;
    assert!(canonical_bytes_of(&record)?.len() <= largest_record);
    Ok(())
}

#[test]
fn a_snapshot_of_the_most_entries_of_the_largest_size_is_read_by_a_replica() -> Result<()> {
    let record = largest_records().remove(0);
    let value = snapshot_with(vec![record; MAX_ENTRIES]);
    let snapshot: Snapshot = serde_json::from_value(value)?;
    let bytes = canonical_bytes_of(&snapshot)?;
    assert!(bytes.len() > 17 * 1024 * 1024, "{}", bytes.len());
    assert!(bytes.len() <= MAX_SNAPSHOT_BYTES);
    // The parser limits a replica and the HTTP client apply accept it, and so does the
    // reader of an anchor or retained snapshot.
    let parsed: Snapshot = parse_as(&bytes, &SNAPSHOT_LIMITS)?;
    assert_eq!(parsed.entries().len(), MAX_ENTRIES);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("snapshot");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?
        .write_all(&bytes)?;
    assert_eq!(read_snapshot_file(&path)?.entries().len(), MAX_ENTRIES);
    Ok(())
}

/// The reviewer's case end to end: thousands of operator kills with long identifiers,
/// more than an 8 MiB snapshot holds, compact and reopen, and a replica installs the
/// anchor the authority wrote.
#[test]
fn an_authority_compacts_more_than_eight_mebibytes_of_kills_and_reopens() -> Result<()> {
    const KILLS: usize = 5_600;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("kills");
    Authority::initialize(&path)?;
    let cluster = id('c');
    let open = || {
        Authority::open(
            &path,
            &cluster,
            signing_key_from_seed(&[3; 32])?,
            signing_key_from_seed(&[4; 32])?,
        )
    };
    let mut authority = open()?;
    let long = "x".repeat(MAX_ID - 6);
    for index in 0..KILLS {
        authority.kill(Kill::operator(
            Selector {
                tenant: id('t'),
                kind: Kind::LogicalAgent,
                value: format!("{long}{index:06}"),
            },
            id('o'),
            id('r'),
        ))?;
    }
    let snapshot = authority.current_snapshot_bytes(unix_ms()?)?;
    assert!(snapshot.len() > 8 * 1024 * 1024, "{}", snapshot.len());
    let report = authority.compact()?;
    assert_eq!(report.retained, KILLS);
    drop(authority);
    let reopened = open()?;
    assert_eq!(reopened.base(), &report.anchor);
    let anchor = read_snapshot_file(&tatarus_revocation_state::revocation::anchor_path(&path)?)?;
    let mut replica = Replica::new(
        &cluster,
        signing_key_from_seed(&[3; 32])?.public_key(),
        signing_key_from_seed(&[4; 32])?.public_key(),
    )?;
    replica.install_snapshot(&anchor)?;
    assert_eq!(replica.head(), reopened.head());
    Ok(())
}
