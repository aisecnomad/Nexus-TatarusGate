#![no_main]
//! Canonical-JSON parsing and canonicalisation (tatarus-canon).
//!
//! Every byte sequence is first parsed as JSON under the parser's default
//! limits — the same limits the gateway applies to untrusted bodies. When it
//! parses, the canonical form is taken, and the invariant is checked: the
//! canonical form of the canonical form is byte-identical (RFC 8785 is a
//! fixed point), and re-parsing the canonical bytes under the same limits
//! succeeds. A crash, a hang or an invariant violation is a finding.

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse, to_canonical_bytes, Limits};

fuzz_target!(|data: &[u8]| {
    let Ok(value) = parse(data, &Limits::DEFAULT) else {
        return;
    };
    let canonical = to_canonical_bytes(&value);
    let reparsed = parse(&canonical, &Limits::DEFAULT)
        .unwrap_or_else(|e| panic!("canonical output must parse: {e}"));
    let recanonical = to_canonical_bytes(&reparsed);
    assert_eq!(
        canonical, recanonical,
        "canonical JSON must be a fixed point"
    );
});
