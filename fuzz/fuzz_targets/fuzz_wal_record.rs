#![no_main]
//! Receipt WAL DSSE envelope and typed statement parser (`tatarus-wal`).
//!
//! Parses arbitrary bytes both as a strict canonical DSSE `Envelope` fed to
//! `WalRecord::from_envelope` and directly as every `StatementKind` payload so
//! all six canonical WAL statement schemas are reached without base64 wrapper
//! overhead.

use libfuzzer_sys::fuzz_target;
use tatarus_canon::{parse_as, Limits};
use tatarus_crypto::dsse::Envelope;
use tatarus_wal::{Statement, StatementKind, WalRecord};

fuzz_target!(|data: &[u8]| {
    if let Ok(envelope) = parse_as::<Envelope>(data, &Limits::DEFAULT) {
        if let Ok(record) = WalRecord::from_envelope(envelope) {
            let _ = Statement::parse(record.kind(), &record.envelope().payload);
        }
    }

    for kind in StatementKind::ALL {
        let _ = Statement::parse(kind, data);
    }
});
