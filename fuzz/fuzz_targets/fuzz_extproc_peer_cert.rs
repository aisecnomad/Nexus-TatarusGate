#![no_main]
//! Forwarded Envoy peer certificate and X.509 leaf DER parser
//! (`tatarus-extproc-server::peer`).
//!
//! Envoy forwards the caller's leaf certificate in
//! `CheckRequest.attributes.source.certificate` as URL-encoded PEM, and the
//! gateway parses the underlying X.509 DER for SPIFFE URI SAN, pod DNS SAN,
//! Basic Constraints, Key Usage, and validity period. Any panic, hang, or
//! unbounded allocation is a finding; clean refusal is expected.

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_core::{TrustDomain, UnixMillis};
use tatarus_extproc_server::peer::{read_forwarded_certificate, read_leaf_der};

const NOW: UnixMillis = UnixMillis(1_800_000_000_000);

fn trust_domain() -> &'static TrustDomain {
    static DOMAIN: OnceLock<TrustDomain> = OnceLock::new();
    DOMAIN.get_or_init(|| {
        TrustDomain::parse("prod.tatarus.internal").unwrap_or_else(|_| unreachable!())
    })
}

fuzz_target!(|data: &[u8]| {
    let domain = trust_domain();
    let _ = read_leaf_der(data, domain, NOW);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = read_forwarded_certificate(text, domain, NOW);
    }
});
