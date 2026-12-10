//! What Envoy forwards of the caller's client certificate, read as the chain
//! the gateway verifies.
//!
//! Envoy terminates the caller's mutual TLS, so the gateway sees the
//! caller's certificate only as Envoy forwards it. Envoy is trusted to have
//! seen the caller's key used in its handshake; it is not trusted to say who
//! the caller is. The gateway verifies the chain itself
//! ([`crate::ports::CallerVerifier`], over
//! `tatarus_net::IdentitySource::verify_forwarded_peer`), on every
//! `ext_authz` check and again on the `ext_proc` body.
//!
//! Two fields of the `ext_authz` check carry the certificate:
//!
//! - `attributes.source.certificate` (`include_peer_certificate: true`): the
//!   leaf alone, URL-encoded PEM, read from Envoy's own TLS session. No
//!   header sets it.
//! - the `x-forwarded-client-cert` (XFCC) request header, which Envoy's HTTP
//!   connection manager writes before any filter runs. With
//!   `forward_client_cert_details: SANITIZE_SET` and
//!   `set_current_client_cert_details: { chain: true }` it is one element,
//!   `By=<Envoy's URI SAN>;Hash=<hex SHA-256 of the leaf>;Chain="<URL-encoded
//!   PEM chain, leaf first>"`, and a value the client sent is replaced,
//!   never passed on. `SANITIZE` removes the header and sets nothing.
//!
//! [`ForwardClientCert`] declares which of the two the deployed Envoy is
//! configured with (`envoy.forward_client_cert_details` in the
//! configuration file), and [`client_chain`] reads the chain accordingly:
//!
//! - `sanitize`: the chain is the leaf alone. A check that carries the
//!   header at all is refused: this Envoy removes it, so a check with one
//!   did not come through the Envoy declared.
//! - `sanitize_set`: the header must be exactly one element, with exactly
//!   one `Hash` and one `Chain` and no key Envoy does not write; the hash
//!   must be the leaf's, the chain's first certificate must be the leaf in
//!   `source.certificate`, and a `Cert`, when present, must be that leaf too.
//!   The chain is then the one in the header, intermediates included, which
//!   is what verifying a leaf that an intermediate authority issued needs.
//!
//! Anything else (no leaf, a leaf that is not exactly one PEM certificate, a
//! header that does not parse or does not match the leaf) gives an empty
//! chain, which names no caller: gate 1 refuses it.

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

/// The request header Envoy writes the caller's certificate details into.
pub const XFCC_HEADER: &str = "x-forwarded-client-cert";

/// What the deployed Envoy does with the `x-forwarded-client-cert` header
/// (its HTTP connection manager's `forward_client_cert_details`).
///
/// Only the two modes in which Envoy never passes on a value the client
/// sent are accepted. `FORWARD_ONLY`, `APPEND_FORWARD` and
/// `ALWAYS_FORWARD_ONLY` would hand the gateway a header the client wrote,
/// so the configuration file cannot declare them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardClientCert {
    /// `SANITIZE`: Envoy removes the header. The gateway reads the leaf
    /// from `source.certificate` alone, which suffices when the trust bundle
    /// holds the authority that signs SVIDs.
    Sanitize,
    /// `SANITIZE_SET` with `set_current_client_cert_details: { chain: true }`:
    /// Envoy replaces the header with one element describing the caller's
    /// connection, chain included.
    SanitizeSet,
}

/// The caller's certificate chain, leaf first, from what Envoy forwarded:
/// `source_certificate` (the check's `source.certificate`) and `xfcc`
/// (every value of the `x-forwarded-client-cert` header in the check, in
/// order).
///
/// Empty when the two do not give one chain as the [module
/// documentation](self) describes. Nothing here is verified: the result is
/// only what the caller verifier checks.
#[must_use]
pub fn client_chain(
    mode: ForwardClientCert,
    source_certificate: &str,
    xfcc: &[&str],
) -> Vec<CertificateDer<'static>> {
    let Some(leaf) = single_certificate(source_certificate) else {
        return Vec::new();
    };
    match (mode, xfcc) {
        (ForwardClientCert::Sanitize, []) => vec![leaf],
        (ForwardClientCert::SanitizeSet, [header]) => set_chain(header, &leaf).unwrap_or_default(),
        (ForwardClientCert::Sanitize | ForwardClientCert::SanitizeSet, _) => Vec::new(),
    }
}

/// The chain the one element of `header` names, if it describes `leaf`.
fn set_chain(header: &str, leaf: &CertificateDer<'_>) -> Option<Vec<CertificateDer<'static>>> {
    let elements = split_unquoted(header, ',')?;
    let [element] = elements.as_slice() else {
        return None;
    };
    let mut hash = None;
    let mut chain = None;
    let mut cert = None;
    for pair in split_unquoted(element, ';')? {
        let (key, value) = pair.split_once('=')?;
        let value = unquote(value)?;
        let slot = match key.to_ascii_lowercase().as_str() {
            "hash" => &mut hash,
            "chain" => &mut chain,
            "cert" => &mut cert,
            // Written by Envoy, and not what identifies the caller.
            "by" | "subject" | "uri" | "dns" => continue,
            _ => return None,
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let hash = Sha256Digest::from_hex(&hash?.to_ascii_lowercase()).ok()?;
    if hash != sha256(leaf.as_ref()) {
        return None;
    }
    if let Some(cert) = cert
        && single_certificate(&cert).as_ref() != Some(leaf)
    {
        return None;
    }
    let chain = certificates(&chain?)?;
    (chain.first() == Some(leaf)).then_some(chain)
}

/// The one PEM certificate in URL-encoded `text`.
fn single_certificate(text: &str) -> Option<CertificateDer<'static>> {
    let [one] = <[CertificateDer<'static>; 1]>::try_from(certificates(text)?).ok()?;
    Some(one)
}

/// The PEM certificates in URL-encoded `text`, at least one. `None` when the
/// text does not decode or holds a section that does not parse.
fn certificates(text: &str) -> Option<Vec<CertificateDer<'static>>> {
    let pem = percent_decode(text)?;
    let certificates = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (!certificates.is_empty()).then_some(certificates)
}

/// Splits `text` at each `separator` that is not inside a double-quoted
/// value. A backslash inside quotes escapes the next character. `None` for
/// a quote that is not closed.
fn split_unquoted(text: &str, separator: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (at, ch) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == separator {
            parts.push(text.get(start..at)?);
            start = at.checked_add(ch.len_utf8())?;
        }
    }
    if quoted || escaped {
        return None;
    }
    parts.push(text.get(start..)?);
    Some(parts)
}

/// A value as written: bare, or in double quotes with `\"` and `\\`
/// escaped. A bare value may not hold a quote.
fn unquote(value: &str) -> Option<String> {
    let Some(inner) = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return (!value.contains('"')).then(|| value.to_owned());
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(chars.next()?),
            '"' => return None,
            other => out.push(other),
        }
    }
    Some(out)
}

/// Decodes `%XX` escapes; any other `%` is malformed.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let (&[hi, lo], tail) = tail.split_first_chunk::<2>()?;
            let digit = |c: u8| {
                char::from(c)
                    .to_digit(16)
                    .and_then(|d| u8::try_from(d).ok())
            };
            out.push(digit(hi)?.checked_mul(16)?.checked_add(digit(lo)?)?);
            rest = tail;
        } else {
            out.push(first);
            rest = tail;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_core::{PodUid, SpiffeId, TrustDomain, UnixMillis};
    use tatarus_devpki::DevCa;

    use super::*;

    const NOW: UnixMillis = UnixMillis(1_795_478_400_000);

    /// URL-encodes as Envoy does: every byte but the unreserved ones.
    fn url_encode(text: &str) -> String {
        text.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    struct Fixture {
        leaf_pem: String,
        leaf: CertificateDer<'static>,
        authority_pem: String,
        authority: CertificateDer<'static>,
    }

    fn fixture() -> Fixture {
        let ca = DevCa::generate(&TrustDomain::parse("corp.example").unwrap()).unwrap();
        let id = SpiffeId::parse("spiffe://corp.example/ns/finance/sa/billing-agent").unwrap();
        let pod = PodUid::parse("8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01").unwrap();
        let issued = ca
            .issue_workload(&id, Some(&pod), Duration::from_secs(3_600), NOW)
            .unwrap();
        Fixture {
            leaf_pem: issued.cert_chain_pem().to_owned(),
            leaf: CertificateDer::from(issued.certificate_der().to_vec()),
            authority_pem: ca.bundle_pem().to_owned(),
            authority: CertificateDer::from_pem_slice(ca.bundle_pem().as_bytes()).unwrap(),
        }
    }

    /// The element Envoy writes under `SANITIZE_SET` with `chain: true`.
    fn element(f: &Fixture, chain_pem: &str) -> String {
        format!(
            "By=spiffe://corp.example/ns/edge/sa/envoy;Hash={};Chain=\"{}\"",
            sha256(f.leaf.as_ref()).to_hex(),
            url_encode(chain_pem)
        )
    }

    #[test]
    fn sanitize_reads_the_leaf_alone_and_refuses_any_header() {
        let f = fixture();
        let source = url_encode(&f.leaf_pem);
        assert_eq!(
            client_chain(ForwardClientCert::Sanitize, &source, &[]),
            vec![f.leaf.clone()]
        );
        let header = element(&f, &f.leaf_pem);
        assert!(client_chain(ForwardClientCert::Sanitize, &source, &[header.as_str()]).is_empty());
    }

    #[test]
    fn sanitize_set_reads_the_chain_of_the_one_element() {
        let f = fixture();
        let source = url_encode(&f.leaf_pem);
        let chain_pem = format!("{}{}", f.leaf_pem, f.authority_pem);
        let header = element(&f, &chain_pem);
        assert_eq!(
            client_chain(ForwardClientCert::SanitizeSet, &source, &[header.as_str()]),
            vec![f.leaf.clone(), f.authority.clone()]
        );
        // Keys compare without regard to case, and `Cert` naming the leaf
        // is accepted.
        let header = format!(
            "by=spiffe://corp.example/ns/edge/sa/envoy;HASH={};cert=\"{}\";chain=\"{}\";URI=spiffe://corp.example/ns/finance/sa/billing-agent",
            sha256(f.leaf.as_ref()).to_hex(),
            url_encode(&f.leaf_pem),
            url_encode(&f.leaf_pem)
        );
        assert_eq!(
            client_chain(ForwardClientCert::SanitizeSet, &source, &[header.as_str()]),
            vec![f.leaf.clone()]
        );
    }

    #[test]
    fn sanitize_set_refuses_what_envoy_does_not_write() {
        let f = fixture();
        let source = url_encode(&f.leaf_pem);
        let good = element(&f, &f.leaf_pem);
        let other = fixture();
        let refused = |headers: &[&str]| {
            client_chain(ForwardClientCert::SanitizeSet, &source, headers).is_empty()
        };
        assert!(!refused(&[good.as_str()]));
        // No header, or two.
        assert!(refused(&[]));
        assert!(refused(&[good.as_str(), good.as_str()]));
        // Two elements: one a client appended to, or one appended to the
        // client's.
        assert!(refused(&[format!("{good},{good}").as_str()]));
        // A chain that starts with another leaf, though its hash is right.
        let swapped = format!(
            "Hash={};Chain=\"{}\"",
            sha256(f.leaf.as_ref()).to_hex(),
            url_encode(&other.leaf_pem)
        );
        assert!(refused(&[swapped.as_str()]));
        // The hash of another leaf.
        let wrong_hash = format!(
            "Hash={};Chain=\"{}\"",
            sha256(other.leaf.as_ref()).to_hex(),
            url_encode(&f.leaf_pem)
        );
        assert!(refused(&[wrong_hash.as_str()]));
        // A `Cert` that is not the leaf.
        let wrong_cert = format!("{good};Cert=\"{}\"", url_encode(&other.leaf_pem));
        assert!(refused(&[wrong_cert.as_str()]));
        // No hash, no chain, either one twice, or a key Envoy does not write.
        let hash = format!("Hash={}", sha256(f.leaf.as_ref()).to_hex());
        let chain = format!("Chain=\"{}\"", url_encode(&f.leaf_pem));
        assert!(refused(&[chain.as_str()]));
        assert!(refused(&[hash.as_str()]));
        assert!(refused(&[format!("{hash};{hash};{chain}").as_str()]));
        assert!(refused(&[format!("{hash};{chain};{chain}").as_str()]));
        assert!(refused(&[format!("{good};Role=admin").as_str()]));
        // An unclosed quote, a stray quote, a pair without `=`, a bad escape.
        assert!(refused(&[format!(
            "{hash};Chain=\"{}",
            url_encode(&f.leaf_pem)
        )
        .as_str()]));
        assert!(refused(&[format!("{good};By=a\"b").as_str()]));
        assert!(refused(&[format!("{good};By").as_str()]));
        assert!(refused(&[format!("{hash};Chain=\"%ZZ\"").as_str()]));
        // A chain that is not PEM at all.
        assert!(refused(&[format!("{hash};Chain=\"garbage\"").as_str()]));
    }

    #[test]
    fn a_leaf_that_is_not_exactly_one_certificate_names_no_chain() {
        let f = fixture();
        let header = element(&f, &f.leaf_pem);
        for source in [
            String::new(),
            "not%20pem".to_owned(),
            url_encode(&format!("{}{}", f.leaf_pem, f.authority_pem)),
            "%ZZ".to_owned(),
        ] {
            assert!(client_chain(ForwardClientCert::Sanitize, &source, &[]).is_empty());
            assert!(
                client_chain(ForwardClientCert::SanitizeSet, &source, &[header.as_str()])
                    .is_empty()
            );
        }
    }

    #[test]
    fn quoted_separators_do_not_split() {
        assert_eq!(
            split_unquoted(r#"a="x,y";b="q\"r";c=d"#, ';').unwrap(),
            vec![r#"a="x,y""#, r#"b="q\"r""#, "c=d"]
        );
        assert_eq!(
            split_unquoted(r#"a="x;y",b"#, ',').unwrap(),
            vec![r#"a="x;y""#, "b"]
        );
        assert_eq!(unquote(r#""q\"r""#).as_deref(), Some(r#"q"r"#));
        assert_eq!(unquote("bare").as_deref(), Some("bare"));
        assert!(split_unquoted(r#"a="open"#, ';').is_none());
    }

    #[test]
    fn percent_escapes_decode_and_bad_ones_refuse() {
        assert_eq!(percent_decode("a%20b%2Fc").unwrap(), b"a b/c");
        assert!(percent_decode("%2").is_none());
        assert!(percent_decode("%G0").is_none());
    }
}
