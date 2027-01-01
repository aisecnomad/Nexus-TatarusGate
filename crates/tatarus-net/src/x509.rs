//! The two facts about a leaf certificate that `rustls-webpki` does not expose.
//!
//! `rustls-webpki` validates the certificate chain, and this crate never
//! accepts a certificate it has not validated. Two things are still missing
//! from its public interface:
//!
//! * the ends of the validity period, which a caller needs to stop using a
//!   connection when the peer's certificate expires and to refuse an own
//!   certificate that is not yet valid, and
//! * the subject alternative names exactly as the certificate lists them. Its
//!   name iterators skip an entry that is not UTF-8 and stop silently at the
//!   first malformed one, so "exactly one URI name" cannot be decided from
//!   them: a second URI behind a malformed entry would be invisible.
//!
//! This module reads those two facts with a small DER reader that accepts the
//! same certificate structure `rustls-webpki` accepts and refuses everything
//! else. It decides nothing about trust. It runs only on a certificate whose
//! chain has already been validated, and the caller compares its answer with
//! `rustls-webpki`'s view of the same bytes, so a disagreement between the two
//! readers is a refusal and never a second opinion.

use tatarus_core::UnixMillis;

/// The most subject alternative names a certificate may list. A workload
/// certificate has one URI and at most a handful of DNS names; the bound keeps
/// the work per handshake small.
pub(crate) const MAX_NAMES: usize = 32;
/// The most extensions a certificate may carry.
const MAX_EXTENSIONS: usize = 64;

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT`, the version field of a certificate.
const VERSION: u8 = 0xa0;
/// `[3] EXPLICIT`, the extensions field of a certificate.
const EXTENSIONS: u8 = 0xa3;
/// `[2] IMPLICIT IA5String`, a `dNSName` general name.
const DNS_NAME: u8 = 0x82;
/// `[6] IMPLICIT IA5String`, a `uniformResourceIdentifier` general name.
const URI_NAME: u8 = 0x86;
/// The contents of the object identifier 2.5.29.17, `subjectAltName`.
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Why a certificate could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum X509Error {
    /// The bytes are not a DER certificate of the structure this reader
    /// accepts.
    Malformed,
    /// The certificate lists more names or extensions than the bound allows.
    TooManyNames,
}

/// Splits the first DER sequence, including its tag and length, from a chain.
pub(crate) fn take_der_sequence(der: &[u8]) -> Result<(&[u8], &[u8]), X509Error> {
    let mut reader = Reader(der);
    reader.expect(SEQUENCE)?;
    let length = der.len().saturating_sub(reader.0.len());
    let encoded = der.get(..length).ok_or(X509Error::Malformed)?;
    Ok((encoded, reader.0))
}

/// What this module reads from a leaf certificate.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LeafFacts<'a> {
    /// The start of the validity period.
    pub(crate) not_before: UnixMillis,
    /// The end of the validity period.
    pub(crate) not_after: UnixMillis,
    /// Every `uniformResourceIdentifier` name, in certificate order, as raw
    /// bytes. Nothing is skipped.
    pub(crate) uri_names: Vec<&'a [u8]>,
    /// Every `dNSName` name, in certificate order, as raw bytes.
    pub(crate) dns_names: Vec<&'a [u8]>,
}

/// Reads only the validity period (`notBefore`, `notAfter`) of a DER-encoded
/// X.509 certificate (intermediate CA or trust anchor) without inspecting SAN
/// extensions (`N3`).
///
/// Accepts both v1 certificates (no explicit `[0]` version field) and v2/v3
/// certificates so legacy root anchors are handled uniformly.
pub(crate) fn validity_window(der: &[u8]) -> Result<(UnixMillis, UnixMillis), X509Error> {
    let mut outer = Reader(der);
    let mut certificate = Reader(outer.expect(SEQUENCE)?);
    outer.end()?;
    let mut tbs = Reader(certificate.expect(SEQUENCE)?);
    certificate.expect(SEQUENCE)?; // signatureAlgorithm
    certificate.expect(BIT_STRING)?; // signatureValue
    certificate.end()?;

    // Optional explicit `[0]` version tag (absent in X.509 v1).
    if tbs.0.first().copied() == Some(VERSION) {
        tbs.expect(VERSION)?;
    }
    tbs.expect(INTEGER)?; // serialNumber
    tbs.expect(SEQUENCE)?; // signature
    tbs.expect(SEQUENCE)?; // issuer
    let mut validity = Reader(tbs.expect(SEQUENCE)?);
    tbs.expect(SEQUENCE)?; // subject
    tbs.expect(SEQUENCE)?; // subjectPublicKeyInfo

    let (tag, value) = validity.tlv()?;
    let not_before = time(tag, value)?;
    let (tag, value) = validity.tlv()?;
    let not_after = time(tag, value)?;
    validity.end()?;
    Ok((not_before, not_after))
}

/// Reads the validity period and the subject alternative names of a
/// certificate.
pub(crate) fn leaf_facts(der: &[u8]) -> Result<LeafFacts<'_>, X509Error> {
    let mut outer = Reader(der);
    let mut certificate = Reader(outer.expect(SEQUENCE)?);
    outer.end()?;
    let mut tbs = Reader(certificate.expect(SEQUENCE)?);
    certificate.expect(SEQUENCE)?; // signatureAlgorithm
    certificate.expect(BIT_STRING)?; // signatureValue
    certificate.end()?;

    // Only version 3 certificates are accepted, as in `rustls-webpki`, so the
    // version field is always present.
    tbs.expect(VERSION)?;
    tbs.expect(INTEGER)?; // serialNumber
    tbs.expect(SEQUENCE)?; // signature
    tbs.expect(SEQUENCE)?; // issuer
    let mut validity = Reader(tbs.expect(SEQUENCE)?);
    tbs.expect(SEQUENCE)?; // subject
    tbs.expect(SEQUENCE)?; // subjectPublicKeyInfo

    let (tag, value) = validity.tlv()?;
    let not_before = time(tag, value)?;
    let (tag, value) = validity.tlv()?;
    let not_after = time(tag, value)?;
    validity.end()?;

    let mut facts = LeafFacts {
        not_before,
        not_after,
        uri_names: Vec::new(),
        dns_names: Vec::new(),
    };
    if tbs.is_empty() {
        return Ok(facts);
    }
    // The unique identifier fields `[1]` and `[2]` are refused here, as
    // `rustls-webpki` refuses them: the only thing that may follow the public
    // key is the extensions field.
    let mut wrapper = Reader(tbs.expect(EXTENSIONS)?);
    tbs.end()?;
    let mut extensions = Reader(wrapper.expect(SEQUENCE)?);
    wrapper.end()?;

    let mut seen_names = false;
    let mut count = 0_usize;
    while !extensions.is_empty() {
        count = count.saturating_add(1);
        if count > MAX_EXTENSIONS {
            return Err(X509Error::TooManyNames);
        }
        let mut extension = Reader(extensions.expect(SEQUENCE)?);
        let oid = extension.expect(OBJECT_IDENTIFIER)?;
        let (mut tag, mut value) = extension.tlv()?;
        if tag == BOOLEAN {
            (tag, value) = extension.tlv()?; // critical
        }
        if tag != OCTET_STRING {
            return Err(X509Error::Malformed);
        }
        extension.end()?;
        if oid != SUBJECT_ALT_NAME {
            continue;
        }
        // A second subjectAltName extension is refused: with two, "the"
        // names of the certificate would depend on which one a reader takes.
        if seen_names {
            return Err(X509Error::Malformed);
        }
        seen_names = true;
        read_names(value, &mut facts)?;
    }
    Ok(facts)
}

/// Reads the contents of a subjectAltName extension into `facts`.
fn read_names<'a>(extension_value: &'a [u8], facts: &mut LeafFacts<'a>) -> Result<(), X509Error> {
    let mut outer = Reader(extension_value);
    let mut names = Reader(outer.expect(SEQUENCE)?);
    outer.end()?;
    let mut count = 0_usize;
    while !names.is_empty() {
        count = count.saturating_add(1);
        if count > MAX_NAMES {
            return Err(X509Error::TooManyNames);
        }
        let (tag, value) = names.tlv()?;
        match tag {
            URI_NAME => facts.uri_names.push(value),
            DNS_NAME => facts.dns_names.push(value),
            // Other kinds of name (addresses, directory names) carry no
            // identity this product uses. They are counted and passed over.
            _ => {}
        }
    }
    Ok(())
}

/// A cursor over DER bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Succeeds only when every byte has been read. Trailing bytes are how
    /// two readers come to disagree about one certificate.
    fn end(&self) -> Result<(), X509Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(X509Error::Malformed)
        }
    }

    fn byte(&mut self) -> Result<u8, X509Error> {
        let (first, rest) = self.0.split_first().ok_or(X509Error::Malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    /// Reads one tag, length and value. Only single-byte tags and definite
    /// lengths of at most two bytes in their shortest form are accepted, which
    /// is all DER allows for a certificate under 64 KiB.
    fn tlv(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        let tag = self.byte()?;
        if tag & 0x1f == 0x1f {
            return Err(X509Error::Malformed);
        }
        let length = match self.byte()? {
            short @ 0..=0x7f => usize::from(short),
            0x81 => {
                let length = self.byte()?;
                if length < 0x80 {
                    return Err(X509Error::Malformed);
                }
                usize::from(length)
            }
            0x82 => {
                let high = self.byte()?;
                let low = self.byte()?;
                if high == 0 {
                    return Err(X509Error::Malformed);
                }
                usize::from(u16::from_be_bytes([high, low]))
            }
            _ => return Err(X509Error::Malformed),
        };
        let (value, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(X509Error::Malformed)?;
        self.0 = rest;
        Ok((tag, value))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], X509Error> {
        match self.tlv()? {
            (found, value) if found == tag => Ok(value),
            _ => Err(X509Error::Malformed),
        }
    }
}

/// Converts a certificate time to a timestamp.
///
/// RFC 5280 allows exactly two forms: `UTCTime` as `YYMMDDHHMMSSZ` and
/// `GeneralizedTime` as `YYYYMMDDHHMMSSZ`, both in UTC and without fractions.
fn time(tag: u8, value: &[u8]) -> Result<UnixMillis, X509Error> {
    let (year, rest) = match (tag, value) {
        (UTC_TIME, [y1, y2, rest @ ..]) => {
            let two_digit = number(&[*y1, *y2])?;
            // RFC 5280 section 4.1.2.5.1: 50 to 99 are in the 1900s.
            let century = if two_digit >= 50 { 1900 } else { 2000 };
            (two_digit.saturating_add(century), rest)
        }
        (GENERALIZED_TIME, [y1, y2, y3, y4, rest @ ..]) => (number(&[*y1, *y2, *y3, *y4])?, rest),
        _ => return Err(X509Error::Malformed),
    };
    let [m1, m2, d1, d2, h1, h2, min1, min2, s1, s2, b'Z'] = rest else {
        return Err(X509Error::Malformed);
    };
    let month = number(&[*m1, *m2])?;
    let day = number(&[*d1, *d2])?;
    let hour = number(&[*h1, *h2])?;
    let minute = number(&[*min1, *min2])?;
    let second = number(&[*s1, *s2])?;
    let in_range = (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59;
    if !in_range {
        return Err(X509Error::Malformed);
    }
    Ok(UnixMillis::from_secs(seconds_since_epoch(
        year, month, day, hour, minute, second,
    )))
}

/// Reads up to four ASCII digits as a number.
fn number(digits: &[u8]) -> Result<i64, X509Error> {
    digits.iter().try_fold(0_i64, |value, digit| {
        if digit.is_ascii_digit() {
            Ok(value
                .saturating_mul(10)
                .saturating_add(i64::from(digit.wrapping_sub(b'0'))))
        } else {
            Err(X509Error::Malformed)
        }
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 31,
    }
}

/// Seconds from the Unix epoch to a UTC date and time.
///
/// The date part is the `days_from_civil` algorithm by Howard Hinnant. The
/// caller has checked every field, and the year has at most four digits, so
/// the plain arithmetic cannot overflow an `i64`.
#[allow(clippy::arithmetic_side_effects)]
fn seconds_since_epoch(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
) -> i64 {
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year.rem_euclid(400);
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    days * 86_400 + hour * 3_600 + minute * 60 + second
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(text: &str) -> Result<UnixMillis, X509Error> {
        time(UTC_TIME, text.as_bytes())
    }

    fn generalized(text: &str) -> Result<UnixMillis, X509Error> {
        time(GENERALIZED_TIME, text.as_bytes())
    }

    #[test]
    fn times_match_reference_values() {
        // Reference values from `date -u -d <time> +%s`.
        assert_eq!(utc("700101000000Z"), Ok(UnixMillis::from_secs(0)));
        assert_eq!(
            utc("261124000000Z"),
            Ok(UnixMillis::from_secs(1_795_478_400))
        );
        assert_eq!(utc("000229235959Z"), Ok(UnixMillis::from_secs(951_868_799)));
        assert_eq!(
            utc("491231235959Z"),
            Ok(UnixMillis::from_secs(2_524_607_999))
        );
        assert_eq!(
            utc("500101000000Z"),
            Ok(UnixMillis::from_secs(-631_152_000))
        );
        assert_eq!(
            generalized("20500101000000Z"),
            Ok(UnixMillis::from_secs(2_524_608_000))
        );
        assert_eq!(
            generalized("21000228235959Z"),
            Ok(UnixMillis::from_secs(4_107_542_399))
        );
        assert_eq!(
            generalized("21000301000000Z"),
            Ok(UnixMillis::from_secs(4_107_542_400))
        );
        assert_eq!(
            generalized("99991231235959Z"),
            Ok(UnixMillis::from_secs(253_402_300_799))
        );
    }

    #[test]
    fn times_outside_the_rfc_5280_profile_are_refused() {
        for bad in [
            "",
            "2611240000Z",       // no seconds
            "261124000000",      // no zone
            "261124000000+0000", // offset instead of Z
            "261124000000z",     // lowercase zone
            "261324000000Z",     // month 13
            "260024000000Z",     // month 0
            "261131000000Z",     // 31 November
            "260229000000Z",     // 29 February in a common year
            "261124240000Z",     // hour 24
            "261124006000Z",     // minute 60
            "261124000060Z",     // leap second
            "26112400000 Z",     // space
            "2611240000-1Z",     // sign
            "20261124000000Z",   // generalized form under the UTCTime tag
        ] {
            assert_eq!(utc(bad), Err(X509Error::Malformed), "{bad:?}");
        }
        for bad in [
            "261124000000Z",
            "20261124000000.5Z",
            "20261124000000",
            "2026112400000Z",
        ] {
            assert_eq!(generalized(bad), Err(X509Error::Malformed), "{bad:?}");
        }
        assert_eq!(
            time(OCTET_STRING, b"261124000000Z"),
            Err(X509Error::Malformed)
        );
    }

    #[test]
    fn lengths_must_be_definite_and_minimal() {
        let read = |bytes: &[u8]| Reader(bytes).tlv().map(|(tag, value)| (tag, value.len()));
        assert_eq!(read(&[0x04, 0x00]), Ok((0x04, 0)));
        assert_eq!(read(&[0x04, 0x02, 1, 2]), Ok((0x04, 2)));
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([0; 0x80]);
        assert_eq!(read(&long), Ok((0x04, 0x80)));
        let mut longer = vec![0x04, 0x82, 0x01, 0x00];
        longer.extend([0; 0x100]);
        assert_eq!(read(&longer), Ok((0x04, 0x100)));

        for bad in [
            &[][..],
            &[0x04],
            &[0x04, 0x02, 1],             // value shorter than its length
            &[0x04, 0x80],                // indefinite length
            &[0x04, 0x81, 0x7f],          // long form for a short length
            &[0x04, 0x82, 0x00, 0x80],    // two bytes for a one-byte length
            &[0x04, 0x83, 0x01, 0x00, 0], // three-byte length
            &[0x1f, 0x01, 0x00],          // multi-byte tag
            &[0xbf, 0x01, 0x00],          // multi-byte context tag
        ] {
            assert_eq!(read(bad), Err(X509Error::Malformed), "{bad:?}");
        }
    }

    /// Wraps contents in a tag and a short or one-byte long length.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match u8::try_from(contents.len()) {
            Ok(short) if short < 0x80 => out.push(short),
            Ok(long) => out.extend([0x81, long]),
            Err(_) => {
                out.push(0x82);
                out.extend(u16::try_from(contents.len()).unwrap().to_be_bytes());
            }
        }
        out.extend(contents);
        out
    }

    /// Builds the structure of a certificate around the given extensions.
    /// The signature and names are placeholders: this module never looks at
    /// them, and no test here involves trust.
    fn certificate(extensions: Option<&[u8]>, after_extensions: &[u8]) -> Vec<u8> {
        let validity = [
            tlv(UTC_TIME, b"260101000000Z"),
            tlv(UTC_TIME, b"270101000000Z"),
        ]
        .concat();
        let mut tbs = [
            tlv(VERSION, &tlv(INTEGER, &[2])),
            tlv(INTEGER, &[1]),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &validity),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &[]),
        ]
        .concat();
        if let Some(extensions) = extensions {
            tbs.extend(tlv(EXTENSIONS, &tlv(SEQUENCE, extensions)));
        }
        tbs.extend(after_extensions);
        let body = [
            tlv(SEQUENCE, &tbs),
            tlv(SEQUENCE, &[]),
            tlv(BIT_STRING, &[0]),
        ]
        .concat();
        tlv(SEQUENCE, &body)
    }

    fn san_extension(names: &[u8]) -> Vec<u8> {
        let contents = [
            tlv(OBJECT_IDENTIFIER, SUBJECT_ALT_NAME),
            tlv(OCTET_STRING, &tlv(SEQUENCE, names)),
        ]
        .concat();
        tlv(SEQUENCE, &contents)
    }

    #[test]
    fn validity_window_reads_v1_v3_and_refuses_malformed_input() {
        let v3 = certificate(None, &[]);
        let (not_before, not_after) = validity_window(&v3).unwrap();
        assert!(not_before < not_after);
        assert_eq!(not_after, UnixMillis::from_secs(1_798_761_600));

        // X.509 v1 has no explicit version field.
        let validity = [
            tlv(UTC_TIME, b"260101000000Z"),
            tlv(GENERALIZED_TIME, b"20500101000000Z"),
        ]
        .concat();
        let tbs = [
            tlv(INTEGER, &[1]),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &validity),
            tlv(SEQUENCE, &[]),
            tlv(SEQUENCE, &[]),
        ]
        .concat();
        let body = [
            tlv(SEQUENCE, &tbs),
            tlv(SEQUENCE, &[]),
            tlv(BIT_STRING, &[0]),
        ]
        .concat();
        let v1 = tlv(SEQUENCE, &body);
        let (v1_before, v1_after) = validity_window(&v1).unwrap();
        assert!(v1_before < v1_after);

        assert_eq!(validity_window(&[]), Err(X509Error::Malformed));
        assert_eq!(
            validity_window(b"not a certificate"),
            Err(X509Error::Malformed)
        );
        assert_eq!(
            validity_window(&v3[..v3.len() / 2]),
            Err(X509Error::Malformed)
        );
    }

    #[test]
    fn names_are_listed_in_order_and_none_is_skipped() {
        let names = [
            tlv(URI_NAME, b"spiffe://a.example/x"),
            tlv(DNS_NAME, b"one.example"),
            tlv(0x87, &[127, 0, 0, 1]),
            tlv(URI_NAME, &[0xff, 0xfe]), // not UTF-8, and still counted
            tlv(DNS_NAME, b"two.example"),
        ]
        .concat();
        let der = certificate(Some(&san_extension(&names)), &[]);
        let facts = leaf_facts(&der).unwrap();
        assert_eq!(
            facts.uri_names,
            [&b"spiffe://a.example/x"[..], &[0xff, 0xfe][..]]
        );
        assert_eq!(facts.dns_names, [&b"one.example"[..], &b"two.example"[..]]);
        assert_eq!(facts.not_after, UnixMillis::from_secs(1_798_761_600));
        assert!(facts.not_before < facts.not_after);
    }

    #[test]
    fn a_certificate_without_names_has_none() {
        assert!(
            leaf_facts(&certificate(None, &[]))
                .unwrap()
                .uri_names
                .is_empty()
        );
        assert!(
            leaf_facts(&certificate(Some(&[]), &[]))
                .unwrap()
                .uri_names
                .is_empty()
        );
        let other = tlv(
            SEQUENCE,
            &[
                tlv(OBJECT_IDENTIFIER, &[0x55, 0x1d, 0x0f]),
                tlv(OCTET_STRING, &[]),
            ]
            .concat(),
        );
        let der = certificate(Some(&other), &[]);
        let facts = leaf_facts(&der).unwrap();
        assert!(facts.uri_names.is_empty() && facts.dns_names.is_empty());
    }

    #[test]
    fn a_critical_flag_before_the_value_is_accepted() {
        let contents = [
            tlv(OBJECT_IDENTIFIER, SUBJECT_ALT_NAME),
            tlv(BOOLEAN, &[0xff]),
            tlv(
                OCTET_STRING,
                &tlv(SEQUENCE, &tlv(URI_NAME, b"spiffe://a.example/x")),
            ),
        ]
        .concat();
        let der = certificate(Some(&tlv(SEQUENCE, &contents)), &[]);
        assert_eq!(
            leaf_facts(&der).unwrap().uri_names,
            [b"spiffe://a.example/x"]
        );
    }

    #[test]
    fn structures_two_readers_could_read_differently_are_refused() {
        let one = san_extension(&tlv(URI_NAME, b"spiffe://a.example/x"));
        let two = san_extension(&tlv(URI_NAME, b"spiffe://a.example/y"));

        // Two subjectAltName extensions.
        let der = certificate(Some(&[one.clone(), two].concat()), &[]);
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // Bytes after the extensions field, such as a second extensions field.
        let der = certificate(Some(&one), &tlv(EXTENSIONS, &tlv(SEQUENCE, &one)));
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // A unique identifier field before the extensions.
        let der = certificate(None, &tlv(0x81, &[0]));
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // Bytes after the certificate.
        let mut der = certificate(Some(&one), &[]);
        der.push(0);
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // Bytes after the list of names inside the extension value.
        let trailing = [
            tlv(OBJECT_IDENTIFIER, SUBJECT_ALT_NAME),
            tlv(
                OCTET_STRING,
                &[
                    tlv(SEQUENCE, &tlv(URI_NAME, b"spiffe://a.example/x")),
                    vec![0x05, 0x00],
                ]
                .concat(),
            ),
        ]
        .concat();
        let der = certificate(Some(&tlv(SEQUENCE, &trailing)), &[]);
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // A name cut short.
        let der = certificate(Some(&san_extension(&[URI_NAME, 0x05, b'a'])), &[]);
        assert_eq!(leaf_facts(&der), Err(X509Error::Malformed));

        // An extension whose value is not an OCTET STRING.
        let wrong = tlv(
            SEQUENCE,
            &[tlv(OBJECT_IDENTIFIER, SUBJECT_ALT_NAME), tlv(SEQUENCE, &[])].concat(),
        );
        assert_eq!(
            leaf_facts(&certificate(Some(&wrong), &[])),
            Err(X509Error::Malformed)
        );

        assert_eq!(leaf_facts(&[]), Err(X509Error::Malformed));
        assert_eq!(leaf_facts(b"not a certificate"), Err(X509Error::Malformed));
    }

    #[test]
    fn the_number_of_names_and_extensions_is_bounded() {
        let at_limit: Vec<u8> = (0..MAX_NAMES)
            .flat_map(|_| tlv(DNS_NAME, b"a.example"))
            .collect();
        let der = certificate(Some(&san_extension(&at_limit)), &[]);
        assert_eq!(leaf_facts(&der).unwrap().dns_names.len(), MAX_NAMES);

        let over: Vec<u8> = (0..=MAX_NAMES)
            .flat_map(|_| tlv(DNS_NAME, b"a.example"))
            .collect();
        let der = certificate(Some(&san_extension(&over)), &[]);
        assert_eq!(leaf_facts(&der), Err(X509Error::TooManyNames));

        let other = tlv(
            SEQUENCE,
            &[
                tlv(OBJECT_IDENTIFIER, &[0x2a, 0x03]),
                tlv(OCTET_STRING, &[]),
            ]
            .concat(),
        );
        let many: Vec<u8> = (0..=MAX_EXTENSIONS).flat_map(|_| other.clone()).collect();
        assert_eq!(
            leaf_facts(&certificate(Some(&many), &[])),
            Err(X509Error::TooManyNames)
        );
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_and_mutated_der_bytes_never_panic_and_respect_bounds(
            raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
            flip in 0usize..512,
            mask in 1u8..=255u8,
        ) {
            take_der_sequence(&raw).ok();
            validity_window(&raw).ok();
            if let Ok(facts) = leaf_facts(&raw) {
                proptest::prop_assert!(facts.uri_names.len() <= MAX_NAMES);
                proptest::prop_assert!(facts.dns_names.len() <= MAX_NAMES);
            }

            let mut mutated = certificate(
                Some(&san_extension(&tlv(URI_NAME, b"spiffe://a.example/x"))),
                &[],
            );
            let idx = flip.checked_rem(mutated.len()).unwrap_or(0);
            if let Some(slot) = mutated.get_mut(idx) {
                *slot ^= mask;
            }
            take_der_sequence(&mutated).ok();
            validity_window(&mutated).ok();
            if let Ok(facts) = leaf_facts(&mutated) {
                proptest::prop_assert!(facts.uri_names.len() <= MAX_NAMES);
                proptest::prop_assert!(facts.dns_names.len() <= MAX_NAMES);
            }
        }
    }
}
