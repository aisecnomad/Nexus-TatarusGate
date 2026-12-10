//! Where, in a piece of text, the values this crate removes are (`DAT-004`,
//! `DAT-034`..`DAT-038`).
//!
//! The scanners of `tatarus-inspection` say *whether* content holds personal
//! data or a credential, and their findings carry no matched text. Their
//! spans are relative to the window that was scanned in some passes and to
//! the whole message in others, and nothing on the wire says which, so a span
//! cannot be used to cut. This module finds the values itself, in the text
//! it is given and nowhere else, and [`crate::protect`] then asks the
//! scanners whether anything is left. A value that this module does not
//! place but a scanner does is not passed on: the message is refused.
//!
//! # Rules
//!
//! | [`Kind`] | What is found |
//! |---|---|
//! | `Email` | `local@domain.tld` |
//! | `PaymentCard` | 13 to 19 digits with a Luhn checksum and a card network's prefix and length, or any Luhn-valid run bounded by non-alphanumeric characters, written solid or in groups |
//! | `Iban` | a MOD-97 valid IBAN, written solid or in groups |
//! | `NationalId` | a US social security number, `DDD-DD-DDDD` |
//! | `PrivateKey` | a PEM private-key block from its header to its footer, or to the end of the text when the footer is missing |
//! | `CloudAccessKey` | an AWS access key identifier (`AKIA…`, `ASIA…`) |
//! | `ApiToken` | the token formats of GitHub, Slack, Google, Stripe and the `sk-` family |
//! | `Jwt` | a compact JSON web token |
//! | `BearerToken` | the token after `Bearer` |
//! | `ConnectionPassword` | the password in `scheme://user:password@host` |
//! | `AssignedSecret` | a high-entropy value assigned to a name such as `password` or `api_key` (`DAT-038`) |
//!
//! Every rule reads the text once or a bounded number of times per match, so
//! the work is linear in its length. No rule uses a regular expression, so
//! none can backtrack.
//!
//! # What this does not find
//!
//! Anything that needs a model (names, addresses), a value split across
//! fields, a value encoded (base64, hexadecimal, reversed) or obfuscated with
//! characters the rules do not skip, and any credential format not listed
//! above that has no assignment around it. The scanners are the backstop for
//! some of these (see the module documentation of [`crate::protect`]); the
//! others are not detected by anything here.

use tatarus_inspection::{iban_mod97_valid, luhn_valid};

use crate::cut::CREDENTIAL_PLACEHOLDER;
use crate::entropy;

/// What kind of value was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// An e-mail address.
    Email,
    /// A payment card number.
    PaymentCard,
    /// An international bank account number.
    Iban,
    /// A national identifier.
    NationalId,
    /// A name or an address, found by a named-entity engine.
    NamedEntity,
    /// A private key.
    PrivateKey,
    /// A cloud access key identifier.
    CloudAccessKey,
    /// An API token of a known vendor format.
    ApiToken,
    /// A JSON web token.
    Jwt,
    /// A bearer token.
    BearerToken,
    /// The password of a connection string.
    ConnectionPassword,
    /// A high-entropy value assigned to a secret-like name.
    AssignedSecret,
}

/// Whether a value is personal data or a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Personal data.
    Personal,
    /// A credential.
    Secret,
}

impl Kind {
    /// Whether the value is personal data or a credential.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::Email | Self::PaymentCard | Self::Iban | Self::NationalId | Self::NamedEntity => {
                Class::Personal
            }
            Self::PrivateKey
            | Self::CloudAccessKey
            | Self::ApiToken
            | Self::Jwt
            | Self::BearerToken
            | Self::ConnectionPassword
            | Self::AssignedSecret => Class::Secret,
        }
    }

    /// The name used in receipts and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::PaymentCard => "payment_card",
            Self::Iban => "iban",
            Self::NationalId => "national_id",
            Self::NamedEntity => "named_entity",
            Self::PrivateKey => "private_key",
            Self::CloudAccessKey => "cloud_access_key",
            Self::ApiToken => "api_token",
            Self::Jwt => "jwt",
            Self::BearerToken => "bearer_token",
            Self::ConnectionPassword => "connection_password",
            Self::AssignedSecret => "assigned_secret",
        }
    }
}

/// One value found: its kind and where it is. It never holds the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    /// What was found.
    pub kind: Kind,
    /// First byte of the value.
    pub start: usize,
    /// One past the last byte of the value. Both ends are on character
    /// boundaries of the text that was searched.
    pub end: usize,
}

/// The entropy, in millibits per byte, at and above which a value assigned
/// to a secret-like name is a credential (`DAT-038`). Three bits per byte is
/// the entropy of eight distinct symbols; a value of random letters and
/// digits is near 5,000, an English word near 2,500.
pub const ENTROPY_FLOOR_MILLIBITS: u32 = 2_700;

/// The shortest value assigned to a secret-like name that is read as a
/// credential. A shorter password is not found by this rule.
pub const ASSIGNED_MIN_BYTES: usize = 8;

/// The longest value assigned to a secret-like name that is read as a
/// credential.
pub const ASSIGNED_MAX_BYTES: usize = 512;

const MAX_LOCAL_BYTES: usize = 64;
const MAX_DOMAIN_BYTES: usize = 255;
/// Digits read into one candidate card number: more than any card has, so a
/// longer run is read as the longest card it could contain and no more.
const MAX_GROUP_DIGITS: usize = 24;

/// Every value in `text` that one of the rules finds, in order of position.
/// Spans may overlap.
#[must_use]
pub fn locate(text: &str) -> Vec<Found> {
    let mut found = Vec::new();
    let bytes = text.as_bytes();
    locate_emails(text, &mut found);
    locate_cards(bytes, &mut found);
    locate_ibans(text, &mut found);
    locate_national_ids(bytes, &mut found);
    locate_private_keys(text, &mut found);
    locate_cloud_keys(bytes, &mut found);
    locate_tokens(text, &mut found);
    locate_jwts(text, &mut found);
    locate_bearer(text, &mut found);
    locate_connection_passwords(text, &mut found);
    locate_assigned(text, &mut found);
    found.sort_by_key(|f| (f.start, f.end, f.kind));
    found
}

fn at(bytes: &[u8], i: usize) -> u8 {
    bytes.get(i).copied().unwrap_or(0)
}

fn push(out: &mut Vec<Found>, kind: Kind, start: usize, end: usize) {
    if start < end {
        out.push(Found { kind, start, end });
    }
}

// ---------------------------------------------------------------- e-mail

fn is_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80 || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b >= 0x80 || matches!(b, b'.' | b'-')
}

fn is_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.last() else {
        return false;
    };
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
        && ((tld.chars().count() >= 2 && tld.chars().all(char::is_alphabetic))
            || tld.starts_with("xn--"))
}

fn locate_emails(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    for (at_sign, _) in text.match_indices('@') {
        let mut start = at_sign;
        while start > 0
            && at_sign.saturating_sub(start) < MAX_LOCAL_BYTES
            && is_local_byte(at(bytes, start.saturating_sub(1)))
        {
            start = start.saturating_sub(1);
        }
        // A sentence's full stop is not part of the address.
        while start < at_sign && at(bytes, start) == b'.' {
            start = start.saturating_add(1);
        }
        // The length bound can stop in the middle of a character.
        while start < at_sign && !text.is_char_boundary(start) {
            start = start.saturating_add(1);
        }
        if start == at_sign {
            continue;
        }
        let first_domain = at_sign.saturating_add(1);
        let mut end = first_domain;
        while end < bytes.len()
            && end.saturating_sub(at_sign) <= MAX_DOMAIN_BYTES
            && is_domain_byte(at(bytes, end))
        {
            end = end.saturating_add(1);
        }
        while end > first_domain && !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        while end > first_domain && matches!(at(bytes, end.saturating_sub(1)), b'.' | b'-') {
            end = end.saturating_sub(1);
        }
        if text.get(first_domain..end).is_some_and(is_domain) {
            push(out, Kind::Email, start, end);
        }
    }
}

// ------------------------------------------------------- payment cards

/// Whether `digits` (0 to 9) has the length and the leading digits of a card
/// network: Visa, Mastercard, American Express, Diners Club, Discover, JCB,
/// UnionPay and Maestro.
fn has_card_network_shape(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    let lead = |n: usize| -> u16 {
        digits.iter().take(n).fold(0u16, |acc, &d| {
            acc.saturating_mul(10).saturating_add(u16::from(d))
        })
    };
    let (d0, p2, p3, p4) = (lead(1), lead(2), lead(3), lead(4));
    (d0 == 4 && matches!(len, 13 | 16 | 19))
        || (((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16)
        || (matches!(p2, 34 | 37) && len == 15)
        || (((300..=305).contains(&p3) || p4 == 3095 || matches!(p2, 36 | 38 | 39))
            && (14..=19).contains(&len))
        || ((p4 == 6011 || (644..=649).contains(&p3) || p2 == 65) && (16..=19).contains(&len))
        || ((3528..=3589).contains(&p4) && (16..=19).contains(&len))
        || (matches!(p2, 50 | 56..=58 | 62 | 63 | 67) && (13..=19).contains(&len))
}

/// The separator, if one starts at `idx` and a digit follows it: up to three
/// bytes of spaces and tabs, line breaks and at most one of `-./,:_|`, or up
/// to four when a line break is among them. Returns the index of the digit
/// after it and whether the separator is one that also splits unrelated
/// numbers (a line break, `,`, `:`, `_`, `|`).
fn card_separator(bytes: &[u8], idx: usize) -> Option<(usize, bool)> {
    let mut k = idx;
    let mut punctuation = false;
    let mut weak = false;
    let mut line_break = false;
    let mut count = 0usize;
    while count < 4 {
        let b = at(bytes, k);
        if matches!(b, b' ' | b'\t') {
        } else if matches!(b, b'\r' | b'\n') {
            line_break = true;
            weak = true;
        } else if matches!(b, b'-' | b'.' | b'/' | b',' | b':' | b'_' | b'|') && !punctuation {
            punctuation = true;
            weak |= matches!(b, b',' | b':' | b'_' | b'|');
        } else {
            break;
        }
        k = k.saturating_add(1);
        count = count.saturating_add(1);
    }
    let limit = if line_break { 4 } else { 3 };
    (count > 0 && count <= limit && at(bytes, k).is_ascii_digit()).then_some((k, weak))
}

fn locate_cards(bytes: &[u8], out: &mut Vec<Found>) {
    let mut i = 0usize;
    while i < bytes.len() {
        let starts_run = at(bytes, i).is_ascii_digit()
            && (i == 0 || !at(bytes, i.saturating_sub(1)).is_ascii_digit());
        if !starts_run {
            i = i.saturating_add(1);
            continue;
        }
        let left_ok = i == 0 || !at(bytes, i.saturating_sub(1)).is_ascii_alphanumeric();

        // Read the digits of the group that starts here, with the separators
        // between its runs of digits.
        let first_run_end = i.saturating_add(run_len(bytes, i, is_digit_byte));
        let mut digits: Vec<u8> = Vec::with_capacity(MAX_GROUP_DIGITS.saturating_add(1));
        let mut j = i;
        let mut weak_inside = false;
        let mut best: Option<usize> = None;
        while j < bytes.len() && digits.len() <= MAX_GROUP_DIGITS {
            let b = at(bytes, j);
            if b.is_ascii_digit() {
                digits.push(b.saturating_sub(b'0'));
                j = j.saturating_add(1);
                continue;
            }
            // A run of digits ends at `j`.
            let right_ok = !at(bytes, j).is_ascii_alphanumeric();
            if right_ok
                && luhn_valid(&digits)
                && (has_card_network_shape(&digits) || (left_ok && !weak_inside))
            {
                best = Some(j);
            }
            let Some((next, weak)) = card_separator(bytes, j) else {
                break;
            };
            weak_inside |= weak;
            j = next;
        }
        if j >= bytes.len() {
            // The group ends with the text.
            if luhn_valid(&digits)
                && digits.len() <= MAX_GROUP_DIGITS
                && (has_card_network_shape(&digits) || (left_ok && !weak_inside))
            {
                best = Some(bytes.len());
            }
        }
        if let Some(end) = best {
            push(out, Kind::PaymentCard, i, end);
            i = end.max(i.saturating_add(1));
            continue;
        }

        // A solid run of digits that is longer than a card can still hide
        // one: look at every window of 13 to 19 digits, longest first.
        let run_len = first_run_end.saturating_sub(i);
        if run_len >= 13 {
            let run: Vec<u8> = bytes
                .get(i..first_run_end)
                .unwrap_or_default()
                .iter()
                .map(|d| d.saturating_sub(b'0'))
                .collect();
            if let Some((a, b)) = card_inside_run(&run) {
                push(
                    out,
                    Kind::PaymentCard,
                    i.saturating_add(a),
                    i.saturating_add(b),
                );
                i = i.saturating_add(b);
                continue;
            }
        }
        i = first_run_end.max(i.saturating_add(1));
    }
}

/// The first window of 13 to 19 digits of `run` that is a card number,
/// preferring the longest window at each start.
fn card_inside_run(run: &[u8]) -> Option<(usize, usize)> {
    let mut start = 0usize;
    while start.saturating_add(13) <= run.len() {
        for len in (13..=19usize).rev() {
            let end = start.saturating_add(len);
            if let Some(window) = run.get(start..end)
                && has_card_network_shape(window)
                && luhn_valid(window)
            {
                return Some((start, end));
            }
        }
        start = start.saturating_add(1);
    }
    None
}

// ---------------------------------------------------------------- IBAN

fn locate_ibans(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i.saturating_add(15) <= bytes.len() {
        let country = at(bytes, i).is_ascii_alphabetic()
            && at(bytes, i.saturating_add(1)).is_ascii_alphabetic();
        let check = at(bytes, i.saturating_add(2)).is_ascii_digit()
            && at(bytes, i.saturating_add(3)).is_ascii_digit();
        let left_ok = i == 0 || !at(bytes, i.saturating_sub(1)).is_ascii_alphanumeric();
        if !(country && check && left_ok) {
            i = i.saturating_add(1);
            continue;
        }
        let mut j = i.saturating_add(4);
        let mut alnum = 4usize;
        let mut matched: Option<usize> = None;
        while j < bytes.len() && alnum <= 34 {
            let c = at(bytes, j);
            if c.is_ascii_alphanumeric() {
                alnum = alnum.saturating_add(1);
                j = j.saturating_add(1);
                if alnum >= 15
                    && !at(bytes, j).is_ascii_alphanumeric()
                    && text.get(i..j).is_some_and(iban_mod97_valid)
                {
                    matched = Some(j);
                }
            } else if matches!(c, b' ' | b'-' | b'\t') {
                j = j.saturating_add(1);
            } else {
                break;
            }
        }
        if let Some(end) = matched {
            push(out, Kind::Iban, i, end);
            i = end;
        } else {
            i = i.saturating_add(1);
        }
    }
}

// ------------------------------------------------------ national identifier

fn is_us_ssn(candidate: &[u8]) -> bool {
    if candidate.len() != 11 || at(candidate, 3) != b'-' || at(candidate, 6) != b'-' {
        return false;
    }
    let digits = [0usize, 1, 2, 4, 5, 7, 8, 9, 10];
    if !digits.iter().all(|&i| at(candidate, i).is_ascii_digit()) {
        return false;
    }
    let area = candidate.get(0..3).unwrap_or_default();
    let group = candidate.get(4..6).unwrap_or_default();
    let serial = candidate.get(7..11).unwrap_or_default();
    area != b"000" && area != b"666" && at(area, 0) != b'9' && group != b"00" && serial != b"0000"
}

fn locate_national_ids(bytes: &[u8], out: &mut Vec<Found>) {
    let mut k = 0usize;
    while k.saturating_add(11) <= bytes.len() {
        let end = k.saturating_add(11);
        let left_ok = k == 0 || !at(bytes, k.saturating_sub(1)).is_ascii_digit();
        let right_ok = !at(bytes, end).is_ascii_digit();
        if left_ok && right_ok && bytes.get(k..end).is_some_and(is_us_ssn) {
            push(out, Kind::NationalId, k, end);
            k = end;
        } else {
            k = k.saturating_add(1);
        }
    }
}

// ----------------------------------------------------------- private keys

const PEM_HEADER: &str = "-----BEGIN ";
const PEM_FOOTER: &str = "-----END ";
const PEM_DASHES: &str = "-----";

fn locate_private_keys(text: &str, out: &mut Vec<Found>) {
    let mut from = 0usize;
    while let Some(rest) = text.get(from..) {
        let Some(relative) = rest.find(PEM_HEADER) else {
            break;
        };
        let begin = from.saturating_add(relative);
        let label_start = begin.saturating_add(PEM_HEADER.len());
        let Some(after_label) = text.get(label_start..) else {
            break;
        };
        let Some(label_len) = after_label.find(PEM_DASHES) else {
            break;
        };
        let label = after_label.get(..label_len).unwrap_or_default();
        let header_end = label_start
            .saturating_add(label_len)
            .saturating_add(PEM_DASHES.len());
        if !label.contains("PRIVATE KEY") {
            // A certificate or a public key: not a credential. Look on.
            from = label_start;
            continue;
        }
        // The block runs to its footer. A header with no footer is cut to the
        // end of the text: the body is there even if the end was lost, and a
        // cut that stops early would leave the key itself.
        let end = text
            .get(header_end..)
            .and_then(|body| body.find(PEM_FOOTER))
            .and_then(|f| {
                let footer_label = header_end
                    .saturating_add(f)
                    .saturating_add(PEM_FOOTER.len());
                text.get(footer_label..)
                    .and_then(|t| t.find(PEM_DASHES))
                    .map(|d| {
                        footer_label
                            .saturating_add(d)
                            .saturating_add(PEM_DASHES.len())
                    })
            })
            .unwrap_or(text.len());
        push(out, Kind::PrivateKey, begin, end);
        from = end;
    }
}

// ------------------------------------------------------------ vendor tokens

fn is_upper_or_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn locate_cloud_keys(bytes: &[u8], out: &mut Vec<Found>) {
    for prefix in [b"AKIA", b"ASIA"] {
        let mut i = 0usize;
        while i.saturating_add(20) <= bytes.len() {
            let end = i.saturating_add(20);
            let left_ok = i == 0 || !is_upper_or_digit(at(bytes, i.saturating_sub(1)));
            let right_ok = !is_upper_or_digit(at(bytes, end));
            let token = bytes.get(i..end).unwrap_or_default();
            if left_ok
                && right_ok
                && token.starts_with(prefix)
                && token.iter().all(|&b| is_upper_or_digit(b))
            {
                push(out, Kind::CloudAccessKey, i, end);
                i = end;
            } else {
                i = i.saturating_add(1);
            }
        }
    }
}

fn is_digit_byte(b: u8) -> bool {
    b.is_ascii_digit()
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn is_alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn run_len(bytes: &[u8], from: usize, in_alphabet: fn(u8) -> bool) -> usize {
    bytes
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|b| in_alphabet(**b))
        .count()
}

/// A prefix, the bytes a token of that vendor is made of, and the shortest
/// token (prefix included) that is read as one.
struct Family {
    prefixes: &'static [&'static str],
    alphabet: fn(u8) -> bool,
    min_len: usize,
}

const FAMILIES: [Family; 5] = [
    Family {
        prefixes: &["ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_"],
        alphabet: is_alnum_underscore,
        min_len: 24,
    },
    Family {
        prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
        alphabet: is_token_byte,
        min_len: 24,
    },
    Family {
        prefixes: &["sk-"],
        alphabet: is_token_byte,
        min_len: 23,
    },
    Family {
        prefixes: &["AIza"],
        alphabet: is_token_byte,
        min_len: 39,
    },
    Family {
        prefixes: &["sk_live_", "rk_live_"],
        alphabet: is_alnum_underscore,
        min_len: 24,
    },
];

fn locate_tokens(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    for family in &FAMILIES {
        for prefix in family.prefixes {
            // A token's run is measured once: a candidate that starts inside
            // a run already measured ends where it ends and is shorter.
            let mut covered_until = 0usize;
            for (pos, _) in text.match_indices(prefix) {
                let left_ok = pos == 0 || !at(bytes, pos.saturating_sub(1)).is_ascii_alphanumeric();
                if pos < covered_until || !left_ok {
                    continue;
                }
                let len = run_len(bytes, pos, family.alphabet);
                covered_until = pos.saturating_add(len);
                if len >= family.min_len {
                    push(out, Kind::ApiToken, pos, covered_until);
                }
            }
        }
    }
}

/// The length of the run of token bytes and dots at the start of `bytes`, or
/// `None` once a fourth segment begins: a compact JWT has three, so reading
/// further would only repeat work for the candidates nested inside this one.
fn jwt_run_len(bytes: &[u8]) -> Option<usize> {
    let mut dots = 0usize;
    let mut len = 0usize;
    for &b in bytes {
        if b == b'.' {
            dots = dots.saturating_add(1);
        } else if is_token_byte(b) {
            if dots >= 3 {
                return None;
            }
        } else {
            break;
        }
        len = len.saturating_add(1);
    }
    Some(len)
}

fn is_compact_jwt(candidate: &str) -> bool {
    let mut parts = candidate.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    header.len() >= 10
        && payload.len() >= 10
        && signature.len() >= 16
        && [header, payload, signature]
            .iter()
            .all(|s| s.bytes().all(is_token_byte))
}

fn locate_jwts(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    for (pos, _) in text.match_indices("eyJ") {
        if pos > 0 && is_token_byte(at(bytes, pos.saturating_sub(1))) {
            continue;
        }
        let Some(len) = jwt_run_len(bytes.get(pos..).unwrap_or_default()) else {
            continue;
        };
        let candidate = text
            .get(pos..pos.saturating_add(len))
            .unwrap_or_default()
            .trim_end_matches('.');
        if is_compact_jwt(candidate) {
            push(out, Kind::Jwt, pos, pos.saturating_add(candidate.len()));
        }
    }
}

// ------------------------------------------------------------ bearer token

fn is_bearer_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

/// The shortest token read as a bearer token. A shorter word after the word
/// "bearer" is prose.
const BEARER_MIN_BYTES: usize = 16;

/// How many of lower case, upper case, digits and everything else a value
/// holds.
fn character_classes(value: &[u8]) -> usize {
    [
        value.iter().any(u8::is_ascii_lowercase),
        value.iter().any(u8::is_ascii_uppercase),
        value.iter().any(u8::is_ascii_digit),
        value.iter().any(|b| !b.is_ascii_alphanumeric()),
    ]
    .into_iter()
    .filter(|present| *present)
    .count()
}

fn locate_bearer(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    let lowered = text.to_ascii_lowercase();
    for (pos, _) in lowered.match_indices("bearer") {
        if pos > 0 && at(bytes, pos.saturating_sub(1)).is_ascii_alphanumeric() {
            continue;
        }
        let mut k = pos.saturating_add("bearer".len());
        let spaces_from = k;
        while matches!(at(bytes, k), b' ' | b'\t') && k.saturating_sub(spaces_from) < 3 {
            k = k.saturating_add(1);
        }
        if k == spaces_from {
            continue;
        }
        let len = run_len(bytes, k, is_bearer_byte);
        let token = bytes.get(k..k.saturating_add(len)).unwrap_or_default();
        if len >= BEARER_MIN_BYTES && character_classes(token) >= 2 {
            push(out, Kind::BearerToken, k, k.saturating_add(len));
        }
    }
}

// ------------------------------------------------- connection string password

/// How far past `://` the user information of a URL is looked for.
const MAX_AUTHORITY_BYTES: usize = 512;

fn locate_connection_passwords(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    for (pos, _) in text.match_indices("://") {
        let from = pos.saturating_add(3);
        let mut k = from;
        while k < bytes.len()
            && k.saturating_sub(from) < MAX_AUTHORITY_BYTES
            && !matches!(
                at(bytes, k),
                b'@' | b'/'
                    | b'?'
                    | b'#'
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'"'
                    | b'\''
                    | b'<'
                    | b'>'
            )
        {
            k = k.saturating_add(1);
        }
        if at(bytes, k) != b'@' {
            continue;
        }
        let userinfo = bytes.get(from..k).unwrap_or_default();
        if let Some(colon) = userinfo.iter().position(|&b| b == b':') {
            let start = from.saturating_add(colon).saturating_add(1);
            // A password that is this crate's own placeholder is a password
            // that was cut. Finding it again would make a cut look as if it
            // had left a credential behind.
            if bytes.get(start..k) == Some(CREDENTIAL_PLACEHOLDER.as_bytes()) {
                continue;
            }
            push(out, Kind::ConnectionPassword, start, k);
        }
    }
}

// --------------------------------------------------------- assigned secrets

/// The longest name looked at; the longest ending is 15 bytes.
const MAX_NAME_BYTES: usize = 64;

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// The endings of a normalised name (lower case, without `_`, `-` and `.`)
/// that mark what is assigned to it as a credential. A bare `token` is not
/// among them: it names pagination cursors as often as credentials.
const SECRET_NAME_ENDINGS: [&str; 15] = [
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "secretkey",
    "secretaccesskey",
    "privatekey",
    "apikey",
    "authtoken",
    "accesstoken",
    "refreshtoken",
    "sessiontoken",
    "bearertoken",
    "apitoken",
];

fn is_secret_name(name: &[u8]) -> bool {
    if name.len() > MAX_NAME_BYTES {
        return false;
    }
    let normalised: String = name
        .iter()
        .filter(|b| !matches!(b, b'_' | b'-' | b'.'))
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    SECRET_NAME_ENDINGS
        .iter()
        .any(|ending| normalised.ends_with(ending))
}

/// Whether `value` stands for a secret instead of being one: a reference to
/// an environment variable or a template field (`${NAME}`, `$NAME`, `$(cmd)`,
/// `%NAME%`, `{{ name }}`, `{name}`), a marker (`<name>`, `[REDACTED]`,
/// `(hidden)`) or the path of a file that holds the secret.
///
/// Each of these is recognised by its whole shape. A first character is not
/// enough: a generated password can begin with any of `$ { < [ % / ~ * (`,
/// and a rule that let those through would pass the credentials a password
/// manager makes.
fn is_placeholder_value(value: &[u8]) -> bool {
    let name_like = |v: &[u8]| {
        !v.is_empty()
            && v.iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
    };
    // `open` name `close`, where the closing character may be missing because
    // the reader of an unquoted value stops before it.
    let wrapped = |open: &[u8], close: u8| {
        value
            .strip_prefix(open)
            .is_some_and(|inner| name_like(inner.strip_suffix(&[close]).unwrap_or(inner)))
    };
    if wrapped(b"${", b'}')
        || wrapped(b"%", b'%') && value.len() > 1 && value.ends_with(b"%")
        || wrapped(b"{", b'}')
        || wrapped(b"<", b'>')
        || wrapped(b"[", b']')
        || wrapped(b"(", b')')
        || value.starts_with(b"{{")
        || value.starts_with(b"$(")
    {
        return true;
    }
    // `$NAME`: upper case, as a variable is.
    if let Some(name) = value.strip_prefix(b"$")
        && !name.is_empty()
        && !name.first().is_some_and(u8::is_ascii_digit)
        && name
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return true;
    }
    // A path: made only of path characters, and either relative to the home
    // directory or the working directory, or absolute with at least two
    // separators.
    let path_bytes = value
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b'~'));
    let slashes = value.iter().filter(|b| **b == b'/').count();
    path_bytes
        && (value.starts_with(b"~/")
            || value.starts_with(b"./")
            || value.starts_with(b"../")
            || (value.starts_with(b"/") && slashes >= 2))
}

/// Whether a value assigned to a secret-like name is a credential: long
/// enough, without whitespace, not a placeholder or a path, and either high
/// in entropy or mixed in character classes (`DAT-038`).
fn is_secret_value(value: &[u8]) -> bool {
    if !(ASSIGNED_MIN_BYTES..=ASSIGNED_MAX_BYTES).contains(&value.len()) {
        return false;
    }
    if value.iter().any(u8::is_ascii_whitespace) {
        return false;
    }
    if is_placeholder_value(value) {
        return false;
    }
    let entropy = entropy::millibits_per_byte(value).unwrap_or(0);
    entropy >= ENTROPY_FLOOR_MILLIBITS || character_classes(value) >= 3
}

fn locate_assigned(text: &str, out: &mut Vec<Found>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_name_byte(at(bytes, i)) || (i > 0 && is_name_byte(at(bytes, i.saturating_sub(1)))) {
            i = i.saturating_add(1);
            continue;
        }
        let name_end = i.saturating_add(run_len(bytes, i, is_name_byte));
        let name = bytes.get(i..name_end).unwrap_or_default();
        i = name_end;
        if !is_secret_name(name) {
            continue;
        }
        let mut k = name_end;
        if matches!(at(bytes, k), b'"' | b'\'') {
            k = k.saturating_add(1);
        }
        while matches!(at(bytes, k), b' ' | b'\t') {
            k = k.saturating_add(1);
        }
        match at(bytes, k) {
            b':' => k = k.saturating_add(1),
            b'=' => {
                k = k.saturating_add(1);
                if at(bytes, k) == b'>' {
                    k = k.saturating_add(1);
                }
            }
            _ => continue,
        }
        while matches!(at(bytes, k), b' ' | b'\t') {
            k = k.saturating_add(1);
        }
        let quote = at(bytes, k);
        let (start, end) = if matches!(quote, b'"' | b'\'') {
            let start = k.saturating_add(1);
            let mut end = start;
            while end < bytes.len()
                && !matches!(at(bytes, end), b'\n' | b'\r')
                && at(bytes, end) != quote
            {
                end = end.saturating_add(1);
            }
            (start, end)
        } else {
            let end = k.saturating_add(
                bytes
                    .get(k..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|b| {
                        !b.is_ascii_whitespace()
                            && !matches!(
                                **b,
                                b'"' | b'\''
                                    | b','
                                    | b';'
                                    | b'&'
                                    | b'<'
                                    | b'>'
                                    | b'}'
                                    | b']'
                                    | b')'
                            )
                    })
                    .count(),
            );
            (k, end)
        };
        if bytes.get(start..end).is_some_and(is_secret_value) {
            push(out, Kind::AssignedSecret, start, end);
        }
        i = i.max(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<(Kind, String)> {
        locate(text)
            .into_iter()
            .map(|f| (f.kind, text.get(f.start..f.end).unwrap().to_owned()))
            .collect()
    }

    fn one(text: &str, kind: Kind) -> String {
        let found = kinds(text);
        assert_eq!(
            found.iter().filter(|(k, _)| *k == kind).count(),
            1,
            "{text:?}: {found:?}"
        );
        found.into_iter().find(|(k, _)| *k == kind).unwrap().1
    }

    fn none(text: &str) {
        assert!(locate(text).is_empty(), "{text:?}: {:?}", kinds(text));
    }

    // Inputs that a secret scanner reading this file would take for a secret
    // are put together from pieces. None of them is one.

    /// `-----BEGIN <kind>-----`.
    fn pem_begin(kind: &str) -> String {
        ["-----", "BEGIN ", kind, "-----"].concat()
    }

    /// `-----END <kind>-----`.
    fn pem_end(kind: &str) -> String {
        ["-----", "END ", kind, "-----"].concat()
    }

    /// A value of fourteen bytes of three kinds of characters, which looks
    /// random and is not.
    fn random_looking() -> String {
        ["Xk92", "mQvR", "7pLw", "4z"].concat()
    }

    // ---- e-mail

    #[test]
    fn an_email_address_is_found_in_running_text() {
        assert_eq!(
            one(
                "Write to alice.smith+tag@mail.example.co.uk today.",
                Kind::Email
            ),
            "alice.smith+tag@mail.example.co.uk"
        );
        assert_eq!(one("<bob@example.com>", Kind::Email), "bob@example.com");
        assert_eq!(
            one("to=carol@example.org,", Kind::Email),
            "carol@example.org"
        );
        assert_eq!(one("...dave@example.net.", Kind::Email), "dave@example.net");
    }

    #[test]
    fn an_email_address_with_other_scripts_is_found_whole() {
        assert_eq!(
            one("jörg@bücher.example", Kind::Email),
            "jörg@bücher.example"
        );
        assert_eq!(one("用户@例子.广告", Kind::Email), "用户@例子.广告");
    }

    #[test]
    fn things_that_are_not_addresses_are_not_found() {
        none("a @ b");
        none("@handle and user@host and name@.com and name@x");
        none("user@example..com");
        none("user@-example.com");
        none("user@example.c0m");
        // The last label has at least two letters; the scanners read it so too.
        none("a@b.c");
        none("price: 5@3");
    }

    // ---- cards

    #[test]
    fn a_card_number_is_found_solid_and_in_groups() {
        assert_eq!(
            one("card 4111111111111111 ok", Kind::PaymentCard),
            "4111111111111111"
        );
        assert_eq!(
            one("card 4111 1111 1111 1111 ok", Kind::PaymentCard),
            "4111 1111 1111 1111"
        );
        assert_eq!(
            one("card 4111-1111-1111-1111.", Kind::PaymentCard),
            "4111-1111-1111-1111"
        );
        assert_eq!(
            one("amex 3782 822463 10005 end", Kind::PaymentCard),
            "3782 822463 10005"
        );
        assert_eq!(
            one("mc 5555555555554444", Kind::PaymentCard),
            "5555555555554444"
        );
    }

    #[test]
    fn a_card_number_across_a_line_break_is_found() {
        assert_eq!(
            one("4111 1111\n1111 1111", Kind::PaymentCard),
            "4111 1111\n1111 1111"
        );
    }

    #[test]
    fn a_card_number_hidden_in_a_longer_run_of_digits_is_found() {
        let text = "x 94111111111111111 y";
        let found = one(text, Kind::PaymentCard);
        assert!(luhn_valid(
            &found.bytes().map(|b| b - b'0').collect::<Vec<_>>()
        ));
        assert!(text.contains(&found));
    }

    #[test]
    fn a_card_number_followed_by_another_group_is_cut_before_the_group() {
        assert_eq!(
            one("4111 1111 1111 1111 2026", Kind::PaymentCard),
            "4111 1111 1111 1111"
        );
    }

    #[test]
    fn numbers_that_are_not_cards_are_not_found() {
        none("order 1234567890123456 shipped");
        none("id 4111111111111112");
        none("0000000000000000");
        none("version 1.2.3");
        none("1700000000000000000");
    }

    #[test]
    fn a_card_number_glued_to_letters_is_found_when_it_has_a_network_prefix() {
        assert_eq!(
            one("ab4111111111111111", Kind::PaymentCard),
            "4111111111111111"
        );
        // Glued to letters, a number with no network prefix is not read as a card.
        none("ab1234567890123456");
    }

    // ---- IBAN, national id

    #[test]
    fn an_iban_is_found_solid_and_in_groups() {
        assert_eq!(
            one("pay DE89370400440532013000 now", Kind::Iban),
            "DE89370400440532013000"
        );
        assert_eq!(
            one("pay DE89 3704 0044 0532 0130 00.", Kind::Iban),
            "DE89 3704 0044 0532 0130 00"
        );
        assert_eq!(
            one("GB82 WEST 1234 5698 7654 32", Kind::Iban),
            "GB82 WEST 1234 5698 7654 32"
        );
    }

    #[test]
    fn a_string_with_the_shape_of_an_iban_and_no_checksum_is_not_found() {
        none("DE89370400440532013001");
        none("XX00 ABCD 1234 5678 9012");
    }

    #[test]
    fn a_us_social_security_number_is_found() {
        assert_eq!(one("ssn 123-45-6789.", Kind::NationalId), "123-45-6789");
        assert_eq!(one("ssn-123-45-6789", Kind::NationalId), "123-45-6789");
    }

    #[test]
    fn the_numbers_a_social_security_number_cannot_be_are_not_found() {
        none("000-12-3456");
        none("666-12-3456");
        none("923-45-6789");
        none("123-00-6789");
        none("123-45-0000");
        none("1123-45-6789");
        none("123-45-67890");
    }

    // ---- private keys

    #[test]
    fn a_private_key_is_cut_from_its_header_to_its_footer() {
        let (begin, end) = (pem_begin("RSA PRIVATE KEY"), pem_end("RSA PRIVATE KEY"));
        let text = format!("before\n{begin}\nMIIEow\nabcd\n{end}\nafter");
        let found = one(&text, Kind::PrivateKey);
        assert!(found.starts_with(&begin));
        assert!(found.contains("MIIEow"));
        assert!(found.ends_with(&end));
        assert!(!found.contains("after"));
    }

    #[test]
    fn a_private_key_without_a_footer_is_cut_to_the_end_of_the_text() {
        let text = format!(
            "x\n{}\nb3BlbnNzaC1rZXk\nAAAA",
            pem_begin("OPENSSH PRIVATE KEY")
        );
        let found = one(&text, Kind::PrivateKey);
        assert!(found.ends_with("AAAA"));
        assert!(found.contains("b3BlbnNzaC1rZXk"));
    }

    #[test]
    fn two_private_keys_are_two_findings() {
        let text = format!(
            "{}\nAA\n{}\nmid\n{}\nBB\n{}",
            pem_begin("PRIVATE KEY"),
            pem_end("PRIVATE KEY"),
            pem_begin("EC PRIVATE KEY"),
            pem_end("EC PRIVATE KEY")
        );
        let found = kinds(&text);
        assert_eq!(
            found.iter().filter(|(k, _)| *k == Kind::PrivateKey).count(),
            2
        );
        assert!(!found[0].1.contains("mid"));
    }

    #[test]
    fn a_certificate_and_a_public_key_are_not_credentials() {
        none("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
        none("-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----");
    }

    #[test]
    fn a_pgp_private_key_block_is_found() {
        let text = format!(
            "{}\nlQOY\n{}",
            pem_begin("PGP PRIVATE KEY BLOCK"),
            pem_end("PGP PRIVATE KEY BLOCK")
        );
        assert_eq!(one(&text, Kind::PrivateKey), text);
    }

    // ---- vendor tokens

    #[test]
    fn an_aws_access_key_is_found_with_any_prefix_around_it() {
        assert_eq!(
            one("AKIAIOSFODNN7EXAMPLE", Kind::CloudAccessKey),
            "AKIAIOSFODNN7EXAMPLE"
        );
        assert_eq!(
            one("key_AKIAIOSFODNN7EXAMPLE!", Kind::CloudAccessKey),
            "AKIAIOSFODNN7EXAMPLE"
        );
        assert_eq!(
            one("ASIAIOSFODNN7EXAMPLE", Kind::CloudAccessKey),
            "ASIAIOSFODNN7EXAMPLE"
        );
    }

    #[test]
    fn a_string_that_only_starts_like_an_aws_key_is_not_found() {
        none("AKIAIOSFODNN7EXAMPLEX");
        none("XAKIAIOSFODNN7EXAMPLE");
        none("AKIAIOSFODNN7EXAMPL");
        none("AKIAiosfodnn7example");
    }

    #[test]
    fn vendor_tokens_are_found() {
        let github = format!("ghp_{}", "a1B2".repeat(9));
        assert_eq!(one(&format!("token {github} end"), Kind::ApiToken), github);
        let pat = format!("github_pat_{}", "x9".repeat(30));
        assert_eq!(one(&pat, Kind::ApiToken), pat);
        let slack = format!("xoxb-{}", "1234-abcd".repeat(4));
        assert_eq!(one(&slack, Kind::ApiToken), slack);
        let sk = format!("sk-{}", "Ab3".repeat(10));
        assert_eq!(one(&format!("OPENAI={sk}"), Kind::ApiToken), sk);
        let google = format!("AIza{}", "Sy-_9".repeat(7));
        assert_eq!(one(&google, Kind::ApiToken), google);
        let stripe = format!("sk_live_{}", "4eC3".repeat(6));
        assert_eq!(one(&stripe, Kind::ApiToken), stripe);
    }

    #[test]
    fn a_short_token_with_a_vendor_prefix_is_not_found() {
        none("ghp_short");
        none("sk-short");
        none("xoxb-123");
        none("AIzaShort");
        none("the task-sk-1 is done");
    }

    #[test]
    fn a_vendor_token_inside_a_word_is_not_found() {
        let inner = format!("xghp_{}", "a1B2".repeat(9));
        none(&inner);
    }

    #[test]
    fn a_jwt_is_found() {
        let jwt = [
            "eyJhbGciOiJIUzI1NiJ9",
            ".",
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            ".",
            "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ]
        .concat();
        assert_eq!(one(&format!("Authorization: {jwt}"), Kind::Jwt), jwt);
        assert_eq!(one(&format!("x.{jwt}"), Kind::Jwt), jwt);
    }

    #[test]
    fn something_that_only_starts_like_a_jwt_is_not_found() {
        none("eyJhbGciOiJIUzI1NiJ9.short.x");
        none("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0");
        none("eyJ");
    }

    // ---- bearer

    #[test]
    fn the_token_after_bearer_is_found_and_the_word_is_not() {
        assert_eq!(
            one(
                "Authorization: Bearer 7f3a9c1e5b2d8046aa91",
                Kind::BearerToken
            ),
            "7f3a9c1e5b2d8046aa91"
        );
        assert_eq!(
            one(
                "authorization: BEARER abc.DEF-123_xyz~456+/==",
                Kind::BearerToken
            ),
            "abc.DEF-123_xyz~456+/=="
        );
    }

    #[test]
    fn prose_after_the_word_bearer_is_not_found() {
        none("Bearer authentication is described in the guide");
        none("the bearer");
        none("Bearer short1");
        none("unbearer 7f3a9c1e5b2d8046aa91");
        none("Bearer7f3a9c1e5b2d8046aa91");
    }

    // ---- connection strings

    #[test]
    fn the_password_of_a_connection_string_is_found_alone() {
        assert_eq!(
            one(
                "postgres://app:s3cr3t-pw@db.internal:5432/orders",
                Kind::ConnectionPassword
            ),
            "s3cr3t-pw"
        );
        assert_eq!(
            one(
                "see https://user:pa55@example.com/path",
                Kind::ConnectionPassword
            ),
            "pa55"
        );
    }

    #[test]
    fn a_password_that_is_the_placeholder_of_a_cut_is_not_found_again() {
        let cut = format!("postgres://app:{CREDENTIAL_PLACEHOLDER}@db.internal:5432/orders");
        none(&cut);
        // Only the exact placeholder: a longer or shorter password is a
        // password, whatever it starts with.
        let longer = format!("postgres://app:{CREDENTIAL_PLACEHOLDER}x@db.internal/orders");
        assert_eq!(
            one(&longer, Kind::ConnectionPassword).len(),
            CREDENTIAL_PLACEHOLDER.len() + 1
        );
        let shorter = "postgres://app:[removed:credentia@db.internal/orders";
        assert_eq!(one(shorter, Kind::ConnectionPassword), "[removed:credentia");
    }

    #[test]
    fn a_url_without_a_password_has_no_password_found() {
        none("https://example.com:8080/path?x=1");
        none("https://example.com/a@b:c");
        // A user name with no password: nothing of the credential class.
        for text in [
            "postgres://app@db.internal/orders",
            "ssh://git@example.com/repo.git",
        ] {
            assert!(
                kinds(text)
                    .iter()
                    .all(|(k, _)| *k != Kind::ConnectionPassword),
                "{text:?}: {:?}",
                kinds(text)
            );
        }
    }

    #[test]
    fn a_mailto_address_and_the_user_information_of_a_url_are_addresses() {
        assert_eq!(
            one("mailto:user@example.com", Kind::Email),
            "user@example.com"
        );
        // The scanners of `tatarus-inspection` call these personal data, and
        // so does this: a user name in a clone URL is often a work address.
        // Not finding it would leave the cut at odds with the scanners and
        // end in a refusal where a redaction would do.
        assert_eq!(
            one("ssh://git@example.com/repo.git", Kind::Email),
            "git@example.com"
        );
        assert_eq!(
            one("https://j.doe@corp.example.com/team/repo.git", Kind::Email),
            "j.doe@corp.example.com"
        );
    }

    // ---- assigned secrets

    #[test]
    fn a_reference_or_a_marker_in_place_of_a_secret_is_not_found() {
        for text in [
            r#"password: "${DB_PASSWORD}""#,
            "password=${DB_PASSWORD}",
            "password=${DB_PASSWORD:-fallback}",
            "password=$DB_PASSWORD_VALUE",
            r#"password = "%DB_PASSWORD%""#,
            "secret: {{secrets.api_key}}",
            "secret: {secrets.api_key}",
            "password: <your-password-here>",
            "api_key = <YOUR_API_KEY_GOES_HERE>",
            "password: [REDACTED_VALUE]",
            "password: (not-recorded)",
            "password=$(cat/run/secrets/db)",
            "password_file=/run/secrets/db_password",
            "secret: ~/.ssh/token_file",
            "client_secret: ./config/client-secret.txt",
            // A marker or a path read from inside quotes, where the value is
            // everything up to the closing quote.
            r#"password = "<your-password>""#,
            r#"api_key = "<YOUR_API_KEY>""#,
            r#"password = "../secrets/database.password""#,
            r#"password = "/run/secrets""#,
        ] {
            assert!(
                kinds(text).iter().all(|(k, _)| *k != Kind::AssignedSecret),
                "{text:?}: {:?}",
                kinds(text)
            );
        }
    }

    #[test]
    fn a_value_with_one_slash_is_a_password_and_not_a_path() {
        // An absolute path has at least two separators. A generated password
        // that begins with a slash has one, and has to be found.
        assert_eq!(
            one(r#"password = "/Zx9kLm2pQr7""#, Kind::AssignedSecret),
            "/Zx9kLm2pQr7"
        );
    }

    #[test]
    fn a_password_that_begins_with_any_character_a_placeholder_begins_with_is_found() {
        // What a password manager produces. None of these is a reference.
        for value in [
            "%0#^%%Aa*0A^",
            "$uperS3cret!x",
            "$Ab3kZ9qRt",
            "~Ab3kZ9qRt!x",
            "*Ab3kZ9qRt!x",
            "(Ab3kZ9qRt!x",
            "[Ab3kZ9qRt!x",
            "{Ab3kZ9qRt!x",
            "<Ab3kZ9qRt!x",
            "/Ab3kZ9qRt!x",
            "%Ab3kZ9qRt",
        ] {
            let text = format!("password=\"{value}\"");
            let found = kinds(&text);
            assert_eq!(
                found
                    .iter()
                    .filter(|(k, v)| *k == Kind::AssignedSecret && v == value)
                    .count(),
                1,
                "{text:?}: {found:?}"
            );
        }
    }

    #[test]
    fn a_high_entropy_value_assigned_to_a_password_is_found() {
        assert_eq!(
            one("password = 'Xk9$2mQ!vR7pLw4z'", Kind::AssignedSecret),
            "Xk9$2mQ!vR7pLw4z"
        );
        let value = random_looking();
        assert_eq!(
            one(&format!("DB_PASSWORD={value}"), Kind::AssignedSecret),
            value
        );
        let other = ["q8Zr", "1Lw0", "Vb3N", "xT7y"].concat();
        assert_eq!(
            one(
                &format!(r#"{{"client_secret": "{other}"}}"#),
                Kind::AssignedSecret
            ),
            other
        );
        let header = ["9fA3", "kD0p", "Q7zL", "m2Xc"].concat();
        assert_eq!(
            one(&format!("x-api-key: {header}"), Kind::AssignedSecret),
            header
        );
        assert_eq!(one("pwd=>hunter22", Kind::AssignedSecret), "hunter22");
        assert_eq!(
            one(
                &format!("Server=db;User Id=sa;Password={value};Encrypt=true"),
                Kind::AssignedSecret
            ),
            value
        );
    }

    #[test]
    fn a_value_that_is_not_a_credential_is_not_found() {
        none("password: required");
        none("password = 'the user password'");
        none(r#"{"password": "short"}"#);
        none("password=${DB_PASSWORD}");
        none("password: <your password>");
        none("password=********");
        none("password=aaaaaaaaaaaa");
        none("PWD=/home/user/project");
        none("secret=");
        none("max_tokens: 4096");
        // A value that looks random under a name that is not a secret's.
        none(&format!("next_page_token={}", random_looking()));
        none(&format!("passwordless={}", random_looking()));
    }

    // ---- the whole

    #[test]
    fn several_values_are_found_in_order() {
        let text = "mail a@b.co card 4111 1111 1111 1111 key AKIAIOSFODNN7EXAMPLE";
        let found = locate(text);
        let kinds: Vec<Kind> = found.iter().map(|f| f.kind).collect();
        assert_eq!(
            kinds,
            [Kind::Email, Kind::PaymentCard, Kind::CloudAccessKey]
        );
        assert!(found.windows(2).all(|w| w[0].start <= w[1].start));
    }

    #[test]
    fn every_kind_has_a_class_and_a_name() {
        let all = [
            Kind::Email,
            Kind::PaymentCard,
            Kind::Iban,
            Kind::NationalId,
            Kind::NamedEntity,
            Kind::PrivateKey,
            Kind::CloudAccessKey,
            Kind::ApiToken,
            Kind::Jwt,
            Kind::BearerToken,
            Kind::ConnectionPassword,
            Kind::AssignedSecret,
        ];
        let names: std::collections::BTreeSet<_> = all.iter().map(|k| k.as_str()).collect();
        assert_eq!(names.len(), all.len());
        let personal = all.iter().filter(|k| k.class() == Class::Personal).count();
        assert_eq!(personal, 5);
        assert_eq!(all.len() - personal, 7);
    }

    #[test]
    fn a_finding_does_not_print_what_it_found() {
        let text = "card 4111111111111111";
        let f = locate(text).pop().unwrap();
        let shown = format!("{f:?}");
        assert!(!shown.contains("4111"));
    }

    #[test]
    fn every_span_is_on_character_boundaries_and_inside_the_text() {
        let samples = [
            format!("é@é.com ü4111111111111111ü ß{}ü", pem_begin("PRIVATE KEY")),
            format!(
                "日本語 password={}日本語 AKIAIOSFODNN7EXAMPLE日",
                random_looking()
            ),
            "😀user@😀example.com😀 Bearer 7f3a9c1e5b2d8046aa91😀".to_owned(),
            "postgres://用户:pässwörd@db/x 123-45-6789é".to_owned(),
        ];
        for text in &samples {
            for f in locate(text) {
                assert!(f.start < f.end && f.end <= text.len(), "{text:?} {f:?}");
                assert!(text.is_char_boundary(f.start), "{text:?} {f:?}");
                assert!(text.is_char_boundary(f.end), "{text:?} {f:?}");
            }
        }
    }

    // ---- the rules at their edges
    //
    // Each test below pins a number, a prefix or an edge that a change to a rule
    // would move. They were written after changing each rule in turn and
    // finding which changes no test noticed.

    /// The digit values of `prefix`, padded with zeros to `len` digits.
    fn digit_values(prefix: &str, len: usize) -> Vec<u8> {
        prefix
            .bytes()
            .map(|b| b.saturating_sub(b'0'))
            .chain(std::iter::repeat(0))
            .take(len)
            .collect()
    }

    /// A number of `len` digits that starts with `prefix` and passes the Luhn
    /// check: the prefix, zeros, and a check digit.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic on single digits"
    )]
    fn card_number(prefix: &str, len: usize) -> String {
        let mut digits = digit_values(prefix, len - 1);
        // Counting from the right of the payload, the first digit is the one
        // next to the check digit, which is the first to be doubled.
        let sum: u32 = digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &d)| {
                let d = u32::from(d);
                if i % 2 == 0 {
                    d * 2 / 10 + d * 2 % 10
                } else {
                    d
                }
            })
            .sum();
        digits.push(u8::try_from((10 - sum % 10) % 10).unwrap());
        assert!(luhn_valid(&digits));
        digits.iter().map(|d| char::from(b'0' + d)).collect()
    }

    #[test]
    fn each_card_network_has_the_lengths_and_the_leading_digits_it_has() {
        let all: &[usize] = &[13, 14, 15, 16, 17, 18, 19];
        let from_14: &[usize] = &[14, 15, 16, 17, 18, 19];
        let from_16: &[usize] = &[16, 17, 18, 19];
        // A prefix, and the lengths (of 10 to 22) at which a number that
        // starts with it has the shape of a card.
        let table: &[(&str, &[usize])] = &[
            // Visa
            ("4", &[13, 16, 19]),
            ("49", &[13, 16, 19]),
            // Mastercard: 51 to 55, and 2221 to 2720, at 16 digits
            ("51", &[16]),
            ("55", &[16]),
            ("2221", &[16]),
            ("2720", &[16]),
            ("2220", &[]),
            ("2721", &[]),
            // American Express
            ("34", &[15]),
            ("37", &[15]),
            ("33", &[]),
            ("35", &[]),
            // Diners Club
            ("300", from_14),
            ("305", from_14),
            ("306", &[]),
            ("3095", from_14),
            ("3094", &[]),
            ("36", from_14),
            ("38", from_14),
            ("39", from_14),
            // Discover
            ("6011", from_16),
            ("6010", &[]),
            ("644", from_16),
            ("649", from_16),
            ("643", &[]),
            ("65", from_16),
            ("66", &[]),
            // JCB
            ("3528", from_16),
            ("3589", from_16),
            ("3527", &[]),
            ("3590", &[]),
            // Maestro and UnionPay
            ("50", all),
            ("56", all),
            ("58", all),
            ("59", &[]),
            ("62", all),
            ("63", all),
            ("67", all),
            ("61", &[]),
            ("68", &[]),
            // Not a network
            ("1", &[]),
            ("7", &[]),
        ];
        for &(prefix, lengths) in table {
            let shaped: Vec<usize> = (10..=22usize)
                .filter(|&len| has_card_network_shape(&digit_values(prefix, len)))
                .collect();
            assert_eq!(shaped, lengths, "prefix {prefix}");
        }
    }

    #[test]
    fn a_card_glued_to_letters_is_found_for_every_network_and_length() {
        for (prefix, len) in [
            ("4", 13),
            ("4", 16),
            ("4", 19),
            ("51", 16),
            ("2221", 16),
            ("34", 15),
            ("37", 15),
            ("300", 14),
            ("36", 19),
            ("6011", 16),
            ("65", 19),
            ("3528", 17),
            ("62", 13),
            ("50", 18),
        ] {
            let card = card_number(prefix, len);
            let text = format!("ab{card}yz");
            assert_eq!(one(&text, Kind::PaymentCard), card, "{text}");
        }
    }

    #[test]
    fn a_checksum_passing_number_of_no_network_is_a_card_only_when_it_stands_alone() {
        let number = card_number("1", 16);
        assert_eq!(
            one(&format!("order {number} shipped"), Kind::PaymentCard),
            number
        );
        none(&format!("ab{number}"));
        none(&format!("{number}yz"));
        none(&format!("ab{number}yz"));

        // Four groups set apart by a space, a hyphen, a full stop or a slash
        // are one number. Set apart by a comma, a colon, an underscore, a pipe
        // or a line break they are more likely four numbers.
        let groups = [
            number.get(0..4).unwrap(),
            number.get(4..8).unwrap(),
            number.get(8..12).unwrap(),
            number.get(12..16).unwrap(),
        ];
        for solid in [" ", "-", ".", "/"] {
            let text = groups.join(solid);
            assert_eq!(one(&text, Kind::PaymentCard), text);
        }
        for weak in [",", ":", "_", "|", "\n"] {
            none(&groups.join(weak));
        }
        // With the leading digits of a network they are one number anyway.
        let visa = card_number("4", 16);
        let visa_groups = [
            visa.get(0..4).unwrap(),
            visa.get(4..8).unwrap(),
            visa.get(8..12).unwrap(),
            visa.get(12..16).unwrap(),
        ];
        for weak in [",", ":", "_", "|", "\n"] {
            let text = visa_groups.join(weak);
            assert_eq!(one(&text, Kind::PaymentCard), text);
        }
    }

    #[test]
    fn the_groups_of_a_card_can_be_set_apart_by_three_characters_or_four_with_a_line_break() {
        let number = card_number("4", 16);
        let groups = [
            number.get(0..4).unwrap(),
            number.get(4..8).unwrap(),
            number.get(8..12).unwrap(),
            number.get(12..16).unwrap(),
        ];
        for apart in [" - ", "\r\n ", "\r\n  "] {
            let text = groups.join(apart);
            assert_eq!(
                one(&format!("x {text} y"), Kind::PaymentCard),
                text,
                "{apart:?}"
            );
        }
        // Four characters with no line break, five characters, and two
        // marks of punctuation are not a separator.
        for apart in ["    ", "     ", "--", "-.", " \r\n \n"] {
            none(&groups.join(apart));
        }
    }

    #[test]
    fn an_iban_is_found_at_its_shortest_and_longest_and_across_tabs() {
        // Norway has the shortest, of 15 characters.
        assert!(iban_mod97_valid("NO9386011117947"));
        assert_eq!(one("NO9386011117947", Kind::Iban), "NO9386011117947");
        none("NO93860111179");
        // A country the checker does not know is read at any length from 15 to
        // 34 characters.
        let longest = iban_with("XX", &"A1B2C3D4E5".repeat(3));
        assert_eq!(longest.len(), 34);
        assert!(iban_mod97_valid(&longest));
        assert_eq!(one(&format!("pay {longest} now"), Kind::Iban), longest);
        let too_long = iban_with("XX", &format!("{}Z", "A1B2C3D4E5".repeat(3)));
        assert_eq!(too_long.len(), 35);
        none(&format!("pay {too_long} now"));
        // Tabs set groups apart as spaces do.
        assert_eq!(
            one("DE89\t3704\t0044\t0532\t0130\t00", Kind::Iban),
            "DE89\t3704\t0044\t0532\t0130\t00"
        );
    }

    #[test]
    fn an_iban_glued_to_letters_is_not_found() {
        none("xDE89370400440532013000");
        none("DE89370400440532013000x");
    }

    /// An IBAN-shaped string for `country` and `bban` with the check digits
    /// that make it pass mod 97.
    #[allow(
        clippy::arithmetic_side_effects,
        reason = "test arithmetic on small numbers"
    )]
    fn iban_with(country: &str, bban: &str) -> String {
        let moved = format!("{bban}{country}00");
        let remainder = moved.chars().fold(0u32, |acc, c| {
            let value = c.to_digit(36).unwrap();
            if value >= 10 {
                (acc * 100 + value) % 97
            } else {
                (acc * 10 + value) % 97
            }
        });
        format!("{country}{:02}{bban}", 98 - remainder)
    }

    #[test]
    fn a_social_security_number_is_found_only_as_a_whole_number() {
        // The areas, groups and serials that are not issued are not found, and
        // the ones next to them are.
        assert_eq!(one("ssn 665-12-3456", Kind::NationalId), "665-12-3456");
        assert_eq!(one("ssn 667-12-3456", Kind::NationalId), "667-12-3456");
        assert_eq!(one("ssn 899-12-3456", Kind::NationalId), "899-12-3456");
        assert_eq!(one("ssn 123-01-6789", Kind::NationalId), "123-01-6789");
        assert_eq!(one("ssn 123-45-0001", Kind::NationalId), "123-45-0001");
        none("ssn 900-12-3456");
        none("ssn 666-12-3456");
        none("ssn 123-00-6789");
        none("ssn 123-45-0000");
        // Digits on either side make it part of a longer number.
        none("11123-45-6789");
        none("123-45-67891");
    }

    #[test]
    fn every_vendor_prefix_is_a_token_at_its_shortest_length_and_not_one_byte_shorter() {
        for (prefix, shortest) in [
            ("ghp_", 24),
            ("gho_", 24),
            ("ghs_", 24),
            ("ghu_", 24),
            ("ghr_", 24),
            ("github_pat_", 24),
            ("xoxb-", 24),
            ("xoxp-", 24),
            ("xoxa-", 24),
            ("xoxr-", 24),
            ("xoxs-", 24),
            ("sk-", 23),
            ("AIza", 39),
            ("sk_live_", 24),
            ("rk_live_", 24),
        ] {
            let make = |len: usize| -> String {
                let mut token = prefix.to_owned();
                token.extend(
                    "aB3dE5gH7jK9mN1pQ3sT5vW7yZ0"
                        .chars()
                        .cycle()
                        .take(len.saturating_sub(prefix.len())),
                );
                token
            };
            let token = make(shortest);
            assert_eq!(
                one(&format!("x {token} y"), Kind::ApiToken),
                token,
                "{prefix}"
            );
            none(&format!("x {} y", make(shortest - 1)));
            // A letter in front of the prefix makes it part of a longer word.
            none(&format!("x a{token} y"));
        }
    }

    #[test]
    fn a_jwt_has_three_parts_each_as_long_as_a_real_one_is() {
        let (header, payload, signature) = ("eyJhbGciOi", "abcdefghij", "abcdefghijklmnop");
        let jwt = |h: &str, p: &str, s: &str| format!("t={h}.{p}.{s} end");
        assert_eq!(
            one(&jwt(header, payload, signature), Kind::Jwt),
            format!("{header}.{payload}.{signature}")
        );
        none(&jwt(header.get(..9).unwrap(), payload, signature));
        none(&jwt(header, payload.get(..9).unwrap(), signature));
        none(&jwt(header, payload, signature.get(..15).unwrap()));
        // A word that ends in the three letters is not the start of one.
        none(&format!("xeyJhbGciOi.{payload}.{signature}"));
    }

    #[test]
    fn a_bearer_token_needs_a_mix_of_characters_and_a_length_and_a_word_of_its_own() {
        // One kind of character is a word.
        none("bearer abcdefghijklmnopqrst");
        assert_eq!(
            one("bearer abcdefghijklmnopQRST", Kind::BearerToken),
            "abcdefghijklmnopQRST"
        );
        // Fifteen bytes are too few, sixteen are enough.
        none("bearer aBcDeFgHiJkLmNo");
        assert_eq!(
            one("bearer aBcDeFgHiJkLmNoP", Kind::BearerToken),
            "aBcDeFgHiJkLmNoP"
        );
        // A word that ends in "bearer" is not the word.
        none("flagbearer aBcDeFgHiJkLmNoPqR");
        // A space or tab is needed after it.
        none("bearer:aBcDeFgHiJkLmNoPqR");
    }

    #[test]
    fn the_length_of_an_assigned_secret_is_between_eight_and_five_hundred_and_twelve_bytes() {
        let mixed = |len: usize| "aB3$".repeat(len).get(..len).unwrap().to_owned();
        none("password = \"Zx9!kLm\"");
        assert_eq!(
            one("password = \"Zx9!kLm2\"", Kind::AssignedSecret),
            "Zx9!kLm2"
        );
        assert_eq!(
            one(
                &format!("password = \"{}\"", mixed(512)),
                Kind::AssignedSecret
            ),
            mixed(512)
        );
        none(&format!("password = \"{}\"", mixed(513)));
    }

    #[test]
    fn a_weak_password_of_two_kinds_of_characters_is_not_found() {
        // A documented limit: the rule wants a value that is either high in
        // entropy or of three kinds of characters. Lower case with digits and a
        // few distinct symbols is neither.
        none("password = \"aaaaaaaa11\"");
        // One more kind of character and it is found.
        assert_eq!(
            one("password = \"aaaaaaaA11\"", Kind::AssignedSecret),
            "aaaaaaaA11"
        );
    }

    #[test]
    fn every_ending_that_marks_a_name_as_a_secret_marks_it() {
        for name in [
            "password",
            "DB_PASSWORD",
            "mysql.passwd",
            "ssh_passphrase",
            "admin_pwd",
            "client_secret",
            "SECRET_KEY",
            "aws_secret_access_key",
            "private-key",
            "api_key",
            "auth_token",
            "access_token",
            "refresh_token",
            "session_token",
            "bearer_token",
            "api_token",
        ] {
            let text = format!("{name} = \"Zx9!kLm2#pQr7\"");
            assert_eq!(one(&text, Kind::AssignedSecret), "Zx9!kLm2#pQr7", "{name}");
        }
    }

    #[test]
    fn a_name_that_only_looks_like_it_ends_in_one_of_them_is_not_one() {
        for name in [
            "token",
            "secretary",
            "password_hint",
            "passport",
            "monkey",
            "keyboard",
            "pwdx",
            "api",
        ] {
            none(&format!("{name} = \"Zx9!kLm2#pQr7\""));
        }
    }

    #[test]
    fn a_name_is_read_up_to_sixty_four_bytes() {
        let name = |len: usize| format!("{}password", "a".repeat(len - "password".len()));
        assert_eq!(
            one(
                &format!("{} = \"Zx9!kLm2#pQr7\"", name(64)),
                Kind::AssignedSecret
            ),
            "Zx9!kLm2#pQr7"
        );
        none(&format!("{} = \"Zx9!kLm2#pQr7\"", name(65)));
    }
}
