//! W3C Baggage held to an allowlist (`OBS-116`), and never handed to a
//! destination outside the boundary (`OBS-126`).
//!
//! Baggage is written by whoever called, so it is not evidence of anything:
//! lineage is read from signed tokens and never from here (`OBS-117`). What
//! this module does is decide which members are carried on. A member whose
//! key is not on the list is not kept, and neither are the properties of a
//! member that is. A list that does not follow the format is not repaired:
//! none of it is kept. Baggage is never written into a span.

use std::collections::BTreeSet;

use crate::context::Hop;

/// The most bytes of baggage that are read, all header lines together (W3C
/// Baggage, Candidate Recommendation Snapshot of 30 May 2024, section 3.3.2:
/// a platform must carry a list of up to 8192 bytes and 64 members).
pub const MAX_BAGGAGE_BYTES: usize = 8192;
/// The most members of a baggage list: what the list's grammar allows
/// (section 3.3.1, `list-member 0*179( OWS "," OWS list-member )`).
pub const MAX_BAGGAGE_MEMBERS: usize = 180;
/// The most bytes of a key on the allowlist.
pub const MAX_BAGGAGE_KEY_BYTES: usize = 64;

/// A `tchar` of RFC 9110, which is what a baggage key is made of.
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// A `baggage-octet`: printable ASCII other than space, `"`, `,`, `;` and
/// `\`.
fn is_value_char(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(is_token_char)
}

fn trim(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// The key is not one a baggage list can hold, or is too long to allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a baggage key is 1 to 64 token characters")]
pub struct InvalidBaggageKey;

/// The keys of baggage that are carried on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaggagePolicy {
    allowed: BTreeSet<String>,
}

impl BaggagePolicy {
    /// A policy that keeps nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// A policy that keeps the members with these keys. A key is matched
    /// exactly: baggage keys are case-sensitive.
    ///
    /// # Errors
    /// Returns [`InvalidBaggageKey`] for a key that is empty, is over
    /// [`MAX_BAGGAGE_KEY_BYTES`], or has a character a key cannot have.
    pub fn allow<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<Self, InvalidBaggageKey> {
        let mut allowed = BTreeSet::new();
        for key in keys {
            if key.len() > MAX_BAGGAGE_KEY_BYTES || !is_token(key) {
                return Err(InvalidBaggageKey);
            }
            allowed.insert(key.to_owned());
        }
        Ok(Self { allowed })
    }

    /// Reads the baggage of a request: the values of its `baggage` header
    /// lines, in order. Several lines are one list.
    ///
    /// Only the members whose key is allowed are kept, without their
    /// properties. Nothing is kept of a list that is over
    /// [`MAX_BAGGAGE_BYTES`] or [`MAX_BAGGAGE_MEMBERS`], has a member that
    /// does not follow the format, or names an allowed key twice. An empty
    /// member, which an empty header line also makes, does not follow it:
    /// unlike `tracestate`, the baggage grammar has none.
    #[must_use]
    pub fn accept(&self, lines: &[&[u8]]) -> Baggage {
        self.read(lines).unwrap_or_default()
    }

    fn read(&self, lines: &[&[u8]]) -> Option<Baggage> {
        // Every pair of adjacent field lines contributes a comma, even
        // when a line is empty. Check the combined size before copying.
        let mut joined = String::new();
        for (index, line) in lines.iter().enumerate() {
            let extra = line.len().checked_add(usize::from(index != 0))?;
            if joined.len().checked_add(extra)? > MAX_BAGGAGE_BYTES {
                return None;
            }
            if index != 0 {
                joined.push(',');
            }
            joined.push_str(std::str::from_utf8(line).ok()?);
        }
        let mut kept: Vec<(String, String)> = Vec::new();
        if joined.is_empty() {
            return Some(Baggage { members: kept });
        }
        for (index, member) in joined.split(',').enumerate() {
            if index >= MAX_BAGGAGE_MEMBERS {
                return None;
            }
            let member = trim(member);
            let mut parts = member.split(';');
            let (key, value) = parts.next()?.split_once('=')?;
            let (key, value) = (trim(key), trim(value));
            if !is_token(key) || !value.bytes().all(is_value_char) {
                return None;
            }
            // A property is a key, or a key and a value. It is checked, so
            // that a list is either in the format or refused, and dropped.
            for property in parts {
                let (name, value) = match property.split_once('=') {
                    Some((name, value)) => (trim(name), trim(value)),
                    None => (trim(property), ""),
                };
                if !is_token(name) || !value.bytes().all(is_value_char) {
                    return None;
                }
            }
            if self.allowed.contains(key) {
                if kept.iter().any(|(seen, _)| seen == key) {
                    return None;
                }
                kept.push((key.to_owned(), value.to_owned()));
            }
        }
        kept.sort();
        Some(Baggage { members: kept })
    }
}

/// The baggage of a request after the allowlist: the members that are
/// carried on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baggage {
    members: Vec<(String, String)>,
}

impl Baggage {
    /// Whether nothing was kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The value of a kept member, as the caller wrote it (not
    /// percent-decoded). It is the caller's word and nothing more.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// The `baggage` header of a request sent to `hop`: the kept members for
    /// a destination inside the boundary, and none for one outside it.
    #[must_use]
    pub fn outbound(&self, hop: Hop) -> Option<String> {
        if hop == Hop::External || self.members.is_empty() {
            return None;
        }
        Some(
            self.members
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join(","),
        )
    }
}
