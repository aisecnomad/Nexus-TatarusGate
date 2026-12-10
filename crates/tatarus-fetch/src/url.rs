//! The URL a fetch names.
//!
//! A [`FetchUrl`] is an HTTPS origin and a request target, and nothing else:
//! no user name or password, no fragment, no address literal. The origin goes
//! through [`PinnedOrigin::parse`], the same reading the egress enforcement
//! point gives a pinned origin, so the two cannot disagree about which host a
//! string names.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_egress::{OriginError, PinnedOrigin};
use thiserror::Error;

/// The longest URL the client reads, in bytes.
pub const MAX_URL_LEN: usize = 2_048;

/// Why a string is not a URL the client fetches.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UrlError {
    /// The string is longer than [`MAX_URL_LEN`].
    #[error("the URL is longer than {MAX_URL_LEN} bytes")]
    TooLong,
    /// The scheme, host or port is not one the client connects to. A host
    /// written as an address, in any spelling, is refused here.
    #[error("the URL's origin is refused: {0}")]
    Origin(#[from] OriginError),
    /// The path or query holds a byte a request target may not carry as
    /// written, a malformed percent escape, or a fragment.
    #[error("the URL's path or query holds a byte that is not allowed, or a fragment")]
    Target,
}

/// An HTTPS URL the client may be asked to fetch.
///
/// [`parse`](Self::parse) is the only constructor, and deserialisation goes
/// through it, so a URL read from a configuration file has passed the same
/// checks as one parsed at run time.
///
/// The value is meant to come from configuration. The specification rules
/// that a public URL is never built from request headers (`MED-103`): this
/// type cannot tell where its string came from, so that rule is the caller's
/// to keep.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct FetchUrl {
    origin: PinnedOrigin,
    target: String,
}

impl FetchUrl {
    /// Reads `https://host[:port][/path][?query]`.
    ///
    /// The authority is everything between `://` and the first `/`, `?` or
    /// `#`, as RFC 3986 has it. It must be a DNS name with an optional port:
    /// a user name, a password, a backslash, an IPv6 literal, an IPv4 address
    /// in any spelling (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`), a
    /// single-label name and the reserved suffixes `.local`, `.localhost`,
    /// `.localdomain` and `.internal` are all refused.
    ///
    /// The path and query may hold the characters RFC 3986 allows there and
    /// well-formed percent escapes. They are sent as written. An empty path
    /// is sent as `/`.
    ///
    /// # Errors
    /// Returns [`UrlError`] naming the part that was refused.
    pub fn parse(raw: &str) -> Result<Self, UrlError> {
        if raw.len() > MAX_URL_LEN {
            return Err(UrlError::TooLong);
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(UrlError::Origin(OriginError::NonHttpsScheme));
        };
        let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(authority_len);
        let origin = PinnedOrigin::parse(&format!("{scheme}://{authority}"))?;
        if !target_is_well_formed(target.as_bytes()) {
            return Err(UrlError::Target);
        }
        let target = if target.starts_with('/') {
            target.to_owned()
        } else {
            // Empty, or a query with no path before it.
            format!("/{target}")
        };
        Ok(Self { origin, target })
    }

    /// The origin the fetch connects to.
    #[must_use]
    pub const fn origin(&self) -> &PinnedOrigin {
        &self.origin
    }

    /// The path and query, as sent on the request line. It starts with `/`.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }
}

impl fmt::Display for FetchUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin, self.target)
    }
}

impl TryFrom<String> for FetchUrl {
    type Error = UrlError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw)
    }
}

impl From<FetchUrl> for String {
    fn from(url: FetchUrl) -> Self {
        url.to_string()
    }
}

/// Whether `target` is a path and query that can be sent as written: only
/// RFC 3986 path and query characters and well-formed percent escapes. That
/// leaves out the fragment mark, the backslash some parsers read as a slash,
/// spaces, control bytes (so no line break can reach the request line) and
/// everything outside ASCII.
fn target_is_well_formed(target: &[u8]) -> bool {
    let mut bytes = target.iter();
    while let Some(&byte) = bytes.next() {
        let allowed = match byte {
            b'%' => {
                let high = bytes.next().is_some_and(u8::is_ascii_hexdigit);
                let low = bytes.next().is_some_and(u8::is_ascii_hexdigit);
                high && low
            }
            // Unreserved, sub-delimiters, and the four marks a path and a
            // query add to them.
            _ => {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'-' | b'.'
                            | b'_'
                            | b'~'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'\''
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b':'
                            | b'@'
                            | b'/'
                            | b'?'
                    )
            }
        };
        if !allowed {
            return false;
        }
    }
    true
}
