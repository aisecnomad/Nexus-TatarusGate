//! Session identifiers of the legacy era.
//!
//! The gateway mints its own session identifiers and maps them to the tool
//! server's. This module supplies the validation both sides need and a type
//! whose `Debug` does not print the identifier: an identifier that is logged
//! can be replayed by whoever reads the log, and although every request that
//! carries one is authorised again, there is no reason to hand it out.

use std::fmt;

use http::{HeaderMap, HeaderName};
use tatarus_crypto::constant_time_eq;

use crate::limits::MAX_SESSION_ID_BYTES;

/// The session header. Revision 2025-06-18 writes it `Mcp-Session-Id` and
/// 2025-11-25 writes it `MCP-Session-Id`. Header names are case-insensitive
/// and `http` stores them in lower case, so one constant serves both.
pub const SESSION_HEADER: HeaderName = HeaderName::from_static("mcp-session-id");

/// Why a string is not a session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionIdError {
    /// The identifier is empty or longer than 1024 bytes.
    #[error("the session identifier is empty or too long")]
    Length,
    /// The identifier has a byte outside the visible ASCII range 0x21 to 0x7E.
    #[error("the session identifier has a character outside visible ASCII")]
    Character,
    /// The session header occurs more than once.
    #[error("the session header occurs more than once")]
    Duplicate,
}

/// Checks a session identifier: 1 to 1024 bytes, each a visible ASCII
/// character (0x21 to 0x7E), as the transport specification requires of the
/// identifiers a server mints.
///
/// # Errors
/// [`SessionIdError::Length`] or [`SessionIdError::Character`].
pub fn validate_session_id(text: &str) -> Result<(), SessionIdError> {
    if text.is_empty() || text.len() > MAX_SESSION_ID_BYTES {
        return Err(SessionIdError::Length);
    }
    if !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(SessionIdError::Character);
    }
    Ok(())
}

/// A session identifier that has been validated.
///
/// It has no `Display` and its `Debug` prints only the length. Equality is
/// constant-time.
#[derive(Clone)]
pub struct SessionId(String);

impl SessionId {
    /// Validates and wraps an identifier.
    ///
    /// # Errors
    /// See [`validate_session_id`].
    pub fn parse(text: &str) -> Result<Self, SessionIdError> {
        validate_session_id(text)?;
        Ok(Self(text.to_owned()))
    }

    /// The identifier, for the one place that puts it into a header or seals
    /// it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Reads the session header of a request. `None` when there is none.
    ///
    /// # Errors
    /// [`SessionIdError`] when the header occurs more than once (two
    /// components could pick different ones) or its value is not a valid
    /// identifier.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>, SessionIdError> {
        let mut values = headers.get_all(&SESSION_HEADER).iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(SessionIdError::Duplicate);
        }
        let text = first.to_str().map_err(|_| SessionIdError::Character)?;
        Self::parse(text).map(Some)
    }
}

impl PartialEq for SessionId {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SessionId {}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId(<{} bytes>)", self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn visible_ascii_of_bounded_length_is_accepted() {
        assert!(validate_session_id("a").is_ok());
        assert!(validate_session_id("~!").is_ok());
        assert!(validate_session_id(&"x".repeat(MAX_SESSION_ID_BYTES)).is_ok());
    }

    #[test]
    fn everything_else_is_refused() {
        assert_eq!(validate_session_id(""), Err(SessionIdError::Length));
        assert_eq!(
            validate_session_id(&"x".repeat(MAX_SESSION_ID_BYTES + 1)),
            Err(SessionIdError::Length)
        );
        for bad in ["a b", " a", "a ", "a\tb", "a\nb", "a\u{7f}", "é", "a\0"] {
            assert_eq!(
                validate_session_id(bad),
                Err(SessionIdError::Character),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn debug_does_not_print_the_identifier() {
        let id = SessionId::parse("super-secret-session").unwrap();
        let shown = format!("{id:?}");
        assert!(!shown.contains("secret"));
        assert!(shown.contains("20 bytes"));
    }

    #[test]
    fn equality_compares_the_text() {
        let a = SessionId::parse("abc").unwrap();
        assert_eq!(a, SessionId::parse("abc").unwrap());
        assert_ne!(a, SessionId::parse("abd").unwrap());
        assert_ne!(a, SessionId::parse("abcd").unwrap());
    }

    #[test]
    fn the_header_is_read_once_and_only_once() {
        let mut headers = HeaderMap::new();
        assert_eq!(SessionId::from_headers(&headers), Ok(None));
        headers.append("Mcp-Session-Id", HeaderValue::from_static("one"));
        assert_eq!(
            SessionId::from_headers(&headers).unwrap().unwrap().expose(),
            "one"
        );
        headers.append("MCP-Session-Id", HeaderValue::from_static("two"));
        assert_eq!(
            SessionId::from_headers(&headers),
            Err(SessionIdError::Duplicate)
        );
    }

    #[test]
    fn a_header_value_with_a_space_is_refused() {
        let mut headers = HeaderMap::new();
        headers.insert(SESSION_HEADER, HeaderValue::from_static("a b"));
        assert_eq!(
            SessionId::from_headers(&headers),
            Err(SessionIdError::Character)
        );
    }
}
