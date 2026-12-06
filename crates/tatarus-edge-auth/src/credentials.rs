//! Reading the `Authorization` and `DPoP` request headers.
//!
//! `Authorization` carries `Bearer` or `DPoP` and the access token
//! (RFC 6750 section 2.1, RFC 9449 section 7.1): the scheme name in any case,
//! one or more spaces, and the token as a `b64token`. Anything else in a
//! header of one of these schemes is malformed; a header of another scheme
//! is not a credential this resource reads.

/// How the access token was presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `Authorization: Bearer`.
    Bearer,
    /// `Authorization: DPoP`, with a proof in the `DPoP` header.
    Dpop,
}

/// What the `Authorization` headers present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Presented<'r> {
    /// No `Authorization` header, or one of a scheme this resource does not
    /// read.
    Nothing,
    /// More than one `Authorization` header, or a `Bearer` or `DPoP` header
    /// that is not the scheme, spaces and one token.
    Malformed,
    /// One token, in one scheme.
    Token {
        /// The scheme.
        scheme: Scheme,
        /// The token.
        token: &'r str,
    },
}

/// Reads the values of every `Authorization` header of a request.
pub(crate) fn presented<'r>(authorization: &[&'r [u8]]) -> Presented<'r> {
    let [value] = authorization else {
        return if authorization.is_empty() {
            Presented::Nothing
        } else {
            Presented::Malformed
        };
    };
    let Ok(text) = std::str::from_utf8(value) else {
        return Presented::Malformed;
    };
    let (name, rest) = text.split_once(' ').unwrap_or((text, ""));
    let scheme = if name.eq_ignore_ascii_case("Bearer") {
        Scheme::Bearer
    } else if name.eq_ignore_ascii_case("DPoP") {
        Scheme::Dpop
    } else {
        return Presented::Nothing;
    };
    let token = rest.trim_start_matches(' ');
    if b64token(token) {
        Presented::Token { scheme, token }
    } else {
        Presented::Malformed
    }
}

/// Whether `token` is an RFC 6750 `b64token`:
/// `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`.
fn b64token(token: &str) -> bool {
    let body = token.trim_end_matches('=');
    !body.is_empty()
        && body.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

/// Reads the value of the one `DPoP` header, if it is visible ASCII.
pub(crate) fn proof_text(value: &[u8]) -> Option<&str> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    std::str::from_utf8(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(value: &str) -> Presented<'_> {
        presented(&[value.as_bytes()])
    }

    #[test]
    fn a_bearer_or_dpop_token_in_any_case_with_one_or_more_spaces() {
        assert_eq!(
            one("Bearer a.b.c"),
            Presented::Token {
                scheme: Scheme::Bearer,
                token: "a.b.c"
            }
        );
        assert_eq!(
            one("bearer   a.b.c"),
            Presented::Token {
                scheme: Scheme::Bearer,
                token: "a.b.c"
            }
        );
        assert_eq!(
            one("DPOP a-b_c~d+e/f=="),
            Presented::Token {
                scheme: Scheme::Dpop,
                token: "a-b_c~d+e/f=="
            }
        );
    }

    #[test]
    fn other_schemes_are_not_credentials_and_bad_tokens_are_malformed() {
        assert_eq!(presented(&[]), Presented::Nothing);
        assert_eq!(one("Basic dXNlcjpwYXNz"), Presented::Nothing);
        assert_eq!(one("Bearerx a.b.c"), Presented::Nothing);
        assert_eq!(one("Bearer"), Presented::Malformed);
        assert_eq!(one("Bearer "), Presented::Malformed);
        assert_eq!(one("Bearer a b"), Presented::Malformed);
        assert_eq!(one("Bearer a,b"), Presented::Malformed);
        assert_eq!(one("Bearer ="), Presented::Malformed);
        assert_eq!(one("Bearer a=b"), Presented::Malformed);
        assert_eq!(one("Bearer\ta.b.c"), Presented::Nothing);
        assert_eq!(one("Bearer a.b.c "), Presented::Malformed);
        assert_eq!(
            presented(&[b"Bearer a.b.c".as_slice(), b"Bearer a.b.c".as_slice()]),
            Presented::Malformed
        );
        assert_eq!(
            presented(&[b"Bearer \xff".as_slice()]),
            Presented::Malformed
        );
    }

    #[test]
    fn a_proof_header_is_visible_ascii() {
        assert_eq!(proof_text(b"a.b.c"), Some("a.b.c"));
        assert_eq!(proof_text(b""), None);
        assert_eq!(proof_text(b"a.b c"), None);
        assert_eq!(proof_text(b"a.b.\xc3\xa9"), None);
    }
}
