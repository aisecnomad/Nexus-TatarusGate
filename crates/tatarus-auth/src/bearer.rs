//! Bearer token extraction from HTTP `Authorization` headers per RFC 6750 §2.1.

use http::header::{HeaderMap, AUTHORIZATION};

use crate::error::AuthError;

/// Maximum bearer token length in bytes. This is a defence-in-depth limit
/// that sits before the token verifier's own length check.
const MAX_BEARER_LEN: usize = 16_384;

/// A bearer token extracted from an HTTP `Authorization` header.
///
/// This type can only be constructed by [`extract_bearer`]. Holding one
/// proves the header was present, well-formed and carried exactly one
/// bearer token whose string satisfies the `b64token` ABNF.
#[derive(Debug)]
pub struct BearerToken<'a> {
    token: &'a str,
}

impl<'a> BearerToken<'a> {
    /// The token string without the `Bearer ` prefix.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.token
    }
}

/// Extracts the bearer token from request headers.
///
/// Checks, in order:
/// 1. Exactly one `Authorization` header whose value starts with `Bearer `
///    (case-insensitive scheme, RFC 9110 §11.4).
/// 2. The token string is not empty and not longer than [`MAX_BEARER_LEN`].
/// 3. Every byte of the token matches the RFC 6750 `b64token` ABNF.
///
/// # Errors
///
/// Returns the first check that fails: [`AuthError::MissingToken`] when
/// no bearer header is found, [`AuthError::MultipleTokens`] when more
/// than one is found, [`AuthError::TokenLength`] when the token is empty
/// or too long, and [`AuthError::TokenSyntax`] when it contains a
/// forbidden byte.
pub fn extract_bearer<'a>(headers: &'a HeaderMap) -> Result<BearerToken<'a>, AuthError> {
    let mut found: Option<&'a str> = None;

    for value in headers.get_all(AUTHORIZATION) {
        let text = value.to_str().map_err(|_| AuthError::MissingToken)?;

        // RFC 9110 §11.4: the scheme comparison is case-insensitive.
        if !text.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("Bearer ")) {
            continue;
        }

        let token = &text[7..];

        if found.is_some() {
            return Err(AuthError::MultipleTokens);
        }
        found = Some(token);
    }

    let token = found.ok_or(AuthError::MissingToken)?;

    if token.is_empty() || token.len() > MAX_BEARER_LEN {
        return Err(AuthError::TokenLength);
    }

    // RFC 6750 §2.1 defines `b64token` as `1*( ALPHA / DIGIT / "-" / "." /
    // "_" / "~" / "+" / "/" ) *"="`. That is: the body is the base64url
    // alphabet plus `+` and `/`, and the trailer is padding `=`.
    let mut past_body = false;
    for &b in token.as_bytes() {
        if past_body {
            if b != b'=' {
                return Err(AuthError::TokenSyntax);
            }
        } else if b == b'=' {
            past_body = true;
        } else if !(b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'.'
            || b == b'_'
            || b == b'~'
            || b == b'+'
            || b == b'/')
        {
            return Err(AuthError::TokenSyntax);
        }
    }

    Ok(BearerToken { token })
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers_with(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for v in values {
            map.append(AUTHORIZATION, HeaderValue::from_str(v).unwrap());
        }
        map
    }

    #[test]
    fn extracts_a_valid_bearer_token() {
        let h = headers_with(&["Bearer eyJhbGciOiJFZDI1NTE5In0.e30.abc123"]);
        let bt = extract_bearer(&h).unwrap();
        assert_eq!(bt.as_str(), "eyJhbGciOiJFZDI1NTE5In0.e30.abc123");
    }

    #[test]
    fn scheme_comparison_is_case_insensitive() {
        for scheme in ["Bearer ", "bearer ", "BEARER ", "bEaReR "] {
            let v = format!("{scheme}tok");
            let h = headers_with(&[&v]);
            assert!(extract_bearer(&h).is_ok(), "failed for {scheme:?}");
        }
    }

    #[test]
    fn missing_authorization_header() {
        let h = HeaderMap::new();
        assert!(matches!(extract_bearer(&h), Err(AuthError::MissingToken)));
    }

    #[test]
    fn non_bearer_authorization_header() {
        let h = headers_with(&["Basic dXNlcjpwYXNz"]);
        assert!(matches!(extract_bearer(&h), Err(AuthError::MissingToken)));
    }

    #[test]
    fn multiple_bearer_headers_rejected() {
        let h = headers_with(&["Bearer one", "Bearer two"]);
        assert!(matches!(
            extract_bearer(&h),
            Err(AuthError::MultipleTokens)
        ));
    }

    #[test]
    fn bearer_plus_basic_is_fine() {
        let h = headers_with(&["Basic dXNlcjpwYXNz", "Bearer tok"]);
        assert_eq!(extract_bearer(&h).unwrap().as_str(), "tok");
    }

    #[test]
    fn empty_token_rejected() {
        let h = headers_with(&["Bearer "]);
        assert!(matches!(extract_bearer(&h), Err(AuthError::TokenLength)));
    }

    #[test]
    fn overlong_token_rejected() {
        let long = "a".repeat(MAX_BEARER_LEN + 1);
        let v = format!("Bearer {long}");
        let h = headers_with(&[&v]);
        assert!(matches!(extract_bearer(&h), Err(AuthError::TokenLength)));
    }

    #[test]
    fn max_length_token_accepted() {
        let long = "a".repeat(MAX_BEARER_LEN);
        let v = format!("Bearer {long}");
        let h = headers_with(&[&v]);
        assert!(extract_bearer(&h).is_ok());
    }

    #[test]
    fn b64token_alphabet_accepted() {
        let valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/==";
        let v = format!("Bearer {valid}");
        let h = headers_with(&[&v]);
        assert!(extract_bearer(&h).is_ok());
    }

    #[test]
    fn forbidden_characters_rejected() {
        for bad in [" ", "\t", "\"", "{", "}", "|", "\\", "^", "`", "<", ">"] {
            let v = format!("Bearer tok{bad}en");
            let h = headers_with(&[&v]);
            assert!(
                matches!(extract_bearer(&h), Err(AuthError::TokenSyntax)),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn equals_only_at_end() {
        let h = headers_with(&["Bearer abc=def"]);
        assert!(matches!(extract_bearer(&h), Err(AuthError::TokenSyntax)));
    }

    #[test]
    fn trailing_padding_accepted() {
        let h = headers_with(&["Bearer abc==="]);
        assert!(extract_bearer(&h).is_ok());
    }

    #[test]
    fn jws_compact_token_is_valid() {
        let jws = "eyJhbGciOiJFZDI1NTE5In0.eyJpc3MiOiJ0ZXN0In0.QUJDREVG";
        let v = format!("Bearer {jws}");
        let h = headers_with(&[&v]);
        let bt = extract_bearer(&h).unwrap();
        assert_eq!(bt.as_str(), jws);
    }
}
