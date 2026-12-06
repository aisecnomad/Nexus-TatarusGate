//! The endpoint URI that a DPoP proof's `htu` must name, compared the way
//! RFC 9449 section 4.3 asks.
//!
//! "The htu claim matches the HTTP URI value for the HTTP request in which
//! the JWT was received, ignoring any query and fragment parts", after
//! syntax-based and scheme-based normalization (RFC 3986 sections 6.2.2 and
//! 6.2.3). An [`HttpsUri`] is that normal form: the scheme and host in lower
//! case, no default port, percent-encodings of unreserved characters
//! decoded and the others in upper case, dot segments removed, and an empty
//! path written `/`. Two URIs are the same endpoint exactly when their normal
//! forms are equal.
//!
//! The parser is deliberately narrow. It reads `https` only, refuses a
//! userinfo (`user@`), a percent-encoded host, a character outside the URI
//! grammar, and text over 2 KiB. A proof that names its endpoint in an
//! unusual spelling is refused rather than guessed at.

use std::fmt;

/// The longest URI text read, in bytes.
pub const MAX_URI_LEN: usize = 2048;

/// Why a URI was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    /// Empty, over [`MAX_URI_LEN`], or holding a byte outside visible ASCII.
    #[error("the URI is empty, too long or holds a character outside visible ASCII")]
    Text,
    /// Not an absolute `https` URI.
    #[error("the URI is not an absolute https URI")]
    Scheme,
    /// The authority has a userinfo, no host, a percent-encoded or otherwise
    /// unusual host, or a port that is not a number from 1 to 65535.
    #[error("the URI's authority is not a plain host and port")]
    Authority,
    /// The path holds a character the URI grammar does not allow there, or a
    /// malformed percent-encoding.
    #[error("the URI's path is not well-formed")]
    Path,
    /// A query or a fragment, where the URI may have neither.
    #[error("the URI has a query or a fragment")]
    QueryOrFragment,
}

/// An absolute `https` URI in normal form, without query or fragment.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct HttpsUri(String);

impl HttpsUri {
    /// Parses a URI that must have no query and no fragment, such as an
    /// endpoint in configuration.
    ///
    /// # Errors
    /// [`UriError`] for a URI outside the narrow form described above.
    pub fn parse(text: &str) -> Result<Self, UriError> {
        if text.contains(['?', '#']) {
            return Err(UriError::QueryOrFragment);
        }
        Self::parse_ignoring_query(text)
    }

    /// Parses a URI and drops its query and fragment, as RFC 9449 compares
    /// `htu`.
    ///
    /// # Errors
    /// [`UriError`] for a URI outside the narrow form described above.
    pub fn parse_ignoring_query(text: &str) -> Result<Self, UriError> {
        if text.is_empty()
            || text.len() > MAX_URI_LEN
            || !text.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(UriError::Text);
        }
        let without_fragment = text.split('#').next().unwrap_or_default();
        let without_query = without_fragment.split('?').next().unwrap_or_default();
        let (scheme, rest) = without_query.split_once("://").ok_or(UriError::Scheme)?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(UriError::Scheme);
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        let authority = normal_authority(authority)?;
        let path = normal_path(path)?;
        Ok(Self(format!("https://{authority}{path}")))
    }

    /// The normal form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HttpsUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HttpsUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HttpsUri({})", self.0)
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn is_sub_delim(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

/// `host[:port]` in normal form: the host in lower case, an IPv6 literal
/// kept in brackets, and the port dropped when it is empty or 443.
fn normal_authority(authority: &str) -> Result<String, UriError> {
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(UriError::Authority);
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (literal, after) = rest.split_once(']').ok_or(UriError::Authority)?;
        if literal.is_empty()
            || !literal
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(UriError::Authority);
        }
        let port = match after {
            "" => None,
            _ => Some(after.strip_prefix(':').ok_or(UriError::Authority)?),
        };
        (format!("[{}]", literal.to_ascii_lowercase()), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        if host.is_empty() || !host.bytes().all(|b| is_unreserved(b) || is_sub_delim(b)) {
            return Err(UriError::Authority);
        }
        (host.to_ascii_lowercase(), port)
    };
    match port {
        None | Some("") | Some("443") => Ok(host),
        Some(port) => {
            if port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UriError::Authority);
            }
            let number: u32 = port.parse().map_err(|_| UriError::Authority)?;
            if number == 0 || number > 65_535 {
                return Err(UriError::Authority);
            }
            if number == 443 {
                Ok(host)
            } else {
                Ok(format!("{host}:{number}"))
            }
        }
    }
}

/// The path in normal form: percent-encodings normalized, dot segments
/// removed, and `/` for an empty path.
fn normal_path(path: &str) -> Result<String, UriError> {
    let bytes = path.as_bytes();
    let mut normal = String::with_capacity(path.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let high = bytes.get(index.saturating_add(1)).copied();
            let low = bytes.get(index.saturating_add(2)).copied();
            let (Some(high), Some(low)) = (high, low) else {
                return Err(UriError::Path);
            };
            let value = hex_value(high)
                .zip(hex_value(low))
                .map(|(h, l)| (h << 4) | l)
                .ok_or(UriError::Path)?;
            if is_unreserved(value) {
                normal.push(char::from(value));
            } else {
                normal.push('%');
                normal.push(char::from(high.to_ascii_uppercase()));
                normal.push(char::from(low.to_ascii_uppercase()));
            }
            index = index.saturating_add(3);
            continue;
        }
        if !(is_unreserved(byte) || is_sub_delim(byte) || matches!(byte, b':' | b'@' | b'/')) {
            return Err(UriError::Path);
        }
        normal.push(char::from(byte));
        index = index.saturating_add(1);
    }
    let without_dots = remove_dot_segments(&normal);
    Ok(if without_dots.is_empty() {
        "/".to_owned()
    } else {
        without_dots
    })
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// RFC 3986 section 5.2.4, for a path whose percent-encodings are already
/// normal (so `%2E` has become `.`).
fn remove_dot_segments(path: &str) -> String {
    let mut input = path;
    let mut output: Vec<&str> = Vec::new();
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix("../") {
            input = rest;
        } else if let Some(rest) = input.strip_prefix("./") {
            input = rest;
        } else if input.starts_with("/./") {
            input = input.get(2..).unwrap_or_default();
        } else if input == "/." {
            input = "/";
        } else if input.starts_with("/../") {
            input = input.get(3..).unwrap_or_default();
            output.pop();
        } else if input == "/.." {
            input = "/";
            output.pop();
        } else if input == "." || input == ".." {
            input = "";
        } else {
            // Move the first segment, with its leading slash if any, to the
            // output.
            let start = usize::from(input.starts_with('/'));
            let end = input
                .get(start..)
                .and_then(|tail| tail.find('/'))
                .map_or(input.len(), |offset| offset.saturating_add(start));
            let (segment, rest) = input.split_at(end);
            output.push(segment);
            input = rest;
        }
    }
    output.concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normal(text: &str) -> String {
        HttpsUri::parse_ignoring_query(text)
            .unwrap()
            .as_str()
            .to_owned()
    }

    #[test]
    fn ports_ipv6_literals_and_sub_delimiters_at_their_edges() {
        assert_eq!(normal("https://[::1]/mcp"), "https://[::1]/mcp");
        assert_eq!(normal("https://[::1]:443/mcp"), "https://[::1]/mcp");
        assert_eq!(normal("https://[::1]:8443/mcp"), "https://[::1]:8443/mcp");
        assert_eq!(
            normal("https://gate.example:65535/"),
            "https://gate.example:65535/"
        );
        assert_eq!(normal("https://gate.example:1/"), "https://gate.example:1/");
        assert_eq!(normal("https://gate.example:/"), "https://gate.example/");
        assert_eq!(
            normal("https://gate.example/a;b=c,d!$&'()*+"),
            "https://gate.example/a;b=c,d!$&'()*+"
        );
        for refused in [
            "https://:443/mcp",
            "https://:8443/mcp",
            "https://[]/mcp",
            "https://[::1]x/mcp",
            "https://[::1/mcp",
            "https://gate.example:000443/mcp",
            "https://gate.example:+443/mcp",
            "https://gate.example:65536/",
            "https://gate.example:0/",
            "https://gate.example:8a/",
        ] {
            assert_eq!(
                HttpsUri::parse_ignoring_query(refused),
                Err(UriError::Authority),
                "{refused}"
            );
        }
        let uri = HttpsUri::parse("https://gate.example/mcp").unwrap();
        assert_eq!(uri.to_string(), "https://gate.example/mcp");
        assert_eq!(format!("{uri:?}"), "HttpsUri(https://gate.example/mcp)");
    }

    #[test]
    fn a_uri_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
        let base = "https://gate.example/";
        let at_limit = format!("{base}{}", "a".repeat(MAX_URI_LEN - base.len()));
        assert_eq!(at_limit.len(), MAX_URI_LEN);
        assert_eq!(normal(&at_limit), at_limit);
        let over = format!("{at_limit}a");
        assert_eq!(HttpsUri::parse_ignoring_query(&over), Err(UriError::Text));
        assert_eq!(MAX_URI_LEN, 2048);
    }

    #[test]
    fn equivalent_spellings_have_one_normal_form() {
        let canonical = "https://gate.example.com/mcp";
        for spelling in [
            "https://gate.example.com/mcp",
            "HTTPS://Gate.Example.COM/mcp",
            "https://gate.example.com:443/mcp",
            "https://gate.example.com:/mcp",
            "https://gate.example.com/%6Dcp",
            "https://gate.example.com/./mcp",
            "https://gate.example.com/x/../mcp",
            "https://gate.example.com/mcp?x=1",
            "https://gate.example.com/mcp#frag",
            "https://gate.example.com/mcp?x=1#frag",
        ] {
            assert_eq!(normal(spelling), canonical, "{spelling}");
        }
        assert_eq!(
            normal("https://gate.example.com"),
            "https://gate.example.com/"
        );
        assert_eq!(
            normal("https://gate.example.com/a%2fb"),
            "https://gate.example.com/a%2Fb"
        );
        assert_eq!(
            normal("https://gate.example.com:8443/mcp"),
            "https://gate.example.com:8443/mcp"
        );
        assert_eq!(
            normal("https://[2001:DB8::1]:443/mcp"),
            "https://[2001:db8::1]/mcp"
        );
        assert_eq!(normal("https://10.0.0.1/mcp"), "https://10.0.0.1/mcp");
    }

    #[test]
    fn different_endpoints_stay_different() {
        let base = normal("https://gate.example.com/mcp");
        for other in [
            "https://gate.example.com/mcp/",
            "https://gate.example.com/MCP",
            "https://gate.example.com:8443/mcp",
            "https://gate.example.org/mcp",
            "https://gate.example.com/mcp2",
            "https://gate.example.com/a%2Fmcp",
        ] {
            assert_ne!(normal(other), base, "{other}");
        }
    }

    #[test]
    fn unusual_spellings_are_refused() {
        let cases = [
            ("", UriError::Text),
            ("https://gate.example.com/m cp", UriError::Text),
            ("https://gate.example.com/é", UriError::Text),
            ("http://gate.example.com/mcp", UriError::Scheme),
            ("gate.example.com/mcp", UriError::Scheme),
            ("wss://gate.example.com/mcp", UriError::Scheme),
            ("https://user@gate.example.com/mcp", UriError::Authority),
            ("https://gate%2Eexample.com/mcp", UriError::Authority),
            ("https:///mcp", UriError::Authority),
            ("https://gate.example.com:0/mcp", UriError::Authority),
            ("https://gate.example.com:65536/mcp", UriError::Authority),
            ("https://gate.example.com:44a/mcp", UriError::Authority),
            ("https://[gate]/mcp", UriError::Authority),
            ("https://[::1/mcp", UriError::Authority),
            ("https://gate.example.com/m%zzcp", UriError::Path),
            ("https://gate.example.com/m%2", UriError::Path),
            ("https://gate.example.com/a[b", UriError::Path),
            ("https://gate.example.com/a\\b", UriError::Path),
        ];
        for (text, error) in cases {
            assert_eq!(HttpsUri::parse_ignoring_query(text), Err(error), "{text}");
        }
        let long = format!("https://gate.example.com/{}", "a".repeat(MAX_URI_LEN));
        assert_eq!(HttpsUri::parse_ignoring_query(&long), Err(UriError::Text));
    }

    #[test]
    fn a_configured_endpoint_has_no_query_or_fragment() {
        assert_eq!(
            HttpsUri::parse("https://gate.example.com/mcp?x=1"),
            Err(UriError::QueryOrFragment)
        );
        assert_eq!(
            HttpsUri::parse("https://gate.example.com/mcp#f"),
            Err(UriError::QueryOrFragment)
        );
        assert!(HttpsUri::parse("https://gate.example.com/mcp").is_ok());
    }

    #[test]
    fn dot_segments_are_removed_as_rfc_3986_shows() {
        // RFC 3986 section 5.2.4's own examples, after its first step.
        assert_eq!(remove_dot_segments("/a/b/c/./../../g"), "/a/g");
        assert_eq!(remove_dot_segments("mid/content=5/../6"), "mid/6");
        assert_eq!(remove_dot_segments("/../a"), "/a");
        assert_eq!(remove_dot_segments("/a/.."), "/");
        assert_eq!(remove_dot_segments("/a/."), "/a/");
        assert_eq!(remove_dot_segments("/./"), "/");
        assert_eq!(remove_dot_segments(".."), "");
    }
}
