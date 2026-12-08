//! The `Origin` header and the origins a route admits (`MED-057`).
//!
//! A request that carries an `Origin` header is refused unless that origin is
//! on the list configured for the route. A browser sends `Origin` on every
//! cross-origin request and on every POST, so the rule closes DNS rebinding:
//! a page whose host name was rebound to the gateway's address still sends
//! its own origin, which is not on the list. A client that is not a browser
//! sends no `Origin` and is not affected.
//!
//! The comparison is exact, byte for byte, as in the reference gateway:
//! nothing is trimmed, case-folded or normalised. A browser writes an origin
//! in one form only (RFC 6454, section 6.2), so a listed origin matches what
//! the browser sends for it, and every other value is refused. The header
//! must occur once: two components that read different copies would decide
//! differently. The default list is empty and refuses every request that
//! carries `Origin`, which is what the reference gateway does.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use http::HeaderMap;
use http::header::ORIGIN;

use crate::error::{Rejected, RequestError};

/// The origins a route admits in an `Origin` header (`MED-057`).
///
/// Built from the route's configuration with [`AllowedOrigins::new`]. The
/// default, [`AllowedOrigins::none`], admits no origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowedOrigins {
    origins: BTreeSet<String>,
}

/// Why a route's origin list was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OriginListError {
    /// The list names `null`, the opaque origin. Any page can send it, from a
    /// sandboxed frame or a `data:` document, so listing it would admit every
    /// site.
    #[error("the origin list names null")]
    Null,
    /// An entry is not a serialised origin: a scheme, `://` and a host with an
    /// optional port, in lower-case visible ASCII, with no user, path, query
    /// or fragment, and the port, when there is one, in decimal with no
    /// leading zero and not the scheme's default, which a browser leaves out
    /// (`https://app.example:443` is sent as `https://app.example`). A
    /// browser sends nothing else, so the entry could never match.
    #[error("an entry of the origin list is not a serialised origin")]
    Malformed,
}

impl AllowedOrigins {
    /// A list with no origin: every request that carries `Origin` is refused.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            origins: BTreeSet::new(),
        }
    }

    /// The list configured for a route.
    ///
    /// # Errors
    /// [`OriginListError::Null`] when an entry is `null`, and
    /// [`OriginListError::Malformed`] when an entry is not a serialised origin.
    pub fn new<I, S>(origins: I) -> Result<Self, OriginListError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut list = BTreeSet::new();
        for origin in origins {
            let origin = origin.as_ref();
            if origin == "null" {
                return Err(OriginListError::Null);
            }
            if !is_serialised_origin(origin) {
                return Err(OriginListError::Malformed);
            }
            list.insert(origin.to_owned());
        }
        Ok(Self { origins: list })
    }

    /// Checks the `Origin` header of a request against the list.
    ///
    /// A request without the header passes. [`classify_for_route`] runs this
    /// check before it reads the body; a request that has no body to classify,
    /// such as the GET that opens an event stream or the DELETE that ends a
    /// session, is checked by calling it directly.
    ///
    /// [`classify_for_route`]: crate::classify_for_route
    ///
    /// # Errors
    /// A [`Rejected`] with [`RequestError::OriginRefused`] and no request id
    /// when the header is not on the list, occurs more than once, or is not
    /// visible ASCII.
    pub fn check(&self, headers: &HeaderMap) -> Result<(), Rejected> {
        self.admits(headers)
            .map_err(|error| Rejected::new(error, None))
    }

    pub(crate) fn admits(&self, headers: &HeaderMap) -> Result<(), RequestError> {
        let mut values = headers.get_all(ORIGIN).iter();
        let Some(value) = values.next() else {
            return Ok(());
        };
        if values.next().is_some() {
            return Err(RequestError::OriginRefused);
        }
        match value.to_str() {
            Ok(origin) if self.origins.contains(origin) => Ok(()),
            Ok(_) | Err(_) => Err(RequestError::OriginRefused),
        }
    }
}

/// Whether `text` is an origin as a browser serialises it: a scheme that
/// starts with a letter, `://`, and a host with an optional port, all in
/// lower-case visible ASCII, with no user, path, query or fragment. The host
/// is a bracketed IPv6 address, written as the URL Standard serialises it, or
/// has no colon or bracket in it; the port is
/// decimal with no leading zero, at most 65535, and not the scheme's default.
///
/// A host that ends in a dot, and a scheme other than the web's own, such as
/// `chrome-extension`, are kept: a browser sends both, for a page loaded from
/// such a host and for an extension's own pages.
fn is_serialised_origin(text: &str) -> bool {
    let Some((scheme, authority)) = text.split_once("://") else {
        return false;
    };
    let scheme_ok = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && scheme.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        });
    let authority_ok = !authority.is_empty()
        && authority.bytes().all(|b| {
            b.is_ascii_graphic()
                && !b.is_ascii_uppercase()
                && !matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\')
        });
    if !(scheme_ok && authority_ok) {
        return false;
    }
    let Some((host, port)) = split_host_port(authority) else {
        return false;
    };
    !host.is_empty() && port.is_none_or(|port| is_serialised_port(port, scheme))
}

/// Splits an authority into its host and the text after the port's colon. A
/// bracketed IPv6 host keeps its brackets and holds only hex digits, colons
/// and dots; any other host holds no colon or bracket.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(inner) = authority.strip_prefix('[') {
        let (address, rest) = inner.split_once(']')?;
        // A browser writes the address as the URL Standard serialises it,
        // and compares the header byte for byte, so any other spelling of
        // the same address would never match.
        let address_ok = address
            .parse::<Ipv6Addr>()
            .is_ok_and(|parsed| serialise_ipv6(parsed) == address);
        if !address_ok {
            return None;
        }
        let host = authority.get(..address.len().checked_add(2)?)?;
        return match rest {
            "" => Some((host, None)),
            _ => rest.strip_prefix(':').map(|port| (host, Some(port))),
        };
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.contains(['[', ']']) {
        return None;
    }
    Some((host, port))
}

/// An IPv6 address as the URL Standard serialises it (host serializer,
/// IPv6 case): lower-case hex pieces with no leading zeros, the first longest
/// run of two or more zero pieces written as `::`, and never a dotted IPv4
/// tail, so `::ffff:127.0.0.1` is written `::ffff:7f00:1`.
fn serialise_ipv6(address: Ipv6Addr) -> String {
    let pieces = address.segments();
    // The first longest run of two or more zero pieces, as `start..end`. A
    // non-zero sentinel after the last piece ends a trailing run.
    let mut longest: Option<(usize, usize)> = None;
    let mut run_start: Option<usize> = None;
    for (index, piece) in pieces.iter().copied().chain([1]).enumerate() {
        match (piece, run_start) {
            (0, None) => run_start = Some(index),
            (0, Some(_)) => {}
            (_, Some(start)) => {
                let length = index.saturating_sub(start);
                let longer = longest.is_none_or(|(s, e)| length > e.saturating_sub(s));
                if length >= 2 && longer {
                    longest = Some((start, index));
                }
                run_start = None;
            }
            (_, None) => {}
        }
    }
    let hex = |run: &[u16]| {
        run.iter()
            .map(|piece| format!("{piece:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match longest {
        Some((start, end)) => format!(
            "{}::{}",
            hex(pieces.get(..start).unwrap_or_default()),
            hex(pieces.get(end..).unwrap_or_default())
        ),
        None => hex(&pieces),
    }
}

/// Whether `port` is a port as a browser writes it in an origin for `scheme`:
/// decimal digits with no leading zero, at most 65535, and not the scheme's
/// default port, which a browser leaves out.
fn is_serialised_port(port: &str, scheme: &str) -> bool {
    let digits = !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && (port == "0" || !port.starts_with('0'));
    let default = match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    };
    digits
        && port
            .parse::<u16>()
            .is_ok_and(|value| Some(value) != default)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use proptest::prelude::*;

    use super::*;

    fn with_origin(value: HeaderValue) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, value);
        headers
    }

    #[test]
    fn a_request_without_origin_passes_any_list() {
        assert_eq!(AllowedOrigins::none().admits(&HeaderMap::new()), Ok(()));
        let list = AllowedOrigins::new(["https://app.example"]).unwrap();
        assert_eq!(list.admits(&HeaderMap::new()), Ok(()));
    }

    proptest! {
        /// Near misses of a listed origin (scheme and host in other cases, an
        /// explicit port, a trailing slash) are refused, and only the listed
        /// text itself is admitted.
        #[test]
        fn only_the_listed_text_itself_is_admitted(
            origin in "(https?|HTTPS?|Https)://(app|APP|App)\\.example(:443|:8443)?/?",
        ) {
            let list = AllowedOrigins::new(["https://app.example"]).unwrap();
            let headers = with_origin(HeaderValue::from_str(&origin).unwrap());
            prop_assert_eq!(list.admits(&headers).is_ok(), origin == "https://app.example");
        }

        /// Whatever bytes the header holds, a list with no origin refuses it.
        #[test]
        fn an_empty_list_refuses_every_value(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(value) = HeaderValue::from_bytes(&bytes) {
                prop_assert_eq!(
                    AllowedOrigins::none().admits(&with_origin(value)),
                    Err(RequestError::OriginRefused)
                );
            }
        }
    }
}
