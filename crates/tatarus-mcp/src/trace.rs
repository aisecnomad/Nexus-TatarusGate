//! W3C trace context carried in `_meta`.
//!
//! Revision 2026-07-28 reserves the unprefixed `_meta` keys `traceparent`,
//! `tracestate` and `baggage`, and requires their values to follow the W3C
//! Trace Context and W3C Baggage formats. The values come from the peer, so
//! they are checked here before they are forwarded: each is held to the
//! grammar in a bounded pass. A value that does not follow its format is
//! refused, not repaired.

use crate::limits::{
    MAX_BAGGAGE_BYTES, MAX_BAGGAGE_MEMBERS, MAX_TRACESTATE_BYTES, MAX_TRACESTATE_MEMBERS,
};

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn all_zero(text: &str) -> bool {
    text.bytes().all(|b| b == b'0')
}

/// Checks a `traceparent` value: version `00`, a 32-digit trace ID and a
/// 16-digit parent ID in lower-case hexadecimal, neither all zero, and two
/// flag digits.
///
/// Only version `00` is accepted. A later version may add fields that this
/// crate would pass on unread.
#[must_use]
pub(crate) fn valid_traceparent(value: &str) -> bool {
    let mut parts = value.split('-');
    let (Some(version), Some(trace), Some(parent), Some(flags), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    version == "00"
        && trace.len() == 32
        && parent.len() == 16
        && flags.len() == 2
        && trace.bytes().all(is_lower_hex)
        && parent.bytes().all(is_lower_hex)
        && flags.bytes().all(is_lower_hex)
        && !all_zero(trace)
        && !all_zero(parent)
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'*' | b'/')
}

/// A `tracestate` key: `simple-key` or `tenant@system` (W3C Trace Context,
/// section 3.3.1.3.1).
fn valid_tracestate_key(key: &str) -> bool {
    match key.split_once('@') {
        None => {
            let mut bytes = key.bytes();
            matches!(bytes.next(), Some(first) if first.is_ascii_lowercase())
                && key.len() <= 256
                && key.bytes().all(is_key_char)
        }
        Some((tenant, system)) => {
            let tenant_ok = matches!(tenant.bytes().next(), Some(first) if first.is_ascii_lowercase() || first.is_ascii_digit())
                && tenant.len() <= 241
                && tenant.bytes().all(is_key_char);
            let system_ok = matches!(system.bytes().next(), Some(first) if first.is_ascii_lowercase())
                && system.len() <= 14
                && system.bytes().all(is_key_char);
            tenant_ok && system_ok
        }
    }
}

/// A `tracestate` value: 1 to 256 printable ASCII characters other than `,`
/// and `=`, not ending in a space.
fn valid_tracestate_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.ends_with(' ')
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b',' && b != b'=')
}

/// Checks a `tracestate` value: at most 32 `key=value` members separated by
/// commas (optional white space around a member is allowed), 512 bytes in
/// all. An empty member is refused.
#[must_use]
pub(crate) fn valid_tracestate(value: &str) -> bool {
    if value.len() > MAX_TRACESTATE_BYTES || value.is_empty() {
        return false;
    }
    let mut count = 0usize;
    let mut members = value.split(',').peekable();
    while let Some(member) = members.next() {
        count = count.saturating_add(1);
        if count > MAX_TRACESTATE_MEMBERS {
            return false;
        }
        // White space is allowed around a comma and nowhere else: not before
        // the first member and not after the last.
        let member = if count == 1 {
            member
        } else {
            member.trim_start_matches([' ', '\t'])
        };
        let member = if members.peek().is_some() {
            member.trim_end_matches([' ', '\t'])
        } else {
            member
        };
        let Some((key, val)) = member.split_once('=') else {
            return false;
        };
        if !valid_tracestate_key(key) || !valid_tracestate_value(val) {
            return false;
        }
    }
    true
}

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

/// A character of a baggage value: visible ASCII except `"`, `,`, `;` and `\`.
fn is_baggage_octet(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b',' | b';' | b'\\')
}

fn valid_baggage_property(property: &str) -> bool {
    let property = property.trim_matches([' ', '\t']);
    let (key, value) = match property.split_once('=') {
        Some((key, value)) => (
            key.trim_matches([' ', '\t']),
            Some(value.trim_matches([' ', '\t'])),
        ),
        None => (property, None),
    };
    !key.is_empty()
        && key.bytes().all(is_token_char)
        && value.is_none_or(|v| v.bytes().all(is_baggage_octet))
}

/// Checks a `baggage` value: at most 180 members separated by commas, 8192
/// bytes in all, each a `key=value` pair (a token and baggage characters)
/// followed by any number of `;property` parts.
#[must_use]
pub(crate) fn valid_baggage(value: &str) -> bool {
    if value.len() > MAX_BAGGAGE_BYTES || value.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for member in value.split(',') {
        count = count.saturating_add(1);
        if count > MAX_BAGGAGE_MEMBERS {
            return false;
        }
        let mut parts = member.split(';');
        let pair = parts.next().unwrap_or("").trim_matches([' ', '\t']);
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        let key = key.trim_matches([' ', '\t']);
        let val = val.trim_matches([' ', '\t']);
        if key.is_empty() || !key.bytes().all(is_token_char) || !val.bytes().all(is_baggage_octet) {
            return false;
        }
        if !parts.all(valid_baggage_property) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_specification_example_traceparent_is_valid() {
        assert!(valid_traceparent(
            "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01"
        ));
    }

    #[test]
    fn malformed_traceparents_are_refused() {
        for bad in [
            "",
            "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7",
            "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01-extra",
            "01-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01",
            "ff-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            "00-0AF7651916CD43DD8448EB211C80319C-00f067aa0ba902b7-01",
            "00-0af7651916cd43dd8448eb211c80319-00f067aa0ba902b7-01",
            "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-1",
            "00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-0g",
            " 00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01",
        ] {
            assert!(!valid_traceparent(bad), "{bad:?}");
        }
    }

    #[test]
    fn tracestate_follows_the_w3c_grammar() {
        for ok in [
            "congo=t61rcWkgMzE",
            "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE",
            "vendor@system=value",
            "a=b , c=d",
            "k=v w",
        ] {
            assert!(valid_tracestate(ok), "{ok:?}");
        }
        for bad in [
            "",
            "novalue",
            "=v",
            "k=",
            "K=v",
            "k=v,",
            "k=v,,j=w",
            "k=a=b",
            "k=v ",
            "1k=v",
            "@sys=v",
            "tenant@=v",
            "k=\u{e9}",
        ] {
            assert!(!valid_tracestate(bad), "{bad:?}");
        }
        let many: Vec<String> = (0..=MAX_TRACESTATE_MEMBERS)
            .map(|i| format!("k{i}=v"))
            .collect();
        assert!(!valid_tracestate(&many.join(",")));
        let long = format!("k={}", "v".repeat(MAX_TRACESTATE_BYTES));
        assert!(!valid_tracestate(&long));
    }

    #[test]
    fn baggage_follows_the_w3c_grammar() {
        for ok in [
            "userId=alice",
            "userId=alice,serverNode=DF%2028",
            "k=v;prop",
            "k=v;prop=1;other",
            "k=",
            "a = b",
        ] {
            assert!(valid_baggage(ok), "{ok:?}");
        }
        for bad in [
            "",
            "novalue",
            "=v",
            "k=v,",
            "k=v;;",
            "k=\"quoted\"",
            "k=a b",
            "k=a\\b",
            "k=v;=x",
            "k y=v",
            "k=\u{e9}",
        ] {
            assert!(!valid_baggage(bad), "{bad:?}");
        }
        let many: Vec<String> = (0..=MAX_BAGGAGE_MEMBERS)
            .map(|i| format!("k{i}=v"))
            .collect();
        assert!(!valid_baggage(&many.join(",")));
    }
}
