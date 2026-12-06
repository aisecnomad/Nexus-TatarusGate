//! The `A2A-Version` header, and its agreement with the method name.
//!
//! A request is written in one of two forms (see [`Form`]). The method name
//! says which. The `A2A-Version` header says it a second time, and the agent
//! behind the gateway acts on the header: the reference implementation reads
//! a missing or empty header as 0.3 and then refuses a 1.0 method, and reads
//! any `1.x`, `v1`, `1.0.0rc1` or ` 1.0 ` as 1.0 because it compares only the
//! major number of what a version parser makes of the text.
//!
//! A gateway that read the header more kindly than the agent would forward a
//! request that the agent reads differently from the gateway, so this reads
//! it more strictly than anything behind it: the value is exactly `1.0` or
//! exactly `0.3`, there is at most one such header, and a method name of one
//! form never travels under the header of the other. That the agent then
//! reads the same request is a property of this check, tested in
//! `tests/differential.rs` against the reference implementation.

use http::HeaderMap;

use crate::error::RequestError;
use crate::operation::Form;

/// The name of the header, in the lower case a [`HeaderMap`] uses.
pub const VERSION_HEADER: &str = "a2a-version";

/// What the header says about the form of the request.
///
/// `None` is a request without the header, which the protocol reads as 0.3.
pub(crate) fn read(headers: &HeaderMap) -> Result<Option<Form>, RequestError> {
    let mut values = headers.get_all(VERSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(RequestError::DuplicateVersionHeader);
    }
    match value.as_bytes() {
        b"1.0" => Ok(Some(Form::Current)),
        b"0.3" => Ok(Some(Form::Legacy)),
        _ => Err(RequestError::UnsupportedVersion),
    }
}

/// Checks that the header and the method name say the same thing.
///
/// A 1.0 method needs the header `1.0`. A 0.3 method needs the header `0.3`
/// or none, which is how a 0.3 client has always written it.
pub(crate) fn agree(headers: &HeaderMap, form: Form) -> Result<(), RequestError> {
    match (read(headers)?, form) {
        (Some(Form::Current), Form::Current) | (Some(Form::Legacy) | None, Form::Legacy) => Ok(()),
        (None | Some(Form::Legacy), Form::Current) | (Some(Form::Current), Form::Legacy) => {
            Err(RequestError::VersionMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn with(values: &[&[u8]]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                VERSION_HEADER,
                HeaderValue::from_bytes(value).expect("a header value"),
            );
        }
        headers
    }

    #[test]
    fn the_two_values_and_none_are_read() {
        assert_eq!(read(&HeaderMap::new()), Ok(None));
        assert_eq!(read(&with(&[b"1.0"])), Ok(Some(Form::Current)));
        assert_eq!(read(&with(&[b"0.3"])), Ok(Some(Form::Legacy)));
    }

    #[test]
    fn the_name_of_the_header_is_matched_without_regard_to_case() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HeaderName::from_bytes(b"A2A-Version").unwrap(),
            HeaderValue::from_static("1.0"),
        );
        assert_eq!(read(&headers), Ok(Some(Form::Current)));
    }

    #[test]
    fn nothing_but_the_two_exact_values_is_a_version() {
        for value in [
            &b""[..],
            b" ",
            b"1",
            b"0",
            b"1.",
            b"1.00",
            b"01.0",
            b"1.0.0",
            b"1.0 ",
            b" 1.0",
            b"1.0\t",
            b"v1.0",
            b"V1.0",
            b"1.1",
            b"1.10",
            b"1.9",
            b"2.0",
            b"0.2",
            b"0.30",
            b"0.3.0",
            b"0.3.1",
            b"1.0.0rc1",
            b"1.0+local",
            b"1!1.0",
            b"1_0",
            b"1,0",
            b"1.0, 0.3",
            b"1.0;q=1",
            b"\xef\xbc\x91.0",
            b"\xd9\xa1.0",
        ] {
            assert_eq!(
                read(&with(&[value])),
                Err(RequestError::UnsupportedVersion),
                "{value:?}"
            );
        }
    }

    #[test]
    fn two_headers_are_refused_even_when_they_agree() {
        for pair in [
            [&b"1.0"[..], b"1.0"],
            [b"1.0", b"0.3"],
            [b"0.3", b"1.0"],
            [b"0.3", b"0.3"],
        ] {
            assert_eq!(
                read(&with(&pair)),
                Err(RequestError::DuplicateVersionHeader)
            );
        }
    }

    #[test]
    fn a_method_and_a_header_of_different_forms_do_not_travel_together() {
        let none = HeaderMap::new();
        let current = with(&[b"1.0"]);
        let legacy = with(&[b"0.3"]);
        assert_eq!(agree(&current, Form::Current), Ok(()));
        assert_eq!(agree(&legacy, Form::Legacy), Ok(()));
        assert_eq!(agree(&none, Form::Legacy), Ok(()));
        assert_eq!(
            agree(&none, Form::Current),
            Err(RequestError::VersionMismatch)
        );
        assert_eq!(
            agree(&legacy, Form::Current),
            Err(RequestError::VersionMismatch)
        );
        assert_eq!(
            agree(&current, Form::Legacy),
            Err(RequestError::VersionMismatch)
        );
        // A header that is not a version is refused whatever the method is.
        let odd = with(&[b"1.1"]);
        assert_eq!(
            agree(&odd, Form::Current),
            Err(RequestError::UnsupportedVersion)
        );
        assert_eq!(
            agree(&odd, Form::Legacy),
            Err(RequestError::UnsupportedVersion)
        );
    }
}
