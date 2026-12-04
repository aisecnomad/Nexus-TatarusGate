//! The headers that mirror the body in revision 2026-07-28, and the
//! `x-mcp-header` annotations that name the `Mcp-Param-*` ones.
//!
//! The body is the source of truth. A header is only ever checked against it,
//! and the headers that go to the tool server are rebuilt from the body.
//!
//! # Value encoding
//!
//! A value that is plain visible ASCII without leading or trailing space is
//! written as it is. Any other value is written as `=?base64?` followed by the
//! standard base64 alphabet with padding of its UTF-8 bytes and `?=`. The two
//! markers are case-sensitive: `=?BASE64?...?=` is a literal value, not an
//! encoded one. A plain value that itself begins with `=?base64?` and ends
//! with `?=` is encoded too, so that decoding is unambiguous. Decoding is
//! strict (see `tatarus_crypto::b64_decode_strict`): missing padding, a
//! character outside the alphabet or leftover bits are an error. A lenient
//! decoder would accept two header texts for one body value.

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_canon::{Object, Value};
use tatarus_crypto::{b64_decode_strict, b64_encode};

use crate::error::HeaderFault;
use crate::limits::{
    MAX_BINDING_DEPTH, MAX_HEADER_BINDINGS, MAX_HEADER_VALUE_BYTES, MAX_SCHEMA_NODES,
};

/// `MCP-Protocol-Version`.
pub const PROTOCOL_VERSION_HEADER: HeaderName = HeaderName::from_static("mcp-protocol-version");
/// `Mcp-Method`.
pub const METHOD_HEADER: HeaderName = HeaderName::from_static("mcp-method");
/// `Mcp-Name`.
pub const NAME_HEADER: HeaderName = HeaderName::from_static("mcp-name");
/// `X-Tatarus-Approval-Ticket`, read by the gateway and never forwarded.
pub const APPROVAL_TICKET_HEADER: HeaderName = HeaderName::from_static("x-tatarus-approval-ticket");
/// The lower-case prefix of the headers a tool schema names.
pub const PARAM_PREFIX: &str = "mcp-param-";

const BASE64_OPEN: &str = "=?base64?";
const BASE64_CLOSE: &str = "?=";

/// Reads the one value of a header. `None` when the header is absent.
///
/// # Errors
/// [`HeaderFault::Duplicate`] when the header occurs more than once: the
/// specification is silent on repeats, and two components that pick different
/// instances would read two different requests.
pub(crate) fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &HeaderName,
) -> Result<Option<&'a HeaderValue>, HeaderFault> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(HeaderFault::Duplicate);
    }
    Ok(first)
}

/// The text of a header value with the optional white space around it
/// removed, as HTTP parsers do.
pub(crate) fn header_text(value: &HeaderValue) -> Result<&str, HeaderFault> {
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return Err(HeaderFault::TooLong);
    }
    let text = value.to_str().map_err(|_| HeaderFault::Invalid)?;
    Ok(text.trim_matches([' ', '\t']))
}

/// Decodes a mirrored header value into the text it stands for.
///
/// # Errors
/// [`HeaderFault::TooLong`], or [`HeaderFault::Invalid`] for characters a
/// header may not carry and for a `=?base64?...?=` value that does not decode
/// to UTF-8 text.
pub(crate) fn decode_mirrored(value: &HeaderValue) -> Result<String, HeaderFault> {
    let text = header_text(value)?;
    if let Some(inner) = text
        .strip_prefix(BASE64_OPEN)
        .and_then(|rest| rest.strip_suffix(BASE64_CLOSE))
    {
        let bytes = b64_decode_strict(inner).map_err(|_| HeaderFault::Invalid)?;
        return String::from_utf8(bytes).map_err(|_| HeaderFault::Invalid);
    }
    Ok(text.to_owned())
}

/// Whether a string can be written into a header as it is.
fn is_plain(value: &str) -> bool {
    !value.starts_with(' ')
        && !value.ends_with(' ')
        && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !(value.starts_with(BASE64_OPEN) && value.ends_with(BASE64_CLOSE))
}

/// Encodes a body value for a mirrored header.
///
/// # Errors
/// [`HeaderFault::TooLong`] when the encoded value would be longer than a
/// header this crate reads.
pub(crate) fn encode_mirrored(value: &str) -> Result<HeaderValue, HeaderFault> {
    let text = if is_plain(value) {
        value.to_owned()
    } else {
        format!(
            "{BASE64_OPEN}{}{BASE64_CLOSE}",
            b64_encode(value.as_bytes())
        )
    };
    if text.len() > MAX_HEADER_VALUE_BYTES {
        return Err(HeaderFault::TooLong);
    }
    // The text is visible ASCII by construction, so this does not fail. If it
    // ever did, the value would be refused, never sent.
    HeaderValue::from_str(&text).map_err(|_| HeaderFault::Invalid)
}

/// The type a tool schema gives a property that is mirrored into a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    /// `"type": "string"`.
    String,
    /// `"type": "integer"`.
    Integer,
    /// `"type": "boolean"`.
    Boolean,
}

/// Why a tool schema's `x-mcp-header` annotations are not acceptable.
///
/// The specification says that a client must leave such a tool out of its
/// list. The gateway does the same: the tool cannot be called in the modern
/// era.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    /// The annotation is not a non-empty string of header-name characters.
    #[error("an x-mcp-header annotation is not a valid header name")]
    InvalidName,
    /// Two annotations have the same name when compared without regard to
    /// case.
    #[error("two x-mcp-header annotations have the same name")]
    Duplicate,
    /// The annotated property is not of type integer, string or boolean.
    #[error(
        "an x-mcp-header annotation is on a property that is not an integer, string or boolean"
    )]
    UnsupportedType,
    /// An annotation is where the chain of `properties` keys from the schema
    /// root does not reach, such as under `items` or `oneOf`, or deeper than
    /// the limit.
    #[error("an x-mcp-header annotation is not reachable through properties")]
    NotReachable,
    /// More annotations or more schema values than the limits allow.
    #[error("the schema has too many annotations or values")]
    TooMany,
}

/// One annotated property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBinding {
    header: HeaderName,
    path: Vec<String>,
    kind: ParamKind,
}

impl HeaderBinding {
    /// The header, in lower case: `mcp-param-<annotation>`.
    #[must_use]
    pub const fn header(&self) -> &HeaderName {
        &self.header
    }

    /// The names of the properties from the arguments object to the value.
    #[must_use]
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// The type of the property.
    #[must_use]
    pub const fn kind(&self) -> ParamKind {
        self.kind
    }

    /// The argument this binding mirrors, when the arguments have one. A
    /// `null` is no value: the specification has the client omit the header
    /// for it.
    pub(crate) fn value_in<'a>(&self, arguments: &'a Object) -> Option<&'a Value> {
        let mut path = self.path.iter();
        let mut current = arguments.get(path.next()?)?;
        for step in path {
            current = current.get(step)?;
        }
        match current {
            Value::Null => None,
            Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_) => Some(current),
        }
    }
}

/// The `x-mcp-header` annotations of one tool's pinned `inputSchema`.
///
/// Built once from the schema the Registry pinned, never from the live
/// definition and never from anything in the request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderBindings {
    entries: Vec<HeaderBinding>,
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl HeaderBindings {
    /// A tool with no annotations: no `Mcp-Param-*` header is expected, and
    /// one that a client sends is refused.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// The annotations, in the order of the schema's property names.
    #[must_use]
    pub fn entries(&self) -> &[HeaderBinding] {
        &self.entries
    }

    /// Whether `name` is the header of one of the annotations.
    pub(crate) fn declares(&self, name: &HeaderName) -> bool {
        self.entries.iter().any(|entry| entry.header == *name)
    }

    /// Reads the annotations of an `inputSchema`.
    ///
    /// The rules are those of the transport specification of revision
    /// 2026-07-28, "Custom headers from tool parameters": the annotation is a
    /// non-empty string of header-name characters, unique without regard to
    /// case; the property is of type integer, string or boolean; and it is
    /// reached from the schema root by a chain of `properties` keys alone.
    /// An annotation anywhere else in the schema, including inside a default
    /// or an example, makes the tool unusable: refusing it is the
    /// conservative reading.
    ///
    /// # Errors
    /// [`BindingError`] for the first rule the schema breaks.
    pub fn from_input_schema(schema: &Value) -> Result<Self, BindingError> {
        let total = count_annotations(schema)?;
        if total == 0 {
            return Ok(Self::none());
        }
        let mut entries = Vec::new();
        let mut path = Vec::new();
        collect(schema, &mut path, &mut entries)?;
        if entries.len() != total {
            return Err(BindingError::NotReachable);
        }
        Ok(Self { entries })
    }
}

/// Counts every `x-mcp-header` member anywhere in the schema, by walking it
/// with an explicit stack and a limit on the number of values.
fn count_annotations(schema: &Value) -> Result<usize, BindingError> {
    let mut stack = vec![schema];
    let mut visited = 0usize;
    let mut found = 0usize;
    while let Some(value) = stack.pop() {
        visited = visited.saturating_add(1);
        if visited > MAX_SCHEMA_NODES {
            return Err(BindingError::TooMany);
        }
        match value {
            Value::Object(object) => {
                for (name, member) in object {
                    if name == "x-mcp-header" {
                        found = found.saturating_add(1);
                    }
                    stack.push(member);
                }
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    if found > MAX_HEADER_BINDINGS {
        return Err(BindingError::TooMany);
    }
    Ok(found)
}

/// Walks the `properties` chain below `schema` and records each annotation.
fn collect(
    schema: &Value,
    path: &mut Vec<String>,
    entries: &mut Vec<HeaderBinding>,
) -> Result<(), BindingError> {
    let Some(Value::Object(properties)) = schema.get("properties") else {
        return Ok(());
    };
    if path.len() >= MAX_BINDING_DEPTH {
        // Anything below here is out of reach, so annotations below it are
        // caught by the count that the caller compares against.
        return Ok(());
    }
    for (name, property) in properties {
        path.push(name.to_owned());
        if let Some(annotation) = property.get("x-mcp-header") {
            let found = binding(annotation, property, path, entries)?;
            entries.push(found);
        }
        collect(property, path, entries)?;
        path.pop();
    }
    Ok(())
}

fn binding(
    annotation: &Value,
    property: &Value,
    path: &[String],
    existing: &[HeaderBinding],
) -> Result<HeaderBinding, BindingError> {
    let Value::String(name) = annotation else {
        return Err(BindingError::InvalidName);
    };
    if name.is_empty() || !name.bytes().all(is_token_char) {
        return Err(BindingError::InvalidName);
    }
    let kind = match property.get("type").and_then(Value::as_str) {
        Some("string") => ParamKind::String,
        Some("integer") => ParamKind::Integer,
        Some("boolean") => ParamKind::Boolean,
        Some(_) | None => return Err(BindingError::UnsupportedType),
    };
    let header =
        HeaderName::from_bytes(format!("{PARAM_PREFIX}{}", name.to_ascii_lowercase()).as_bytes())
            .map_err(|_| BindingError::InvalidName)?;
    if existing.iter().any(|entry| entry.header == header) {
        return Err(BindingError::Duplicate);
    }
    Ok(HeaderBinding {
        header,
        path: path.to_vec(),
        kind,
    })
}

/// Reads a header integer: an optionally negative decimal without leading
/// zeros or a plus sign, within the safe range.
fn header_integer(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let well_formed = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && !(text.starts_with('-') && digits == "0")
        && digits.len() <= 16;
    if !well_formed {
        return None;
    }
    let n: i64 = text.parse().ok()?;
    tatarus_canon::Number::from_i64(n).ok().map(|_| n)
}

/// Whether a decoded header value says what the body value says.
///
/// Strings are compared byte for byte, booleans as the lower-case words and
/// integers numerically, so a body `42.0` (which the strict parser reads as
/// 42) agrees with the header `42`. A body value of another type than the
/// schema gives never agrees.
pub(crate) fn agrees(kind: ParamKind, decoded: &str, body: &Value) -> bool {
    match (kind, body) {
        (ParamKind::String, Value::String(text)) => text == decoded,
        (ParamKind::Boolean, Value::Bool(flag)) => decoded == if *flag { "true" } else { "false" },
        (ParamKind::Integer, Value::Number(number)) => {
            match (number.as_i64(), header_integer(decoded)) {
                (Some(left), Some(right)) => left == right,
                (Some(_) | None, None) | (None, Some(_)) => false,
            }
        }
        (
            ParamKind::String | ParamKind::Boolean | ParamKind::Integer,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_),
        ) => false,
    }
}

/// The header value that mirrors a body value.
pub(crate) fn mirror(kind: ParamKind, body: &Value) -> Result<HeaderValue, HeaderFault> {
    match (kind, body) {
        (ParamKind::String, Value::String(text)) => encode_mirrored(text),
        (ParamKind::Boolean, Value::Bool(flag)) => {
            encode_mirrored(if *flag { "true" } else { "false" })
        }
        (ParamKind::Integer, Value::Number(number)) => match number.as_i64() {
            Some(n) => encode_mirrored(&n.to_string()),
            None => Err(HeaderFault::Differs),
        },
        (
            ParamKind::String | ParamKind::Boolean | ParamKind::Integer,
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_),
        ) => Err(HeaderFault::Differs),
    }
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn value(text: &str) -> Value {
        parse(text.as_bytes(), &Limits::DEFAULT).unwrap()
    }

    fn header(text: &str) -> HeaderValue {
        HeaderValue::from_str(text).unwrap()
    }

    /// The vectors of the transport specification (and of SEP-2243) for the
    /// value encoding: the string and what the header carries.
    const VECTORS: [(&str, &str); 14] = [
        ("us-west1", "us-west1"),
        ("Hello, 世界", "=?base64?SGVsbG8sIOS4lueVjA==?="),
        (" padded ", "=?base64?IHBhZGRlZCA=?="),
        ("line1\nline2", "=?base64?bGluZTEKbGluZTI=?="),
        ("=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="),
        (" us-west1", "=?base64?IHVzLXdlc3Qx?="),
        ("us-west1 ", "=?base64?dXMtd2VzdDEg?="),
        (" us-west1 ", "=?base64?IHVzLXdlc3QxIA==?="),
        ("us west 1", "us west 1"),
        ("日本語", "=?base64?5pel5pys6Kqe?="),
        ("line1\r\nline2", "=?base64?bGluZTENCmxpbmUy?="),
        ("\tindented", "=?base64?CWluZGVudGVk?="),
        ("", ""),
        ("a\tb", "=?base64?YQli?="),
    ];

    #[test]
    fn encoding_matches_the_specification_vectors() {
        for (plain, encoded) in VECTORS {
            assert_eq!(
                encode_mirrored(plain).unwrap().to_str().unwrap(),
                encoded,
                "{plain:?}"
            );
        }
    }

    #[test]
    fn decoding_inverts_encoding_on_the_vectors() {
        for (plain, encoded) in VECTORS {
            assert_eq!(
                decode_mirrored(&header(encoded)).unwrap(),
                plain,
                "{encoded:?}"
            );
        }
    }

    #[test]
    fn decoding_follows_the_conformance_cases() {
        assert_eq!(
            decode_mirrored(&header("=?base64?SGVsbG8=?=")).unwrap(),
            "Hello"
        );
        // Missing padding and characters outside the alphabet are refused.
        for bad in [
            "=?base64?SGVsbG8?=",
            "=?base64?SGVs!!!bG8=?=",
            "=?base64?-_8=?=",
            "=?base64?/w?=",
        ] {
            assert_eq!(
                decode_mirrored(&header(bad)),
                Err(HeaderFault::Invalid),
                "{bad}"
            );
        }
        // Not UTF-8 once decoded.
        assert_eq!(
            decode_mirrored(&header("=?base64?/w==?=")),
            Err(HeaderFault::Invalid)
        );
        // Without both markers, or with the wrong letter case, it is literal.
        assert_eq!(decode_mirrored(&header("SGVsbG8=")).unwrap(), "SGVsbG8=");
        assert_eq!(
            decode_mirrored(&header("=?base64?SGVsbG8=")).unwrap(),
            "=?base64?SGVsbG8="
        );
        assert_eq!(
            decode_mirrored(&header("=?BASE64?SGVsbG8=?=")).unwrap(),
            "=?BASE64?SGVsbG8=?="
        );
    }

    #[test]
    fn white_space_around_a_value_is_trimmed_and_non_ascii_is_refused() {
        assert_eq!(decode_mirrored(&header("  foo ")).unwrap(), "foo");
        let raw = HeaderValue::from_bytes("caf\u{e9}".as_bytes()).unwrap();
        assert_eq!(decode_mirrored(&raw), Err(HeaderFault::Invalid));
        let long = HeaderValue::from_str(&"a".repeat(MAX_HEADER_VALUE_BYTES + 1)).unwrap();
        assert_eq!(decode_mirrored(&long), Err(HeaderFault::TooLong));
    }

    #[test]
    fn a_value_too_long_for_a_header_is_not_encoded() {
        assert!(encode_mirrored(&"a".repeat(MAX_HEADER_VALUE_BYTES)).is_ok());
        assert_eq!(
            encode_mirrored(&"a".repeat(MAX_HEADER_VALUE_BYTES + 1)),
            Err(HeaderFault::TooLong)
        );
        assert_eq!(
            encode_mirrored(&"\u{e9}".repeat(MAX_HEADER_VALUE_BYTES)),
            Err(HeaderFault::TooLong)
        );
    }

    #[test]
    fn a_repeated_header_is_refused() {
        let mut headers = HeaderMap::new();
        headers.append(METHOD_HEADER, header("tools/call"));
        assert!(single_header(&headers, &METHOD_HEADER).unwrap().is_some());
        headers.append(METHOD_HEADER, header("tools/call"));
        assert_eq!(
            single_header(&headers, &METHOD_HEADER),
            Err(HeaderFault::Duplicate)
        );
        assert_eq!(single_header(&headers, &NAME_HEADER), Ok(None));
    }

    #[test]
    fn integers_are_compared_numerically_and_strictly() {
        let forty_two = value("42.0");
        assert!(agrees(ParamKind::Integer, "42", &forty_two));
        assert!(agrees(ParamKind::Integer, "-7", &value("-7")));
        assert!(agrees(ParamKind::Integer, "0", &value("-0")));
        for bad in [
            "042",
            "+42",
            "42.0",
            "4 2",
            "",
            "-",
            "-0",
            "0x2a",
            "1e1",
            "99999999999999999999",
        ] {
            assert!(!agrees(ParamKind::Integer, bad, &forty_two), "{bad:?}");
        }
        assert!(!agrees(ParamKind::Integer, "43", &forty_two));
        assert!(!agrees(ParamKind::Integer, "1", &value("1.5")));
        assert!(!agrees(ParamKind::Integer, "1", &value("\"1\"")));
    }

    #[test]
    fn strings_and_booleans_are_compared_exactly() {
        assert!(agrees(ParamKind::String, "abc", &value("\"abc\"")));
        assert!(!agrees(ParamKind::String, "ABC", &value("\"abc\"")));
        assert!(!agrees(ParamKind::String, "abc", &value("\"abc \"")));
        assert!(!agrees(ParamKind::String, "1", &value("1")));
        assert!(agrees(ParamKind::Boolean, "true", &value("true")));
        assert!(agrees(ParamKind::Boolean, "false", &value("false")));
        assert!(!agrees(ParamKind::Boolean, "True", &value("true")));
        assert!(!agrees(ParamKind::Boolean, "true", &value("false")));
        assert!(!agrees(ParamKind::Boolean, "true", &value("\"true\"")));
    }

    #[test]
    fn mirrors_are_built_from_the_body() {
        assert_eq!(
            mirror(ParamKind::String, &value("\"x y\""))
                .unwrap()
                .to_str()
                .unwrap(),
            "x y"
        );
        assert_eq!(
            mirror(ParamKind::Integer, &value("42.0"))
                .unwrap()
                .to_str()
                .unwrap(),
            "42"
        );
        assert_eq!(
            mirror(ParamKind::Boolean, &value("true"))
                .unwrap()
                .to_str()
                .unwrap(),
            "true"
        );
        assert!(mirror(ParamKind::Integer, &value("1.5")).is_err());
        assert!(mirror(ParamKind::String, &value("1")).is_err());
    }

    #[test]
    fn annotations_are_read_from_the_properties_chain() {
        let schema = value(
            r#"{"type":"object","properties":{
                "region":{"type":"string","x-mcp-header":"Region"},
                "n":{"type":"integer","x-mcp-header":"Count"},
                "opts":{"type":"object","properties":{
                    "dry":{"type":"boolean","x-mcp-header":"Dry-Run"}}},
                "free":{"type":"string"}}}"#,
        );
        let bindings = HeaderBindings::from_input_schema(&schema).unwrap();
        let names: Vec<_> = bindings
            .entries()
            .iter()
            .map(|e| e.header().as_str().to_owned())
            .collect();
        assert_eq!(
            names,
            ["mcp-param-count", "mcp-param-dry-run", "mcp-param-region"]
        );
        let dry = bindings
            .entries()
            .iter()
            .find(|e| e.header().as_str() == "mcp-param-dry-run")
            .unwrap();
        assert_eq!(dry.path(), ["opts", "dry"]);
        assert_eq!(dry.kind(), ParamKind::Boolean);
        assert_eq!(
            HeaderBindings::from_input_schema(&value(r#"{"type":"object"}"#)).unwrap(),
            HeaderBindings::none()
        );
    }

    #[test]
    fn a_schema_that_breaks_the_annotation_rules_is_refused() {
        let cases: [(&str, BindingError); 12] = [
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":""}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":"My Region"}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":"Region:Primary"}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":"Région"}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":"Region\t1"}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":5}}}"#,
                BindingError::InvalidName,
            ),
            (
                r#"{"properties":{"a":{"type":"string","x-mcp-header":"Region"},"b":{"type":"string","x-mcp-header":"REGION"}}}"#,
                BindingError::Duplicate,
            ),
            (
                r#"{"properties":{"a":{"type":"number","x-mcp-header":"N"}}}"#,
                BindingError::UnsupportedType,
            ),
            (
                r#"{"properties":{"a":{"type":"array","x-mcp-header":"N"}}}"#,
                BindingError::UnsupportedType,
            ),
            (
                r#"{"properties":{"a":{"x-mcp-header":"N"}}}"#,
                BindingError::UnsupportedType,
            ),
            (
                r#"{"properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"N"}}}}"#,
                BindingError::NotReachable,
            ),
            (
                r#"{"x-mcp-header":"N","properties":{}}"#,
                BindingError::NotReachable,
            ),
        ];
        for (schema, expected) in cases {
            assert_eq!(
                HeaderBindings::from_input_schema(&value(schema)),
                Err(expected),
                "{schema}"
            );
        }
        let one_of = r#"{"properties":{"a":{"oneOf":[{"type":"string","x-mcp-header":"N"}]}}}"#;
        assert_eq!(
            HeaderBindings::from_input_schema(&value(one_of)),
            Err(BindingError::NotReachable)
        );
    }

    #[test]
    fn a_header_named_method_does_not_collide_with_the_method_header() {
        let schema = value(r#"{"properties":{"a":{"type":"string","x-mcp-header":"Method"}}}"#);
        let bindings = HeaderBindings::from_input_schema(&schema).unwrap();
        assert_eq!(bindings.entries()[0].header().as_str(), "mcp-param-method");
        assert!(bindings.declares(bindings.entries()[0].header()));
        assert!(!bindings.declares(&METHOD_HEADER));
    }

    #[test]
    fn too_many_annotations_are_refused() {
        let mut properties = String::new();
        for i in 0..=MAX_HEADER_BINDINGS {
            properties.push_str(&format!(
                r#""p{i}":{{"type":"string","x-mcp-header":"H{i}"}},"#
            ));
        }
        properties.pop();
        let schema = value(&format!(r#"{{"properties":{{{properties}}}}}"#));
        assert_eq!(
            HeaderBindings::from_input_schema(&schema),
            Err(BindingError::TooMany)
        );
    }

    #[test]
    fn the_argument_is_found_by_its_path_and_null_is_no_value() {
        let schema = value(
            r#"{"properties":{"o":{"properties":{"d":{"type":"boolean","x-mcp-header":"D"}}}}}"#,
        );
        let bindings = HeaderBindings::from_input_schema(&schema).unwrap();
        let binding = &bindings.entries()[0];
        let object = |text: &str| {
            let Value::Object(object) = value(text) else {
                panic!("not an object");
            };
            object
        };
        assert_eq!(
            binding.value_in(&object(r#"{"o":{"d":true}}"#)),
            Some(&Value::Bool(true))
        );
        assert_eq!(binding.value_in(&object(r#"{"o":{"d":null}}"#)), None);
        assert_eq!(binding.value_in(&object(r#"{"o":{}}"#)), None);
        assert_eq!(binding.value_in(&object(r#"{"o":"text"}"#)), None);
        assert_eq!(binding.value_in(&object("{}")), None);
    }
}

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        /// What is encoded decodes to the same text, for any text that fits.
        #[test]
        fn encoding_round_trips_any_text(text in "\\PC{0,200}") {
            let encoded = encode_mirrored(&text).unwrap();
            prop_assert_eq!(decode_mirrored(&encoded).unwrap(), text);
        }

        /// Text written into a header is always visible ASCII, so it is
        /// something a header can carry and nothing that breaks a line.
        #[test]
        fn encoded_values_are_visible_ascii(text in "\\PC{0,200}") {
            let encoded = encode_mirrored(&text).unwrap();
            prop_assert!(encoded.as_bytes().iter().all(|b| (0x20..=0x7e).contains(b)));
        }

        /// Decoding any bytes a header can hold never panics, and a value
        /// that decodes is a value that encodes back to the same text.
        #[test]
        fn decoding_arbitrary_values_is_total(bytes in proptest::collection::vec(0x20u8..0x7f, 0..64)) {
            let decoded = HeaderValue::from_bytes(&bytes)
                .ok()
                .and_then(|value| decode_mirrored(&value).ok());
            if let Some(decoded) = decoded {
                let again = encode_mirrored(&decoded).unwrap();
                prop_assert_eq!(decode_mirrored(&again).unwrap(), decoded);
            }
        }
    }
}
