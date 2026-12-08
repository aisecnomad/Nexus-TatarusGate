//! Per-request metadata (`_meta`) and the small descriptions that ride in it.

use tatarus_canon::{Object, Value};

use crate::error::RequestError;
use crate::limits::{MAX_CURSOR_BYTES, MAX_IMPLEMENTATION_FIELD_BYTES};
use crate::revision::{Era, Revision};
use crate::trace::{valid_baggage, valid_traceparent, valid_tracestate};
use crate::wire;

/// The `_meta` key that carries the protocol revision (revision 2026-07-28).
pub(crate) const KEY_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// The `_meta` key that carries the client's capabilities.
pub(crate) const KEY_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// The `_meta` key that carries the client's self-reported identity.
pub(crate) const KEY_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
/// The `_meta` key that carries the requested log level (deprecated).
pub(crate) const KEY_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
/// The `_meta` key that carries the identity of the server software.
pub(crate) const KEY_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// Why a name, version or title is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImplementationError {
    /// The value is not an object with a string `name` and a string
    /// `version` (and, when present, a string `title`).
    #[error("the implementation description is not a name and a version")]
    Shape,
    /// A field is empty, longer than 256 bytes or has a control character.
    #[error(
        "a field of the implementation description is empty, too long or has control characters"
    )]
    Field,
}

/// The name and version of a piece of software: what `clientInfo` and
/// `serverInfo` carry.
///
/// Both are self-reported and are for display and logs, never for a security
/// decision. Only `name`, `version` and `title` are kept, each at most 256
/// bytes with no control characters. Icons, descriptions and web addresses
/// are dropped: they are content that nothing pinned and no one reviewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Implementation {
    name: String,
    version: String,
    title: Option<String>,
}

fn field_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_IMPLEMENTATION_FIELD_BYTES
        && !text.chars().any(char::is_control)
}

impl Implementation {
    /// A description with no title.
    ///
    /// # Errors
    /// [`ImplementationError::Field`] when `name` or `version` is empty, too
    /// long or has a control character.
    pub fn new(name: &str, version: &str) -> Result<Self, ImplementationError> {
        if !field_ok(name) || !field_ok(version) {
            return Err(ImplementationError::Field);
        }
        Ok(Self {
            name: name.to_owned(),
            version: version.to_owned(),
            title: None,
        })
    }

    /// Reads a `clientInfo` or `serverInfo` value.
    ///
    /// # Errors
    /// [`ImplementationError`] when the value does not have the shape or a
    /// field is out of bounds.
    pub fn parse(value: &Value) -> Result<Self, ImplementationError> {
        let Value::Object(object) = value else {
            return Err(ImplementationError::Shape);
        };
        let (Some(Value::String(name)), Some(Value::String(version))) =
            (object.get("name"), object.get("version"))
        else {
            return Err(ImplementationError::Shape);
        };
        let title = match object.get("title") {
            None => None,
            Some(Value::String(title)) => {
                if !field_ok(title) {
                    return Err(ImplementationError::Field);
                }
                Some(title.clone())
            }
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => {
                return Err(ImplementationError::Shape);
            }
        };
        let mut parsed = Self::new(name, version)?;
        parsed.title = title;
        Ok(parsed)
    }

    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The title, when there is one.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut object = wire::object([
            ("name", wire::text(&self.name)),
            ("version", wire::text(&self.version)),
        ]);
        if let Some(title) = &self.title {
            wire::put(&mut object, "title", wire::text(title));
        }
        Value::Object(object)
    }
}

/// A pagination cursor: opaque to the gateway, passed on as it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor(String);

impl Cursor {
    /// Wraps a cursor.
    ///
    /// # Errors
    /// [`RequestError::BadParams`] when the cursor is longer than 4096 bytes.
    pub fn parse(text: &str) -> Result<Self, RequestError> {
        if text.len() > MAX_CURSOR_BYTES {
            return Err(RequestError::BadParams);
        }
        Ok(Self(text.to_owned()))
    }

    /// The cursor text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The W3C trace context keys of a modern request, each checked against its
/// format.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraceContext {
    traceparent: Option<String>,
    tracestate: Option<String>,
    baggage: Option<String>,
}

impl TraceContext {
    /// The `traceparent` value.
    #[must_use]
    pub fn traceparent(&self) -> Option<&str> {
        self.traceparent.as_deref()
    }

    /// The `tracestate` value.
    #[must_use]
    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }

    /// The `baggage` value.
    #[must_use]
    pub fn baggage(&self) -> Option<&str> {
        self.baggage.as_deref()
    }

    fn read(
        meta: &Object,
        key: &str,
        valid: fn(&str) -> bool,
    ) -> Result<Option<String>, RequestError> {
        match meta.get(key) {
            None => Ok(None),
            Some(Value::String(text)) if valid(text) => Ok(Some(text.clone())),
            Some(
                Value::String(_)
                | Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => Err(RequestError::BadMeta),
        }
    }

    pub(crate) fn parse(meta: &Object) -> Result<Self, RequestError> {
        Ok(Self {
            traceparent: Self::read(meta, "traceparent", valid_traceparent)?,
            tracestate: Self::read(meta, "tracestate", valid_tracestate)?,
            baggage: Self::read(meta, "baggage", valid_baggage)?,
        })
    }

    /// Adds the keys to a `_meta` object that is being built. When
    /// `include_internal_trace` is `false` (external/SaaS destinations, `OBS-126`,
    /// `NTG-SWARM-030`), both W3C `baggage` and `tracestate` are stripped so
    /// vendor/tenant internal context never leaves the cluster boundary.
    pub(crate) fn write_into(&self, meta: &mut Object, include_internal_trace: bool) {
        if let Some(traceparent) = &self.traceparent {
            wire::put(meta, "traceparent", wire::text(traceparent));
        }
        if include_internal_trace {
            if let Some(tracestate) = &self.tracestate {
                wire::put(meta, "tracestate", wire::text(tracestate));
            }
            if let Some(baggage) = &self.baggage {
                wire::put(meta, "baggage", wire::text(baggage));
            }
        }
    }
}

/// The per-request metadata of revision 2026-07-28, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModernMeta {
    revision: Revision,
    client_info: Option<Implementation>,
    url_elicitation: bool,
    trace: TraceContext,
}

const LOG_LEVELS: [&str; 8] = [
    "debug",
    "info",
    "notice",
    "warning",
    "error",
    "critical",
    "alert",
    "emergency",
];

pub(crate) fn is_progress_token(value: &Value) -> bool {
    match value {
        Value::String(_) => true,
        Value::Number(number) => number.as_i64().is_some(),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => false,
    }
}

impl ModernMeta {
    /// Reads the `_meta` object of a modern request.
    ///
    /// The protocol version and the client capabilities are required. The
    /// client's identity, the log level, the progress token and the three
    /// trace context keys are checked when present. Every other key is
    /// ignored here and is never forwarded.
    pub(crate) fn parse(meta: &Object) -> Result<Self, RequestError> {
        let version = match meta.get(KEY_PROTOCOL_VERSION) {
            None => return Err(RequestError::MissingMeta),
            Some(Value::String(version)) => version,
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => {
                return Err(RequestError::BadMeta);
            }
        };
        let revision = match Revision::parse(version) {
            Some(revision) if revision.era() == Era::Modern => revision,
            Some(_) | None => return Err(RequestError::UnsupportedRevision),
        };
        let capabilities = match meta.get(KEY_CLIENT_CAPABILITIES) {
            None => return Err(RequestError::MissingMeta),
            Some(Value::Object(capabilities)) => capabilities,
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_),
            ) => {
                return Err(RequestError::BadMeta);
            }
        };
        let url_elicitation = declares_url_elicitation(capabilities)?;
        let client_info = match meta.get(KEY_CLIENT_INFO) {
            None => None,
            Some(value) => Some(Implementation::parse(value).map_err(|_| RequestError::BadMeta)?),
        };
        match meta.get(KEY_LOG_LEVEL) {
            None => {}
            Some(Value::String(level)) if LOG_LEVELS.contains(&level.as_str()) => {}
            Some(
                Value::String(_)
                | Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => return Err(RequestError::BadMeta),
        }
        if meta
            .get("progressToken")
            .is_some_and(|token| !is_progress_token(token))
        {
            return Err(RequestError::BadMeta);
        }
        Ok(Self {
            revision,
            client_info,
            url_elicitation,
            trace: TraceContext::parse(meta)?,
        })
    }

    /// The revision the request is in.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// The client's self-reported identity, when it sent one. For logs only.
    #[must_use]
    pub const fn client_info(&self) -> Option<&Implementation> {
        self.client_info.as_ref()
    }

    /// Whether this request declares support for URL-mode elicitation, which
    /// the gateway uses to send an approval link.
    #[must_use]
    pub const fn declares_url_elicitation(&self) -> bool {
        self.url_elicitation
    }

    /// The trace context of the request.
    #[must_use]
    pub const fn trace(&self) -> &TraceContext {
        &self.trace
    }
}

/// Whether a capabilities object (from `initialize` or from per-request
/// metadata) declares URL-mode elicitation: `elicitation.url` is an object.
/// An empty `elicitation` object means form mode only.
pub(crate) fn declares_url_elicitation(capabilities: &Object) -> Result<bool, RequestError> {
    match capabilities.get("elicitation") {
        None => Ok(false),
        Some(Value::Object(elicitation)) => match elicitation.get("url") {
            None => Ok(false),
            Some(Value::Object(_)) => Ok(true),
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_),
            ) => Err(RequestError::BadMeta),
        },
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => Err(RequestError::BadMeta),
    }
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn meta(text: &str) -> Object {
        let Value::Object(object) = parse(text.as_bytes(), &Limits::DEFAULT).unwrap() else {
            panic!("not an object");
        };
        object
    }

    const MIN: &str = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

    #[test]
    fn the_minimum_modern_metadata_is_read() {
        let parsed = ModernMeta::parse(&meta(MIN)).unwrap();
        assert_eq!(parsed.revision(), Revision::V2026_07_28);
        assert!(!parsed.declares_url_elicitation());
        assert!(parsed.client_info().is_none());
    }

    #[test]
    fn the_version_and_the_capabilities_are_required() {
        let only_caps = r#"{"io.modelcontextprotocol/clientCapabilities":{}}"#;
        assert_eq!(
            ModernMeta::parse(&meta(only_caps)),
            Err(RequestError::MissingMeta)
        );
        let only_version = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}"#;
        assert_eq!(
            ModernMeta::parse(&meta(only_version)),
            Err(RequestError::MissingMeta)
        );
        assert_eq!(
            ModernMeta::parse(&meta("{}")),
            Err(RequestError::MissingMeta)
        );
    }

    #[test]
    fn a_version_that_is_not_modern_is_unsupported() {
        for version in ["\"2025-11-25\"", "\"2024-11-05\"", "\"2027-01-01\""] {
            let text = format!(
                r#"{{"io.modelcontextprotocol/protocolVersion":{version},"io.modelcontextprotocol/clientCapabilities":{{}}}}"#
            );
            assert_eq!(
                ModernMeta::parse(&meta(&text)),
                Err(RequestError::UnsupportedRevision),
                "{version}"
            );
        }
        let text = r#"{"io.modelcontextprotocol/protocolVersion":7,"io.modelcontextprotocol/clientCapabilities":{}}"#;
        assert_eq!(ModernMeta::parse(&meta(text)), Err(RequestError::BadMeta));
    }

    #[test]
    fn url_elicitation_is_declared_only_by_an_url_member() {
        let with = |caps: &str| {
            let text = format!(
                r#"{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{caps}}}"#
            );
            ModernMeta::parse(&meta(&text))
        };
        assert!(!with("{}").unwrap().declares_url_elicitation());
        assert!(
            !with(r#"{"elicitation":{}}"#)
                .unwrap()
                .declares_url_elicitation()
        );
        assert!(
            !with(r#"{"elicitation":{"form":{}}}"#)
                .unwrap()
                .declares_url_elicitation()
        );
        assert!(
            with(r#"{"elicitation":{"url":{}}}"#)
                .unwrap()
                .declares_url_elicitation()
        );
        assert!(
            with(r#"{"elicitation":{"form":{},"url":{}}}"#)
                .unwrap()
                .declares_url_elicitation()
        );
        assert_eq!(
            with(r#"{"elicitation":{"url":true}}"#),
            Err(RequestError::BadMeta)
        );
        assert_eq!(with(r#"{"elicitation":true}"#), Err(RequestError::BadMeta));
    }

    #[test]
    fn trace_context_values_are_checked_and_kept() {
        let text = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"traceparent":"00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01","baggage":"k=v"}"#;
        let parsed = ModernMeta::parse(&meta(text)).unwrap();
        assert!(parsed.trace().traceparent().is_some());
        assert!(parsed.trace().tracestate().is_none());
        assert_eq!(parsed.trace().baggage(), Some("k=v"));
        let bad = text.replace("00f067aa0ba902b7", "0000000000000000");
        assert_eq!(ModernMeta::parse(&meta(&bad)), Err(RequestError::BadMeta));
        let not_text = text.replace(r#""baggage":"k=v""#, r#""baggage":5"#);
        assert_eq!(
            ModernMeta::parse(&meta(&not_text)),
            Err(RequestError::BadMeta)
        );
    }

    #[test]
    fn optional_members_are_checked_when_present() {
        let base = |extra: &str| {
            format!(
                r#"{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}},{extra}}}"#
            )
        };
        assert!(
            ModernMeta::parse(&meta(&base(
                r#""io.modelcontextprotocol/logLevel":"debug""#
            )))
            .is_ok()
        );
        for bad in [
            r#""io.modelcontextprotocol/logLevel":"verbose""#,
            r#""io.modelcontextprotocol/logLevel":3"#,
            r#""progressToken":[]"#,
            r#""progressToken":1.5"#,
            r#""io.modelcontextprotocol/clientInfo":"x""#,
            r#""io.modelcontextprotocol/clientInfo":{"name":"x"}"#,
        ] {
            assert_eq!(
                ModernMeta::parse(&meta(&base(bad))),
                Err(RequestError::BadMeta),
                "{bad}"
            );
        }
        assert!(ModernMeta::parse(&meta(&base(r#""progressToken":"abc""#))).is_ok());
        assert!(ModernMeta::parse(&meta(&base(r#""com.example/other":{"any":"thing"}"#))).is_ok());
    }

    #[test]
    fn implementation_fields_are_bounded() {
        assert!(Implementation::new("gw", "1.0").is_ok());
        assert_eq!(
            Implementation::new("", "1"),
            Err(ImplementationError::Field)
        );
        assert_eq!(
            Implementation::new("a\nb", "1"),
            Err(ImplementationError::Field)
        );
        let long = "a".repeat(MAX_IMPLEMENTATION_FIELD_BYTES + 1);
        assert_eq!(
            Implementation::new(&long, "1"),
            Err(ImplementationError::Field)
        );
        let value = parse(
            br#"{"name":"n","version":"v","title":"T","icons":[{"src":"x"}],"websiteUrl":"u"}"#,
            &Limits::DEFAULT,
        )
        .unwrap();
        let parsed = Implementation::parse(&value).unwrap();
        assert_eq!(parsed.title(), Some("T"));
        // Icons and the website are not kept.
        assert_eq!(parsed.to_value().get("icons"), None);
        assert_eq!(parsed.to_value().get("websiteUrl"), None);
    }

    #[test]
    fn a_cursor_has_a_length_limit() {
        assert!(Cursor::parse(&"c".repeat(MAX_CURSOR_BYTES)).is_ok());
        assert!(Cursor::parse(&"c".repeat(MAX_CURSOR_BYTES + 1)).is_err());
        assert_eq!(Cursor::parse("").unwrap().as_str(), "");
    }
}
