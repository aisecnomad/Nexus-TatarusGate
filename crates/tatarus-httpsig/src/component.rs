//! Signable HTTP message components per RFC 9421 section 2.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// A component of an HTTP message that can be included in a signature.
///
/// Derived components start with `@` and are computed from the message
/// structure. Regular components are HTTP header field names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentId {
    /// The HTTP method (`@method`).
    Method,
    /// The full target URI (`@target-uri`).
    TargetUri,
    /// The authority (host) portion (`@authority`).
    Authority,
    /// The path portion (`@path`).
    Path,
    /// The query string (`@query`).
    Query,
    /// The response status code (`@status`).
    Status,
    /// A named HTTP header field.
    Header(String),
}

impl ComponentId {
    /// The identifier string as it appears in the signature base.
    #[must_use]
    pub fn identifier(&self) -> String {
        match self {
            Self::Method => "\"@method\"".to_owned(),
            Self::TargetUri => "\"@target-uri\"".to_owned(),
            Self::Authority => "\"@authority\"".to_owned(),
            Self::Path => "\"@path\"".to_owned(),
            Self::Query => "\"@query\"".to_owned(),
            Self::Status => "\"@status\"".to_owned(),
            Self::Header(name) => {
                let mut s = String::with_capacity(name.len().saturating_add(2));
                s.push('"');
                for c in name.chars() {
                    s.push(c.to_ascii_lowercase());
                }
                s.push('"');
                s
            }
        }
    }

    /// Parses a component identifier from its signature-base form.
    ///
    /// # Errors
    /// Returns `None` for unrecognised identifiers.
    #[must_use]
    pub fn parse(id: &str) -> Option<Self> {
        let trimmed = id.trim_matches('"');
        match trimmed {
            "@method" => Some(Self::Method),
            "@target-uri" => Some(Self::TargetUri),
            "@authority" => Some(Self::Authority),
            "@path" => Some(Self::Path),
            "@query" => Some(Self::Query),
            "@status" => Some(Self::Status),
            other if !other.starts_with('@') && !other.is_empty() => {
                Some(Self::Header(other.to_ascii_lowercase()))
            }
            _ => None,
        }
    }
}

impl fmt::Display for ComponentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method => f.write_str("@method"),
            Self::TargetUri => f.write_str("@target-uri"),
            Self::Authority => f.write_str("@authority"),
            Self::Path => f.write_str("@path"),
            Self::Query => f.write_str("@query"),
            Self::Status => f.write_str("@status"),
            Self::Header(name) => f.write_str(name),
        }
    }
}

/// Values of HTTP message components for signing.
///
/// The signer extracts these from the HTTP message; this crate never
/// touches actual HTTP objects.
#[derive(Debug, Clone, Default)]
pub struct MessageComponents {
    values: BTreeMap<ComponentId, String>,
}

impl MessageComponents {
    /// An empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a component value.
    pub fn set(&mut self, id: ComponentId, value: impl Into<String>) {
        self.values.insert(id, value.into());
    }

    /// Gets a component value, if present.
    #[must_use]
    pub fn get(&self, id: &ComponentId) -> Option<&str> {
        self.values.get(id).map(String::as_str)
    }

    /// Whether the component is present.
    #[must_use]
    pub fn contains(&self, id: &ComponentId) -> bool {
        self.values.contains_key(id)
    }
}

/// Builds the signature base string per RFC 9421 section 2.5.
///
/// The signature base is a concatenation of component lines followed by
/// the `@signature-params` line. Each component line is:
///
///     "<component-id>": <value>\n
///
/// The `@signature-params` line is:
///
///     "@signature-params": <params-value>
///
/// # Errors
/// Returns an error if a required component is missing from the message.
pub fn build_signature_base(
    covered: &[ComponentId],
    components: &MessageComponents,
    params_line: &str,
) -> Result<String, crate::error::HttpSigError> {
    let mut base = String::new();

    for id in covered {
        let value = components.get(id).ok_or_else(|| {
            crate::error::HttpSigError::MissingComponent(id.to_string())
        })?;
        base.push_str(&id.identifier());
        base.push_str(": ");
        base.push_str(value);
        base.push('\n');
    }

    base.push_str("\"@signature-params\": ");
    base.push_str(params_line);

    Ok(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_id_round_trips() {
        let ids = [
            ComponentId::Method,
            ComponentId::TargetUri,
            ComponentId::Authority,
            ComponentId::Path,
            ComponentId::Query,
            ComponentId::Status,
            ComponentId::Header("content-type".to_owned()),
        ];
        for id in &ids {
            let ident = id.identifier();
            let parsed = ComponentId::parse(&ident).unwrap();
            assert_eq!(&parsed, id);
        }
    }

    #[test]
    fn header_names_lowercased() {
        let id = ComponentId::Header("Content-Type".to_owned());
        assert_eq!(id.identifier(), "\"content-type\"");
    }

    #[test]
    fn parse_unknown_derived_returns_none() {
        assert!(ComponentId::parse("\"@unknown\"").is_none());
    }

    #[test]
    fn parse_empty_returns_none() {
        assert!(ComponentId::parse("\"\"").is_none());
    }

    #[test]
    fn message_components_basic() {
        let mut mc = MessageComponents::new();
        mc.set(ComponentId::Method, "GET");
        mc.set(ComponentId::Path, "/foo");
        assert_eq!(mc.get(&ComponentId::Method), Some("GET"));
        assert_eq!(mc.get(&ComponentId::Path), Some("/foo"));
        assert!(mc.get(&ComponentId::Query).is_none());
    }

    #[test]
    fn build_base_includes_all_components_in_order() {
        let mut mc = MessageComponents::new();
        mc.set(ComponentId::Method, "POST");
        mc.set(ComponentId::Path, "/api/v1");
        mc.set(ComponentId::Header("content-type".to_owned()), "application/json");

        let covered = vec![
            ComponentId::Method,
            ComponentId::Path,
            ComponentId::Header("content-type".to_owned()),
        ];
        let params = "(\"@method\" \"@path\" \"content-type\");created=1700000000;keyid=\"test-key\"";
        let base = build_signature_base(&covered, &mc, params).unwrap();

        assert!(base.starts_with("\"@method\": POST\n"));
        assert!(base.contains("\"@path\": /api/v1\n"));
        assert!(base.contains("\"content-type\": application/json\n"));
        assert!(base.ends_with(params));
    }

    #[test]
    fn build_base_fails_on_missing_component() {
        let mc = MessageComponents::new();
        let covered = vec![ComponentId::Method];
        let result = build_signature_base(&covered, &mc, "()");
        assert!(result.is_err());
    }
}
