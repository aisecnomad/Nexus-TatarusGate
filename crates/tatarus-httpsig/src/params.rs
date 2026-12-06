//! Signature parameters per RFC 9421 section 2.3.

use serde::{Deserialize, Serialize};

use tatarus_core::UnixMillis;

use crate::component::ComponentId;
use crate::error::HttpSigError;

/// Parameters for an HTTP message signature.
///
/// These appear in the `Signature-Input` structured field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureParams {
    /// Ordered list of covered component identifiers.
    pub covered: Vec<ComponentId>,
    /// When the signature was created (Unix timestamp in seconds).
    pub created: i64,
    /// When the signature expires (Unix timestamp in seconds). Optional.
    pub expires: Option<i64>,
    /// A unique value for replay detection.
    pub nonce: Option<String>,
    /// Identifier for the signing key.
    pub keyid: String,
    /// The signing algorithm identifier.
    pub alg: String,
    /// An application-specific tag for this signature.
    pub tag: Option<String>,
}

impl SignatureParams {
    /// Builds parameters for a TatarusGate dispatch signature.
    #[must_use]
    pub fn new(
        covered: Vec<ComponentId>,
        now: UnixMillis,
        keyid: String,
        nonce: Option<String>,
        tag: Option<String>,
    ) -> Self {
        let created_secs = now.0.checked_div(1000).unwrap_or(0);
        Self {
            covered,
            created: created_secs,
            expires: Some(created_secs.saturating_add(300)),
            nonce,
            keyid,
            alg: "ed25519".to_owned(),
            tag,
        }
    }

    /// Serialises the parameters to the RFC 9421 / RFC 8941 structured
    /// field inner-list form used in `Signature-Input`.
    #[must_use]
    pub fn to_input_string(&self) -> String {
        let mut s = String::new();
        s.push('(');
        for (i, id) in self.covered.iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&id.identifier());
        }
        s.push(')');

        // Required parameters.
        s.push_str(";created=");
        s.push_str(&self.created.to_string());

        if let Some(exp) = self.expires {
            s.push_str(";expires=");
            s.push_str(&exp.to_string());
        }

        s.push_str(";keyid=\"");
        s.push_str(&self.keyid);
        s.push('"');

        s.push_str(";alg=\"");
        s.push_str(&self.alg);
        s.push('"');

        if let Some(ref nonce) = self.nonce {
            s.push_str(";nonce=\"");
            s.push_str(nonce);
            s.push('"');
        }

        if let Some(ref tag) = self.tag {
            s.push_str(";tag=\"");
            s.push_str(tag);
            s.push('"');
        }

        s
    }

    /// Parses a `Signature-Input` inner-list value back into params.
    ///
    /// # Errors
    /// Returns [`HttpSigError::MalformedInput`] on parse failure.
    pub fn from_input_string(input: &str) -> Result<Self, HttpSigError> {
        let Some(paren_end) = input.find(')') else {
            return Err(HttpSigError::MalformedInput("missing ')'".into()));
        };
        let paren_start = input.find('(').ok_or_else(|| {
            HttpSigError::MalformedInput("missing '('".into())
        })?;

        let inner = input
            .get(paren_start.saturating_add(1)..paren_end)
            .unwrap_or("");

        let covered: Vec<ComponentId> = if inner.trim().is_empty() {
            Vec::new()
        } else {
            let mut ids = Vec::new();
            for part in inner.split_whitespace() {
                let id = ComponentId::parse(part).ok_or_else(|| {
                    HttpSigError::MalformedInput(format!("unknown component: {part}"))
                })?;
                ids.push(id);
            }
            ids
        };

        let remainder = input.get(paren_end.saturating_add(1)..).unwrap_or("");

        let get_int = |key: &str| -> Option<i64> {
            let prefix = format!(";{key}=");
            let start = remainder.find(&prefix)?;
            let val_start = start.checked_add(prefix.len())?;
            let val_str = remainder.get(val_start..)?;
            let end = val_str.find(';').unwrap_or(val_str.len());
            val_str.get(..end)?.parse().ok()
        };

        let get_str = |key: &str| -> Option<String> {
            let prefix = format!(";{key}=\"");
            let start = remainder.find(&prefix)?;
            let val_start = start.checked_add(prefix.len())?;
            let val_str = remainder.get(val_start..)?;
            let end = val_str.find('"')?;
            val_str.get(..end).map(String::from)
        };

        let created = get_int("created").ok_or_else(|| {
            HttpSigError::MalformedInput("missing created parameter".into())
        })?;

        let keyid = get_str("keyid").ok_or_else(|| {
            HttpSigError::MalformedInput("missing keyid parameter".into())
        })?;

        let alg = get_str("alg").unwrap_or_else(|| "ed25519".into());

        Ok(Self {
            covered,
            created,
            expires: get_int("expires"),
            nonce: get_str("nonce"),
            keyid,
            alg,
            tag: get_str("tag"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_round_trip() {
        let params = SignatureParams {
            covered: vec![
                ComponentId::Method,
                ComponentId::Path,
                ComponentId::Header("content-type".to_owned()),
            ],
            created: 1_700_000_000,
            expires: Some(1_700_000_300),
            nonce: Some("abc123".to_owned()),
            keyid: "test-key-01".to_owned(),
            alg: "ed25519".to_owned(),
            tag: Some("tatarus-dispatch".to_owned()),
        };

        let input_str = params.to_input_string();
        let parsed = SignatureParams::from_input_string(&input_str).unwrap();

        assert_eq!(parsed.covered, params.covered);
        assert_eq!(parsed.created, params.created);
        assert_eq!(parsed.expires, params.expires);
        assert_eq!(parsed.nonce, params.nonce);
        assert_eq!(parsed.keyid, params.keyid);
        assert_eq!(parsed.alg, params.alg);
        assert_eq!(parsed.tag, params.tag);
    }

    #[test]
    fn params_without_optional_fields() {
        let params = SignatureParams {
            covered: vec![ComponentId::Method],
            created: 1_700_000_000,
            expires: None,
            nonce: None,
            keyid: "k1".to_owned(),
            alg: "ed25519".to_owned(),
            tag: None,
        };

        let s = params.to_input_string();
        assert!(!s.contains("expires"));
        assert!(!s.contains("nonce"));
        assert!(!s.contains("tag"));

        let parsed = SignatureParams::from_input_string(&s).unwrap();
        assert!(parsed.expires.is_none());
        assert!(parsed.nonce.is_none());
        assert!(parsed.tag.is_none());
    }

    #[test]
    fn empty_covered_components() {
        let params = SignatureParams {
            covered: vec![],
            created: 1_700_000_000,
            expires: None,
            nonce: None,
            keyid: "k".to_owned(),
            alg: "ed25519".to_owned(),
            tag: None,
        };
        let s = params.to_input_string();
        assert!(s.starts_with("();created="));
        let parsed = SignatureParams::from_input_string(&s).unwrap();
        assert!(parsed.covered.is_empty());
    }

    #[test]
    fn missing_created_errors() {
        let result = SignatureParams::from_input_string("();keyid=\"k\"");
        assert!(result.is_err());
    }

    #[test]
    fn missing_keyid_errors() {
        let result = SignatureParams::from_input_string("();created=1700000000");
        assert!(result.is_err());
    }
}
