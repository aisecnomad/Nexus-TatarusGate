//! Signature parameters per RFC 9421 section 2.3.

use serde::{Deserialize, Serialize};

use tatarus_core::UnixMillis;

use crate::component::ComponentId;
use crate::error::HttpSigError;

/// Maximum length for string parameter values (keyid, nonce, tag).
const MAX_PARAM_VALUE_LEN: usize = 256;

/// RFC 8941 sf-string: visible ASCII minus `"` and `\`.
fn is_valid_sf_string(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PARAM_VALUE_LEN
        && s.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// Parameters for an HTTP message signature.
///
/// These appear in the `Signature-Input` structured field. Fields are
/// private to prevent construction of values that would produce
/// malformed structured headers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureParams {
    covered: Vec<ComponentId>,
    created: i64,
    expires: Option<i64>,
    nonce: Option<String>,
    keyid: String,
    alg: String,
    tag: Option<String>,
}

impl SignatureParams {
    /// Builds parameters for a TatarusGate dispatch signature.
    ///
    /// String values (`keyid`, `nonce`, `tag`) are validated as RFC 8941
    /// sf-strings: visible ASCII, no `"` or `\`, max 256 bytes.
    ///
    /// # Errors
    /// Returns [`HttpSigError::MalformedInput`] when a string value is
    /// invalid.
    pub fn new(
        covered: Vec<ComponentId>,
        now: UnixMillis,
        keyid: String,
        nonce: Option<String>,
        tag: Option<String>,
    ) -> Result<Self, HttpSigError> {
        if !is_valid_sf_string(&keyid) {
            return Err(HttpSigError::MalformedInput(
                "keyid is not a valid sf-string".into(),
            ));
        }
        if let Some(ref n) = nonce
            && !is_valid_sf_string(n)
        {
            return Err(HttpSigError::MalformedInput(
                "nonce is not a valid sf-string".into(),
            ));
        }
        if let Some(ref t) = tag
            && !is_valid_sf_string(t)
        {
            return Err(HttpSigError::MalformedInput(
                "tag is not a valid sf-string".into(),
            ));
        }
        let created_secs = now.0.checked_div(1000).unwrap_or(0);
        Ok(Self {
            covered,
            created: created_secs,
            expires: Some(created_secs.saturating_add(300)),
            nonce,
            keyid,
            alg: "ed25519".to_owned(),
            tag,
        })
    }

    /// The covered components.
    #[must_use]
    pub fn covered(&self) -> &[ComponentId] { &self.covered }

    /// When the signature was created (Unix seconds).
    #[must_use]
    pub fn created(&self) -> i64 { self.created }

    /// When the signature expires (Unix seconds).
    #[must_use]
    pub fn expires(&self) -> Option<i64> { self.expires }

    /// The nonce, if any.
    #[must_use]
    pub fn nonce(&self) -> Option<&str> { self.nonce.as_deref() }

    /// The signing key identifier.
    #[must_use]
    pub fn keyid(&self) -> &str { &self.keyid }

    /// The algorithm identifier.
    #[must_use]
    pub fn alg(&self) -> &str { &self.alg }

    /// The application tag, if any.
    #[must_use]
    pub fn tag(&self) -> Option<&str> { self.tag.as_deref() }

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

        if !is_valid_sf_string(&keyid) {
            return Err(HttpSigError::MalformedInput(
                "keyid is not a valid sf-string".into(),
            ));
        }
        if !is_valid_sf_string(&alg) {
            return Err(HttpSigError::MalformedInput(
                "alg is not a valid sf-string".into(),
            ));
        }
        let nonce = get_str("nonce");
        if let Some(ref n) = nonce
            && !is_valid_sf_string(n)
        {
            return Err(HttpSigError::MalformedInput(
                "nonce is not a valid sf-string".into(),
            ));
        }
        let tag = get_str("tag");
        if let Some(ref t) = tag
            && !is_valid_sf_string(t)
        {
            return Err(HttpSigError::MalformedInput(
                "tag is not a valid sf-string".into(),
            ));
        }

        Ok(Self {
            covered,
            created,
            expires: get_int("expires"),
            nonce,
            keyid,
            alg,
            tag,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::UnixMillis;

    fn make_params() -> SignatureParams {
        SignatureParams::new(
            vec![
                ComponentId::Method,
                ComponentId::Path,
                ComponentId::Header("content-type".to_owned()),
            ],
            UnixMillis::from_secs(1_700_000_000),
            "test-key-01".to_owned(),
            Some("abc123".to_owned()),
            Some("tatarus-dispatch".to_owned()),
        )
        .unwrap()
    }

    #[test]
    fn params_round_trip() {
        let params = make_params();
        let input_str = params.to_input_string();
        let parsed = SignatureParams::from_input_string(&input_str).unwrap();

        assert_eq!(parsed.covered(), params.covered());
        assert_eq!(parsed.created(), params.created());
        assert_eq!(parsed.expires(), params.expires());
        assert_eq!(parsed.nonce(), params.nonce());
        assert_eq!(parsed.keyid(), params.keyid());
        assert_eq!(parsed.alg(), params.alg());
        assert_eq!(parsed.tag(), params.tag());
    }

    #[test]
    fn params_without_optional_fields() {
        let params = SignatureParams::new(
            vec![ComponentId::Method],
            UnixMillis::from_secs(1_700_000_000),
            "k1".to_owned(),
            None,
            None,
        )
        .unwrap();

        let s = params.to_input_string();
        assert!(!s.contains("nonce"));
        assert!(!s.contains("tag"));

        let parsed = SignatureParams::from_input_string(&s).unwrap();
        assert!(parsed.nonce().is_none());
        assert!(parsed.tag().is_none());
    }

    #[test]
    fn empty_covered_components() {
        let params = SignatureParams::new(
            vec![],
            UnixMillis::from_secs(1_700_000_000),
            "k".to_owned(),
            None,
            None,
        )
        .unwrap();
        let s = params.to_input_string();
        assert!(s.starts_with("();created="));
        let parsed = SignatureParams::from_input_string(&s).unwrap();
        assert!(parsed.covered().is_empty());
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

    #[test]
    fn keyid_with_quote_rejected() {
        let result = SignatureParams::new(
            vec![],
            UnixMillis::from_secs(1_700_000_000),
            "bad\"key".to_owned(),
            None,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn nonce_with_backslash_rejected() {
        let result = SignatureParams::new(
            vec![],
            UnixMillis::from_secs(1_700_000_000),
            "good-key".to_owned(),
            Some("nonce\\evil".to_owned()),
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn tag_with_control_char_rejected() {
        let result = SignatureParams::new(
            vec![],
            UnixMillis::from_secs(1_700_000_000),
            "k".to_owned(),
            None,
            Some("tag\x00evil".to_owned()),
        );
        assert!(result.is_err());
    }

    #[test]
    fn empty_keyid_rejected() {
        let result = SignatureParams::new(
            vec![],
            UnixMillis::from_secs(1_700_000_000),
            String::new(),
            None,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn parse_rejects_injected_keyid() {
        let crafted = r#"();created=1700000000;keyid="k";evil="injected""#;
        let parsed = SignatureParams::from_input_string(crafted);
        assert!(parsed.is_ok());
        assert_eq!(parsed.unwrap().keyid(), "k");
    }
}
