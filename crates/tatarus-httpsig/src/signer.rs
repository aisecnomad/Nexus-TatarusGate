//! HTTP message signing.

use tatarus_core::Clock;
use tatarus_crypto::{SigningKey, b64url_encode};

use crate::component::{ComponentId, MessageComponents, build_signature_base};
use crate::error::HttpSigError;
use crate::params::SignatureParams;

/// The result of signing an HTTP message.
#[derive(Debug, Clone)]
pub struct SignedHeaders {
    /// The `Signature` header value: `sig1=:<base64url>:`.
    pub signature: String,
    /// The `Signature-Input` header value: `sig1=<params>`.
    pub signature_input: String,
}

/// Signs HTTP messages with Ed25519.
///
/// The signer produces the `Signature` and `Signature-Input` headers
/// per RFC 9421. The caller extracts the message components and passes
/// them in; this crate never touches raw HTTP.
pub struct HttpSigner<'a> {
    key: &'a SigningKey,
    clock: &'a dyn Clock,
    label: String,
    tag: Option<String>,
}

impl<'a> HttpSigner<'a> {
    /// A new signer. `label` is the signature label (default: `"sig1"`).
    #[must_use]
    pub fn new(key: &'a SigningKey, clock: &'a dyn Clock) -> Self {
        Self {
            key,
            clock,
            label: "sig1".to_owned(),
            tag: None,
        }
    }

    /// Sets the signature label.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Sets the application tag.
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// Signs a message whose components have been extracted.
    ///
    /// `covered` lists the components to sign, in order. The order is
    /// significant: a verifier must use the same order.
    ///
    /// `nonce` is an optional unique value for replay detection.
    ///
    /// # Errors
    /// Returns an error if a covered component is missing or the signing
    /// key fails.
    pub fn sign(
        &self,
        covered: &[ComponentId],
        components: &MessageComponents,
        nonce: Option<String>,
    ) -> Result<SignedHeaders, HttpSigError> {
        let now = self.clock.now();
        let key_id = self.key.key_id();

        let params = SignatureParams::new(
            covered.to_vec(),
            now,
            key_id.to_string(),
            nonce,
            self.tag.clone(),
        )?;

        let params_line = params.to_input_string();
        let base = build_signature_base(covered, components, &params_line)?;
        let sig_bytes = self.key.sign(base.as_bytes())?;
        let sig_b64 = b64url_encode(&sig_bytes);

        Ok(SignedHeaders {
            signature: format!("{}=:{}:", self.label, sig_b64),
            signature_input: format!("{}={}", self.label, params_line),
        })
    }

    /// Signs a request with the standard TatarusGate dispatch components.
    ///
    /// Covers `@method`, `@target-uri`, `@authority`, plus
    /// `content-type` and `content-digest` if present.
    ///
    /// # Errors
    /// Returns an error if `@method`, `@target-uri` or `@authority` are
    /// missing.
    pub fn sign_request(
        &self,
        components: &MessageComponents,
        nonce: Option<String>,
    ) -> Result<SignedHeaders, HttpSigError> {
        let mut covered = vec![
            ComponentId::Method,
            ComponentId::TargetUri,
            ComponentId::Authority,
        ];
        let ct = ComponentId::Header("content-type".to_owned());
        if components.contains(&ct) {
            covered.push(ct);
        }
        let cd = ComponentId::Header("content-digest".to_owned());
        if components.contains(&cd) {
            covered.push(cd);
        }
        self.sign(&covered, components, nonce)
    }

    /// Signs a response with the standard TatarusGate components.
    ///
    /// Covers `@status` plus `content-type` if present.
    ///
    /// # Errors
    /// Returns an error if `@status` is missing.
    pub fn sign_response(
        &self,
        components: &MessageComponents,
        nonce: Option<String>,
    ) -> Result<SignedHeaders, HttpSigError> {
        let mut covered = vec![ComponentId::Status];
        let ct = ComponentId::Header("content-type".to_owned());
        if components.contains(&ct) {
            covered.push(ct);
        }
        self.sign(&covered, components, nonce)
    }
}

#[cfg(test)]
mod tests {
    use tatarus_core::{ManualClock, UnixMillis};
    use tatarus_crypto::SignatureAlgorithm;

    use super::*;

    fn setup() -> (SigningKey, ManualClock) {
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let clock = ManualClock::new(UnixMillis::from_secs(1_700_000_000));
        (key, clock)
    }

    fn request_components() -> MessageComponents {
        let mut mc = MessageComponents::new();
        mc.set(ComponentId::Method, "POST");
        mc.set(ComponentId::TargetUri, "https://api.example.com/v1/action");
        mc.set(ComponentId::Authority, "api.example.com");
        mc.set(
            ComponentId::Header("content-type".to_owned()),
            "application/json",
        );
        mc
    }

    #[test]
    fn sign_produces_both_headers() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        assert!(signed.signature.starts_with("sig1=:"));
        assert!(signed.signature.ends_with(':'));
        assert!(signed.signature_input.starts_with("sig1="));
        assert!(signed.signature_input.contains("created="));
        assert!(signed.signature_input.contains("keyid="));
    }

    #[test]
    fn sign_with_nonce() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer
            .sign_request(&mc, Some("unique-nonce-42".to_owned()))
            .unwrap();
        assert!(signed.signature_input.contains("nonce=\"unique-nonce-42\""));
    }

    #[test]
    fn sign_with_custom_label() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock).with_label("dispatch");
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();
        assert!(signed.signature.starts_with("dispatch=:"));
        assert!(signed.signature_input.starts_with("dispatch="));
    }

    #[test]
    fn sign_missing_required_component_fails() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = MessageComponents::new(); // empty
        let result = signer.sign_request(&mc, None);
        assert!(result.is_err());
    }

    #[test]
    fn sign_response() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mut mc = MessageComponents::new();
        mc.set(ComponentId::Status, "200");
        mc.set(
            ComponentId::Header("content-type".to_owned()),
            "application/json",
        );
        let signed = signer.sign_response(&mc, None).unwrap();
        assert!(signed.signature_input.contains("\"@status\""));
        assert!(signed.signature_input.contains("\"content-type\""));
    }
}
