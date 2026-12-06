//! HTTP message signature verification.

use tatarus_core::Clock;
use tatarus_crypto::{PublicKey, b64url_decode_strict};

use crate::component::{MessageComponents, build_signature_base};
use crate::error::HttpSigError;
use crate::nonce::NonceStore;
use crate::params::SignatureParams;

/// Default freshness window: 300 seconds (5 minutes).
const DEFAULT_FRESHNESS_SECS: i64 = 300;

/// Configuration for the verifier.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// Maximum age of a signature before it is considered expired.
    pub freshness_secs: i64,
    /// Maximum clock skew tolerance for future timestamps.
    pub clock_skew_secs: i64,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            freshness_secs: DEFAULT_FRESHNESS_SECS,
            clock_skew_secs: 5,
        }
    }
}

/// Verifies HTTP message signatures.
///
/// The verifier reconstructs the signature base from the provided
/// components and parameters, checks the cryptographic signature,
/// verifies timestamp freshness, and detects nonce replays.
pub struct HttpVerifier<'a> {
    key: &'a PublicKey,
    clock: &'a dyn Clock,
    config: VerifierConfig,
}

impl<'a> HttpVerifier<'a> {
    /// A verifier with default configuration.
    #[must_use]
    pub fn new(key: &'a PublicKey, clock: &'a dyn Clock) -> Self {
        Self {
            key,
            clock,
            config: VerifierConfig::default(),
        }
    }

    /// A verifier with custom configuration.
    #[must_use]
    pub fn with_config(key: &'a PublicKey, clock: &'a dyn Clock, config: VerifierConfig) -> Self {
        Self { key, clock, config }
    }

    /// Verifies a signature against the message components.
    ///
    /// # Arguments
    /// - `signature_header`: the `Signature` header value (e.g. `sig1=:<base64>:`)
    /// - `input_header`: the `Signature-Input` header value (e.g. `sig1=(<components>);...`)
    /// - `components`: the extracted message components
    /// - `nonce_store`: optional nonce store for replay detection
    ///
    /// # Errors
    /// Returns an error on any failed check.
    pub fn verify(
        &self,
        signature_header: &str,
        input_header: &str,
        components: &MessageComponents,
        nonce_store: Option<&mut dyn NonceStore>,
    ) -> Result<SignatureParams, HttpSigError> {
        let (sig_label, sig_b64) = parse_signature_header(signature_header)?;
        let (input_label, input_value) = parse_input_header(input_header)?;

        if sig_label != input_label {
            return Err(HttpSigError::MalformedInput(format!(
                "signature label '{sig_label}' does not match input label '{input_label}'"
            )));
        }

        let params = SignatureParams::from_input_string(input_value)?;

        // Check algorithm.
        if params.alg() != "ed25519" {
            return Err(HttpSigError::MalformedInput(format!(
                "unsupported algorithm: {}",
                params.alg()
            )));
        }

        let now_secs = self.clock.now().0.checked_div(1000).unwrap_or(0);

        // Check not from the future (with skew tolerance).
        if params.created() > now_secs.saturating_add(self.config.clock_skew_secs) {
            return Err(HttpSigError::NotYetValid);
        }

        // Check expiry.
        if let Some(expires) = params.expires()
            && now_secs > expires.saturating_add(self.config.clock_skew_secs)
        {
            return Err(HttpSigError::Expired);
        }

        // Check freshness (signature must not be older than the window).
        if now_secs.saturating_sub(params.created()) > self.config.freshness_secs.saturating_add(self.config.clock_skew_secs) {
            return Err(HttpSigError::Expired);
        }

        // Check nonce replay.
        if let Some(nonce) = params.nonce()
            && let Some(store) = nonce_store
            && store.seen(nonce)
        {
            return Err(HttpSigError::NonceReplay);
        }

        // Reconstruct signature base.
        let params_line = params.to_input_string();
        let base = build_signature_base(params.covered(), components, &params_line)?;

        // Decode the signature.
        let sig_bytes = b64url_decode_strict(sig_b64)
            .map_err(|_| HttpSigError::MalformedSignature)?;

        // Verify.
        self.key
            .verify(base.as_bytes(), &sig_bytes)
            .map_err(HttpSigError::VerifyFailed)?;

        Ok(params)
    }
}

/// Parses `sig1=:<base64>:` → `("sig1", "<base64>")`.
fn parse_signature_header(header: &str) -> Result<(&str, &str), HttpSigError> {
    let Some(eq_pos) = header.find('=') else {
        return Err(HttpSigError::MalformedInput(
            "missing '=' in Signature header".into(),
        ));
    };
    let label = header.get(..eq_pos).unwrap_or("");
    let value = header.get(eq_pos.saturating_add(1)..).unwrap_or("");

    // Strip the colons: :base64:
    let stripped = value
        .strip_prefix(':')
        .and_then(|v| v.strip_suffix(':'))
        .ok_or_else(|| {
            HttpSigError::MalformedInput("signature value not in :base64: form".into())
        })?;

    if label.is_empty() {
        return Err(HttpSigError::MalformedInput("empty signature label".into()));
    }

    Ok((label, stripped))
}

/// Parses `sig1=(...)...` → `("sig1", "(...)...")`.
fn parse_input_header(header: &str) -> Result<(&str, &str), HttpSigError> {
    let Some(eq_pos) = header.find('=') else {
        return Err(HttpSigError::MalformedInput(
            "missing '=' in Signature-Input header".into(),
        ));
    };
    let label = header.get(..eq_pos).unwrap_or("");
    let value = header.get(eq_pos.saturating_add(1)..).unwrap_or("");

    if label.is_empty() {
        return Err(HttpSigError::MalformedInput(
            "empty Signature-Input label".into(),
        ));
    }

    Ok((label, value))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tatarus_core::{ManualClock, UnixMillis};
    use tatarus_crypto::SignatureAlgorithm;

    use super::*;
    use crate::component::ComponentId;
    use crate::nonce::InMemoryNonceStore;
    use crate::signer::HttpSigner;

    fn setup() -> (tatarus_crypto::SigningKey, ManualClock) {
        let key = tatarus_crypto::SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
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
    fn sign_and_verify_round_trip() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn wrong_key_rejects() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        let other_key = tatarus_crypto::SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let other_pub = other_key.public_key();
        let verifier = HttpVerifier::new(&other_pub, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn expired_signature_rejects() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // Advance past the 300s expiry + 5s skew.
        clock.advance(Duration::from_secs(310));
        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn within_freshness_window_accepts() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // Advance within the 300s window.
        clock.advance(Duration::from_secs(200));
        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn nonce_replay_rejects() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer
            .sign_request(&mc, Some("nonce-001".to_owned()))
            .unwrap();

        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let mut store = InMemoryNonceStore::new(100);

        // First verify should pass.
        let r1 = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            Some(&mut store),
        );
        assert!(r1.is_ok());

        // Second verify with same nonce should fail.
        let r2 = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            Some(&mut store),
        );
        assert!(r2.is_err());
    }

    #[test]
    fn tampered_component_rejects() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // Tamper with a component.
        let mut tampered = mc.clone();
        tampered.set(ComponentId::Method, "DELETE");

        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &tampered,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn missing_component_during_verify_fails() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // Verify with incomplete components.
        let incomplete = MessageComponents::new();
        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &incomplete,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn response_sign_and_verify() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mut mc = MessageComponents::new();
        mc.set(ComponentId::Status, "200");
        mc.set(
            ComponentId::Header("content-type".to_owned()),
            "application/json",
        );
        let signed = signer.sign_response(&mc, None).unwrap();

        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn custom_freshness_window() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // 10s freshness window, advance 15s past it.
        clock.advance(Duration::from_secs(20));
        let config = VerifierConfig {
            freshness_secs: 10,
            clock_skew_secs: 5,
        };
        let pub_key = key.public_key();
        let verifier = HttpVerifier::with_config(&pub_key, &clock, config);
        let result = verifier.verify(
            &signed.signature,
            &signed.signature_input,
            &mc,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn malformed_signature_header_rejects() {
        let (key, clock) = setup();
        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let mc = request_components();

        let result = verifier.verify(
            "noseparator",
            "sig1=(\"@method\");created=1700000000;keyid=\"k\"",
            &mc,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn label_mismatch_rejects() {
        let (key, clock) = setup();
        let signer = HttpSigner::new(&key, &clock);
        let mc = request_components();
        let signed = signer.sign_request(&mc, None).unwrap();

        // Change the input label.
        let tampered_input = signed.signature_input.replace("sig1=", "sig2=");
        let pub_key = key.public_key();
        let verifier = HttpVerifier::new(&pub_key, &clock);
        let result = verifier.verify(
            &signed.signature,
            &tampered_input,
            &mc,
            None,
        );
        assert!(result.is_err());
    }
}
