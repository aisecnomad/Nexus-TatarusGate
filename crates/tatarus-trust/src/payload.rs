//! Reading a signed payload: strictly, and only in canonical form.

use serde::Serialize;
use serde::de::DeserializeOwned;
use tatarus_canon::{
    DecodeError, Limits, ParseError, Value, canonical_bytes_of, from_value, parse,
    to_canonical_bytes,
};

/// Why a payload that carries a valid signature was not accepted as a
/// document.
///
/// The messages say what was wrong, never what the text was: the payload is
/// untrusted until it has been read, and a refusal is logged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PayloadError {
    /// The strict JSON parser refused the text: malformed JSON, a repeated
    /// member name, an integer a double cannot hold, or a limit exceeded.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The text is JSON, but not a document of the requested type.
    #[error(transparent)]
    Decode(#[from] DecodeError),
    /// The text is JSON of the right shape but is not written in RFC 8785
    /// canonical form.
    ///
    /// A signature covers bytes. If two byte strings could mean the same
    /// document, a signer, an auditor and a verifier could each hold a
    /// different one, and a digest of "the document" would depend on which.
    /// Verifiers accept one spelling only.
    #[error("the payload is not in canonical form")]
    NotCanonical,
}

/// Parses `bytes` strictly and requires them to be RFC 8785 canonical JSON.
///
/// The canonical form is compared on the parsed value, before the value is
/// read into a type, so a member that the type ignores or fills in with a
/// default cannot hide behind it: the signed bytes are exactly the canonical
/// bytes of the JSON they contain.
pub(crate) fn canonical_value(bytes: &[u8], limits: &Limits) -> Result<Value, PayloadError> {
    let value = parse(bytes, limits)?;
    if to_canonical_bytes(&value) != bytes {
        return Err(PayloadError::NotCanonical);
    }
    Ok(value)
}

/// [`canonical_value`], then the value read as a `T`. A document type should
/// forbid unknown members, so that nothing signed is silently dropped.
pub(crate) fn parse_canonical<T: DeserializeOwned>(
    bytes: &[u8],
    limits: &Limits,
) -> Result<T, PayloadError> {
    Ok(from_value(&canonical_value(bytes, limits)?)?)
}

/// [`parse_canonical`], and then the typed value written out again must give
/// the same bytes.
///
/// [`canonical_value`] compares the JSON that was signed. A type can still
/// read two different canonical texts as one value: `"pod_uid":null` and an
/// absent `pod_uid` are both canonical and both read as `None`. For a
/// document whose bytes are hashed, logged or compared, that would leave two
/// byte strings for one document. Writing the value back and comparing closes
/// it for every type that is written the way it is read. A value that cannot
/// be written is refused too.
pub(crate) fn parse_canonical_exact<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    limits: &Limits,
) -> Result<T, PayloadError> {
    let document: T = parse_canonical(bytes, limits)?;
    match canonical_bytes_of(&document) {
        Ok(again) if again == bytes => Ok(document),
        Ok(_) | Err(_) => Err(PayloadError::NotCanonical),
    }
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Doc {
        a: u32,
        b: String,
    }

    #[test]
    fn canonical_text_is_read() {
        let doc: Doc = parse_canonical(br#"{"a":1,"b":"x"}"#, &Limits::DEFAULT).unwrap();
        assert_eq!(
            doc,
            Doc {
                a: 1,
                b: "x".to_owned()
            }
        );
    }

    #[test]
    fn every_other_spelling_of_the_same_document_is_refused() {
        for text in [
            r#"{"b":"x","a":1}"#,
            r#"{ "a":1,"b":"x"}"#,
            "{\"a\":1,\"b\":\"x\"}\n",
            r#"{"a":1.0,"b":"x"}"#,
            "{\"a\":1,\"b\":\"\\u0078\"}",
        ] {
            let result = parse_canonical::<Doc>(text.as_bytes(), &Limits::DEFAULT);
            assert!(
                matches!(result, Err(PayloadError::NotCanonical)),
                "{text:?}: {result:?}"
            );
        }
    }

    #[test]
    fn malformed_and_wrong_shaped_text_is_refused_for_the_right_reason() {
        assert!(matches!(
            parse_canonical::<Doc>(br#"{"a":1,"a":2,"b":"x"}"#, &Limits::DEFAULT),
            Err(PayloadError::Parse(_))
        ));
        assert!(matches!(
            parse_canonical::<Doc>(br#"{"a":"one","b":"x"}"#, &Limits::DEFAULT),
            Err(PayloadError::Decode(_))
        ));
    }
}
