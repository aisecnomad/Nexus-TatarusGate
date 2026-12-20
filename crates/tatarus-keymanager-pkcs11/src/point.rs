//! Decode a PKCS#11 `CKA_EC_POINT` into an uncompressed P-256 point.

use tatarus_crypto::{KeyError, PublicKey, SignatureAlgorithm};

/// Why an EC point from the token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum PointError {
    /// The attribute was empty, truncated, or not an uncompressed P-256 point.
    #[error("the token returned an EC point this adapter cannot read")]
    Unreadable,
    /// The bytes were not a valid P-256 public key.
    #[error("the token returned an EC point that is not a P-256 public key")]
    InvalidKey,
}

/// Reads `CKA_EC_POINT`, which may be the raw point or a DER OCTET STRING wrapping it.
pub(crate) fn public_key_from_ec_point(bytes: &[u8]) -> Result<PublicKey, PointError> {
    let point = unwrap_ec_point(bytes)?;
    PublicKey::from_bytes(SignatureAlgorithm::Es256, point).map_err(|err| match err {
        KeyError::InvalidLength | KeyError::InvalidEncoding => PointError::Unreadable,
        KeyError::NotOnCurve
        | KeyError::WeakKey
        | KeyError::UnsupportedSpki
        | KeyError::Jwk(_)
        | KeyError::Pkcs8
        | KeyError::Generation
        | KeyError::Internal => PointError::InvalidKey,
    })
}

fn unwrap_ec_point(bytes: &[u8]) -> Result<&[u8], PointError> {
    if bytes.len() == 65 && bytes.first() == Some(&0x04) {
        return Ok(bytes);
    }
    // DER OCTET STRING: 0x04, length, payload.
    let Some((&0x04, rest)) = bytes.split_first() else {
        return Err(PointError::Unreadable);
    };
    let (len, payload) = der_length(rest)?;
    if payload.len() != len {
        return Err(PointError::Unreadable);
    }
    if payload.len() == 65 && payload.first() == Some(&0x04) {
        Ok(payload)
    } else {
        Err(PointError::Unreadable)
    }
}

fn der_length(bytes: &[u8]) -> Result<(usize, &[u8]), PointError> {
    let Some((&first, rest)) = bytes.split_first() else {
        return Err(PointError::Unreadable);
    };
    // A 65-byte uncompressed P-256 point always uses canonical short-form DER
    // length (0x41); reject non-minimal long-form BER encodings (0x81 0x41, ...).
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }
    Err(PointError::Unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_point_accepts_raw_or_minimal_der_and_requires_the_exact_length() {
        let key = tatarus_crypto::SigningKey::generate(SignatureAlgorithm::Es256)
            .unwrap()
            .public_key();
        let point = key.as_bytes();
        assert_eq!(point.len(), 65);
        assert_eq!(public_key_from_ec_point(point).unwrap(), key);
        let der = [&[0x04, 0x41][..], point].concat();
        assert_eq!(public_key_from_ec_point(&der).unwrap(), key);

        // Keep the point valid so each refusal is attributable to the wrapper.
        for header in [
            &[0x04, 0x40][..],
            &[0x04, 0x42],
            &[0x04, 0x80],
            &[0x04, 0x81, 0x41],
            &[0x04, 0x82, 0x00, 0x41],
        ] {
            assert_eq!(
                public_key_from_ec_point(&[header, point].concat()).unwrap_err(),
                PointError::Unreadable,
                "header {header:x?}"
            );
        }
    }

    #[test]
    fn raw_and_der_wrapped_points_are_accepted_and_garbage_is_refused() {
        let mut raw = [0u8; 65];
        raw[0] = 0x04;
        // Not a curve point, so decoding reaches PublicKey and fails as InvalidKey
        // rather than Unreadable: the framing was accepted.
        assert_eq!(
            public_key_from_ec_point(&raw).unwrap_err(),
            PointError::InvalidKey
        );

        let mut der = vec![0x04, 65];
        der.extend_from_slice(&raw);
        assert_eq!(
            public_key_from_ec_point(&der).unwrap_err(),
            PointError::InvalidKey
        );

        assert_eq!(
            public_key_from_ec_point(&[0x02, 0x01, 0x02]).unwrap_err(),
            PointError::Unreadable
        );
    }
}
