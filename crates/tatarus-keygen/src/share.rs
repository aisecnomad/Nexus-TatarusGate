//! Shamir secret sharing over GF(256).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CeremonyError;

/// The purpose of a generated key pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyPurpose {
    /// Signing revocation journal entries.
    RevocationEntry,
    /// Signing revocation freshness heartbeats.
    RevocationFreshness,
    /// Signing delegation tokens.
    TokenSigning,
    /// Signing audit records.
    AuditSigning,
}

impl core::fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RevocationEntry => f.write_str("revocation-entry"),
            Self::RevocationFreshness => f.write_str("revocation-freshness"),
            Self::TokenSigning => f.write_str("token-signing"),
            Self::AuditSigning => f.write_str("audit-signing"),
        }
    }
}

/// One custodian's share of a split secret.
#[derive(Debug, Clone)]
pub struct KeyShare {
    share_index: u8,
    share_data: Zeroizing<Vec<u8>>,
    ceremony_id: String,
    purpose: KeyPurpose,
}

impl KeyShare {
    /// The 1-based share index.
    #[must_use]
    pub fn index(&self) -> u8 { self.share_index }

    /// The share bytes (sensitive).
    #[must_use]
    pub fn data(&self) -> &[u8] { &self.share_data }

    /// The ceremony identifier.
    #[must_use]
    pub fn ceremony_id(&self) -> &str { &self.ceremony_id }

    /// The key purpose.
    #[must_use]
    pub fn purpose(&self) -> KeyPurpose { self.purpose }
}

/// Configuration for a split operation.
pub struct SplitConfig {
    /// Total shares to produce.
    pub total_shares: u8,
    /// Minimum shares required for reconstruction.
    pub threshold: u8,
    /// Unique ceremony identifier.
    pub ceremony_id: String,
    /// What the key will be used for.
    pub purpose: KeyPurpose,
}

impl SplitConfig {
    fn validate(&self) -> Result<(), CeremonyError> {
        if self.total_shares < 2 {
            return Err(CeremonyError::InvalidShareCount(self.total_shares));
        }
        if self.threshold < 2 || self.threshold > self.total_shares {
            return Err(CeremonyError::InvalidThreshold {
                threshold: self.threshold,
                share_count: self.total_shares,
            });
        }
        Ok(())
    }
}

/// Splits a secret into shares using Shamir's Secret Sharing over GF(256).
///
/// Each byte of the secret is split independently. The polynomial for each
/// byte has degree `threshold - 1`, with the secret byte as the constant
/// term and random coefficients for the higher terms.
pub fn split_secret(
    config: &SplitConfig,
    secret: &[u8],
) -> Result<Vec<KeyShare>, CeremonyError> {
    config.validate()?;

    let degree = config.threshold.saturating_sub(1);
    let coeff_count = usize::from(degree).checked_mul(secret.len()).unwrap_or(0);
    let mut rand_bytes = Zeroizing::new(vec![0u8; coeff_count]);
    tatarus_crypto::random::fill(&mut rand_bytes)
        .map_err(|e| CeremonyError::KeyGenerationFailed(e.to_string()))?;

    let mut shares: Vec<KeyShare> = (0..config.total_shares)
        .map(|i| KeyShare {
            share_index: i.saturating_add(1),
            share_data: Zeroizing::new(vec![0u8; secret.len()]),
            ceremony_id: config.ceremony_id.clone(),
            purpose: config.purpose,
        })
        .collect();

    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        let coeff_start = byte_idx.checked_mul(usize::from(degree)).unwrap_or(0);
        let coeffs_slice = rand_bytes
            .get(coeff_start..coeff_start.checked_add(usize::from(degree)).unwrap_or(coeff_start))
            .unwrap_or(&[]);

        for share in &mut shares {
            let x = share.share_index;
            let y = eval_polynomial(secret_byte, coeffs_slice, x);
            if let Some(slot) = share.share_data.get_mut(byte_idx) {
                *slot = y;
            }
        }
    }

    Ok(shares)
}

/// Reconstructs a secret from at least `threshold` shares using Lagrange interpolation.
pub fn reconstruct_secret(
    shares: &[KeyShare],
    threshold: u8,
) -> Result<Zeroizing<Vec<u8>>, CeremonyError> {
    if shares.len() < usize::from(threshold) {
        return Err(CeremonyError::InsufficientShares {
            threshold,
            provided: shares.len(),
        });
    }

    let first = shares.first().ok_or(CeremonyError::InsufficientShares {
        threshold,
        provided: 0,
    })?;
    let secret_len = first.data().len();
    let mut result = Zeroizing::new(vec![0u8; secret_len]);

    let subset = shares
        .get(..usize::from(threshold))
        .unwrap_or(shares);

    for byte_idx in 0..secret_len {
        let mut value = 0u8;
        for (i, share_i) in subset.iter().enumerate() {
            let xi = share_i.index();
            let yi = share_i.data().get(byte_idx).copied().unwrap_or(0);

            let mut basis = 1u8;
            for (j, share_j) in subset.iter().enumerate() {
                if i == j {
                    continue;
                }
                let xj = share_j.index();
                // basis *= xj / (xj ^ xi) in GF(256)
                let denom = gf256_add(xj, xi);
                if denom == 0 {
                    return Err(CeremonyError::ShareVerificationFailed);
                }
                basis = gf256_mul(basis, gf256_mul(xj, gf256_inv(denom)));
            }
            value = gf256_add(value, gf256_mul(yi, basis));
        }
        if let Some(slot) = result.get_mut(byte_idx) {
            *slot = value;
        }
    }

    Ok(result)
}

/// Evaluates a polynomial at x in GF(256).
/// `constant` is the degree-0 coefficient, `coeffs` are higher-degree coefficients.
fn eval_polynomial(constant: u8, coeffs: &[u8], x: u8) -> u8 {
    let mut result = constant;
    let mut x_pow = x;
    for &c in coeffs {
        result = gf256_add(result, gf256_mul(c, x_pow));
        x_pow = gf256_mul(x_pow, x);
    }
    result
}

/// Addition in GF(256) is XOR.
#[inline]
fn gf256_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiplication in GF(256) using the AES irreducible polynomial
/// x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result: u8 = 0;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        let high_bit = a & 0x80;
        a = a.wrapping_shl(1);
        if high_bit != 0 {
            a ^= 0x1b; // reduction modulo the polynomial
        }
        b = b.wrapping_shr(1);
    }
    result
}

/// Multiplicative inverse in GF(256) via exponentiation: a^254 = a^(-1).
fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf256_pow(a, 254)
}

/// Exponentiation in GF(256) by repeated squaring.
fn gf256_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut result = 1u8;
    while exp > 0 {
        if exp & 1 != 0 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exp = exp.wrapping_shr(1);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn test_config(n: u8, k: u8) -> SplitConfig {
        SplitConfig {
            total_shares: n,
            threshold: k,
            ceremony_id: "test-ceremony".into(),
            purpose: KeyPurpose::TokenSigning,
        }
    }

    #[test]
    fn gf256_mul_identity() {
        for a in 0..=255u8 {
            assert_eq!(gf256_mul(a, 1), a);
        }
    }

    #[test]
    fn gf256_mul_zero() {
        for a in 0..=255u8 {
            assert_eq!(gf256_mul(a, 0), 0);
        }
    }

    #[test]
    fn gf256_inverse_round_trip() {
        for a in 1..=255u8 {
            let inv = gf256_inv(a);
            assert_eq!(gf256_mul(a, inv), 1, "a={a}, inv={inv}");
        }
    }

    #[test]
    fn split_and_reconstruct_2_of_3() {
        let secret = b"secret-key-material-ed25519";
        let config = test_config(3, 2);
        let shares = split_secret(&config, secret).unwrap();
        assert_eq!(shares.len(), 3);

        let recovered = reconstruct_secret(&shares[..2], 2).unwrap();
        assert_eq!(recovered.as_slice(), secret);
    }

    #[test]
    fn split_and_reconstruct_3_of_5() {
        let secret = b"another-secret-key-material-for-testing";
        let config = test_config(5, 3);
        let shares = split_secret(&config, secret).unwrap();
        assert_eq!(shares.len(), 5);

        let recovered = reconstruct_secret(&shares[..3], 3).unwrap();
        assert_eq!(recovered.as_slice(), secret);
    }

    #[test]
    fn threshold_minus_one_shares_fail() {
        let secret = b"secret";
        let config = test_config(5, 3);
        let shares = split_secret(&config, secret).unwrap();

        let result = reconstruct_secret(&shares[..2], 3);
        assert!(result.is_err());
    }

    #[test]
    fn different_share_subsets_produce_same_key() {
        let secret = b"deterministic-recovery-test";
        let config = test_config(5, 3);
        let shares = split_secret(&config, secret).unwrap();

        let r1 = reconstruct_secret(&shares[..3], 3).unwrap();
        let r2 = reconstruct_secret(&shares[2..5], 3).unwrap();
        let subset = [shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let r3 = reconstruct_secret(&subset, 3).unwrap();

        assert_eq!(r1.as_slice(), secret);
        assert_eq!(r2.as_slice(), secret);
        assert_eq!(r3.as_slice(), secret);
    }

    #[test]
    fn invalid_threshold_rejected() {
        let secret = b"x";
        let config = test_config(3, 4); // threshold > total
        assert!(split_secret(&config, secret).is_err());

        let config2 = test_config(3, 1); // threshold < 2
        assert!(split_secret(&config2, secret).is_err());
    }

    #[test]
    fn invalid_share_count_rejected() {
        let secret = b"x";
        let config = SplitConfig {
            total_shares: 1,
            threshold: 1,
            ceremony_id: "test".into(),
            purpose: KeyPurpose::AuditSigning,
        };
        assert!(split_secret(&config, secret).is_err());
    }

    #[test]
    fn empty_secret() {
        let config = test_config(3, 2);
        let shares = split_secret(&config, b"").unwrap();
        let recovered = reconstruct_secret(&shares[..2], 2).unwrap();
        assert!(recovered.is_empty());
    }

    #[test]
    fn ceremony_id_carried_through() {
        let config = SplitConfig {
            total_shares: 3,
            threshold: 2,
            ceremony_id: "ceremony-2024-001".into(),
            purpose: KeyPurpose::RevocationEntry,
        };
        let shares = split_secret(&config, b"data").unwrap();
        for share in &shares {
            assert_eq!(share.ceremony_id(), "ceremony-2024-001");
            assert_eq!(share.purpose(), KeyPurpose::RevocationEntry);
        }
    }

    #[test]
    fn share_indices_are_one_based() {
        let config = test_config(4, 2);
        let shares = split_secret(&config, b"test").unwrap();
        let indices: Vec<u8> = shares.iter().map(|s| s.index()).collect();
        assert_eq!(indices, vec![1, 2, 3, 4]);
    }
}
