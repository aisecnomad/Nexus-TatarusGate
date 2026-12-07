//! CRC-32 for the frames of the log.
//!
//! This is the checksum of zlib, PNG and Ethernet (CRC-32/ISO-HDLC: the
//! reflected polynomial `0xEDB88320`, initial value and final XOR of all
//! ones), computed one byte at a time from a 256-entry table.
//!
//! A CRC detects the damage a crash leaves behind, a partly written frame, and
//! the damage a disk does by accident. It is not a defence against a person
//! who can write to the log directory: such a person can write a matching
//! checksum. What a replica stores is verified by signature before it is
//! stored, and the log directory is mode 0700, owned by the replica.

use std::sync::LazyLock;

/// The reflected form of the polynomial x^32 + x^26 + x^23 + x^22 + x^16 +
/// x^12 + x^11 + x^10 + x^8 + x^7 + x^5 + x^4 + x^2 + x + 1.
const POLYNOMIAL: u32 = 0xEDB8_8320;

static TABLE: LazyLock<[u32; 256]> = LazyLock::new(|| std::array::from_fn(table_entry));

/// The CRC of the single byte `index` followed by zeros: the table value that
/// stands for eight rounds of the shift register.
fn table_entry(index: usize) -> u32 {
    // `index` is below 256, so the conversion cannot fail. The fallback is a
    // wrong table entry that the known-answer test would catch.
    let mut crc = u32::try_from(index).unwrap_or(0);
    for _ in 0..8 {
        crc = if crc & 1 == 1 {
            (crc >> 1) ^ POLYNOMIAL
        } else {
            crc >> 1
        };
    }
    crc
}

/// Incremental CRC-32/ISO-HDLC hasher for zero-allocation frame verification (`TG-AUD-021`).
pub(crate) struct Crc32Hasher(u32);

impl Crc32Hasher {
    pub(crate) const fn new() -> Self {
        Self(u32::MAX)
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let table = &*TABLE;
        for byte in bytes {
            // The index is masked to eight bits, so it always fits.
            let index = usize::try_from((self.0 ^ u32::from(*byte)) & 0xff).unwrap_or(0);
            self.0 = (self.0 >> 8) ^ table.get(index).copied().unwrap_or(0);
        }
    }

    pub(crate) const fn finalize(self) -> u32 {
        !self.0
    }
}

/// The CRC-32 of the concatenation of `parts`, without joining them.
pub(crate) fn crc32(parts: &[&[u8]]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn matches_the_standard_check_value() {
        // The check value every CRC-32/ISO-HDLC implementation publishes.
        assert_eq!(crc32(&[b"123456789"]), 0xCBF4_3926);
    }

    #[test]
    fn matches_known_values_for_short_inputs() {
        assert_eq!(crc32(&[b""]), 0);
        assert_eq!(crc32(&[]), 0);
        assert_eq!(crc32(&[&[0u8]]), 0xD202_EF8D);
        assert_eq!(
            crc32(&[b"The quick brown fox jumps over the lazy dog"]),
            0x414F_A339
        );
    }

    /// Some data and the index of one of its bits.
    fn data_and_bit() -> impl Strategy<Value = (Vec<u8>, usize)> {
        proptest::collection::vec(any::<u8>(), 1..256).prop_flat_map(|data| {
            let bits = data.len().saturating_mul(8);
            (Just(data), 0..bits)
        })
    }

    proptest! {
        #[test]
        fn splitting_the_input_does_not_change_the_checksum(
            data in proptest::collection::vec(any::<u8>(), 0..512),
            cut in 0usize..512,
        ) {
            let cut = cut.min(data.len());
            let (head, tail) = data.split_at(cut);
            prop_assert_eq!(crc32(&[head, tail]), crc32(&[&data]));
        }

        #[test]
        fn flipping_any_one_bit_changes_the_checksum((data, bit) in data_and_bit()) {
            let mut damaged = data.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            prop_assert_ne!(crc32(&[&data]), crc32(&[&damaged]));
        }
    }
}
