//! The identifiers the gateway issues in place of the agent's own.
//!
//! An A2A agent names its tasks and contexts itself, usually with a UUID, and
//! accepts a request that names one. If the gateway passed those names to the
//! client, anyone who learned one (from a log, a screenshot, a shared link, a
//! guess at a sequential identifier) could present it, and the only thing
//! between them and the task would be whatever the agent checks. So the client
//! is never given the agent's name. It is given a key the gateway issued, and
//! the gateway keeps the mapping from the key to the agent's name and to the
//! owner of the task (MED-112).
//!
//! A key is 128 bits from the product's random source, so it cannot be
//! guessed, and a key that is learned gives nothing without the owner's token
//! (MED-113): the directory checks the owner on every use. The form is one
//! spelling only, so that two spellings of a key cannot be two keys.

use std::fmt;

use tatarus_crypto::{RandomError, b64url_decode_strict, b64url_encode, random};

/// Bytes of entropy in a key: 128 bits.
const ENTROPY_BYTES: usize = 16;

/// Characters of the encoded entropy: 16 bytes in unpadded base64url.
const ENCODED_CHARS: usize = 22;

/// Where the entropy of a new key comes from.
///
/// The product has one random source, `tatarus_crypto::random`, and
/// [`SystemKeys`] is it. The trait exists so that a test can supply bytes it
/// chose, which is how collisions and exhausted sources are tested.
pub trait KeySource {
    /// The bytes the next key is made of. They must be unpredictable to
    /// anyone but the gateway.
    ///
    /// # Errors
    /// [`RandomError`] when the source fails. The caller refuses the
    /// operation: an identifier that is not random is worse than none.
    fn next_entropy(&mut self) -> Result<[u8; ENTROPY_BYTES], RandomError>;
}

/// The product's random source.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemKeys;

impl KeySource for SystemKeys {
    fn next_entropy(&mut self) -> Result<[u8; ENTROPY_BYTES], RandomError> {
        random::random_array::<ENTROPY_BYTES>()
    }
}

/// The text is not a key of the kind that was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an identifier this gateway issues")]
pub struct KeyError;

macro_rules! issued_key {
    ($(#[$meta:meta])* $name:ident, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(String);

        impl $name {
            /// The text every key of this kind starts with.
            pub const PREFIX: &'static str = $prefix;

            pub(crate) fn from_entropy(entropy: [u8; ENTROPY_BYTES]) -> Self {
                Self(format!("{}{}", Self::PREFIX, b64url_encode(&entropy)))
            }

            /// Reads a key, in the one spelling there is.
            ///
            /// # Errors
            /// [`KeyError`] for anything else: another prefix, a different
            /// length, a character outside the base64url alphabet, padding,
            /// or an encoding that is not the canonical one of its bytes.
            pub fn parse(text: &str) -> Result<Self, KeyError> {
                let encoded = text.strip_prefix(Self::PREFIX).ok_or(KeyError)?;
                if encoded.len() != ENCODED_CHARS {
                    return Err(KeyError);
                }
                let bytes = b64url_decode_strict(encoded).map_err(|_| KeyError)?;
                // The last character of 22 carries two bits of data and four
                // of padding; strict decoding refuses nonzero padding bits,
                // and this makes it certain.
                if bytes.len() != ENTROPY_BYTES || b64url_encode(&bytes) != encoded {
                    return Err(KeyError);
                }
                Ok(Self(text.to_owned()))
            }

            /// The key as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

issued_key!(
    /// The identifier a client uses for a task. Textual form: `tg-task-` and
    /// 22 characters of base64url.
    TaskKey,
    "tg-task-"
);

issued_key!(
    /// The identifier a client uses for a context. Textual form: `tg-ctx-` and
    /// 22 characters of base64url.
    ContextKey,
    "tg-ctx-"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_its_prefix_and_the_unpadded_base64url_of_sixteen_bytes() {
        let key = TaskKey::from_entropy([0; 16]);
        assert_eq!(key.as_str(), "tg-task-AAAAAAAAAAAAAAAAAAAAAA");
        let key = TaskKey::from_entropy([0xff; 16]);
        assert_eq!(key.as_str(), "tg-task-_____________________w");
        let key = ContextKey::from_entropy(*b"0123456789abcdef");
        assert_eq!(key.as_str(), "tg-ctx-MDEyMzQ1Njc4OWFiY2RlZg");
    }

    #[test]
    fn a_key_reads_back_as_itself() {
        for entropy in [[0; 16], [0xff; 16], *b"0123456789abcdef", [0x5a; 16]] {
            let key = TaskKey::from_entropy(entropy);
            assert_eq!(TaskKey::parse(key.as_str()), Ok(key.clone()));
            assert_eq!(key.to_string(), key.as_str());
            let key = ContextKey::from_entropy(entropy);
            assert_eq!(ContextKey::parse(key.as_str()), Ok(key));
        }
    }

    #[test]
    fn nothing_but_the_canonical_spelling_is_a_key() {
        let good = "tg-task-AAAAAAAAAAAAAAAAAAAAAA";
        assert!(TaskKey::parse(good).is_ok());
        for bad in [
            "",
            "tg-task-",
            "tg-task-AAAAAAAAAAAAAAAAAAAAA",
            "tg-task-AAAAAAAAAAAAAAAAAAAAAAA",
            "tg-task-AAAAAAAAAAAAAAAAAAAAAA=",
            "tg-task-AAAAAAAAAAAAAAAAAAAAAA==",
            "TG-TASK-AAAAAAAAAAAAAAAAAAAAAA",
            "tg-task-AAAAAAAAAAAAAAAAAAAAAB",
            "tg-task-AAAAAAAAAAAAAAAAAAAAA+",
            "tg-task-AAAAAAAAAAAAAAAAAAAAA/",
            "tg-task-AAAAAAAAAAAAAAAAAAAAA ",
            " tg-task-AAAAAAAAAAAAAAAAAAAAAA",
            "tg-task-AAAAAAAAAAAAAAAAAAAAAA\n",
            "tg-task-AAAAAAAAAAAAAAAAAAAA\u{0}A",
            "tg-ctx-AAAAAAAAAAAAAAAAAAAAAA",
            "task-AAAAAAAAAAAAAAAAAAAAAA",
            "tg-task-ＡAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(TaskKey::parse(bad), Err(KeyError), "{bad:?}");
        }
        // A task key is not a context key and the other way round.
        assert_eq!(ContextKey::parse(good), Err(KeyError));
    }

    #[test]
    fn the_last_character_cannot_carry_padding_bits() {
        // 16 bytes end in two bits of data, so only 4 of the 64 last
        // characters are canonical; the others are another spelling of the
        // same bytes and are refused.
        let canonical: usize = (0..64)
            .filter(|n| {
                let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
                let last = char::from(alphabet[*n]);
                TaskKey::parse(&format!("tg-task-AAAAAAAAAAAAAAAAAAAAA{last}")).is_ok()
            })
            .count();
        assert_eq!(canonical, 4);
    }

    #[test]
    fn the_system_source_gives_different_bytes_each_time() {
        let mut source = SystemKeys;
        let a = source.next_entropy().unwrap();
        let b = source.next_entropy().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 16]);
    }
}
