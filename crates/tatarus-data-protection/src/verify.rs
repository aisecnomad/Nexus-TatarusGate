//! Asking the scanners of `tatarus-inspection` whether anything is left
//! (`DAT-017`, `DAT-034`).
//!
//! [`crate::locate`] decides where to cut. It is not trusted to have found
//! everything, because the scanners have rules it does not (they read text
//! through stealth-character and escape-decoding views, for one), and the
//! rules it has that they do not are only half of what a cut needs. So each
//! message is put to the scanners twice: before the cut, to learn what is
//! in it, and after, to learn that nothing of the cut classes is left. A
//! message in which the scanners still see a value after the cut is refused.
//!
//! The scanners are used as they are. This module reads only which classes
//! they report, never their spans, which are relative to a window that the
//! caller of a scanner cannot recover.

use tatarus_core::{Clock, DataZone, Sha256Digest};
use tatarus_inspection::{
    DataClass, DetectorPin, FastPathError, FastPathInput, WindowConfig, screen_fast_path,
};

/// The detector pin of the verification scans. Only the secret and
/// personal-data rules matter here; the thresholds govern the injection and
/// obfuscation findings, which this crate does not read.
const PIN_MODEL: &str = "tatarus-data-protection/verify";
const PIN_VERSION: &str = "1";
const PIN_TOKENIZER: &str = "none";
const PIN_UNCERTAIN_BPS: u16 = 5_000;
const PIN_BLOCK_BPS: u16 = 9_000;

/// What the scanners saw in some text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Seen {
    /// Personal data.
    pub personal: bool,
    /// A credential.
    pub secret: bool,
}

/// The scanners, configured for verification.
#[derive(Debug, Clone)]
pub struct Oracle {
    pin: DetectorPin,
    windows: WindowConfig,
}

impl Oracle {
    /// An oracle with the default window configuration.
    ///
    /// # Errors
    /// [`FastPathError::InvalidDetectorPin`] if the built-in pin is refused,
    /// which a test rules out.
    pub fn new() -> Result<Self, FastPathError> {
        Ok(Self {
            pin: DetectorPin::new(
                PIN_MODEL,
                PIN_VERSION,
                PIN_TOKENIZER,
                PIN_UNCERTAIN_BPS,
                PIN_BLOCK_BPS,
            )?,
            windows: WindowConfig::default(),
        })
    }

    /// Scans `text` and reports which classes the scanners found in it.
    ///
    /// # Errors
    /// Whatever [`screen_fast_path`] refuses: text over the scanners' input
    /// limit, for one. The caller treats an error as a refusal: text that
    /// could not be scanned is not text that was found clean.
    pub fn scan(&self, clock: &dyn Clock, text: &str) -> Result<Seen, FastPathError> {
        let input = FastPathInput {
            tenant: "data-protection",
            policy_bundle_digest: Sha256Digest::from_bytes([0u8; 32]),
            // Zone 1 that is not the pinned system prompt: the scanners read
            // it for secrets and personal data, and skip the injection
            // heuristics that only apply to Zone 2 and 3.
            zone: DataZone::Zone1,
            is_pinned_system_prompt: false,
            content: text,
        };
        let result = screen_fast_path(clock, &self.pin, self.windows, None, None, &input)?;
        Ok(Seen {
            personal: result.detected_classes.contains(&DataClass::PersonalData),
            secret: result.detected_classes.contains(&DataClass::Secret),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{ManualClock, UnixMillis};

    fn scan(text: &str) -> Seen {
        Oracle::new()
            .unwrap()
            .scan(&ManualClock::new(UnixMillis::EPOCH), text)
            .unwrap()
    }

    #[test]
    fn the_built_in_pin_is_accepted() {
        assert!(Oracle::new().is_ok());
    }

    #[test]
    fn clean_text_is_clean() {
        assert_eq!(scan("the quick brown fox"), Seen::default());
        assert_eq!(scan(""), Seen::default());
    }

    #[test]
    fn personal_data_and_a_credential_are_told_apart() {
        assert_eq!(
            scan("write to alice@example.com"),
            Seen {
                personal: true,
                secret: false
            }
        );
        assert_eq!(
            scan("AKIAIOSFODNN7EXAMPLE"),
            Seen {
                personal: false,
                secret: true
            }
        );
        assert_eq!(
            scan("card 4111 1111 1111 1111 key AKIAIOSFODNN7EXAMPLE"),
            Seen {
                personal: true,
                secret: true
            }
        );
    }

    #[test]
    fn text_over_the_scanners_limit_is_an_error_and_not_clean() {
        let big = "a".repeat(tatarus_inspection::MAX_NORMALIZE_BYTES + 1);
        let oracle = Oracle::new().unwrap();
        let clock = ManualClock::new(UnixMillis::EPOCH);
        assert!(oracle.scan(&clock, &big).is_err());
    }
}
