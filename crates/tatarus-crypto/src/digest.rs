//! SHA-256.

use std::fmt;

use aws_lc_rs::digest as lc;
use tatarus_core::Sha256Digest;

/// Copies a library output of a fixed, known length into an array.
///
/// The callers pass the output of SHA-256 or HMAC-SHA-256, which is always 32
/// bytes, so the length never differs. If it ever did, the library would not
/// be doing what this crate was built against, and no value is safe to return:
/// [`verify_hmac_sha256`](crate::verify_hmac_sha256) compares a tag computed
/// here with the caller's, so a fallback of all zeros would make an all-zero
/// tag verify, and a fixed digest would make every input hash alike. The
/// process stops instead.
///
/// It aborts and does not panic, because a panic can be caught and a task
/// that catches one would keep serving with the broken primitive. A process
/// that aborts is restarted by its supervisor.
pub(crate) fn fixed_output<const N: usize>(bytes: &[u8]) -> [u8; N] {
    match <[u8; N]>::try_from(bytes) {
        Ok(output) => output,
        Err(_) => std::process::abort(),
    }
}

/// The SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(fixed_output(lc::digest(&lc::SHA256, data).as_ref()))
}

/// An incremental SHA-256 computation, for input that arrives in pieces.
///
/// Feeding the pieces of an input in order gives the same digest as
/// [`sha256`] over the whole input. Where the boundaries between pieces carry
/// meaning, frame them first with [`frame_fields`](crate::frame_fields):
/// hashing `"ab"` then `"c"` and hashing `"a"` then `"bc"` give one digest.
#[derive(Clone)]
pub struct Sha256(lc::Context);

impl Sha256 {
    /// Starts a computation.
    #[must_use]
    pub fn new() -> Self {
        Self(lc::Context::new(&lc::SHA256))
    }

    /// Adds `data` to the input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Ends the computation and returns the digest.
    #[must_use]
    pub fn finish(self) -> Sha256Digest {
        Sha256Digest::from_bytes(fixed_output(self.0.finish().as_ref()))
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha256 {
    // The state of a hash over secret input is itself sensitive.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256(..)")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    // Expected values computed with Python 3 hashlib.sha256, independently of
    // this crate; they are also the values in FIPS 180-4 examples.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_answer_for_the_empty_input() {
        assert_eq!(sha256(b"").to_hex(), EMPTY);
        assert_eq!(Sha256::new().finish().to_hex(), EMPTY);
    }

    #[test]
    fn known_answer_for_abc() {
        assert_eq!(sha256(b"abc").to_hex(), ABC);
        let mut hasher = Sha256::default();
        hasher.update(b"a");
        hasher.update(b"");
        hasher.update(b"bc");
        assert_eq!(hasher.finish().to_hex(), ABC);
    }

    #[test]
    fn a_cloned_hasher_continues_independently() {
        let mut first = Sha256::new();
        first.update(b"a");
        let mut second = first.clone();
        first.update(b"bc");
        second.update(b"bd");
        assert_eq!(first.finish().to_hex(), ABC);
        assert_eq!(second.finish(), sha256(b"abd"));
    }

    #[test]
    fn debug_does_not_show_state() {
        let mut hasher = Sha256::new();
        hasher.update(b"secret input");
        assert_eq!(format!("{hasher:?}"), "Sha256(..)");
    }

    #[test]
    fn fixed_output_of_the_right_length_is_copied() {
        assert_eq!(fixed_output::<4>(&[1, 2, 3, 4]), [1, 2, 3, 4]);
        assert_eq!(fixed_output::<0>(&[]), [0u8; 0]);
    }

    const ABORT_CHILD: &str = "TATARUS_FIXED_OUTPUT_CHILD";
    const ABORT_TEST: &str = "digest::tests::fixed_output_of_the_wrong_length_stops_the_process";

    /// A wrong length, shorter or longer, must not give the caller a value.
    /// The call runs in a child process, which is this test binary run on this
    /// one test, and the test reads how the child ended.
    #[cfg(unix)]
    #[test]
    fn fixed_output_of_the_wrong_length_stops_the_process() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};

        const SIGABRT: i32 = 6;

        if let Some(case) = std::env::var_os(ABORT_CHILD) {
            // Reached only in the child. The next line must end the process;
            // a build that returns a value gets as far as `exit`.
            let bytes: &[u8] = if case == "short" {
                &[1, 2, 3]
            } else {
                &[1, 2, 3, 4, 5]
            };
            let output = fixed_output::<4>(bytes);
            std::process::exit(if output == [0u8; 4] { 3 } else { 4 });
        }

        let exe = std::env::current_exe().unwrap();
        for case in ["short", "long"] {
            // `ulimit -c 0` keeps the abort from leaving a core file behind.
            let status = Command::new("sh")
                .arg("-c")
                .arg("ulimit -c 0 2>/dev/null; exec \"$0\" \"$@\"")
                .arg(&exe)
                .args(["--exact", ABORT_TEST, "--test-threads=1", "--nocapture"])
                .env(ABORT_CHILD, case)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(SIGABRT), "{case}: {status:?}");
        }
    }

    proptest! {
        #[test]
        fn incremental_equals_one_shot(
            data in proptest::collection::vec(any::<u8>(), 0..600),
            cut_a in 0usize..600,
            cut_b in 0usize..600,
        ) {
            let low = cut_a.min(cut_b).min(data.len());
            let high = cut_a.max(cut_b).min(data.len());
            let mut hasher = Sha256::new();
            hasher.update(&data[..low]);
            hasher.update(&data[low..high]);
            hasher.update(&data[high..]);
            prop_assert_eq!(hasher.finish(), sha256(&data));
        }
    }
}
