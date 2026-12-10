//! Out-of-band kill switch for Nexus TatarusGate.
//!
//! When the gateway is compromised, an in-band shutdown command is worthless:
//! the attacker controls the channel.  The kill switch is designed to be
//! verifiable without gateway cooperation.  A signed signal arrives over an
//! out-of-band channel (DNS TXT record, hardware token, SMS relay, or a
//! separate management plane), and any component that holds the verification
//! key can check it independently.
//!
//! # Security invariants
//!
//! - **Replay protection.** Every signal carries a monotonically increasing
//!   sequence number and a unique nonce.  A signal whose sequence number is
//!   not strictly greater than the last accepted one is rejected.
//! - **Every field is signed.** The signature covers the sequence number,
//!   the nonce, the issue time, the channel, the state, and for a trip its
//!   reason, time and operator, each framed so that no two signals share
//!   signed bytes. A relay that carries a signal cannot change who tripped
//!   the switch, when, or why.
//! - **Rate limiting, except for a trip.** [`KillSwitchPolicy`] enforces a
//!   minimum interval between state changes, so a holder of a signing key
//!   cannot toggle the switch rapidly. A trip is never held to the interval:
//!   a kill switch that answers "too soon" to a kill has failed open, and
//!   re-arming or disarming just before an attack would otherwise buy the
//!   attacker that interval. The limit applies to every change that is not a
//!   trip, so leaving the tripped state still waits.
//!
//! # What this module does not do
//!
//! Nothing in the workspace calls it yet: no component consults
//! [`KillSwitchPolicy::is_tripped`] before serving traffic. The channel is
//! the signer's statement of how it sent the signal, not the verifier's
//! observation of how it arrived, and no transition is restricted by channel.
//! The policy's state is only as durable as the caller makes it: a restart
//! that restores an older `last_accepted_sequence` accepts old signals again.
//! - **No ambient authority.**  Verification takes an explicit public key and
//!   timestamp; nothing here reads a clock, file, or network socket.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::UnixMillis;

/// The state of the kill switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum KillSwitchState {
    /// The switch is armed and ready to trip.
    Armed,
    /// The switch has been tripped: all traffic must be denied.
    Tripped {
        /// Why the switch was tripped.
        reason: String,
        /// When the switch was tripped.
        tripped_at: UnixMillis,
        /// Who tripped the switch (operator identifier).
        tripped_by: String,
    },
    /// The switch has been deliberately disarmed (maintenance mode).
    Disarmed,
}

impl fmt::Display for KillSwitchState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Armed => f.write_str("armed"),
            Self::Tripped { reason, .. } => write!(f, "tripped: {reason}"),
            Self::Disarmed => f.write_str("disarmed"),
        }
    }
}

/// How the signal reached the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchChannel {
    /// Arrived over a channel that does not traverse the gateway.
    OutOfBand,
    /// Arrived through the gateway itself — lower trust.
    InBand,
}

/// A signed kill-switch state transition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KillSwitchSignal {
    /// The requested new state.
    pub state: KillSwitchState,
    /// How the signal was delivered.
    pub channel: KillSwitchChannel,
    /// Strictly increasing sequence number.
    pub sequence: u64,
    /// Unique nonce for replay protection.
    pub nonce: [u8; 32],
    /// When the signal was created.
    pub issued_at: UnixMillis,
    /// Cryptographic signature over the canonical payload.
    pub signature: Vec<u8>,
}

/// The longest `reason` of a trip, in bytes.
pub const MAX_KILL_SWITCH_REASON_LEN: usize = 1024;

/// The longest `tripped_by` of a trip, in bytes.
pub const MAX_KILL_SWITCH_OPERATOR_LEN: usize = 256;

/// The domain of the signed bytes. It is `v2` because `v1` signed the state's
/// tag and none of a trip's fields: a signature made over the `v1` bytes must
/// not verify for a signal read under this layout.
const SIGNING_DOMAIN: &[u8] = b"tatarusgate-kill-switch-v2\n";

/// Appends `field` behind its length as eight big-endian bytes, so that where
/// one variable-length field ends and the next begins is part of what is
/// signed.
fn push_framed(buf: &mut Vec<u8>, field: &[u8]) {
    let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
}

impl KillSwitchSignal {
    /// The canonical message that the signature covers.
    ///
    /// Domain-separated so a signature over another message type cannot be
    /// replayed as a kill-switch signal. Every field of the signal but the
    /// signature itself is in it. The fixed-width fields come first, then the
    /// state's tag, then for a trip its `reason`, `tripped_at` and
    /// `tripped_by`, the two strings each behind its length: two signals that
    /// differ in any field have different signed bytes.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(160);
        buf.extend_from_slice(SIGNING_DOMAIN);
        buf.extend_from_slice(self.sequence.to_be_bytes().as_slice());
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(self.issued_at.as_millis().to_be_bytes().as_slice());
        let channel_tag: u8 = match self.channel {
            KillSwitchChannel::OutOfBand => 0,
            KillSwitchChannel::InBand => 1,
        };
        buf.push(channel_tag);
        match &self.state {
            KillSwitchState::Armed => buf.push(0),
            KillSwitchState::Tripped {
                reason,
                tripped_at,
                tripped_by,
            } => {
                buf.push(1);
                push_framed(&mut buf, reason.as_bytes());
                buf.extend_from_slice(tripped_at.as_millis().to_be_bytes().as_slice());
                push_framed(&mut buf, tripped_by.as_bytes());
            }
            KillSwitchState::Disarmed => buf.push(2),
        }
        buf
    }
}

/// Errors from kill-switch verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KillSwitchError {
    #[error("signal sequence {got} is not greater than last accepted {last}")]
    /// The signal's sequence number is not greater than the last accepted.
    StaleSequence {
        /// Last accepted sequence number.
        last: u64,
        /// Sequence number in the rejected signal.
        got: u64,
    },
    /// State changes are happening faster than the configured minimum interval.
    #[error("state change too soon: {elapsed_ms}ms since last, minimum {min_ms}ms")]
    TooFrequent {
        /// Milliseconds since the last accepted state change.
        elapsed_ms: i64,
        /// Configured minimum interval in milliseconds.
        min_ms: i64,
    },
    /// The signal's cryptographic signature did not verify.
    #[error("signature verification failed")]
    InvalidSignature,
    /// The signal claims to have been issued in the future.
    #[error("signal issued in the future: issued_at {issued_at_ms} > now {now_ms}")]
    FutureSignal {
        /// The signal's claimed issuance time in milliseconds.
        issued_at_ms: i64,
        /// The verifier's current time in milliseconds.
        now_ms: i64,
    },
    /// A trip's `reason` or `tripped_by` is longer than this module accepts
    /// ([`MAX_KILL_SWITCH_REASON_LEN`], [`MAX_KILL_SWITCH_OPERATOR_LEN`]).
    #[error("a field of the signal is longer than the limit")]
    FieldTooLong,
}

/// Policy governing kill-switch state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSwitchPolicy {
    last_accepted_sequence: u64,
    /// `None` means no signal has been accepted yet — the interval check is
    /// skipped for the very first signal.
    last_state_change: Option<UnixMillis>,
    min_interval: Duration,
    current_state: KillSwitchState,
}

/// Maximum allowed clock skew for future-dated signals (5 seconds).
const MAX_FUTURE_SKEW: Duration = Duration::from_secs(5);

impl KillSwitchPolicy {
    /// A fresh policy with no prior state changes.
    #[must_use]
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_accepted_sequence: 0,
            last_state_change: None,
            min_interval,
            current_state: KillSwitchState::Armed,
        }
    }

    /// The current kill-switch state.
    #[must_use]
    pub fn current_state(&self) -> &KillSwitchState {
        &self.current_state
    }

    /// The last accepted sequence number.
    #[must_use]
    pub fn last_sequence(&self) -> u64 {
        self.last_accepted_sequence
    }

    /// Verifies a signal against this policy and a public key.
    ///
    /// On success, advances the policy state.  The caller must supply the
    /// current time (`now`) — this function reads no clock.
    ///
    /// `verify_sig` is a callback so this module stays independent of the
    /// crypto crate: the caller passes `|msg, sig| public_key.verify(msg, sig)`.
    ///
    /// A signal that trips the switch is not held to the minimum interval;
    /// every other change is. Nothing is recorded unless the signature
    /// verifies, so an unsigned signal cannot use up the interval or the
    /// sequence number.
    ///
    /// # Errors
    /// [`KillSwitchError`]: a sequence number that is not above the last one
    /// accepted, an issue time too far ahead of `now`, an over-long field, a
    /// change other than a trip inside the minimum interval, or a signature
    /// that does not verify.
    pub fn accept<F>(
        &mut self,
        signal: &KillSwitchSignal,
        now: UnixMillis,
        verify_sig: F,
    ) -> Result<&KillSwitchState, KillSwitchError>
    where
        F: FnOnce(&[u8], &[u8]) -> Result<(), ()>,
    {
        if signal.sequence <= self.last_accepted_sequence {
            return Err(KillSwitchError::StaleSequence {
                last: self.last_accepted_sequence,
                got: signal.sequence,
            });
        }

        let future_limit = now.plus(MAX_FUTURE_SKEW);
        if signal.issued_at > future_limit {
            return Err(KillSwitchError::FutureSignal {
                issued_at_ms: signal.issued_at.as_millis(),
                now_ms: now.as_millis(),
            });
        }

        if let KillSwitchState::Tripped {
            reason, tripped_by, ..
        } = &signal.state
            && (reason.len() > MAX_KILL_SWITCH_REASON_LEN
                || tripped_by.len() > MAX_KILL_SWITCH_OPERATOR_LEN)
        {
            return Err(KillSwitchError::FieldTooLong);
        }

        // A trip is the safe direction and is never told to wait: the limit
        // is there to stop the switch being toggled, and refusing a kill
        // because the switch was re-armed a moment ago would turn that limit
        // into a way to hold the gateway open.
        let is_trip = matches!(signal.state, KillSwitchState::Tripped { .. });
        if !is_trip && let Some(last_change) = self.last_state_change {
            let elapsed = now.since(last_change);
            if elapsed < self.min_interval {
                return Err(KillSwitchError::TooFrequent {
                    elapsed_ms: i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
                    min_ms: i64::try_from(self.min_interval.as_millis()).unwrap_or(i64::MAX),
                });
            }
        }

        let payload = signal.signing_payload();
        verify_sig(&payload, &signal.signature).map_err(|()| KillSwitchError::InvalidSignature)?;

        self.last_accepted_sequence = signal.sequence;
        self.last_state_change = Some(now);
        self.current_state = signal.state.clone();
        Ok(&self.current_state)
    }

    /// Whether traffic should be denied right now.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        matches!(self.current_state, KillSwitchState::Tripped { .. })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_verifier(_msg: &[u8], _sig: &[u8]) -> Result<(), ()> {
        Ok(())
    }

    fn bad_verifier(_msg: &[u8], _sig: &[u8]) -> Result<(), ()> {
        Err(())
    }

    fn make_signal(seq: u64, state: KillSwitchState, issued_at: UnixMillis) -> KillSwitchSignal {
        KillSwitchSignal {
            state,
            channel: KillSwitchChannel::OutOfBand,
            sequence: seq,
            nonce: [0u8; 32],
            issued_at,
            signature: vec![0xAA],
        }
    }

    #[test]
    fn fresh_policy_accepts_first_signal() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let signal = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        assert!(
            policy
                .accept(&signal, UnixMillis(1000), ok_verifier)
                .is_ok()
        );
        assert_eq!(policy.last_sequence(), 1);
    }

    #[test]
    fn rejects_stale_sequence() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let s1 = make_signal(5, KillSwitchState::Armed, UnixMillis(1000));
        policy.accept(&s1, UnixMillis(1000), ok_verifier).unwrap();

        let s2 = make_signal(3, KillSwitchState::Armed, UnixMillis(2000));
        let err = policy
            .accept(&s2, UnixMillis(2000), ok_verifier)
            .unwrap_err();
        assert_eq!(err, KillSwitchError::StaleSequence { last: 5, got: 3 });
    }

    #[test]
    fn rejects_equal_sequence() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let s1 = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        policy.accept(&s1, UnixMillis(1000), ok_verifier).unwrap();

        let s2 = make_signal(1, KillSwitchState::Disarmed, UnixMillis(2000));
        let err = policy
            .accept(&s2, UnixMillis(2000), ok_verifier)
            .unwrap_err();
        assert!(matches!(err, KillSwitchError::StaleSequence { .. }));
    }

    #[test]
    fn rejects_bad_signature() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let signal = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        let err = policy
            .accept(&signal, UnixMillis(1000), bad_verifier)
            .unwrap_err();
        assert_eq!(err, KillSwitchError::InvalidSignature);
    }

    #[test]
    fn enforces_minimum_interval() {
        let mut policy = KillSwitchPolicy::new(Duration::from_secs(10));
        let s1 = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        policy.accept(&s1, UnixMillis(1000), ok_verifier).unwrap();

        let s2 = make_signal(2, KillSwitchState::Disarmed, UnixMillis(5000));
        let err = policy
            .accept(&s2, UnixMillis(5000), ok_verifier)
            .unwrap_err();
        assert!(matches!(err, KillSwitchError::TooFrequent { .. }));

        let s3 = make_signal(2, KillSwitchState::Disarmed, UnixMillis(11_000));
        assert!(policy.accept(&s3, UnixMillis(11_000), ok_verifier).is_ok());
    }

    #[test]
    fn rejects_future_signal() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let signal = make_signal(1, KillSwitchState::Armed, UnixMillis(100_000));
        let err = policy
            .accept(&signal, UnixMillis(1000), ok_verifier)
            .unwrap_err();
        assert!(matches!(err, KillSwitchError::FutureSignal { .. }));
    }

    #[test]
    fn future_signal_within_skew_is_accepted() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        // 3 seconds in the future is within the 5-second MAX_FUTURE_SKEW
        let signal = make_signal(1, KillSwitchState::Armed, UnixMillis(4000));
        assert!(
            policy
                .accept(&signal, UnixMillis(1000), ok_verifier)
                .is_ok()
        );
    }

    #[test]
    fn tripped_state_is_detected() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        assert!(!policy.is_tripped());

        let signal = make_signal(
            1,
            KillSwitchState::Tripped {
                reason: "compromise detected".into(),
                tripped_at: UnixMillis(1000),
                tripped_by: "operator-a".into(),
            },
            UnixMillis(1000),
        );
        policy
            .accept(&signal, UnixMillis(1000), ok_verifier)
            .unwrap();
        assert!(policy.is_tripped());
    }

    #[test]
    fn signing_payload_is_deterministic() {
        let signal = make_signal(42, KillSwitchState::Armed, UnixMillis(5000));
        let p1 = signal.signing_payload();
        let p2 = signal.signing_payload();
        assert_eq!(p1, p2);
        assert!(p1.starts_with(b"tatarusgate-kill-switch-v2\n"));
    }

    #[test]
    fn signing_payload_differs_across_states() {
        let armed = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        let disarmed = make_signal(1, KillSwitchState::Disarmed, UnixMillis(1000));
        assert_ne!(armed.signing_payload(), disarmed.signing_payload());
    }

    #[test]
    fn in_band_vs_out_of_band_differ() {
        let mut oob = make_signal(1, KillSwitchState::Armed, UnixMillis(1000));
        oob.channel = KillSwitchChannel::OutOfBand;
        let mut ib = oob.clone();
        ib.channel = KillSwitchChannel::InBand;
        assert_ne!(oob.signing_payload(), ib.signing_payload());
    }

    #[test]
    fn policy_state_advances_through_transitions() {
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);

        let trip = make_signal(
            1,
            KillSwitchState::Tripped {
                reason: "test".into(),
                tripped_at: UnixMillis(1000),
                tripped_by: "admin".into(),
            },
            UnixMillis(1000),
        );
        policy.accept(&trip, UnixMillis(1000), ok_verifier).unwrap();
        assert!(policy.is_tripped());

        let arm = make_signal(2, KillSwitchState::Armed, UnixMillis(2000));
        policy.accept(&arm, UnixMillis(2000), ok_verifier).unwrap();
        assert!(!policy.is_tripped());
        assert!(matches!(policy.current_state(), KillSwitchState::Armed));
    }
    /// Stands in for a signature scheme: the "signature" is the signed bytes
    /// themselves, so the check passes exactly when the bytes the verifier
    /// derives are the bytes the signer signed.
    fn sign(mut signal: KillSwitchSignal) -> KillSwitchSignal {
        signal.signature = signal.signing_payload();
        signal
    }

    fn same_bytes(msg: &[u8], sig: &[u8]) -> Result<(), ()> {
        if msg == sig { Ok(()) } else { Err(()) }
    }

    fn trip(seq: u64, reason: &str, at: i64, by: &str) -> KillSwitchSignal {
        make_signal(
            seq,
            KillSwitchState::Tripped {
                reason: reason.into(),
                tripped_at: UnixMillis(at),
                tripped_by: by.into(),
            },
            UnixMillis(at),
        )
    }

    // T-012: the signature covered the tag of a trip and none of its fields,
    // so whoever relayed a signed trip could rewrite its reason, its time and
    // its operator, and `accept` stored the rewrite as authenticated state.
    #[test]
    fn a_trip_whose_reason_operator_or_time_was_changed_after_signing_is_refused() {
        let signed = sign(trip(1, "compromise detected", 1000, "operator-a"));
        let rewrites: [fn(&mut KillSwitchState); 3] = [
            |state| {
                if let KillSwitchState::Tripped { reason, .. } = state {
                    *reason = "routine maintenance".into();
                }
            },
            |state| {
                if let KillSwitchState::Tripped { tripped_by, .. } = state {
                    *tripped_by = "operator-b".into();
                }
            },
            |state| {
                if let KillSwitchState::Tripped { tripped_at, .. } = state {
                    *tripped_at = UnixMillis(1);
                }
            },
        ];
        for rewrite in rewrites {
            let mut forged = signed.clone();
            rewrite(&mut forged.state);
            assert_ne!(forged.state, signed.state);
            let mut policy = KillSwitchPolicy::new(Duration::ZERO);
            assert_eq!(
                policy.accept(&forged, UnixMillis(1000), same_bytes),
                Err(KillSwitchError::InvalidSignature)
            );
            // Nothing was recorded for the refused signal.
            assert_eq!(policy.last_sequence(), 0);
            assert!(!policy.is_tripped());
        }
        // The signal as signed is accepted, with the fields as signed.
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        let state = policy
            .accept(&signed, UnixMillis(1000), same_bytes)
            .unwrap();
        assert_eq!(state, &signed.state);
    }

    #[test]
    fn every_field_of_a_signal_changes_the_signed_bytes() {
        let base = trip(7, "reason", 5000, "operator");
        let mut others = vec![
            trip(8, "reason", 5000, "operator"),
            trip(7, "reason!", 5000, "operator"),
            trip(7, "reason", 5001, "operator"),
            trip(7, "reason", 5000, "operator!"),
            // The boundary between the two strings is signed too.
            trip(7, "reasono", 5000, "perator"),
            trip(7, "", 5000, "reasonoperator"),
            make_signal(7, KillSwitchState::Armed, UnixMillis(5000)),
            make_signal(7, KillSwitchState::Disarmed, UnixMillis(5000)),
        ];
        let mut nonce = base.clone();
        nonce.nonce = [1u8; 32];
        others.push(nonce);
        let mut channel = base.clone();
        channel.channel = KillSwitchChannel::InBand;
        others.push(channel);
        let mut issued = base.clone();
        issued.issued_at = UnixMillis(5002);
        others.push(issued);
        let mut seen = vec![base.signing_payload()];
        for other in &others {
            let payload = other.signing_payload();
            assert!(!seen.contains(&payload), "{other:?}");
            seen.push(payload);
        }
    }

    // A kill that is answered "too soon" is a kill that did not happen.
    #[test]
    fn a_trip_is_accepted_inside_the_minimum_interval() {
        let mut policy = KillSwitchPolicy::new(Duration::from_secs(3600));
        // Whoever holds a key disarms the switch...
        let disarm = make_signal(1, KillSwitchState::Disarmed, UnixMillis(1000));
        policy
            .accept(&disarm, UnixMillis(1000), ok_verifier)
            .unwrap();
        // ...and the trip one second later still lands.
        let kill = trip(2, "compromise detected", 2000, "operator-a");
        policy.accept(&kill, UnixMillis(2000), ok_verifier).unwrap();
        assert!(policy.is_tripped());
    }

    #[test]
    fn leaving_the_tripped_state_waits_for_the_minimum_interval() {
        let mut policy = KillSwitchPolicy::new(Duration::from_secs(10));
        policy
            .accept(
                &trip(1, "test", 1000, "admin"),
                UnixMillis(1000),
                ok_verifier,
            )
            .unwrap();
        for (seq, state) in [(2, KillSwitchState::Armed), (3, KillSwitchState::Disarmed)] {
            let early = make_signal(seq, state.clone(), UnixMillis(5000));
            assert!(matches!(
                policy.accept(&early, UnixMillis(5000), ok_verifier),
                Err(KillSwitchError::TooFrequent { .. })
            ));
            assert!(policy.is_tripped());
        }
        // A second trip inside the interval is accepted and restarts it.
        policy
            .accept(
                &trip(4, "again", 6000, "admin"),
                UnixMillis(6000),
                ok_verifier,
            )
            .unwrap();
        let arm = make_signal(5, KillSwitchState::Armed, UnixMillis(12_000));
        assert!(matches!(
            policy.accept(&arm, UnixMillis(12_000), ok_verifier),
            Err(KillSwitchError::TooFrequent { .. })
        ));
        let arm = make_signal(5, KillSwitchState::Armed, UnixMillis(16_000));
        policy
            .accept(&arm, UnixMillis(16_000), ok_verifier)
            .unwrap();
        assert!(!policy.is_tripped());
    }

    #[test]
    fn an_over_long_reason_or_operator_is_refused_before_the_signature_is_checked() {
        let at_limit = trip(
            1,
            &"r".repeat(MAX_KILL_SWITCH_REASON_LEN),
            1000,
            &"o".repeat(MAX_KILL_SWITCH_OPERATOR_LEN),
        );
        let mut policy = KillSwitchPolicy::new(Duration::ZERO);
        policy
            .accept(&at_limit, UnixMillis(1000), ok_verifier)
            .unwrap();
        for signal in [
            trip(2, &"r".repeat(MAX_KILL_SWITCH_REASON_LEN + 1), 2000, "o"),
            trip(2, "r", 2000, &"o".repeat(MAX_KILL_SWITCH_OPERATOR_LEN + 1)),
        ] {
            let mut called = false;
            let result = policy.accept(&signal, UnixMillis(2000), |_, _| {
                called = true;
                Ok(())
            });
            assert_eq!(result, Err(KillSwitchError::FieldTooLong));
            assert!(!called);
            assert_eq!(policy.last_sequence(), 1);
        }
    }
}
