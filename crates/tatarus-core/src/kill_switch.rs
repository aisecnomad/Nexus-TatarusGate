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
//! - **Rate limiting.** [`KillSwitchPolicy`] enforces a minimum interval
//!   between state changes, so an attacker who obtains a signing key cannot
//!   rapidly toggle the switch to cause availability oscillation.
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

impl KillSwitchSignal {
    /// The canonical message that the signature covers.
    ///
    /// Domain-separated so a signature over another message type cannot be
    /// replayed as a kill-switch signal.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"tatarusgate-kill-switch-v1\n");
        buf.extend_from_slice(self.sequence.to_be_bytes().as_slice());
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(self.issued_at.as_millis().to_be_bytes().as_slice());
        match &self.state {
            KillSwitchState::Armed => buf.push(0),
            KillSwitchState::Tripped {
                reason,
                tripped_at,
                tripped_by,
            } => {
                buf.push(1);
                let reason_bytes = reason.as_bytes();
                buf.extend_from_slice(
                    &u32::try_from(reason_bytes.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                buf.extend_from_slice(reason_bytes);
                buf.extend_from_slice(tripped_at.as_millis().to_be_bytes().as_slice());
                let by_bytes = tripped_by.as_bytes();
                buf.extend_from_slice(
                    &u32::try_from(by_bytes.len())
                        .unwrap_or(u32::MAX)
                        .to_be_bytes(),
                );
                buf.extend_from_slice(by_bytes);
            }
            KillSwitchState::Disarmed => buf.push(2),
        };
        let channel_tag: u8 = match self.channel {
            KillSwitchChannel::OutOfBand => 0,
            KillSwitchChannel::InBand => 1,
        };
        buf.push(channel_tag);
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

        if let Some(last_change) = self.last_state_change {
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
        assert!(p1.starts_with(b"tatarusgate-kill-switch-v1\n"));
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
}

// ---------------------------------------------------------------------------
// Issue #246: Kill-bound measurement categories as product-contract types
// ---------------------------------------------------------------------------

/// A measured kill-bound: how long after a kill signal is issued before a
/// specific effect stops.
///
/// The kill drill specification distinguishes several measurement points.
/// This type promotes those categories from internal metrics to
/// product-contract guarantees with separate SLOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillBoundKind {
    /// Time from kill signal to last new token minted for affected workloads.
    LastMint,
    /// Time from kill signal to last dispatch intent written for affected
    /// workloads.
    DispatchIntent,
    /// Time from kill signal to backend receiving the last request for
    /// affected workloads (connected node, p99).
    BackendArrivalConnected,
    /// Maximum window for a disconnected node to admit a new effect after the
    /// kill (worst case, not p99).
    BackendArrivalDisconnected,
}

/// A single kill-bound measurement from a drill or production incident.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillBoundMeasurement {
    /// Which bound was measured.
    pub kind: KillBoundKind,
    /// The measured duration.
    pub duration: Duration,
    /// Whether the node was connected at the time of measurement.
    pub connected: bool,
}

/// Policy for pilot writes: refuse dispatch when revocation freshness cannot
/// be established, with no partition override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessRequirement {
    /// Maximum acceptable age of the last revocation heartbeat before a
    /// pilot write is refused.
    pub max_heartbeat_age: Duration,
    /// Whether to refuse (true) or warn (false) when freshness cannot be
    /// established. For pilot writes this should always be `true`.
    pub refuse_on_stale: bool,
}

impl Default for FreshnessRequirement {
    fn default() -> Self {
        Self {
            max_heartbeat_age: Duration::from_secs(30),
            refuse_on_stale: true,
        }
    }
}
