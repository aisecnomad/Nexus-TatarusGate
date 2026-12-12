//! Daemon-side, signed offline_local workstation profile. The hook's input
//! never selects the profile, a workspace, a capability or a sandbox.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, SpiffeId, Txn, UnixMillis};
use tatarus_crypto::{PublicKey, dsse};

use crate::{Decision, Peer, hooks::Event};

/// Domain separation for the signed workstation configuration.
pub const PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.offline-local.v1+json";
const STALE: Duration = Duration::from_secs(15 * 60);
const MAX_OFFLINE: Duration = Duration::from_secs(72 * 60 * 60);

/// Administrator-authored workstation policy. Only allowlisted, independently
/// pinned local operations are eligible. Signature checking also binds all
/// timestamps and the last synchronized trust state.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Attested workstation identity.
    pub device: SpiffeId,
    /// Active signed policy digest.
    pub bundle: Sha256Digest,
    /// Current monotonic profile version.
    pub version: u64,
    /// Last complete authenticated gateway and revocation refresh.
    pub synchronized: UnixMillis,
    /// Maximum authority lifetime. Local clock movement cannot extend it.
    pub expires: UnixMillis,
    /// Registry pins for the permitted offline edit and test operations.
    pub pins: BTreeSet<Sha256Digest>,
}

/// Facts maintained in sealed state independent of the profile file and
/// agent. Update the high-water clock even on denial. Never advance the
/// synchronized time on a partial refresh.
pub struct State {
    /// Device identity established by the daemon.
    pub device: SpiffeId,
    /// Installed policy.
    pub bundle: Sha256Digest,
    /// Highest admitted profile version.
    pub version: u64,
    /// Most recent fully verified synchronization.
    pub synchronized: UnixMillis,
    /// Last independently retained trusted wall time.
    pub watermark: UnixMillis,
}

/// Only the trusted sandbox and Registry can resolve these facts. An arbitrary
/// shell command, protected path, remote MCP or credential use is ineligible.
pub enum Action {
    /// Non-executable file within the authorized workspace.
    LocalEdit,
    /// Pinned test operation inside an isolated runtime.
    SandboxedTest,
    /// Includes all unknown or mixed operations.
    Ineligible,
}

/// Operation classification from the trusted local Engine. Never deserialize
/// this structure from agent input or infer isolation from command syntax.
pub struct LocalOperation {
    /// Authenticated session tree, including owner and peer validation.
    pub tree: Txn,
    /// Pinned operation template.
    pub pin: Sha256Digest,
    /// Classification derived from trusted policy.
    pub action: Action,
    /// OS sandbox has enforced workspace confinement and protected-file policy.
    pub confined: bool,
    /// Network access is possible or requested.
    pub network: bool,
    /// A credential is requested or available in the sandbox.
    pub credentialed: bool,
}

/// Receipt fields committed by the daemon. Never include raw tool data.
pub struct OfflineReceipt<'a> {
    /// Authenticated peer.
    pub peer: Peer,
    /// Canonical event passed only to the daemon's receipt writer for keyed hashing.
    pub event: &'a Event,
    /// Verified tree, absent if session lookup failed.
    pub tree: Option<&'a Txn>,
    /// Mandatory offline_local marking.
    pub offline_tainted: bool,
    /// Decision made by this profile.
    pub decision: Decision,
}

/// Trusted daemon integrations. Receipt and taint persistence precede release.
pub trait LocalEngine {
    /// Authenticate the session, correlate pre/post events and inspect OS state.
    fn resolve(&self, peer: Peer, event: &Event) -> Option<LocalOperation>;
    /// Apply local signed rules and fast-path inspection to the exact bytes.
    fn screen(&self, event: &Event, operation: &LocalOperation) -> Decision;
    /// Durably raise taint and append the authenticated receipt or refuse.
    fn record(&self, receipt: OfflineReceipt<'_>) -> bool;
}

/// A profile whose two independent signatures have been verified.
pub struct VerifiedProfile(Profile);

impl VerifiedProfile {
    /// Authenticate two administrator keys and require canonical, bounded JSON.
    /// Keys are pinned by the deployment's trust roots, never by the signed file.
    #[must_use]
    pub fn verify(envelope: &dsse::Envelope, keys: [&PublicKey; 2]) -> Option<Self> {
        let [a, b] = keys;
        if a.key_id() == b.key_id() {
            return None;
        }
        let verified = dsse::verify(
            envelope,
            &|id| keys.into_iter().find(|key| &key.key_id() == id).cloned(),
            32768,
        )
        .ok()?;
        if verified.payload_type() != PAYLOAD_TYPE
            || !verified.is_signed_by(&a.key_id())
            || !verified.is_signed_by(&b.key_id())
            || verified.invalid_signatures() != 0
            || verified.unknown_keys() != 0
        {
            return None;
        }
        let profile: Profile = parse_as(verified.payload(), &Limits::new(32768, 8, 512)).ok()?;
        if profile.version == 0
            || profile.pins.is_empty()
            || profile.pins.len() > 256
            || canonical_bytes_of(&profile).ok()? != verified.payload()
        {
            return None;
        }
        Some(Self(profile))
    }

    /// Call only on the disconnected local path. Use the online Engine only
    /// after both gateway connectivity and revocation synchronization recover.
    /// Any uncertainty, including an interactive ask, denies offline execution.
    #[must_use]
    pub fn decide(
        &self,
        state: &State,
        now: UnixMillis,
        peer: Peer,
        event: &Event,
        engine: &impl LocalEngine,
    ) -> Decision {
        self.evaluate(state, now, peer, event, engine, None)
    }

    /// Check the exact tree from an independently authenticated daemon
    /// registration before screening or committing a positive receipt.
    #[must_use]
    pub fn decide_for_tree(
        &self,
        state: &State,
        now: UnixMillis,
        peer: Peer,
        event: &Event,
        engine: &impl LocalEngine,
        tree: &Txn,
    ) -> Decision {
        self.evaluate(state, now, peer, event, engine, Some(tree))
    }

    fn evaluate(
        &self,
        state: &State,
        now: UnixMillis,
        peer: Peer,
        event: &Event,
        engine: &impl LocalEngine,
        tree: Option<&Txn>,
    ) -> Decision {
        let profile = &self.0;
        let start = profile.synchronized.plus(STALE);
        let valid = event.valid()
            && state.device == profile.device
            && state.version == profile.version
            && state.bundle == profile.bundle
            && state.synchronized == profile.synchronized
            && now >= state.watermark
            && now >= start
            && now < profile.expires
            && now < start.plus(MAX_OFFLINE);
        let operation = valid
            .then(|| engine.resolve(peer, event))
            .flatten()
            .filter(|operation| tree.is_none_or(|expected| expected == &operation.tree));
        let allowed = operation.as_ref().is_some_and(|op| {
            matches!(op.action, Action::LocalEdit | Action::SandboxedTest)
                && op.confined
                && !op.network
                && !op.credentialed
                && profile.pins.contains(&op.pin)
                && engine.screen(event, op) == Decision::Allow
        });
        let decision = if allowed {
            Decision::Allow
        } else {
            Decision::Deny
        };
        if !engine.record(OfflineReceipt {
            peer,
            event,
            tree: operation.as_ref().map(|op| &op.tree),
            offline_tainted: true,
            decision,
        }) {
            return Decision::Outage;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::hooks::{Agent, Stage};
    use std::cell::Cell;
    use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};

    #[derive(Default)]
    struct Engine {
        network: bool,
        credentials: bool,
        lost_sandbox: bool,
        remote: bool,
        blocked: bool,
        failed_commit: bool,
        records: Cell<u32>,
    }
    impl LocalEngine for Engine {
        fn resolve(&self, _: Peer, _: &Event) -> Option<LocalOperation> {
            Some(LocalOperation {
                action: if self.remote {
                    Action::Ineligible
                } else {
                    Action::LocalEdit
                },
                tree: Txn::from_random([8; 16]),
                pin: sha256(b"edit"),
                confined: !self.lost_sandbox,
                network: self.network,
                credentialed: self.credentials,
            })
        }
        fn screen(&self, _: &Event, _: &LocalOperation) -> Decision {
            if self.blocked {
                Decision::RequireApproval
            } else {
                Decision::Allow
            }
        }
        fn record(&self, receipt: OfflineReceipt<'_>) -> bool {
            assert!(receipt.offline_tainted);
            self.records.set(self.records.get().saturating_add(1));
            !self.failed_commit
        }
    }

    #[test]
    fn two_keys_bound_device_clock_sandbox_and_receipt_are_all_mandatory() {
        let a = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let b = SigningKey::generate(SignatureAlgorithm::Es256).unwrap();
        let start = UnixMillis::from_secs(10000);
        let profile = Profile {
            device: SpiffeId::parse("spiffe://example.org/ns/shop/sa/workstation").unwrap(),
            bundle: sha256(b"policy"),
            version: 5,
            synchronized: start,
            expires: start.plus(STALE).plus(MAX_OFFLINE).plus(STALE),
            pins: BTreeSet::from([sha256(b"edit")]),
        };
        let bytes = canonical_bytes_of(&profile).unwrap();
        let envelope = dsse::sign(PAYLOAD_TYPE, &bytes, &[&a, &b]).unwrap();
        let one = dsse::sign(PAYLOAD_TYPE, &bytes, &[&a, &a]).unwrap();
        let first = &a.public_key();
        let keys = [first, &b.public_key()];
        assert!(VerifiedProfile::verify(&one, keys).is_none());
        assert!(VerifiedProfile::verify(&envelope, [first, first]).is_none());
        let mut changed = envelope.clone();
        changed.payload.push(0);
        assert!(VerifiedProfile::verify(&changed, keys).is_none());
        let policy = VerifiedProfile::verify(&envelope, keys).unwrap();
        let state = State {
            device: profile.device,
            bundle: profile.bundle,
            version: 5,
            synchronized: start,
            watermark: start,
        };
        let event = Event {
            agent: Agent::ClaudeCode,
            session: "local".to_owned(),
            call: "invocation".to_owned(),
            cwd: "/workspace".to_owned(),
            tool: "Edit".to_owned(),
            input: serde_json::json!({}),
            stage: Stage::Before,
        };
        let peer = Peer { uid: 5, gid: 6 };
        let now = start.plus(STALE);
        let engine = Engine::default();
        let decide = |s: &State, t: UnixMillis, e: &Engine| policy.decide(s, t, peer, &event, e);
        assert_eq!(decide(&state, now, &engine), Decision::Allow);
        assert_eq!(
            decide(&state, now.minus(Duration::from_millis(1)), &engine),
            Decision::Deny
        );
        assert_eq!(
            decide(&state, now.plus(MAX_OFFLINE), &engine),
            Decision::Deny
        );
        for denial in [
            Engine {
                network: true,
                ..Engine::default()
            },
            Engine {
                credentials: true,
                ..Engine::default()
            },
            Engine {
                remote: true,
                ..Engine::default()
            },
            Engine {
                lost_sandbox: true,
                ..Engine::default()
            },
            Engine {
                blocked: true,
                ..Engine::default()
            },
        ] {
            assert_eq!(decide(&state, now, &denial), Decision::Deny);
            assert_eq!(denial.records.get(), 1);
        }
        assert_eq!(
            decide(
                &state,
                now,
                &Engine {
                    failed_commit: true,
                    ..Engine::default()
                }
            ),
            Decision::Outage
        );
        assert_eq!(engine.records.get(), 3);
        let rollback = State {
            watermark: now.plus(STALE),
            ..state
        };
        assert_eq!(decide(&rollback, now, &engine), Decision::Deny);
        let mismatch = State {
            version: 6,
            watermark: start,
            ..rollback
        };
        assert_eq!(decide(&mismatch, now, &engine), Decision::Deny);
    }
}
