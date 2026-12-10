//! Coding session lifecycle.
//!
//! Each connected SDK agent represents one coding session, which
//! corresponds to a delegation tree in the token model. The daemon
//! tracks session state from creation through completion.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};

/// Configuration for a coding session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionConfig {
    /// Identity of the developer's workstation.
    workstation_id: SpiffeId,
    /// UIDs allowed to connect to this session's socket.
    allowed_uids: Vec<u32>,
    /// Whether the session is headless (CI/automation).
    headless: bool,
}

impl SessionConfig {
    /// Creates a new session configuration.
    #[must_use]
    pub fn new(workstation_id: SpiffeId, allowed_uids: Vec<u32>, headless: bool) -> Self {
        Self {
            workstation_id,
            allowed_uids,
            headless,
        }
    }

    /// The workstation's SPIFFE identity.
    #[must_use]
    pub fn workstation_id(&self) -> &SpiffeId {
        &self.workstation_id
    }

    /// UIDs allowed to connect.
    #[must_use]
    pub fn allowed_uids(&self) -> &[u32] {
        &self.allowed_uids
    }

    /// Whether the session is headless (no interactive prompts).
    #[must_use]
    pub fn headless(&self) -> bool {
        self.headless
    }
}

/// State of a coding session.
#[derive(Debug, Clone)]
pub struct SessionState {
    /// The session's configuration.
    config: SessionConfig,
    /// When the session was created.
    created_at: UnixMillis,
    /// Digest of the skill bundle verified at session start.
    skill_digest: Option<Sha256Digest>,
    /// Total pre-tool hooks processed.
    pre_hooks: u64,
    /// Total post-tool hooks processed.
    post_hooks: u64,
    /// Total hooks denied.
    denials: u64,
    /// Whether the session is still active.
    active: bool,
}

impl SessionState {
    /// Creates a new session.
    #[must_use]
    pub fn new(config: SessionConfig, created_at: UnixMillis) -> Self {
        Self {
            config,
            created_at,
            skill_digest: None,
            pre_hooks: 0,
            post_hooks: 0,
            denials: 0,
            active: true,
        }
    }

    /// Records that the skill bundle was verified at session start.
    pub fn set_skill_digest(&mut self, digest: Sha256Digest) {
        self.skill_digest = Some(digest);
    }

    /// Records a processed pre-tool hook.
    pub fn record_pre_hook(&mut self) {
        self.pre_hooks = self.pre_hooks.saturating_add(1);
    }

    /// Records a processed post-tool hook.
    pub fn record_post_hook(&mut self) {
        self.post_hooks = self.post_hooks.saturating_add(1);
    }

    /// Records a denial.
    pub fn record_denial(&mut self) {
        self.denials = self.denials.saturating_add(1);
    }

    /// Ends the session.
    pub fn end(&mut self) {
        self.active = false;
    }

    /// The session configuration.
    #[must_use]
    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// When the session was created.
    #[must_use]
    pub fn created_at(&self) -> UnixMillis {
        self.created_at
    }

    /// The verified skill digest, if set.
    #[must_use]
    pub fn skill_digest(&self) -> Option<&Sha256Digest> {
        self.skill_digest.as_ref()
    }

    /// Total pre-tool hooks processed.
    #[must_use]
    pub fn pre_hooks(&self) -> u64 {
        self.pre_hooks
    }

    /// Total post-tool hooks processed.
    #[must_use]
    pub fn post_hooks(&self) -> u64 {
        self.post_hooks
    }

    /// Total denials.
    #[must_use]
    pub fn denials(&self) -> u64 {
        self.denials
    }

    /// Whether the session is still active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workstation() -> SpiffeId {
        SpiffeId::parse("spiffe://corp.example/workstation/dev-1").expect("valid")
    }

    fn config() -> SessionConfig {
        SessionConfig::new(workstation(), vec![1000], false)
    }

    #[test]
    fn new_session_is_active() {
        let session = SessionState::new(config(), UnixMillis(100_000));
        assert!(session.is_active());
        assert_eq!(session.pre_hooks(), 0);
        assert_eq!(session.post_hooks(), 0);
        assert_eq!(session.denials(), 0);
        assert!(session.skill_digest().is_none());
    }

    #[test]
    fn hook_counts_accumulate() {
        let mut session = SessionState::new(config(), UnixMillis(100_000));
        session.record_pre_hook();
        session.record_pre_hook();
        session.record_post_hook();
        session.record_denial();
        assert_eq!(session.pre_hooks(), 2);
        assert_eq!(session.post_hooks(), 1);
        assert_eq!(session.denials(), 1);
    }

    #[test]
    fn end_deactivates_session() {
        let mut session = SessionState::new(config(), UnixMillis(100_000));
        session.end();
        assert!(!session.is_active());
    }

    #[test]
    fn headless_config_propagates() {
        let cfg = SessionConfig::new(workstation(), vec![1000], true);
        assert!(cfg.headless());
        let cfg2 = SessionConfig::new(workstation(), vec![1000], false);
        assert!(!cfg2.headless());
    }

    #[test]
    fn skill_digest_is_set_once() {
        let mut session = SessionState::new(config(), UnixMillis(100_000));
        let d = Sha256Digest::from_bytes([7; 32]);
        session.set_skill_digest(d.clone());
        assert_eq!(session.skill_digest(), Some(&d));
    }
}
