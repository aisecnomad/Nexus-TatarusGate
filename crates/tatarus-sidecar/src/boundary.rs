//! Boundary condition verification.
//!
//! A sidecar qualifies as a boundary enforcement point only when all
//! three conditions are met. [`check_boundary_conditions`] combines three
//! answers into a verdict; [`check_runtime`] obtains the answers from what
//! the process can observe at start, and `serve` refuses to run when any is
//! negative.
//!
//! What the process can observe is limited, and the limits are these.
//!
//! - **Separate identity** is checked as users: the process runs as the
//!   configured sidecar uid and that uid is not the agent's. Whether the
//!   agent can become that user is a property of the pod (no `setuid`
//!   binaries, no shared credentials), which the admission policy in
//!   `deploy/sidecar/identity` enforces and this process cannot see. The
//!   SPIFFE ID itself is checked where it is used, at the mTLS handshake.
//! - **Exclusive credentials** is checked as a directory: the credential
//!   directory exists, is mode `0700`, and belongs to the sidecar uid.
//!   Whether another copy of the credentials exists elsewhere in the pod is
//!   not knowable from inside the sidecar container.
//! - **Network isolation** is checked as a digest: the ruleset file the init
//!   container applied and recorded has the SHA-256 of the ruleset this
//!   configuration renders. The sidecar runs without `NET_ADMIN`, so it
//!   cannot read the kernel's netfilter state and cannot see whether the
//!   file was in fact applied, or whether something changed the rules after.
//!   That evidence is the init container's exit status and the cluster's
//!   admission policy, not this check.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tatarus_core::Sha256Digest;

/// The largest ruleset file read when checking network isolation.
pub const MAX_RULESET_BYTES: u64 = 1 << 20;

/// One of the three conditions for boundary status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BoundaryCondition {
    /// The sidecar runs in a separate container with its own identity.
    SeparateIdentity,
    /// Network policy ensures the agent can only reach the sidecar.
    NetworkIsolation,
    /// The sidecar holds the only credentials that reach external
    /// services.
    ExclusiveCredentials,
}

/// The result of checking boundary conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryVerdict {
    /// Which conditions are met.
    met: Vec<BoundaryCondition>,
    /// Which conditions are not met.
    unmet: Vec<BoundaryCondition>,
}

impl BoundaryVerdict {
    /// Whether all three boundary conditions are met.
    #[must_use]
    pub fn is_boundary(&self) -> bool {
        self.unmet.is_empty()
            && self.met.contains(&BoundaryCondition::SeparateIdentity)
            && self.met.contains(&BoundaryCondition::NetworkIsolation)
            && self.met.contains(&BoundaryCondition::ExclusiveCredentials)
    }

    /// Conditions that are met.
    #[must_use]
    pub fn met(&self) -> &[BoundaryCondition] {
        &self.met
    }

    /// Conditions that are not met.
    #[must_use]
    pub fn unmet(&self) -> &[BoundaryCondition] {
        &self.unmet
    }
}

/// Checks the three boundary conditions.
///
/// `separate_identity`: whether the sidecar has its own SPIFFE ID
/// distinct from the agent's.
///
/// `network_isolated`: whether network policy blocks direct agent
/// egress (checked by the controller; the sidecar trusts the input).
///
/// `exclusive_credentials`: whether the sidecar is the only holder
/// of external service credentials.
#[must_use]
pub fn check_boundary_conditions(
    separate_identity: bool,
    network_isolated: bool,
    exclusive_credentials: bool,
) -> BoundaryVerdict {
    let mut met = Vec::new();
    let mut unmet = Vec::new();

    if separate_identity {
        met.push(BoundaryCondition::SeparateIdentity);
    } else {
        unmet.push(BoundaryCondition::SeparateIdentity);
    }

    if network_isolated {
        met.push(BoundaryCondition::NetworkIsolation);
    } else {
        unmet.push(BoundaryCondition::NetworkIsolation);
    }

    if exclusive_credentials {
        met.push(BoundaryCondition::ExclusiveCredentials);
    } else {
        unmet.push(BoundaryCondition::ExclusiveCredentials);
    }

    BoundaryVerdict { met, unmet }
}

/// What the runtime check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryProbe<'a> {
    /// The effective user this process runs as.
    pub process_uid: u32,
    /// The user the sidecar is configured to run as.
    pub sidecar_uid: u32,
    /// The user the agent runs as.
    pub agent_uid: u32,
    /// Whether the deployment claims the sidecar holds the only credentials.
    /// A deployment that does not claim it fails the third condition without
    /// looking at the directory.
    pub exclusive_credentials: bool,
    /// The directory the sidecar's credentials live in.
    pub credential_dir: &'a Path,
    /// The ruleset file the init container applied and left behind.
    pub ruleset_path: &'a Path,
    /// The SHA-256 of the ruleset this configuration renders.
    pub expected_ruleset: &'a Sha256Digest,
}

/// One condition that the runtime check found unmet, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryFailure {
    /// The unmet condition.
    pub condition: BoundaryCondition,
    /// What was observed, for the operator. Never includes file contents.
    pub detail: String,
}

/// The result of [`check_runtime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryReport {
    verdict: BoundaryVerdict,
    failures: Vec<BoundaryFailure>,
}

impl BoundaryReport {
    /// The verdict over the three conditions.
    #[must_use]
    pub fn verdict(&self) -> &BoundaryVerdict {
        &self.verdict
    }

    /// Why each unmet condition is unmet, in condition order.
    #[must_use]
    pub fn failures(&self) -> &[BoundaryFailure] {
        &self.failures
    }

    /// Whether all three conditions are met.
    #[must_use]
    pub fn is_boundary(&self) -> bool {
        self.verdict.is_boundary()
    }
}

/// Checks the three conditions against what the process can observe. See the
/// module documentation for what each check does and does not establish.
#[must_use]
pub fn check_runtime(probe: &BoundaryProbe<'_>) -> BoundaryReport {
    let mut failures = Vec::new();

    let separate_identity = match check_identity(probe) {
        Ok(()) => true,
        Err(detail) => {
            failures.push(BoundaryFailure {
                condition: BoundaryCondition::SeparateIdentity,
                detail,
            });
            false
        }
    };
    let network_isolated = match check_ruleset(probe.ruleset_path, probe.expected_ruleset) {
        Ok(()) => true,
        Err(detail) => {
            failures.push(BoundaryFailure {
                condition: BoundaryCondition::NetworkIsolation,
                detail,
            });
            false
        }
    };
    let exclusive_credentials = match check_credentials(probe) {
        Ok(()) => true,
        Err(detail) => {
            failures.push(BoundaryFailure {
                condition: BoundaryCondition::ExclusiveCredentials,
                detail,
            });
            false
        }
    };

    BoundaryReport {
        verdict: check_boundary_conditions(
            separate_identity,
            network_isolated,
            exclusive_credentials,
        ),
        failures,
    }
}

fn check_identity(probe: &BoundaryProbe<'_>) -> Result<(), String> {
    if probe.process_uid != probe.sidecar_uid {
        return Err(format!(
            "the process runs as uid {} and the sidecar is configured as uid {}",
            probe.process_uid, probe.sidecar_uid
        ));
    }
    if probe.sidecar_uid == probe.agent_uid {
        return Err(format!(
            "the sidecar and the agent are the same uid {}",
            probe.sidecar_uid
        ));
    }
    Ok(())
}

fn check_credentials(probe: &BoundaryProbe<'_>) -> Result<(), String> {
    if !probe.exclusive_credentials {
        return Err("the configuration does not claim exclusive credentials".to_owned());
    }
    let path = probe.credential_dir;
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    let mode = metadata.mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "{} has mode {mode:04o}; the credential directory must be 0700",
            path.display()
        ));
    }
    if metadata.uid() != probe.sidecar_uid {
        return Err(format!(
            "{} belongs to uid {} and not to the sidecar uid {}",
            path.display(),
            metadata.uid(),
            probe.sidecar_uid
        ));
    }
    Ok(())
}

fn check_ruleset(path: &Path, expected: &Sha256Digest) -> Result<(), String> {
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(|error| format!("{} cannot be opened: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if metadata.len() > MAX_RULESET_BYTES {
        return Err(format!(
            "{} is larger than {MAX_RULESET_BYTES} bytes",
            path.display()
        ));
    }
    let mut contents = Vec::new();
    file.take(MAX_RULESET_BYTES.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(|error| format!("{} cannot be read: {error}", path.display()))?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) > MAX_RULESET_BYTES {
        return Err(format!(
            "{} is larger than {MAX_RULESET_BYTES} bytes",
            path.display()
        ));
    }
    let actual = tatarus_crypto::sha256(&contents);
    if &actual != expected {
        return Err(format!(
            "{} has SHA-256 {actual} and the rendered ruleset has {expected}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_conditions_met_is_boundary() {
        let verdict = check_boundary_conditions(true, true, true);
        assert!(verdict.is_boundary());
        assert_eq!(verdict.met().len(), 3);
        assert!(verdict.unmet().is_empty());
    }

    #[test]
    fn missing_one_condition_is_not_boundary() {
        let verdict = check_boundary_conditions(true, false, true);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.unmet(), &[BoundaryCondition::NetworkIsolation]);
    }

    #[test]
    fn no_conditions_met() {
        let verdict = check_boundary_conditions(false, false, false);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.unmet().len(), 3);
    }

    #[test]
    fn only_identity_met() {
        let verdict = check_boundary_conditions(true, false, false);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.met(), &[BoundaryCondition::SeparateIdentity]);
        assert_eq!(verdict.unmet().len(), 2);
    }

    // --- Adversarial: exhaustive 8 combinations ---

    #[test]
    fn exhaustive_boundary_combinations() {
        let cases: &[(bool, bool, bool, bool)] = &[
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (true, true, false, false),
            (true, false, true, false),
            (false, true, true, false),
            (true, true, true, true),
        ];
        for &(id, net, cred, expect_boundary) in cases {
            let v = check_boundary_conditions(id, net, cred);
            assert_eq!(
                v.is_boundary(),
                expect_boundary,
                "({id}, {net}, {cred}) => expected boundary={expect_boundary}",
            );
            if expect_boundary {
                assert!(v.unmet().is_empty());
                assert_eq!(v.met().len(), 3);
            } else {
                assert!(!v.unmet().is_empty());
            }
        }
    }

    #[test]
    fn missing_only_credentials_is_not_boundary() {
        let v = check_boundary_conditions(true, true, false);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::ExclusiveCredentials]);
    }

    #[test]
    fn missing_only_network_is_not_boundary() {
        let v = check_boundary_conditions(true, false, true);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::NetworkIsolation]);
    }

    #[test]
    fn missing_only_identity_is_not_boundary() {
        let v = check_boundary_conditions(false, true, true);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::SeparateIdentity]);
    }
}
