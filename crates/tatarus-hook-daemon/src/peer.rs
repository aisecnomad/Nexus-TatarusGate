//! Unix socket peer credential verification.
//!
//! On Linux the daemon uses `SO_PEERCRED` to learn the UID, GID and
//! PID of the connecting process. The daemon accepts connections only
//! from processes whose UID matches a configured allowlist.

use serde::{Deserialize, Serialize};

/// Credential obtained from `SO_PEERCRED` on a connected Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCredential {
    /// The process ID of the peer.
    pub pid: u32,
    /// The effective user ID of the peer.
    pub uid: u32,
    /// The effective group ID of the peer.
    pub gid: u32,
}

/// Why a peer was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerVerifyError {
    /// The peer's UID is not in the allowed set.
    #[error("uid {uid} is not in the allowed set")]
    UidNotAllowed {
        /// The rejected UID.
        uid: u32,
    },
    /// The peer's PID is 0 (kernel or init), which is never allowed.
    #[error("pid 0 is never allowed")]
    KernelPid,
}

/// Checks whether a peer credential is acceptable.
///
/// Returns `Ok(())` if the peer's UID is in `allowed_uids` and the PID
/// is nonzero. The GID is recorded but not checked here; policy may
/// restrict it separately.
pub fn verify_peer(cred: &PeerCredential, allowed_uids: &[u32]) -> Result<(), PeerVerifyError> {
    if cred.pid == 0 {
        return Err(PeerVerifyError::KernelPid);
    }
    if !allowed_uids.contains(&cred.uid) {
        return Err(PeerVerifyError::UidNotAllowed { uid: cred.uid });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowed_uid_passes() {
        let cred = PeerCredential {
            pid: 1234,
            uid: 1000,
            gid: 1000,
        };
        assert!(verify_peer(&cred, &[1000, 1001]).is_ok());
    }

    #[test]
    fn disallowed_uid_is_rejected() {
        let cred = PeerCredential {
            pid: 1234,
            uid: 9999,
            gid: 1000,
        };
        let err = verify_peer(&cred, &[1000, 1001]).unwrap_err();
        assert!(matches!(err, PeerVerifyError::UidNotAllowed { uid: 9999 }));
    }

    #[test]
    fn pid_zero_is_always_rejected() {
        let cred = PeerCredential {
            pid: 0,
            uid: 1000,
            gid: 1000,
        };
        let err = verify_peer(&cred, &[1000]).unwrap_err();
        assert!(matches!(err, PeerVerifyError::KernelPid));
    }

    #[test]
    fn empty_allowlist_rejects_everyone() {
        let cred = PeerCredential {
            pid: 1234,
            uid: 0,
            gid: 0,
        };
        assert!(verify_peer(&cred, &[]).is_err());
    }

    #[test]
    fn root_uid_is_allowed_when_listed() {
        let cred = PeerCredential {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        assert!(verify_peer(&cred, &[0]).is_ok());
    }
}
