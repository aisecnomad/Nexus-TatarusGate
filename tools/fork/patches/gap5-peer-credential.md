# Gap 5: Peer Credential on Unix Socket

## Problem

The gateway dials the Engine's Unix socket without a peer-credential
check. Any process on the host that can connect to the socket can pose
as the Engine. This breaks the trust boundary between the data plane
(gateway) and the control plane (Engine).

## Security invariant

After connecting to the Engine's Unix socket, the gateway verifies the
peer's uid/gid matches the expected Engine identity. A connection from
any other identity is refused before any data is exchanged.

## Patch location (estimated)

- The Unix socket client in the Engine communication path — after
  `connect()`, before any read/write

## Implementation sketch

```rust
use std::os::unix::net::UnixStream;

#[cfg(target_os = "linux")]
fn verify_peer_credentials(stream: &UnixStream, expected_uid: u32) -> Result<(), Error> {
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return Err(Error::PeerCredentialUnavailable(
            std::io::Error::last_os_error(),
        ));
    }

    if cred.uid != expected_uid {
        return Err(Error::PeerCredentialMismatch {
            expected: expected_uid,
            actual: cred.uid,
        });
    }

    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_peer_credentials(stream: &UnixStream, expected_uid: u32) -> Result<(), Error> {
    // macOS uses LOCAL_PEERCRED / xucred
    use std::os::unix::io::AsRawFd;

    let fd = stream.as_raw_fd();
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;

    let ret = unsafe {
        libc::getsockopt(
            fd,
            0, // SOL_LOCAL
            1, // LOCAL_PEERCRED
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };

    if ret != 0 {
        return Err(Error::PeerCredentialUnavailable(
            std::io::Error::last_os_error(),
        ));
    }

    if cred.cr_uid != expected_uid {
        return Err(Error::PeerCredentialMismatch {
            expected: expected_uid,
            actual: cred.cr_uid,
        });
    }

    Ok(())
}
```

### Configuration

The expected Engine uid is configured at startup, not discovered at
runtime:

```toml
[engine]
socket = "/run/tatarusgate/engine.sock"
expected_uid = 1001  # The uid the Engine process runs as
```

## Test vectors

1. Same uid — connection accepted
2. Different uid — connection refused before data exchange
3. SO_PEERCRED unavailable (non-Unix) — connection refused (fail closed)
4. Root uid (0) — connection accepted only if explicitly configured

## Files touched

1 file, within the 20-file budget.
