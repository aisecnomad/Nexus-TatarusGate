//! One approval ceremony on an owner-only Unix socket. The caller bounds
//! the whole exchange with a single deadline and drops it on any error.
//! Never unlink a pre-existing or subsequently replaced directory entry.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use anyhow::{Result, anyhow, ensure};
use serde::de::DeserializeOwned;
use serde_json::Value;
use tatarus_canon::{Limits, parse_as};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

// Bytes of JSON, excluding the mandatory one-byte LF terminator.
const FRAME_LIMIT: usize = 64 * 1024;
const LIMITS: Limits = Limits {
    max_bytes: FRAME_LIMIT,
    ..Limits::DEFAULT
};

pub(super) struct Control(UnixStream);

pub(super) fn private_directory(dir: &Path, owner: u32) -> Result<(u64, u64)> {
    use std::path::{Component, PathBuf};

    // A relative path hides ancestors of the working directory from the
    // ownership check below. The socket directory must name its full path.
    ensure!(dir.is_absolute(), "approval directory must be absolute");
    // Remove trailing separators before lstat so a symlink with a trailing
    // slash cannot be mistaken for the private directory it points to, and
    // refuse parent-traversal segments.
    let mut path = PathBuf::new();
    for component in dir.components() {
        ensure!(
            !matches!(component, Component::ParentDir),
            "approval directory must not contain '..'"
        );
        path.push(component);
    }
    let meta = fs::symlink_metadata(&path)?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o7777 == 0o700 && meta.uid() == owner,
        "approval directory must belong to the process user and have mode 0700"
    );
    let mut ancestor = path.parent();
    while let Some(current) = ancestor {
        if current.as_os_str().is_empty() {
            break;
        }
        let ameta = fs::symlink_metadata(current)?;
        ensure!(
            ameta.is_dir(),
            "approval directory ancestor is not a directory"
        );
        let auid = ameta.uid();
        ensure!(
            auid == 0 || auid == owner,
            "approval directory ancestor has untrusted owner"
        );
        let amode = ameta.mode();
        let sticky = amode & 0o1000 != 0;
        let other_writable = amode & 0o002 != 0;
        let group_writable = amode & 0o020 != 0;
        ensure!(
            !((other_writable || (group_writable && auid != owner)) && !(sticky && auid == 0)),
            "approval directory ancestor is writable by other accounts without sticky bit"
        );
        ancestor = current.parent();
    }
    Ok((meta.dev(), meta.ino()))
}

fn require_peer(peer: u32, owner: u32) -> Result<()> {
    ensure!(peer == owner, "approval peer identity refused");
    Ok(())
}

impl Control {
    pub(super) async fn accept(dir: &Path) -> Result<Self> {
        let owner = rustix::process::geteuid().as_raw();
        let identity = private_directory(dir, owner)?;
        let path = dir.join("approval.sock");
        // bind is exclusive. A stale socket requires a fresh directory.
        let listener = UnixListener::bind(&path)?;
        let socket = fs::symlink_metadata(&path)?;
        ensure!(
            private_directory(dir, owner)? == identity
                && socket.file_type().is_socket()
                && socket.uid() == owner,
            "approval socket identity changed"
        );
        let (stream, _) = listener.accept().await?;
        drop(listener);
        ensure!(
            private_directory(dir, owner)? == identity,
            "approval directory changed"
        );
        Self::checked(stream)
    }

    pub(super) fn checked(stream: UnixStream) -> Result<Self> {
        require_peer(
            stream.peer_cred()?.uid(),
            rustix::process::geteuid().as_raw(),
        )?;
        Ok(Self(stream))
    }

    pub(super) async fn receive<T: DeserializeOwned>(&mut self) -> Result<T> {
        read_frame(&mut self.0).await
    }

    pub(super) async fn send(&mut self, message: &Value) -> Result<()> {
        let frame = encode(message)?;
        self.0.write_all(&frame).await?;
        Ok(())
    }
}

async fn read_frame<T: DeserializeOwned>(input: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    // A buffered line reader could fetch the next stage's response before
    // the host has sent its challenge. Consume exactly one LF-terminated frame.
    let mut bytes = Zeroizing::new(Vec::with_capacity(FRAME_LIMIT));
    loop {
        let byte = input.read_u8().await?;
        if byte == b'\n' {
            break;
        }
        ensure!(bytes.len() < FRAME_LIMIT, "approval frame too large");
        bytes.push(byte);
    }
    parse_as(&bytes, &LIMITS).map_err(|_| anyhow!("invalid approval frame"))
}

fn encode(message: &Value) -> Result<Zeroizing<Vec<u8>>> {
    // Serialize into a fixed-size slice so an oversized response cannot
    // allocate an unbounded string or leave a partial message on the wire.
    // Reserve the LF before writing so no payload allocation is displaced.
    let mut bytes = Zeroizing::new(Vec::with_capacity(FRAME_LIMIT + 1));
    bytes.resize(FRAME_LIMIT, 0_u8);
    let mut output = bytes.as_mut_slice();
    serde_json::to_writer(&mut output, message)
        .map_err(|_| anyhow!("invalid approval response"))?;
    let used = FRAME_LIMIT.saturating_sub(output.len());
    bytes.truncate(used);
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Cursor;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn private_directory_and_peer_require_the_expected_identity() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("approval");
        let owner = rustix::process::geteuid().as_raw();
        let other = owner ^ 1;
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        // Some container sandboxes present / or /tmp as owned by an unmapped
        // UID. The guard must refuse that host even for our private child.
        let trusted_ancestors = temp.path().ancestors().skip(1).all(|ancestor| {
            let uid = fs::symlink_metadata(ancestor).unwrap().uid();
            uid == 0 || uid == owner
        });
        if trusted_ancestors {
            assert!(private_directory(&dir, owner).is_ok());
        } else {
            assert!(
                private_directory(&dir, owner)
                    .unwrap_err()
                    .to_string()
                    .contains("ancestor has untrusted owner")
            );
        }
        assert!(private_directory(&dir, other).is_err());
        assert!(require_peer(owner, owner).is_ok());
        assert!(require_peer(other, owner).is_err());
        let link = temp.path().join("link");
        symlink(&dir, &link).unwrap();
        assert!(private_directory(&link, owner).is_err());
        assert!(private_directory(&link.join(""), owner).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(private_directory(&dir, owner).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(private_directory(&dir.join("..").join("approval"), owner).is_err());
        let parent = temp.path().join("writable-parent");
        fs::create_dir(&parent).unwrap();
        let nested = parent.join("approval");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(private_directory(&nested, owner).is_err());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        if trusted_ancestors {
            assert!(private_directory(&nested, owner).is_ok());
        } else {
            assert!(private_directory(&nested, owner).is_err());
        }
    }

    #[test]
    fn relative_private_directory_cannot_hide_unchecked_ancestors() {
        let temp = tempfile::tempdir_in(".").unwrap();
        let owner = rustix::process::geteuid().as_raw();
        let absolute = temp.path().join("approval");
        fs::create_dir(&absolute).unwrap();
        fs::set_permissions(&absolute, fs::Permissions::from_mode(0o700)).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let relative = absolute.strip_prefix(cwd).unwrap();
        assert!(!relative.is_absolute());
        assert!(
            private_directory(relative, owner)
                .unwrap_err()
                .to_string()
                .contains("must be absolute")
        );
    }

    #[tokio::test]
    async fn reads_one_frame_without_consuming_the_following_message() {
        let mut input = Cursor::new(b"true\nfalse\n");
        assert!(read_frame::<bool>(&mut input).await.unwrap());
        assert_eq!(input.position(), 5);
        assert!(!read_frame::<bool>(&mut input).await.unwrap());
        assert!(read_frame::<bool>(&mut input).await.is_err());
    }

    #[tokio::test]
    async fn refuses_malformed_frames_without_echoing_the_input() {
        for frame in [
            "{\"secret\":1,\"secret\":2}\n",
            "\"secret\"",
            "\"secret\" true\n",
            "\n",
        ] {
            let mut input = Cursor::new(frame.as_bytes());
            let error = read_frame::<Value>(&mut input).await.unwrap_err();
            assert!(!format!("{error:#}").contains("secret"));
        }
    }

    #[tokio::test]
    async fn both_directions_bound_the_json_before_the_terminator() {
        let exact = Value::String("a".repeat(FRAME_LIMIT - 2));
        let mut input = Cursor::new(encode(&exact).unwrap().to_vec());
        assert_eq!(read_frame::<Value>(&mut input).await.unwrap(), exact);
        let large = Value::String("a".repeat(FRAME_LIMIT - 1));
        assert!(encode(&large).is_err());
        let mut input = Cursor::new(format!("{large}\n").into_bytes());
        let error = read_frame::<Value>(&mut input).await.unwrap_err();
        assert_eq!(error.to_string(), "approval frame too large");
    }
}
