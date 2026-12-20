//! Read a PKCS#11 user PIN from a private file.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

const MAX_PIN_BYTES: usize = 255;
// A trailing CRLF is optional. Read one extra byte to detect truncation.
const READ_LIMIT: usize = MAX_PIN_BYTES + 2 + 1;

/// Why a PIN file was refused.
#[derive(Debug, thiserror::Error)]
pub enum PinError {
    /// The path is missing or does not name a regular file with a single link.
    #[error("the PIN file must be a regular file with one link, opened without following symlinks")]
    NotPlain,
    /// The file belongs to another account or grants group or other access.
    #[error("the PIN file must be private and owned by the service or root")]
    InsecurePermissions,
    /// The file is empty or longer than a PKCS#11 PIN can be.
    #[error("the PIN file is empty or longer than 255 bytes")]
    InvalidLength,
    /// The operating system refused the read.
    #[error("the PIN file could not be read")]
    Io,
}

/// Reads a PIN from `path`.
///
/// The open uses `O_NOFOLLOW`, so a symlink is refused rather than followed.
/// The file must be regular, singly linked and private to the service account
/// or root. A trailing newline is stripped. The buffer is zeroized on drop.
///
/// # Errors
/// Returns [`PinError`] when the file is missing, a symlink, too open, empty
/// or longer than 255 bytes.
pub fn read_pin_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, PinError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| PinError::NotPlain)?;
    let mut file = File::from(fd);
    let meta = file.metadata().map_err(|_| PinError::Io)?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(PinError::NotPlain);
    }
    if meta.mode() & 0o077 != 0 || !crate::manager::owned_by_root_or_self(meta.uid()) {
        return Err(PinError::InsecurePermissions);
    }
    // Read into a fixed-size zeroized array so an oversized file never
    // triggers a Vec reallocation that would leave an unwiped heap copy.
    let mut fixed = Zeroizing::new([0u8; READ_LIMIT]);
    let mut len = 0usize;
    while let Some(slot) = fixed.get_mut(len..) {
        if slot.is_empty() {
            break;
        }
        match file.read(slot) {
            Ok(0) => break,
            Ok(n) => len = len.saturating_add(n),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(PinError::Io),
        }
    }
    let slice = fixed.get(..len).ok_or(PinError::Io)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(len));
    buf.extend_from_slice(slice);
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.is_empty() || buf.len() > MAX_PIN_BYTES {
        return Err(PinError::InvalidLength);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{PinError, read_pin_file};

    fn pin_file(contents: &[u8], mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pin");
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        (dir, path)
    }

    #[test]
    fn a_line_ending_is_stripped_and_nothing_else() {
        for (contents, expected) in [
            (&b"123456"[..], &b"123456"[..]),
            (b"123456\n", b"123456"),
            (b"123456\r\n", b"123456"),
            (b"123 456\n", b"123 456"),
            (b"12\r3456", b"12\r3456"),
        ] {
            let (_dir, path) = pin_file(contents, 0o600);
            assert_eq!(read_pin_file(&path).unwrap().as_slice(), expected);
        }
        let longest = vec![b'7'; 255];
        let (_dir, path) = pin_file(&[longest.as_slice(), b"\r\n"].concat(), 0o400);
        assert_eq!(read_pin_file(&path).unwrap().as_slice(), longest.as_slice());
    }

    #[test]
    fn an_empty_or_over_long_pin_is_refused() {
        for contents in [&b""[..], b"\n", b"\r\n"] {
            let (_dir, path) = pin_file(contents, 0o600);
            assert!(matches!(read_pin_file(&path), Err(PinError::InvalidLength)));
        }
        for len in [256_usize, 257, 258, 4096] {
            let (_dir, path) = pin_file(&vec![b'7'; len], 0o600);
            assert!(
                matches!(read_pin_file(&path), Err(PinError::InvalidLength)),
                "{len}"
            );
        }
        let (_dir, path) = pin_file(&[&[b'7'; 255][..], b"\r\nmore"].concat(), 0o600);
        assert!(matches!(read_pin_file(&path), Err(PinError::InvalidLength)));
    }

    #[test]
    fn a_named_pipe_is_refused_without_waiting_for_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe");
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let (sender, outcome) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let refused = matches!(read_pin_file(&path), Err(PinError::NotPlain));
            let _sent = sender.send(refused);
        });
        assert!(
            outcome
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap()
        );
    }

    #[test]
    fn a_file_others_can_reach_a_link_or_a_directory_is_refused() {
        for mode in [0o640, 0o604, 0o660, 0o644] {
            let (_dir, path) = pin_file(b"123456", mode);
            assert!(
                matches!(read_pin_file(&path), Err(PinError::InsecurePermissions)),
                "{mode:o}"
            );
        }
        let (dir, path) = pin_file(b"123456", 0o600);
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(matches!(read_pin_file(&link), Err(PinError::NotPlain)));
        std::fs::hard_link(&path, dir.path().join("alias")).unwrap();
        assert!(matches!(read_pin_file(&path), Err(PinError::NotPlain)));
        assert!(matches!(read_pin_file(dir.path()), Err(PinError::NotPlain)));
        assert!(matches!(
            read_pin_file(&dir.path().join("missing")),
            Err(PinError::NotPlain)
        ));
    }
}
