//! Read a PKCS#11 user PIN from a private file.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{Mode, OFlags, open};
use zeroize::Zeroizing;

/// Why a PIN file was refused.
#[derive(Debug, thiserror::Error)]
pub enum PinError {
    /// The path is missing, a symlink, or not a regular file.
    #[error("the PIN file is missing, a symbolic link, or not a regular file")]
    NotPlain,
    /// Group or others can read or write the file.
    #[error("the PIN file is accessible to group or others")]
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
/// The file must be a regular file that group and others cannot read or
/// write. A trailing newline is stripped. The returned buffer is zeroized on
/// drop.
///
/// # Errors
/// Returns [`PinError`] when the file is missing, a symlink, too open, empty
/// or longer than 255 bytes.
pub fn read_pin_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, PinError> {
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| PinError::NotPlain)?;
    let mut file = File::from(fd);
    let meta = file.metadata().map_err(|_| PinError::Io)?;
    if !meta.is_file() {
        return Err(PinError::NotPlain);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(PinError::InsecurePermissions);
    }
    // Capacity covers the bounded read, so the PIN is not copied into a
    // larger buffer that drop would leave unwiped.
    let mut buf = Zeroizing::new(Vec::with_capacity(257));
    file.by_ref()
        .take(257)
        .read_to_end(&mut buf)
        .map_err(|_| PinError::Io)?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.is_empty() || buf.len() > 255 {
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
        assert!(matches!(read_pin_file(dir.path()), Err(PinError::NotPlain)));
        assert!(matches!(
            read_pin_file(&dir.path().join("missing")),
            Err(PinError::NotPlain)
        ));
    }
}
