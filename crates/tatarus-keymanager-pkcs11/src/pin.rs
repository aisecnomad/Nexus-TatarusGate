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
