//! Descriptor-based opening of local Phase 0 artifacts.

use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Result, ensure};
use rustix::fs::{Mode, OFlags, open};
use rustix::process::geteuid;

/// Open a regular file for reading. Parent directories must be operator-controlled.
pub fn open_read(path: &Path) -> Result<File> {
    let (file, _) = open_regular(path, OFlags::RDONLY, Mode::empty())?;
    Ok(file)
}

/// Open a regular file owned by the current account and protected from other writers.
pub fn open_trusted_read(path: &Path) -> Result<File> {
    let (file, metadata) = open_regular(path, OFlags::RDONLY, Mode::empty())?;
    require_operator_control(&metadata)?;
    Ok(file)
}

/// Open a regular file for reading that only its owner may use: owned by the current account
/// and not readable, writable or executable by group or other.
///
/// A secret key is read through this and a public key through [`open_trusted_read`]: a public
/// key may be published, and a secret key that another account can read is a key that account can
/// use.
pub fn open_private_read(path: &Path) -> Result<File> {
    let (file, metadata) = open_regular(path, OFlags::RDONLY, Mode::empty())?;
    require_operator_control(&metadata)?;
    ensure!(
        metadata.mode() & 0o077 == 0,
        "a private file must not be accessible to group or other"
    );
    Ok(file)
}

pub(crate) fn open_journal(path: &Path, create: bool) -> Result<File> {
    let mut flags = OFlags::RDWR | OFlags::APPEND;
    if create {
        flags |= OFlags::CREATE;
    }
    let (file, metadata) = open_regular(path, flags, Mode::RUSR | Mode::WUSR)?;
    require_operator_control(&metadata)?;
    ensure!(
        metadata.nlink() == 1,
        "journal must have exactly one filesystem link"
    );
    Ok(file)
}

fn require_operator_control(metadata: &Metadata) -> Result<()> {
    ensure!(
        metadata.uid() == geteuid().as_raw() && metadata.mode() & 0o022 == 0,
        "file must be owned by the current account and protected from group and other writes"
    );
    Ok(())
}

pub(crate) fn sync_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn open_regular(path: &Path, flags: OFlags, mode: Mode) -> Result<(File, Metadata)> {
    // The descriptor check avoids a race between inspecting a path and opening it.
    // NONBLOCK lets us inspect a FIFO even if no writer has opened it.
    let file = File::from(open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        mode,
    )?);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "expected a regular file");
    Ok((file, metadata))
}
