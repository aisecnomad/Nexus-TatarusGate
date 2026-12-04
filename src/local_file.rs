//! Descriptor-based opening of local Phase 0 artifacts.

use std::fs::{File, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Result, ensure};
use rustix::fs::{Mode, OFlags, open};

/// Open a regular file for reading. Parent directories must be operator-controlled.
pub fn open_read(path: &Path) -> Result<File> {
    let (file, _) = open_regular(path, OFlags::RDONLY, Mode::empty())?;
    Ok(file)
}

pub(crate) fn open_journal(path: &Path, create: bool) -> Result<File> {
    let mut flags = OFlags::RDWR | OFlags::APPEND;
    if create {
        flags |= OFlags::CREATE;
    }
    let (file, metadata) = open_regular(path, flags, Mode::RUSR | Mode::WUSR)?;
    ensure!(
        metadata.nlink() == 1,
        "journal must have exactly one filesystem link"
    );
    Ok(file)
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
