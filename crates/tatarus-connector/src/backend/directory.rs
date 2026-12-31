//! Both durable files belong to the same exclusively locked directory. A
//! replacement of its configured path must never redirect a write or cleanup.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, mkdirat, open, openat, statat};

#[derive(Debug)]
pub(super) struct StoreDir {
    pub(super) file: File,
    path: PathBuf,
    owner: u32,
}

impl StoreDir {
    pub(super) fn open(path: &Path, owner: u32, create: bool) -> io::Result<Self> {
        // A trailing slash or "." would make O_NOFOLLOW follow the last link.
        let path: PathBuf = path.components().collect();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let file = if create {
            let name = path
                .file_name()
                .ok_or_else(|| io::Error::other("missing store name"))?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent = File::from(open(parent, flags, Mode::empty())?);
            mkdirat(&parent, name, Mode::RWXU)?;
            let file = File::from(openat(&parent, name, flags, Mode::empty())?);
            parent.sync_all()?;
            file
        } else {
            File::from(open(&path, flags, Mode::empty())?)
        };
        let dir = Self { file, path, owner };
        dir.check()?;
        Ok(dir)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        let current = fs::symlink_metadata(&self.path)?;
        let held = self.file.metadata()?;
        if !current.is_dir()
            || current.dev() != held.dev()
            || current.ino() != held.ino()
            || held.uid() != self.owner
            || held.mode() & 0o077 != 0
        {
            return Err(io::Error::other(
                "store directory changed or is not private",
            ));
        }
        Ok(())
    }

    pub(super) fn inspect(&self, name: &str) -> io::Result<Option<Stat>> {
        match statat(&self.file, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(meta) => Ok(Some(meta)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    // Names are fixed, single-component constants. Never open a FIFO or
    // controlling terminal while recovering the store, even after a swap.
    pub(super) fn open_file(&self, name: &str, flags: OFlags) -> io::Result<File> {
        self.check()?;
        Ok(File::from(openat(
            &self.file,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            if flags.contains(OFlags::CREATE) {
                Mode::RUSR | Mode::WUSR
            } else {
                Mode::empty()
            },
        )?))
    }

    pub(super) fn check_file(&self, name: &str, file: &File) -> io::Result<u64> {
        let current = statat(&self.file, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let held = fstat(file)?;
        if current.st_dev != held.st_dev
            || current.st_ino != held.st_ino
            || FileType::from_raw_mode(held.st_mode) != FileType::RegularFile
            || held.st_nlink != 1
            || held.st_uid != self.owner
            || held.st_mode & 0o077 != 0
        {
            return Err(io::Error::other("store file changed or is not private"));
        }
        u64::try_from(held.st_size).map_err(io::Error::other)
    }

    pub(super) fn read_file(&self, name: &str, max_bytes: u64) -> io::Result<Option<(File, u64)>> {
        self.check()?;
        let Some(before) = self.inspect(name)? else {
            return Ok(None);
        };
        if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
            return Err(io::Error::other("expected regular store file"));
        }
        let file = self.open_file(name, OFlags::RDONLY)?;
        let held = fstat(&file)?;
        let len = self.check_file(name, &file)?;
        if before.st_dev != held.st_dev || before.st_ino != held.st_ino || len > max_bytes {
            return Err(io::Error::other(
                "store file changed while opening or exceeds size limit",
            ));
        }
        Ok(Some((file, len)))
    }
}
