//! The files a replica starts from, and the checks each passes before what it
//! says is used.
//!
//! A file is opened once and checked on the open handle, so a check describes
//! the bytes that are then read and not whatever the path names a moment
//! later. Every read is bounded.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

/// The largest trust-roots document or access policy a replica reads. Each
/// is a few kilobytes.
pub const MAX_FILE_BYTES: u64 = 1 << 20;

/// Why a file or directory was refused.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// The operating system refused.
    #[error("{}: {source}", .path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// What the operating system said.
        source: io::Error,
    },
    /// The path names something other than a regular file.
    #[error("{} is not a regular file", .path.display())]
    NotRegular {
        /// The path.
        path: PathBuf,
    },
    /// The file is larger than its reader accepts.
    #[error("{} is larger than {limit} bytes", .path.display())]
    TooLarge {
        /// The path.
        path: PathBuf,
        /// The most its reader accepts.
        limit: u64,
    },
    /// The path names something other than a directory.
    #[error("{} is not a directory", .path.display())]
    NotDirectory {
        /// The path.
        path: PathBuf,
    },
    /// The directory belongs to another user, or others can write to it.
    #[error(
        "{} belongs to user {owner} with mode {mode:o}; the state directory must belong to user \
         {expected_owner} and be writable by no one else",
        .path.display()
    )]
    Exposed {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
        /// The user it belongs to.
        owner: u32,
        /// The user this process runs as.
        expected_owner: u32,
    },
}

impl FileError {
    fn io(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_owned(),
            source,
        }
    }
}

/// Reads a regular file of at most `limit` bytes.
///
/// The file is opened without waiting on it: opening a named pipe for reading
/// waits until something opens it for writing, and a path that names one
/// would hang the replica's start where it should be refused. The flag
/// changes nothing for a regular file, which is the only kind read.
///
/// # Errors
/// Returns [`FileError`] when the file cannot be opened or read, is not a
/// regular file, or is larger than `limit`, also when it grows past `limit`
/// while it is read.
pub fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>, FileError> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file = rustix::fs::open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(|errno| FileError::io(path)(io::Error::from(errno)))?;
    let metadata = file.metadata().map_err(FileError::io(path))?;
    if !metadata.is_file() {
        return Err(FileError::NotRegular {
            path: path.to_owned(),
        });
    }
    if metadata.len() > limit {
        return Err(FileError::TooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    let mut contents = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut contents)
        .map_err(FileError::io(path))?;
    if u64::try_from(contents.len()).unwrap_or(u64::MAX) > limit {
        return Err(FileError::TooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    Ok(contents)
}

/// Checks that `path` is a directory this process's user owns and that no one
/// else can write to.
///
/// The version guard's state file there has no signature: whoever can
/// replace it can reset the guard and have the replica accept a policy older
/// than one it accepted. The check covers the directory itself; its parents
/// must not let another user replace it either.
///
/// # Errors
/// Returns [`FileError`] when the directory cannot be read, is not a
/// directory, belongs to another user, or is writable by group or others.
pub fn check_state_directory(path: &Path) -> Result<(), FileError> {
    let metadata = std::fs::metadata(path).map_err(FileError::io(path))?;
    if !metadata.is_dir() {
        return Err(FileError::NotDirectory {
            path: path.to_owned(),
        });
    }
    let expected_owner = rustix::process::geteuid().as_raw();
    let mode = metadata.mode() & 0o7777;
    if metadata.uid() != expected_owner || mode & 0o022 != 0 {
        return Err(FileError::Exposed {
            path: path.to_owned(),
            mode,
            owner: metadata.uid(),
            expected_owner,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;

    use super::*;

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_file_within_its_limit_is_read_whole() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.json");
        fs::write(&path, b"{}").unwrap();
        assert_eq!(read_file(&path, 2).unwrap(), b"{}");
    }

    #[test]
    fn a_file_over_its_limit_is_refused() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.json");
        fs::write(&path, b"{ }").unwrap();
        assert!(matches!(
            read_file(&path, 2),
            Err(FileError::TooLarge { limit: 2, .. })
        ));
    }

    #[test]
    fn a_directory_or_a_pipe_is_not_read_and_a_pipe_does_not_hang_the_start() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(
            read_file(dir.path(), MAX_FILE_BYTES),
            Err(FileError::NotRegular { .. })
        ));
        let pipe = dir.path().join("pipe");
        rustix::fs::mkfifoat(rustix::fs::CWD, &pipe, Mode::from_raw_mode(0o600)).unwrap();
        assert!(matches!(
            read_file(&pipe, MAX_FILE_BYTES),
            Err(FileError::NotRegular { .. })
        ));
    }

    #[test]
    fn a_missing_file_is_an_error_that_names_it() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("absent.json");
        let error = read_file(&path, MAX_FILE_BYTES).unwrap_err();
        assert!(error.to_string().contains("absent.json"), "{error}");
    }

    #[test]
    fn the_state_directory_must_be_writable_by_this_user_alone() {
        let dir = TempDir::new().unwrap();
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        for mode in [0o700, 0o755, 0o750, 0o1700] {
            set_mode(&state, mode);
            check_state_directory(&state).unwrap();
        }
        for mode in [0o770, 0o702, 0o777, 0o1777] {
            set_mode(&state, mode);
            assert!(
                matches!(
                    check_state_directory(&state),
                    Err(FileError::Exposed { .. })
                ),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn the_state_directory_must_be_a_directory() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("state");
        fs::write(&file, b"").unwrap();
        assert!(matches!(
            check_state_directory(&file),
            Err(FileError::NotDirectory { .. })
        ));
        assert!(matches!(
            check_state_directory(&dir.path().join("absent")),
            Err(FileError::Io { .. })
        ));
    }
}
