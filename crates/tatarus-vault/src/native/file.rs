use std::fs::{File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use rustix::io::Errno;
use rustix::process::geteuid;
use tatarus_core::Sha256Digest;
use tatarus_crypto::{Secret, sha256};

use super::{GrantStore, MAX_RECORD_BYTES, MAX_WRAPPED_KEY, SealedGrant};
use crate::VaultError;

const MAX_FILE_BYTES: u64 = 96 * 1024;

/// Standalone encrypted storage. Open a provisioned directory owned by the
/// vault UID with mode `0700` on a local filesystem that supports atomic
/// replacement and directory `fsync`. Failed directory sync leaves the
/// installed encrypted record visible with durability unconfirmed.
pub struct FileGrantStore {
    directory: File,
}

impl FileGrantStore {
    /// Opens a private provisioned directory. All operations are relative to
    /// the retained descriptor and use derived digest filenames.
    ///
    /// # Errors
    /// Refuses an unavailable directory, a symlink or an unsafe owner or mode.
    pub fn open(path: &Path) -> Result<Self, VaultError> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let directory =
            File::from(open(path, flags, Mode::empty()).map_err(|_| VaultError::Unavailable)?);
        let metadata = directory.metadata().map_err(|_| VaultError::Unavailable)?;
        if !metadata.is_dir()
            || metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o777 != 0o700
        {
            return Err(VaultError::Unavailable);
        }
        Ok(Self { directory })
    }
}

impl GrantStore for FileGrantStore {
    fn save(&mut self, address: Sha256Digest, protected: SealedGrant) -> Result<(), VaultError> {
        if protected.wrapped.bytes.len() > MAX_WRAPPED_KEY
            || protected.ciphertext.len() > MAX_RECORD_BYTES
        {
            return Err(VaultError::Unavailable);
        }
        let bytes = serde_json::to_vec(&protected).map_err(|_| VaultError::Unavailable)?;
        let nonce = Secret::<32>::random().map_err(|_| VaultError::Unavailable)?;
        let temp = format!(".staging-{}", sha256(nonce.expose_secret()).to_hex());
        let final_name = address.to_hex();
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let opened = openat(&self.directory, &temp, flags, Mode::RUSR | Mode::WUSR)
            .map_err(|_| VaultError::Unavailable)?;
        let mut file = File::from(opened);
        let installed = file
            .set_permissions(Permissions::from_mode(0o600))
            .and_then(|()| file.write_all(&bytes))
            .and_then(|()| file.sync_all())
            .is_ok()
            && renameat(&self.directory, &temp, &self.directory, &final_name).is_ok();
        if !installed {
            let _cleanup = unlinkat(&self.directory, &temp, AtFlags::empty());
            return Err(VaultError::Unavailable);
        }
        self.directory
            .sync_all()
            .map_err(|_| VaultError::Unavailable)
    }

    fn load(&mut self, address: Sha256Digest) -> Result<Option<SealedGrant>, VaultError> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let found = match openat(&self.directory, address.to_hex(), flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(VaultError::Unavailable),
        };
        let meta = found.metadata().map_err(|_| VaultError::Unavailable)?;
        if !meta.is_file()
            || meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() > 1
            || meta.len() > MAX_FILE_BYTES
        {
            return Err(VaultError::Unavailable);
        }
        let mut bytes = Vec::new();
        found
            .take(MAX_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| VaultError::Unavailable)?;
        if u64::try_from(bytes.len()).map_err(|_| VaultError::Unavailable)? > MAX_FILE_BYTES {
            return Err(VaultError::Unavailable);
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| VaultError::Unavailable)
    }
}
