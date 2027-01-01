//! Receiver-local path protection. VersionGuard's path-based writes require a
//! stable operator-controlled ancestry, in addition to its immediate-parent checks.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path};

use anyhow::{Result, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, linkat, open, openat, statat, unlinkat};

#[derive(Clone, Copy)]
pub(super) enum Access {
    Private,
    Socket,
}

struct ComponentHandle {
    name: OsString,
    file: File,
}

/// Keep every edge of an absolute directory path pinned. Neither symlinks nor
/// another account's writable ancestor can redirect durable state or a socket.
pub(super) struct Directory {
    root: File,
    components: Vec<ComponentHandle>,
    access: Access,
}

fn flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn ancestor(metadata: &std::fs::Metadata) -> Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    // A root-owned sticky shared directory such as /tmp cannot replace a
    // root/receiver-owned next entry. Every next component is checked too.
    let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
    ensure!(
        metadata.is_dir()
            && (metadata.uid() == 0 || metadata.uid() == uid)
            && (metadata.mode() & 0o022 == 0 || sticky_root),
        "audit path ancestors must be real root/receiver-owned directories protected from other writers"
    );
    Ok(())
}

impl Directory {
    pub(super) fn open(path: &Path, access: Access) -> Result<Self> {
        ensure!(
            path.is_absolute() && path.as_os_str().as_encoded_bytes().len() <= 4096,
            "audit directory requires a bounded absolute path"
        );
        let root = File::from(open("/", flags(), Mode::empty())?);
        ancestor(&root.metadata()?)?;
        let mut components: Vec<ComponentHandle> = Vec::new();
        for part in path.components() {
            let name = match part {
                Component::RootDir => continue,
                Component::Normal(name) => name,
                Component::Prefix(_) | Component::CurDir | Component::ParentDir => {
                    anyhow::bail!("audit directory paths must not contain traversal")
                }
            };
            let parent = components.last().map_or(&root, |part| &part.file);
            let file = File::from(openat(parent, name, flags(), Mode::empty())?);
            ancestor(&file.metadata()?)?;
            components.push(ComponentHandle {
                name: name.to_owned(),
                file,
            });
        }
        ensure!(!components.is_empty(), "audit directory must not be root");
        let directory = Self {
            root,
            components,
            access,
        };
        directory.check()?;
        Ok(directory)
    }

    /// Check held inode permissions and all their links before using the
    /// existing path-based journal and again before publishing an acknowledgement.
    pub(super) fn check(&self) -> Result<()> {
        let current_root = File::from(open("/", flags(), Mode::empty())?);
        Self::same(&current_root, &self.root)?;
        ancestor(&current_root.metadata()?)?;
        let mut parent = &self.root;
        for part in &self.components {
            let current = File::from(openat(parent, &part.name, flags(), Mode::empty())?);
            Self::same(&current, &part.file)?;
            ancestor(&current.metadata()?)?;
            parent = &part.file;
        }
        let metadata = self.file().metadata()?;
        let mask = match self.access {
            Access::Private => 0o077,
            Access::Socket => 0o022,
        };
        ensure!(
            metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & mask == 0,
            "audit final directory must be receiver-owned with the required private/socket permissions"
        );
        Ok(())
    }

    fn same(current: &File, held: &File) -> Result<()> {
        let current = current.metadata()?;
        let held = held.metadata()?;
        ensure!(
            current.dev() == held.dev() && current.ino() == held.ino(),
            "audit directory ancestry was replaced"
        );
        Ok(())
    }

    fn file(&self) -> &File {
        self.components.last().map_or(&self.root, |part| &part.file)
    }

    /// Inspect an optional regular file inside the held directory without resolving
    /// the directory pathname again or following a symlink at `name`.
    pub(super) fn stat_optional_entry(&self, name: &str) -> Result<Option<rustix::fs::Stat>> {
        self.check()?;
        match statat(self.file(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(std::io::Error::from(error).into()),
        }
    }

    /// Verify through held component descriptors that neither directory equals
    /// or contains the other.
    pub(super) fn ensure_disjoint(&self, other: &Self) -> Result<()> {
        let chain = |dir: &Self| -> Result<Vec<(u64, u64)>> {
            let mut nodes = Vec::with_capacity(dir.components.len().saturating_add(1));
            let root = dir.root.metadata()?;
            nodes.push((root.dev(), root.ino()));
            for part in &dir.components {
                let meta = part.file.metadata()?;
                nodes.push((meta.dev(), meta.ino()));
            }
            Ok(nodes)
        };
        let left = chain(self)?;
        let right = chain(other)?;
        let prefix_len = left.len().min(right.len());
        ensure!(
            left.get(..prefix_len) != right.get(..prefix_len),
            "audit data and independent head directories must be disjoint"
        );
        Ok(())
    }

    /// Publish through the held parent, never by resolving an absolute path
    /// again. linkat is exclusive and cannot overwrite any existing output.
    pub(super) fn publish(
        &self,
        name: &OsStr,
        write: impl FnOnce(&mut File) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            matches!(Path::new(name).components().next(), Some(Component::Normal(part)) if part == name)
                && Path::new(name).components().count() == 1,
            "audit export requires a single output filename"
        );
        self.check()?;
        let suffix =
            tatarus_core::Sha256Digest::from_bytes(tatarus_crypto::random::random_array()?)
                .to_hex();
        let staged = format!(".receipt-export-{suffix}");
        let mut file = File::from(openat(
            self.file(),
            &staged,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        // Cleanup starts only after exclusive creation. Keep the descriptor
        // open and check the staged name both before linking and before removal.
        let check_staged = |file: &File| -> Result<()> {
            let held = fstat(file)?;
            let current = statat(self.file(), &staged, AtFlags::SYMLINK_NOFOLLOW)?;
            ensure!(
                held.st_dev == current.st_dev && held.st_ino == current.st_ino,
                "staged audit export was replaced"
            );
            Ok(())
        };
        let published = (|| -> Result<()> {
            write(&mut file)?;
            file.sync_all()?;
            self.check()?;
            check_staged(&file)?;
            linkat(self.file(), &staged, self.file(), name, AtFlags::empty())?;
            self.file().sync_all()?;
            Ok(())
        })();
        check_staged(&file)?;
        unlinkat(self.file(), &staged, AtFlags::empty())?;
        self.file().sync_all()?;
        published?;
        self.check()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn private() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn unsafe_ancestors_and_symlink_components_cannot_host_state_or_exports() {
        let root = private();
        let middle = root.path().join("middle");
        let state = middle.join("state");
        fs::create_dir(&middle).unwrap();
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Directory::open(&state, Access::Private).is_ok());
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Directory::open(&state, Access::Private).is_err());
        assert!(!state.join("receipts.json").exists());
        fs::set_permissions(&middle, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = root.path().join("alias");
        symlink(&middle, &alias).unwrap();
        assert!(Directory::open(&alias.join("state"), Access::Private).is_err());
    }

    #[test]
    fn an_ancestor_replacement_refuses_publication_without_an_output() {
        let root = private();
        let parent = root.path().join("parent");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let held = Directory::open(&parent, Access::Private).unwrap();
        let old = root.path().join("old");
        let result = held.publish(OsStr::new("receipts.json"), |file| {
            file.write_all(b"original signed evidence")?;
            fs::rename(&parent, &old)?;
            fs::create_dir(&parent)?;
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
            Ok(())
        });
        assert!(result.is_err());
        assert!(held.check().is_err());
        assert!(!parent.join("receipts.json").exists());
        assert_eq!(fs::read_dir(&old).unwrap().count(), 0);
    }

    #[test]
    fn failed_writes_remove_partial_exports_but_never_remove_a_replacement() {
        let root = private();
        let held = Directory::open(root.path(), Access::Private).unwrap();
        let name = OsStr::new("receipts.json");
        let partial = held.publish(name, |file| {
            file.write_all(b"partial")?;
            anyhow::bail!("simulated write failure")
        });
        assert!(partial.is_err());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);

        let replaced = held.publish(name, |file| {
            file.write_all(b"original")?;
            let staged = fs::read_dir(root.path())?.next().unwrap()?.path();
            fs::remove_file(&staged)?;
            fs::write(staged, b"replacement")?;
            Ok(())
        });
        assert!(replaced.is_err());
        assert!(!root.path().join(name).exists());
        let replacement = fs::read_dir(root.path()).unwrap().next().unwrap().unwrap();
        assert_eq!(fs::read(replacement.path()).unwrap(), b"replacement");
    }

    #[test]
    fn socket_traversal_and_exclusive_private_exports_keep_their_permissions() {
        let root = private();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(Directory::open(root.path(), Access::Socket).is_ok());
        assert!(Directory::open(root.path(), Access::Private).is_err());
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let held = Directory::open(root.path(), Access::Private).unwrap();
        held.publish(OsStr::new("receipts.json"), |file| {
            file.write_all(b"evidence")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            fs::read(root.path().join("receipts.json")).unwrap(),
            b"evidence"
        );
        assert_eq!(
            fs::metadata(root.path().join("receipts.json"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            held.publish(OsStr::new("receipts.json"), |_| Ok(()))
                .is_err()
        );
        assert_eq!(
            fs::read(root.path().join("receipts.json")).unwrap(),
            b"evidence"
        );
        let entries: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![OsStr::new("receipts.json")]);
    }

    #[test]
    fn disjoint_and_optional_entry_checks_use_pinned_descriptors() {
        let root = private();
        let data = root.path().join("data");
        let nested = data.join("head");
        let sibling = root.path().join("sibling");
        for dir in [&data, &nested, &sibling] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let data_dir = Directory::open(&data, Access::Private).unwrap();
        let nested_dir = Directory::open(&nested, Access::Private).unwrap();
        let sibling_dir = Directory::open(&sibling, Access::Private).unwrap();
        assert!(data_dir.ensure_disjoint(&data_dir).is_err());
        assert!(data_dir.ensure_disjoint(&nested_dir).is_err());
        assert!(nested_dir.ensure_disjoint(&data_dir).is_err());
        assert!(data_dir.ensure_disjoint(&sibling_dir).is_ok());

        assert!(data_dir.stat_optional_entry("audit.log").unwrap().is_none());
        fs::write(data.join("audit.log"), b"entry").unwrap();
        assert!(data_dir.stat_optional_entry("audit.log").unwrap().is_some());
    }
}
