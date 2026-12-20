//! Distroless runtime file staging, time-bounded first-start journal bootstrap,
//! and socket probes (`PR #465` Findings 3, Low #10, #11, #12).

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{Mode, OFlags};
use tatarus_core::{Clock, SystemClock, UnixMillis};
use tatarus_revocation_state::revocation::Authority;

/// Maximum staged Secret or ConfigMap file size (16 MiB).
const MAX_STAGED_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum retries when a Kubernetes `..data` Secret/ConfigMap rotates mid-copy.
const MAX_GENERATION_RETRIES: usize = 3;

#[derive(clap::Args)]
pub(crate) struct StageArgs {
    /// Copy every non-hidden regular file from `SOURCE_DIR` into a fresh `0700`
    /// `DEST_DIR` with mode `0400` (`SOURCE_DIR:DEST_DIR`). Verifies atomic
    /// Kubernetes `..data` generation consistency across the copy.
    #[arg(long = "copy-dir", value_name = "SOURCE_DIR:DEST_DIR")]
    pub copy_dirs: Vec<String>,
    /// Copy one projected or regular file `SOURCE_FILE` to `DEST_FILE` with
    /// mode `0400`, creating `DEST_FILE`'s parent directory (`0700`) if needed
    /// (`SOURCE_FILE:DEST_FILE`).
    #[arg(long = "copy-file", value_name = "SOURCE_FILE:DEST_FILE")]
    pub copy_files: Vec<String>,
    /// Ensure `DIR_PATH` exists as a non-symlink directory with octal permissions
    /// `MODE` (`MODE:DIR_PATH`, e.g. `0700:/var/lib/tatarus/private`).
    #[arg(long = "mkdir", value_name = "OCTAL_MODE:DIR_PATH")]
    pub mkdirs: Vec<String>,
    /// Provision an empty revocation journal on first start only while the
    /// provisioning window (`--bootstrap-not-after`) is still open. Once the
    /// deadline passes, a missing journal—even if its volume marker was also
    /// lost—fails closed instead of re-initializing an empty journal.
    #[arg(long, requires = "bootstrap_not_after")]
    pub bootstrap_journal: Option<PathBuf>,
    /// Exclusive Unix-millisecond deadline after which `--bootstrap-journal`
    /// refuses to initialize a missing journal (required with `--bootstrap-journal`).
    /// Existing journals continue to reopen after this deadline.
    #[arg(long, requires = "bootstrap_journal", value_name = "UNIX_MS")]
    pub bootstrap_not_after: Option<i64>,
}

pub(crate) fn run_stage(args: StageArgs) -> Result<()> {
    run_stage_at(args, &SystemClock)
}

fn run_stage_at(args: StageArgs, clock: &dyn Clock) -> Result<()> {
    for spec in &args.mkdirs {
        let (mode_text, raw_path) = split_pair(spec, "--mkdir")?;
        let mode = u32::from_str_radix(mode_text, 8)
            .with_context(|| format!("invalid octal mode in --mkdir {spec}"))?;
        ensure!(
            mode <= 0o777 && mode & 0o007 == 0,
            "--mkdir mode {mode_text} must be <= 0770 with zero world permissions"
        );
        ensure_dir_mode(Path::new(raw_path), mode)?;
    }
    for spec in &args.copy_dirs {
        let (src, dst) = split_pair(spec, "--copy-dir")?;
        stage_directory(Path::new(src), Path::new(dst))?;
    }
    for spec in &args.copy_files {
        let (src, dst) = split_pair(spec, "--copy-file")?;
        stage_single_file(Path::new(src), Path::new(dst))?;
    }
    if let Some(journal) = &args.bootstrap_journal {
        let deadline = args
            .bootstrap_not_after
            .context("--bootstrap-not-after <unix-ms> is required with --bootstrap-journal")?;
        ensure!(
            deadline > 0,
            "--bootstrap-not-after must be a positive Unix millisecond timestamp"
        );
        bootstrap_journal_once(journal, UnixMillis(deadline), clock.now())?;
    }
    Ok(())
}

pub(crate) fn check_socket(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect socket {}", path.display()))?;
    ensure!(
        metadata.file_type().is_socket(),
        "{} is not a Unix domain socket",
        path.display()
    );
    Ok(())
}

fn split_pair<'a>(spec: &'a str, flag: &str) -> Result<(&'a str, &'a str)> {
    let (left, right) = spec
        .split_once(':')
        .with_context(|| format!("{flag} expects LEFT:RIGHT, got {spec}"))?;
    ensure!(
        !left.is_empty() && !right.is_empty(),
        "{flag} requires non-empty arguments in {spec}"
    );
    Ok((left, right))
}

/// Rejects `..` path components and verifies every existing ancestor component
/// of `path` is a real directory (not a symlink), creating missing directory
/// components along the way (`R2-M7`).
fn create_parents_no_symlink_ancestors(path: &Path) -> Result<()> {
    use std::path::Component;

    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                bail!("destination path {} must not contain '..'", path.display());
            }
            Component::CurDir => continue,
            Component::RootDir | Component::Prefix(_) => {
                prefix.push(component.as_os_str());
                continue;
            }
            Component::Normal(part) => {
                prefix.push(part);
                match fs::symlink_metadata(&prefix) {
                    Ok(meta) => {
                        ensure!(
                            !meta.file_type().is_symlink() && meta.is_dir(),
                            "ancestor {} of {} is not a real directory",
                            prefix.display(),
                            path.display()
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        DirBuilder::new()
                            .mode(0o700)
                            .create(&prefix)
                            .with_context(|| {
                                format!("create ancestor directory {}", prefix.display())
                            })?;
                    }
                    Err(err) => {
                        return Err(err)
                            .with_context(|| format!("inspect ancestor {}", prefix.display()));
                    }
                }
            }
        }
    }
    Ok(())
}

fn ensure_no_parent_dir_component(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;
    let raw = path.as_os_str().as_bytes();
    ensure!(
        !(raw.len() > 1 && raw.ends_with(b"/")),
        "destination path {} must not end with a trailing '/'",
        path.display()
    );
    ensure!(
        !path.components().any(|c| matches!(c, Component::ParentDir)),
        "destination path {} must not contain '..'",
        path.display()
    );
    Ok(())
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<()> {
    ensure_no_parent_dir_component(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_parents_no_symlink_ancestors(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "{} exists and is not a real directory",
                path.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(mode)
                .create(path)
                .with_context(|| format!("create directory {}", path.display()))?;
        }
        Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
    }
    fs::set_permissions(path, Permissions::from_mode(mode))
        .with_context(|| format!("chmod {:04o} {}", mode, path.display()))?;
    let verified = fs::symlink_metadata(path)
        .with_context(|| format!("verify directory {}", path.display()))?;
    ensure!(
        !verified.file_type().is_symlink()
            && verified.is_dir()
            && (verified.permissions().mode() & 0o777) == mode,
        "directory {} did not retain mode {:04o}",
        path.display(),
        mode
    );
    Ok(())
}

fn random_stage_suffix() -> Result<String> {
    let bytes = tatarus_crypto::random::random_array::<16>()
        .map_err(|err| anyhow::anyhow!("CSPRNG unavailable for staging temp name: {err}"))?;
    let mut suffix = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        write!(&mut suffix, "{byte:02x}").context("format random staging suffix")?;
    }
    Ok(suffix)
}

/// Validates every ancestor of `destination` and confirms any existing
/// destination is a real directory without deleting it (`R2-M7`, `CP-M8`).
fn validate_destination_dir(destination: &Path) -> Result<(PathBuf, String, bool)> {
    ensure_no_parent_dir_component(destination)?;
    let parent = destination
        .parent()
        .context("destination directory path must have a parent directory")?;
    // The parent of a bare relative name is the empty path. Use "." so the
    // final directory sync opens the same parent as the sibling renames.
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    create_parents_no_symlink_ancestors(parent)?;
    let dir_name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .context("destination directory path must end in a UTF-8 name")?
        .to_owned();
    let exists = match fs::symlink_metadata(destination) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "destination {} is not a real directory",
                destination.display()
            );
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspect destination {}", destination.display()));
        }
    };
    Ok((parent.to_path_buf(), dir_name, exists))
}

fn create_private_stage_dir(parent: &Path, dir_name: &str) -> Result<PathBuf> {
    let suffix = random_stage_suffix()?;
    let temp = parent.join(format!(".{dir_name}.stage.{suffix}"));
    DirBuilder::new()
        .mode(0o700)
        .create(&temp)
        .with_context(|| format!("create staging directory {}", temp.display()))?;
    fs::set_permissions(&temp, Permissions::from_mode(0o700))?;
    Ok(temp)
}

fn swap_staged_dir(
    temp: &Path,
    destination: &Path,
    parent: &Path,
    dir_name: &str,
    existed: bool,
) -> Result<()> {
    sync_dir(temp)?;
    if !existed {
        if let Err(err) = fs::rename(temp, destination) {
            drop(fs::remove_dir_all(temp));
            return Err(err).with_context(|| format!("install {}", destination.display()));
        }
        sync_dir(parent)?;
        return Ok(());
    }
    let backup = parent.join(format!(".{dir_name}.prev.{}", random_stage_suffix()?));
    if let Err(err) = fs::rename(destination, &backup) {
        drop(fs::remove_dir_all(temp));
        return Err(err)
            .with_context(|| format!("rotate previous staging dir {}", destination.display()));
    }
    if let Err(err) = fs::rename(temp, destination) {
        let restore_err = fs::rename(&backup, destination).err();
        drop(fs::remove_dir_all(temp));
        return match restore_err {
            Some(rerr) => Err(err).with_context(|| {
                format!(
                    "install {} (also failed to restore backup {}: {rerr})",
                    destination.display(),
                    backup.display()
                )
            }),
            None => Err(err).with_context(|| format!("install {}", destination.display())),
        };
    }
    sync_dir(parent)?;
    drop(fs::remove_dir_all(&backup));
    Ok(())
}

fn resolve_generation(source: &Path, source_root: &Path) -> Result<(PathBuf, bool)> {
    if source.join("..data").symlink_metadata().is_ok() {
        let resolved = fs::canonicalize(source.join("..data"))
            .with_context(|| format!("resolve ..data in {}", source.display()))?;
        ensure!(
            resolved.starts_with(source_root),
            "..data in {} escapes source root",
            source.display()
        );
        Ok((resolved, true))
    } else {
        Ok((source_root.to_path_buf(), false))
    }
}

fn stage_directory(source: &Path, destination: &Path) -> Result<()> {
    let source_root = fs::canonicalize(source)
        .with_context(|| format!("resolve source directory {}", source.display()))?;
    let (parent, dir_name, existed) = validate_destination_dir(destination)?;

    for _ in 0..MAX_GENERATION_RETRIES {
        let (generation, has_projection) = resolve_generation(source, &source_root)?;
        let temp = create_private_stage_dir(&parent, &dir_name)?;
        let populate = (|| -> Result<()> {
            let mut count = 0usize;
            for entry in fs::read_dir(&generation)
                .with_context(|| format!("read source directory {}", generation.display()))?
            {
                let entry = entry?;
                let name = entry.file_name();
                let name_text = name
                    .to_str()
                    .with_context(|| format!("non-UTF-8 file name in {}", generation.display()))?;
                if name_text.starts_with('.') {
                    continue;
                }
                let entry_path = entry.path();
                let resolved = fs::canonicalize(&entry_path)
                    .with_context(|| format!("resolve staged file {}", entry_path.display()))?;
                ensure!(
                    resolved.starts_with(&source_root),
                    "staged entry {} escapes source directory {}",
                    entry_path.display(),
                    source.display()
                );
                let meta = fs::symlink_metadata(&resolved)?;
                ensure!(
                    meta.is_file(),
                    "expected regular file at {}, found non-regular entry",
                    resolved.display()
                );
                copy_readonly_0400(&resolved, &temp.join(&name))?;
                count = count.saturating_add(1);
            }
            ensure!(
                count > 0,
                "source directory {} contained no regular files to stage",
                source.display()
            );
            Ok(())
        })();
        if let Err(err) = populate {
            drop(fs::remove_dir_all(&temp));
            return Err(err);
        }
        // Re-check `..data` after copying so a concurrent Kubernetes Secret
        // rotation cannot leave mixed cert/key generations (Low #11).
        if !has_projection {
            return swap_staged_dir(&temp, destination, &parent, &dir_name, existed);
        }
        let (after, _) = match resolve_generation(source, &source_root) {
            Ok(res) => res,
            Err(err) => {
                drop(fs::remove_dir_all(&temp));
                return Err(err);
            }
        };
        if after == generation {
            return swap_staged_dir(&temp, destination, &parent, &dir_name, existed);
        }
        drop(fs::remove_dir_all(&temp));
    }
    bail!(
        "source directory {} rotated concurrently during staging; refusing mixed generation",
        source.display()
    );
}

fn stage_single_file(source: &Path, destination: &Path) -> Result<()> {
    ensure_no_parent_dir_component(destination)?;
    let source_parent = source
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("source file path must have a parent directory")?;
    let source_root = fs::canonicalize(source_parent)
        .with_context(|| format!("resolve source parent {}", source_parent.display()))?;
    let resolved = fs::canonicalize(source)
        .with_context(|| format!("resolve source file {}", source.display()))?;
    ensure!(
        resolved.starts_with(&source_root),
        "staged file {} escapes its mounted directory {}",
        source.display(),
        source_parent.display()
    );
    // Read and validate source bytes BEFORE touching any existing destination (`R2-L5`).
    let bytes = read_regular_bounded(&resolved)?;

    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("destination file path must have a parent directory")?;
    ensure_dir_mode(parent, 0o700)?;
    match fs::symlink_metadata(destination) {
        Ok(existing) => {
            ensure!(
                !existing.file_type().is_symlink() && existing.is_file(),
                "destination {} is not a regular file",
                destination.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspect destination {}", destination.display()));
        }
    }

    let file_name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .context("destination file path must name a UTF-8 file")?;
    let temp = parent.join(format!(".{file_name}.stage.{}", random_stage_suffix()?));
    write_readonly_0400(&temp, &bytes)?;
    if let Err(err) = fs::rename(&temp, destination) {
        drop(fs::remove_file(&temp));
        return Err(err).with_context(|| format!("atomically install {}", destination.display()));
    }
    sync_dir(parent)?;
    Ok(())
}

fn read_regular_bounded(source: &Path) -> Result<Vec<u8>> {
    let fd = rustix::fs::open(
        source,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("open staged input {}", source.display()))?;
    let reader = File::from(fd);
    let meta = reader
        .metadata()
        .with_context(|| format!("stat staged input {}", source.display()))?;
    ensure!(
        meta.is_file(),
        "expected regular file at {}, found non-regular entry",
        source.display()
    );
    let mut bytes = Vec::new();
    reader
        .take(MAX_STAGED_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read staged input {}", source.display()))?;
    ensure!(
        (bytes.len() as u64) <= MAX_STAGED_FILE_BYTES,
        "staged file {} exceeds {} byte limit",
        source.display(),
        MAX_STAGED_FILE_BYTES
    );
    Ok(bytes)
}

fn write_readonly_0400(destination: &Path, bytes: &[u8]) -> Result<()> {
    let fd = rustix::fs::open(
        destination,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o400),
    )
    .with_context(|| format!("create {}", destination.display()))?;
    let mut writer = File::from(fd);
    writer
        .write_all(bytes)
        .with_context(|| format!("write {}", destination.display()))?;
    writer.set_permissions(Permissions::from_mode(0o400))?;
    writer.sync_all()?;
    Ok(())
}

fn copy_readonly_0400(source: &Path, destination: &Path) -> Result<()> {
    let bytes = read_regular_bounded(source)?;
    write_readonly_0400(destination, &bytes)
}

fn bootstrap_journal_once(target: &Path, not_after: UnixMillis, now: UnixMillis) -> Result<()> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .context("bootstrap journal path must name a file")?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("bootstrap journal path must have a parent directory")?;
    ensure_dir_mode(parent, 0o700)?;
    let marker = parent.join(format!("{file_name}.bootstrap-started"));

    if let Ok(meta) = fs::symlink_metadata(&marker) {
        ensure!(
            !meta.file_type().is_symlink() && meta.is_dir(),
            "invalid bootstrap marker for journal at {}",
            marker.display()
        );
    }
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_file(),
                "invalid bootstrap path for journal at {}",
                target.display()
            );
            if fs::symlink_metadata(&marker).is_err() {
                remember_marker(&marker, parent)?;
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("inspect {}", target.display())),
    }

    if fs::symlink_metadata(&marker).is_ok() {
        bail!(
            "journal {} is missing after bootstrap started; inspect the retained volume",
            target.display()
        );
    }
    ensure!(
        now < not_after,
        "bootstrap window expired at {} (now {}); refusing to initialize missing journal {}",
        not_after.0,
        now.0,
        target.display()
    );
    // Initialize the journal BEFORE recording the marker so a failed init does
    // not leave a permanent marker blocking retry (Low #12).
    Authority::initialize(target)
        .with_context(|| format!("initialize revocation journal {}", target.display()))?;
    remember_marker(&marker, parent)?;
    sync_dir(parent)?;
    Ok(())
}

fn remember_marker(marker: &Path, parent: &Path) -> Result<()> {
    DirBuilder::new()
        .mode(0o700)
        .create(marker)
        .with_context(|| format!("record bootstrap marker {}", marker.display()))?;
    sync_dir(marker)?;
    sync_dir(parent)?;
    Ok(())
}

fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("open directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("sync directory {}", path.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;
    use tempfile::TempDir;

    #[test]
    fn copy_dir_stages_projected_secret_with_strict_modes_and_blocks_escapes() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        let generation_dir = src.join("..2026_12_17");
        fs::create_dir_all(&generation_dir).unwrap();
        fs::write(generation_dir.join("tls.crt"), b"cert-bytes").unwrap();
        fs::write(generation_dir.join("tls.key"), b"key-bytes").unwrap();
        symlink("..2026_12_17", src.join("..data")).unwrap();
        symlink("..data/tls.crt", src.join("tls.crt")).unwrap();
        symlink("..data/tls.key", src.join("tls.key")).unwrap();

        let dst = tmp.path().join("work/identity");
        stage_directory(&src, &dst).unwrap();
        assert_eq!(
            fs::symlink_metadata(&dst).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::read(dst.join("tls.crt")).unwrap(), b"cert-bytes");
        assert_eq!(
            fs::symlink_metadata(dst.join("tls.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        // Symlink escape outside source root must be refused without destroying existing destination.
        let outside = tmp.path().join("outside");
        fs::write(&outside, b"secret").unwrap();
        symlink(&outside, generation_dir.join("escape")).unwrap();
        assert!(stage_directory(&src, &dst).is_err());
        assert_eq!(fs::read(dst.join("tls.crt")).unwrap(), b"cert-bytes");

        // Empty source directory must fail closed without destroying existing destination.
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(stage_directory(&empty, &dst).is_err());
        assert_eq!(fs::read(dst.join("tls.crt")).unwrap(), b"cert-bytes");
    }

    #[test]
    fn copy_dir_refuses_symlinked_parent_before_deleting_target() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a"), b"ok").unwrap();

        let victim_parent = tmp.path().join("victim");
        let victim_dir = victim_parent.join("identity");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(victim_dir.join("keep"), b"precious").unwrap();

        let link_parent = tmp.path().join("link-parent");
        symlink(&victim_parent, &link_parent).unwrap();
        assert!(stage_directory(&src, &link_parent.join("identity")).is_err());
        assert!(
            victim_dir.join("keep").is_file(),
            "symlinked parent must be rejected before remove_dir_all runs"
        );
    }

    #[test]
    fn bootstrap_journal_enforces_deadline_and_survives_reopen_after_deadline() {
        let tmp = TempDir::new().unwrap();
        let journal = tmp.path().join("private/journal");
        let now = UnixMillis(1_800_000_000_000);
        let deadline = UnixMillis(1_800_000_060_000);

        // First start before deadline initializes journal and writes marker.
        bootstrap_journal_once(&journal, deadline, now).unwrap();
        assert!(journal.is_file());
        assert!(
            tmp.path()
                .join("private/journal.bootstrap-started")
                .is_dir()
        );

        // Subsequent restart AFTER deadline still succeeds when journal exists.
        bootstrap_journal_once(&journal, deadline, UnixMillis(deadline.0 + 1_000)).unwrap();

        // Deleting journal while marker remains fails closed even before deadline.
        fs::remove_file(&journal).unwrap();
        assert!(bootstrap_journal_once(&journal, deadline, now).is_err());

        // Deleting BOTH journal and marker (volume loss) AFTER deadline fails closed (Finding 3).
        fs::remove_dir(tmp.path().join("private/journal.bootstrap-started")).unwrap();
        assert!(
            bootstrap_journal_once(&journal, deadline, deadline).is_err(),
            "missing journal + missing marker at/after bootstrap_not_after must fail closed"
        );
        assert!(!journal.exists());
    }

    #[test]
    fn check_socket_accepts_unix_socket_and_rejects_regular_file() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("records.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        check_socket(&sock).unwrap();

        let regular = tmp.path().join("not-a-socket");
        fs::write(&regular, b"").unwrap();
        assert!(check_socket(&regular).is_err());
    }

    #[test]
    fn grandparent_symlink_parentdir_and_atomic_single_file_staging_are_hardened() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a"), b"ok").unwrap();

        // 1. Symlinked grandparent must be rejected before deleting target (`R2-M7`).
        let victim_root = tmp.path().join("victim-root");
        let victim_dir = victim_root.join("mid/identity");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::write(victim_dir.join("keep"), b"precious").unwrap();
        let link_grandparent = tmp.path().join("link-gp");
        symlink(&victim_root, &link_grandparent).unwrap();
        assert!(stage_directory(&src, &link_grandparent.join("mid/identity")).is_err());
        assert!(victim_dir.join("keep").is_file());

        // 1b. Trailing-slash symlink must also be rejected (POSIX lstat follows trailing `/`).
        let trailing_slash_link = PathBuf::from(format!("{}/", link_grandparent.display()));
        assert!(stage_directory(&src, &trailing_slash_link).is_err());
        assert!(victim_dir.join("keep").is_file());

        // 2. Destination containing `..` must be rejected (`R2-M7`).
        let dotdot = tmp.path().join("work/../escape");
        assert!(stage_directory(&src, &dotdot).is_err());

        // 3. stage_single_file preserves existing destination when source is missing (`R2-L5`).
        let dst_file = tmp.path().join("single/token");
        stage_single_file(&src.join("a"), &dst_file).unwrap();
        assert_eq!(fs::read(&dst_file).unwrap(), b"ok");
        assert!(stage_single_file(&src.join("missing"), &dst_file).is_err());
        assert_eq!(fs::read(&dst_file).unwrap(), b"ok");
    }
}
