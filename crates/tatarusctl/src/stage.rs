//! Distroless runtime file staging, time-bounded first-start journal bootstrap,
//! and socket probes (`PR #465` Findings 3, Low #10, #11, #12).

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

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
    /// Require the Downward API's `TATARUS_STAGE_POD_NAME` to match this Pod
    /// before touching any directory, projected input or persistent state.
    #[arg(long, value_name = "POD")]
    pub require_pod_name: Option<String>,
    /// Copy every non-hidden regular file from `SOURCE_DIR` into a fresh `0700`
    /// `DEST_DIR` with mode `0400` (`SOURCE_DIR:DEST_DIR`). Verifies atomic
    /// Kubernetes `..data` generation consistency across the copy. A relative
    /// directory destination is resolved from the current working directory.
    #[arg(long = "copy-dir", value_name = "SOURCE_DIR:DEST_DIR")]
    pub copy_dirs: Vec<String>,
    /// Copy one projected or regular file `SOURCE_FILE` to `DEST_FILE` with
    /// mode `0400`, creating `DEST_FILE`'s parent directory (`0700`) if needed
    /// (`SOURCE_FILE:DEST_FILE`).
    #[arg(long = "copy-file", value_name = "SOURCE_FILE:DEST_FILE")]
    pub copy_files: Vec<String>,
    /// Ensure `DIR_PATH` exists as a non-symlink directory with octal permissions
    /// `MODE` (`MODE:DIR_PATH`, e.g. `0700:/var/lib/tatarus/private`).
    /// No world or special bits are allowed. The owner needs read permission
    /// or, on Linux and Android, at least directory search permission.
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
    // A StatefulSet scale-out gives each ordinal a different volume. The
    // chart pins one ordinal for the entire lifetime of local accounting.
    if let Some(expected) = args.require_pod_name.as_deref() {
        let actual = std::env::var("TATARUS_STAGE_POD_NAME").context("missing Pod name")?;
        ensure!(
            !expected.is_empty() && actual == expected,
            "staging refused outside the assigned Pod"
        );
    }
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
        // The owner must be able to reopen the directory on a later run.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        ensure!(
            mode & 0o500 != 0,
            "--mkdir mode {mode_text} must allow owner read or search"
        );
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        ensure!(
            mode & 0o400 != 0,
            "--mkdir mode {mode_text} must allow owner read"
        );
        ensure_dir_mode(Path::new(raw_path), mode)?;
    }
    for spec in &args.copy_dirs {
        let (src, dst) = split_pair(spec, "--copy-dir")?;
        // Keep the original spelling for the raw segment checks below. Do
        // not canonicalize a destination or follow any of its symlinks.
        let destination = if Path::new(dst).is_absolute() {
            PathBuf::from(dst)
        } else {
            let relative = dst.strip_prefix("./").unwrap_or(dst);
            ensure!(
                !relative.is_empty() && !relative.starts_with('/'),
                "invalid relative directory destination"
            );
            std::env::current_dir()?.join(relative)
        };
        stage_directory(Path::new(src), &destination)?;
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
    ensure_canonical_destination(path)?;
    if let Some(parent) = path.parent() {
        let mut prefix = PathBuf::new();
        for component in parent.components() {
            match component {
                std::path::Component::RootDir => {
                    prefix.push(component.as_os_str());
                }
                std::path::Component::Normal(part) => {
                    prefix.push(part);
                    let meta = fs::symlink_metadata(&prefix)
                        .with_context(|| format!("inspect socket ancestor {}", prefix.display()))?;
                    ensure!(
                        !meta.file_type().is_symlink() && meta.is_dir(),
                        "socket ancestor {} of {} is not a real directory",
                        prefix.display(),
                        path.display()
                    );
                }
                std::path::Component::Prefix(_)
                | std::path::Component::CurDir
                | std::path::Component::ParentDir => {
                    bail!("socket path {} must be canonical", path.display())
                }
            }
        }
    }
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("inspect socket {}", path.display()))?;
    ensure!(
        !metadata.file_type().is_symlink() && metadata.file_type().is_socket(),
        "{} is not a Unix domain socket",
        path.display()
    );
    Ok(())
}

/// Require the local service listener as well as its Unix socket peers to be up.
pub(crate) fn check_tcp_loopback(port: u16) -> Result<()> {
    ensure!(port != 0, "loopback TCP port must be nonzero");
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(500))
        .with_context(|| format!("connect to loopback TCP listener {address}"))?;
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

/// Rejects `.` and `..` path components and verifies every existing ancestor
/// component of `path` is a real directory (not a symlink), creating missing
/// directory components along the way (`R2-M7`). Callers first pass `path`
/// through [`ensure_canonical_destination`], because `Path::components` drops
/// non-leading `.` segments that this walk would otherwise never see.
fn create_parents_no_symlink_ancestors(path: &Path) -> Result<()> {
    use std::path::Component;

    let mut prefix = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                bail!("destination path {} must not contain '..'", path.display());
            }
            Component::CurDir => {
                bail!("destination path {} must not contain '.'", path.display());
            }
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

/// Rejects every destination spelling whose kernel resolution can differ from
/// the path the ancestor checks inspect (`CA-H10`). `Path::components` and
/// `Path::parent` silently drop non-leading `.` segments, repeated `/` and a
/// trailing `/`, whereas POSIX resolution follows a symlink named before any
/// of them: `/work/link/.` would pass a component walk of `/work` and then let
/// `lstat`, `chmod` or `remove_dir_all` act on the symlink's target. The raw
/// bytes must therefore form an absolute path below `/` made only of
/// non-empty segments other than `.` and `..`.
fn ensure_canonical_destination(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let raw = path.as_os_str().as_bytes();
    let Some(relative) = raw.strip_prefix(b"/") else {
        bail!("destination path {} must be absolute", path.display());
    };
    ensure!(
        !relative.is_empty(),
        "destination path must not be the filesystem root"
    );
    for segment in relative.split(|byte| *byte == b'/') {
        ensure!(
            !segment.is_empty(),
            "destination path {} must not contain empty segments ('//' or a trailing '/')",
            path.display()
        );
        ensure!(
            segment != b".",
            "destination path {} must not contain '.'",
            path.display()
        );
        ensure!(
            segment != b"..",
            "destination path {} must not contain '..'",
            path.display()
        );
    }
    Ok(())
}

fn open_real_dir(path: &Path, access: OFlags) -> rustix::io::Result<File> {
    rustix::fs::open(
        path,
        access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
}

fn fchmod_owned_dir(path: &Path, mode: u32) -> Result<()> {
    let (dir, path_only) = match open_real_dir(path, OFlags::RDONLY) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Err(rustix::io::Errno::ACCESS) => open_real_dir(path, OFlags::PATH).map(|dir| (dir, true)),
        result => result.map(|dir| (dir, false)),
    }
    .with_context(|| format!("open directory {}", path.display()))?;
    let meta = dir
        .metadata()
        .with_context(|| format!("inspect directory {}", path.display()))?;
    ensure!(
        meta.is_dir(),
        "{} exists and is not a real directory",
        path.display()
    );
    let euid = rustix::process::geteuid().as_raw();
    ensure!(
        meta.uid() == euid,
        "directory {} is owned by uid {}, expected {}",
        path.display(),
        meta.uid(),
        euid
    );
    let permissions = Mode::from_raw_mode(mode);
    if path_only {
        // A searchable, unreadable directory (e.g. 0300) can only be opened
        // with O_PATH. Resolve "." on the checked descriptor, never by name.
        rustix::fs::chmodat(&dir, ".", permissions, rustix::fs::AtFlags::empty())
    } else {
        rustix::fs::fchmod(&dir, permissions)
    }
    .with_context(|| format!("fchmod {:04o} {}", mode, path.display()))?;
    let verified = dir
        .metadata()
        .with_context(|| format!("verify directory {}", path.display()))?;
    ensure!(
        verified.is_dir() && (verified.mode() & 0o777) == mode,
        "directory {} did not retain mode {:04o}",
        path.display(),
        mode
    );
    Ok(())
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<()> {
    ensure_canonical_destination(path)?;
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
            // Open and verify a private directory before applying the final mode.
            DirBuilder::new()
                .mode(0o700)
                .create(path)
                .with_context(|| format!("create directory {}", path.display()))?;
        }
        Err(err) => return Err(err).with_context(|| format!("inspect {}", path.display())),
    }
    fchmod_owned_dir(path, mode)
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

/// Create an exclusive private sibling. Never remove a preexisting entry
/// at the generated name, even if it is an ordinary directory.
fn create_private_dir(path: &Path) -> Result<()> {
    ensure_canonical_destination(path)?;
    if let Some(parent) = path.parent() {
        create_parents_no_symlink_ancestors(parent)?;
    }
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .with_context(|| format!("create staging directory {}", path.display()))?;
    fchmod_owned_dir(path, 0o700).inspect_err(|_| discard_staging_dir(path))?;
    Ok(())
}

/// Returns whether `path` exists, failing unless an existing entry is a real
/// directory rather than a symlink or another file type.
fn existing_real_dir(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "destination {} is not a real directory",
                path.display()
            );
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspect destination {}", path.display())),
    }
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
    ensure_canonical_destination(destination)?;
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("destination directory path must have a parent directory")?;
    create_parents_no_symlink_ancestors(parent)?;
    existing_real_dir(destination)?;
    let dir_name = destination
        .file_name()
        .and_then(|n| n.to_str())
        .context("destination directory path must name a UTF-8 directory")?;
    let source_root = fs::canonicalize(source)
        .with_context(|| format!("resolve source directory {}", source.display()))?;

    // Every generation is copied into a private sibling first, so a missing,
    // escaping or non-regular source entry, a failed write or a concurrent
    // rotation never touches the existing destination (`CA-L4`, `R2-L5`).
    for _ in 0..MAX_GENERATION_RETRIES {
        let staging = parent.join(format!(".{dir_name}.stage.{}", random_stage_suffix()?));
        create_private_dir(&staging)?;
        let staged = stage_generation(source, &source_root, &staging)
            .and_then(|consistent| {
                if consistent {
                    install_staged_dir(&staging, destination, parent)?;
                }
                Ok(consistent)
            })
            .inspect_err(|_| discard_staging_dir(&staging))?;
        if staged {
            return Ok(());
        }
        discard_staging_dir(&staging);
    }
    bail!(
        "source directory {} rotated concurrently during staging; refusing mixed generation",
        source.display()
    );
}

/// Copies the current `..data` generation of `source` into a fresh `staging`
/// directory and returns whether that generation stayed current for the whole
/// copy.
fn stage_generation(source: &Path, source_root: &Path, staging: &Path) -> Result<bool> {
    let (generation, has_projection) = resolve_generation(source, source_root)?;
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
            resolved.starts_with(source_root),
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
        copy_readonly_0400(&resolved, &staging.join(&name))?;
        count = count.saturating_add(1);
    }
    ensure!(
        count > 0,
        "source directory {} contained no regular files to stage",
        source.display()
    );
    // Re-check `..data` after copying so a concurrent Kubernetes Secret
    // rotation cannot leave mixed cert/key generations (Low #11).
    if !has_projection {
        return Ok(true);
    }
    let (after, _) = resolve_generation(source, source_root)?;
    Ok(after == generation)
}

/// Prefer an atomic exchange of complete generations. If exchange is
/// unsupported, retain the previous generation until installation succeeds.
fn install_staged_dir(staging: &Path, destination: &Path, parent: &Path) -> Result<()> {
    sync_dir(staging)?;
    if existing_real_dir(destination)? {
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use rustix::fs::{CWD, RenameFlags};
            use rustix::io::Errno;

            match rustix::fs::renameat_with(CWD, staging, CWD, destination, RenameFlags::EXCHANGE) {
                Ok(()) => {
                    sync_dir(parent)?;
                    return fs::remove_dir_all(staging).with_context(|| {
                        format!("remove previous generation from {}", staging.display())
                    });
                }
                Err(Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP) => {}
                Err(errno) => {
                    return Err(errno).with_context(|| {
                        format!("swap staged directory {}", destination.display())
                    });
                }
            }
        }
        return install_with_backup(staging, destination, parent);
    }
    fs::rename(staging, destination)
        .with_context(|| format!("install staged directory {}", destination.display()))?;
    sync_dir(parent)
}

/// A two-rename installation can briefly leave the destination absent.
/// Keep a recoverable copy even when the rollback itself fails.
fn install_with_backup(staging: &Path, destination: &Path, parent: &Path) -> Result<()> {
    let backup = parent.join(format!(".prev.{}", random_stage_suffix()?));
    fs::rename(destination, &backup)
        .with_context(|| format!("rotate previous staging dir {}", destination.display()))?;
    if let Err(err) = fs::rename(staging, destination) {
        if let Err(restore_err) = fs::rename(&backup, destination) {
            return Err(err).with_context(|| {
                format!(
                    "install {} (also failed to restore backup {}: {restore_err})",
                    destination.display(),
                    backup.display()
                )
            });
        }
        return Err(err).with_context(|| format!("install {}", destination.display()));
    }
    sync_dir(parent)?;
    fs::remove_dir_all(&backup)
        .with_context(|| format!("remove previous generation from {}", backup.display()))
}

/// Best-effort removal of an abandoned staging sibling. A path that is no
/// longer a real directory is left alone rather than followed.
fn discard_staging_dir(staging: &Path) {
    if fs::symlink_metadata(staging)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
    {
        drop(fs::remove_dir_all(staging));
    }
}

fn stage_single_file(source: &Path, destination: &Path) -> Result<()> {
    ensure_canonical_destination(destination)?;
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
    // `Path::file_name`/`parent` drop a trailing `.`, so `/state/link/.` would
    // otherwise chmod `/state` and probe the symlink's target (`CA-H10`).
    ensure_canonical_destination(target)?;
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
    open_real_dir(path, OFlags::RDONLY)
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

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn mkdir(path: &Path, mode: u32) -> Result<()> {
        run_stage_at(
            StageArgs {
                require_pod_name: None,
                copy_dirs: vec![],
                copy_files: vec![],
                mkdirs: vec![format!("{mode:04o}:{}", path.display())],
                bootstrap_journal: None,
                bootstrap_not_after: None,
            },
            &SystemClock,
        )
    }

    #[test]
    fn mkdir_rejects_unusable_modes_before_creating_any_directories() {
        let tmp = TempDir::new().unwrap();
        let parent = tmp.path().join("new");
        for mode in [0o000, 0o200, 0o270, 0o701, 0o1700] {
            assert!(mkdir(&parent.join("target"), mode).is_err());
            assert!(!parent.exists());
        }
    }

    #[test]
    fn mkdir_can_reapply_and_change_supported_modes() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("target");
        for mode in [
            #[cfg(any(target_os = "linux", target_os = "android"))]
            0o300,
            0o400,
            0o710,
            0o700,
        ] {
            for _ in 0..2 {
                mkdir(&target, mode).unwrap();
                assert_eq!(mode_of(&target), mode);
            }
        }
    }

    fn entry_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Builds a real `0755` staging root holding `link-gp`, a symlink to a
    /// populated `0755` victim directory outside the root.
    fn symlinked_victim(tmp: &TempDir) -> (PathBuf, PathBuf, PathBuf) {
        let root = tmp.path().join("state");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, Permissions::from_mode(0o755)).unwrap();
        let victim = tmp.path().join("victim-root");
        fs::create_dir_all(victim.join("mid")).unwrap();
        fs::write(victim.join("keep"), b"precious").unwrap();
        fs::write(victim.join("mid/keep"), b"precious").unwrap();
        fs::set_permissions(&victim, Permissions::from_mode(0o755)).unwrap();
        let link = root.join("link-gp");
        symlink(&victim, &link).unwrap();
        (root, link, victim)
    }

    fn assert_victim_untouched(root: &Path, victim: &Path) {
        assert_eq!(entry_names(victim), ["keep", "mid"]);
        assert_eq!(fs::read(victim.join("keep")).unwrap(), b"precious");
        assert_eq!(fs::read(victim.join("mid/keep")).unwrap(), b"precious");
        assert_eq!(mode_of(victim), 0o755, "victim must not be chmodded");
        assert_eq!(mode_of(root), 0o755, "staging root must not be chmodded");
        assert_eq!(entry_names(root), ["link-gp"]);
    }

    #[test]
    fn canonical_destination_accepts_plain_absolute_paths_only() {
        for good in [
            "/work",
            "/work/identity",
            "/var/lib/tatarus/private/.hidden",
        ] {
            ensure_canonical_destination(Path::new(good)).unwrap();
        }
        for bad in [
            "",
            "/",
            "//",
            "work/identity",
            "./work",
            "/work/",
            "/work//identity",
            "//work",
            "/work/.",
            "/work/./identity",
            "/./work",
            "/work/..",
            "/work/../identity",
        ] {
            assert!(
                ensure_canonical_destination(Path::new(bad)).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn dot_segment_after_symlink_cannot_reach_victim_through_any_entry_point() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a"), b"ok").unwrap();
        let (root, link, victim) = symlinked_victim(&tmp);
        let spell = |suffix: &str| PathBuf::from(format!("{}{suffix}", link.display()));

        // `Path::parent` of `link-gp/.` is the real `state` directory, so the
        // component-based ancestor walk alone never inspected the symlink.
        for destination in [spell("/."), spell("/./mid"), spell("//mid"), spell("/")] {
            assert!(stage_directory(&src, &destination).is_err());
            assert_victim_untouched(&root, &victim);
            assert!(create_private_dir(&destination).is_err());
            assert_victim_untouched(&root, &victim);
            assert!(ensure_dir_mode(&destination, 0o700).is_err());
            assert_victim_untouched(&root, &victim);
            assert!(stage_single_file(&src.join("a"), &destination.join("token")).is_err());
            assert_victim_untouched(&root, &victim);
        }
        let dotted_root = PathBuf::from(format!("{}/./link-gp", root.display()));
        assert!(stage_directory(&src, &dotted_root).is_err());
        assert!(stage_directory(&src, &link).is_err());
        assert_victim_untouched(&root, &victim);

        // The bootstrap path would otherwise chmod `state` to 0700 and record a
        // marker beside the symlink.
        let now = UnixMillis(1_800_000_000_000);
        let deadline = UnixMillis(1_800_000_060_000);
        assert!(bootstrap_journal_once(&spell("/."), deadline, now).is_err());
        assert!(bootstrap_journal_once(&spell("/./journal"), deadline, now).is_err());
        assert_victim_untouched(&root, &victim);

        // The CLI entry point applies the same validation.
        let args = StageArgs {
            require_pod_name: None,
            copy_dirs: vec![],
            copy_files: vec![],
            mkdirs: vec![format!("0700:{}/.", link.display())],
            bootstrap_journal: None,
            bootstrap_not_after: None,
        };
        assert!(run_stage_at(args, &SystemClock).is_err());
        assert_victim_untouched(&root, &victim);

        // A canonical spelling under the same root still works.
        ensure_dir_mode(&root.join("private"), 0o700).unwrap();
        assert_eq!(mode_of(&root.join("private")), 0o700);
        bootstrap_journal_once(&root.join("private/journal"), deadline, now).unwrap();
        assert!(root.join("private/journal").is_file());
    }

    #[test]
    fn staging_does_not_remove_existing_siblings_and_rolls_back_a_failed_install() {
        let tmp = TempDir::new().unwrap();
        let parent = tmp.path();
        let dst = parent.join("identity");
        create_private_dir(&dst).unwrap();
        fs::write(dst.join("keep"), b"old").unwrap();
        assert!(create_private_dir(&dst).is_err());
        assert_eq!(fs::read(dst.join("keep")).unwrap(), b"old");
        assert!(install_with_backup(&parent.join("missing"), &dst, parent).is_err());
        assert_eq!(entry_names(parent), ["identity"]);
        assert_eq!(fs::read(dst.join("keep")).unwrap(), b"old");
    }

    #[test]
    fn copy_dir_keeps_existing_destination_until_new_generation_is_complete() {
        let tmp = TempDir::new().unwrap();
        let work = tmp.path().join("work");
        let dst = work.join("identity");
        let old = tmp.path().join("old");
        fs::create_dir(&old).unwrap();
        fs::write(old.join("tls.crt"), b"old-cert").unwrap();
        fs::write(old.join("tls.key"), b"old-key").unwrap();
        stage_directory(&old, &dst).unwrap();

        let assert_old_generation = || {
            assert_eq!(
                entry_names(&work),
                ["identity"],
                "no staging sibling may remain"
            );
            assert_eq!(entry_names(&dst), ["tls.crt", "tls.key"]);
            assert_eq!(fs::read(dst.join("tls.crt")).unwrap(), b"old-cert");
            assert_eq!(fs::read(dst.join("tls.key")).unwrap(), b"old-key");
        };

        // A non-regular entry is rejected even when valid files sit beside it.
        let nested = tmp.path().join("nested");
        fs::create_dir_all(nested.join("zz-subdir")).unwrap();
        fs::write(nested.join("tls.crt"), b"new-cert").unwrap();
        assert!(stage_directory(&nested, &dst).is_err());
        assert_old_generation();

        // An entry escaping the source root is rejected.
        let escaping = tmp.path().join("escaping");
        fs::create_dir(&escaping).unwrap();
        fs::write(escaping.join("tls.crt"), b"new-cert").unwrap();
        fs::write(tmp.path().join("outside"), b"secret").unwrap();
        symlink(tmp.path().join("outside"), escaping.join("tls.key")).unwrap();
        assert!(stage_directory(&escaping, &dst).is_err());
        assert_old_generation();

        // Missing and empty sources are rejected.
        assert!(stage_directory(&tmp.path().join("missing"), &dst).is_err());
        assert_old_generation();
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty).unwrap();
        assert!(stage_directory(&empty, &dst).is_err());
        assert_old_generation();

        // A valid new generation replaces the old one completely.
        let new = tmp.path().join("new");
        fs::create_dir(&new).unwrap();
        fs::write(new.join("tls.crt"), b"new-cert").unwrap();
        stage_directory(&new, &dst).unwrap();
        assert_eq!(entry_names(&work), ["identity"]);
        assert_eq!(entry_names(&dst), ["tls.crt"]);
        assert_eq!(fs::read(dst.join("tls.crt")).unwrap(), b"new-cert");
        assert_eq!(mode_of(&dst), 0o700);
        assert_eq!(mode_of(&dst.join("tls.crt")), 0o400);

        // A destination replaced by a symlink is refused and its target kept.
        let victim = tmp.path().join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("keep"), b"precious").unwrap();
        let linked = work.join("linked");
        symlink(&victim, &linked).unwrap();
        assert!(stage_directory(&new, &linked).is_err());
        assert_eq!(entry_names(&victim), ["keep"]);
        assert_eq!(entry_names(&work), ["identity", "linked"]);
    }
}
