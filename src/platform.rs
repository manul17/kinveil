//! Cross-platform OS abstractions for filesystem permissions, paths, shells, and editors.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};

#[cfg(unix)]
use anyhow::anyhow;
use anyhow::{Context, Result, bail};
use tempfile::{NamedTempFile, TempDir};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

#[cfg(windows)]
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
#[cfg(windows)]
use std::os::windows::process::CommandExt as _;
#[cfg(windows)]
use std::process::Stdio;

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const ZERO_CHUNK_SIZE: usize = 8192;
const MAX_WIPE_DEPTH: usize = 8;

/// Builds a [`Command`] with Unix dynamic-linker injection variables stripped.
pub fn sanitized_command(program: impl AsRef<OsStr>) -> Command {
    #[cfg(unix)]
    {
        let mut cmd = Command::new(program);
        cmd.env_remove("LD_PRELOAD")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("DYLD_INSERT_LIBRARIES")
            .env_remove("DYLD_LIBRARY_PATH");
        cmd
    }
    #[cfg(not(unix))]
    {
        Command::new(program)
    }
}

#[cfg(windows)]
fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(name)
}

#[cfg(any(windows, test))]
fn windows_user_home_dir_from(get_env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(profile) = get_env("USERPROFILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(profile));
    }
    if let (Some(drive), Some(path)) = (
        get_env("HOMEDRIVE").filter(|v| !v.is_empty()),
        get_env("HOMEPATH").filter(|v| !v.is_empty()),
    ) {
        let mut combined = drive;
        combined.push(path);
        return Some(PathBuf::from(combined));
    }
    get_env("HOME").filter(|v| !v.is_empty()).map(PathBuf::from)
}

#[cfg(windows)]
fn current_user_sid() -> Option<&'static str> {
    static SID: OnceLock<Option<String>> = OnceLock::new();
    SID.get_or_init(|| {
        let out = Command::new(system32_exe("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .stdin(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let candidate = trimmed
                .rsplit_once(',')
                .map_or(trimmed, |(_, rhs)| rhs)
                .trim()
                .trim_matches('"');
            if candidate.starts_with("S-1-")
                && candidate.len() > 4
                && candidate[4..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-')
            {
                return Some(candidate.to_owned());
            }
        }
        None
    })
    .as_deref()
}

#[cfg(windows)]
fn run_icacls_restrict(path: &Path, is_dir: bool) -> Result<()> {
    let sid = current_user_sid().ok_or_else(|| {
        anyhow::anyhow!("failed to resolve current Windows user SID via whoami.exe")
    })?;
    let target = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let (user_grant, sys_grant, admin_grant) = if is_dir {
        (
            format!("*{sid}:(OI)(CI)F"),
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        )
    } else {
        (format!("*{sid}:F"), "*S-1-5-18:F", "*S-1-5-32-544:F")
    };
    let out = Command::new(system32_exe("icacls.exe"))
        .arg(&target)
        .args([
            "/L",
            "/inheritance:r",
            "/grant:r",
            &user_grant,
            "/grant:r",
            sys_grant,
            "/grant:r",
            admin_grant,
            "/q",
        ])
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("failed to run icacls.exe on {}", target.display()))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let detail = if detail.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        } else {
            detail
        };
        bail!(
            "icacls.exe failed hardening {} ({}): {detail}",
            target.display(),
            out.status
        );
    }
    Ok(())
}

/// Hardens permissions on a newly created private directory (no-op on Unix where
/// `0o700` is applied directly; sets owner/SYSTEM/Administrators-only NTFS ACL on Windows).
fn restrict_private_dir(dir: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        run_icacls_restrict(dir, true)
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Hardens permissions on a private file (no-op on Unix where `0o600` is applied at creation;
/// sets owner/SYSTEM/Administrators-only NTFS ACL with `/L` on Windows).
pub fn restrict_private_file(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        run_icacls_restrict(path, false)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

fn nonempty_env_from(get_env: &dyn Fn(&str) -> Option<OsString>, name: &str) -> Option<OsString> {
    get_env(name).filter(|v| !v.is_empty() && v.to_str().is_none_or(|s| !s.trim().is_empty()))
}

fn default_state_path_from(
    filename: &str,
    is_windows: bool,
    get_env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf> {
    if let Some(xdg) = nonempty_env_from(get_env, "XDG_DATA_HOME") {
        return Ok(PathBuf::from(xdg).join("kinveil").join(filename));
    }
    if !is_windows {
        let home = nonempty_env_from(get_env, "HOME").ok_or_else(|| {
            anyhow::anyhow!("cannot determine default state path: HOME is not set")
        })?;
        return Ok(PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("kinveil")
            .join(filename));
    }
    #[cfg(any(windows, test))]
    {
        if let Some(local_app_data) = nonempty_env_from(get_env, "LOCALAPPDATA") {
            return Ok(PathBuf::from(local_app_data).join("kinveil").join(filename));
        }
        if let Some(home) = windows_user_home_dir_from(get_env) {
            return Ok(home
                .join(".local")
                .join("share")
                .join("kinveil")
                .join(filename));
        }
        bail!("cannot determine default state path: neither LOCALAPPDATA nor USERPROFILE is set")
    }
    #[cfg(not(any(windows, test)))]
    unreachable!()
}

/// Returns the default encrypted vault path.
pub fn default_state_path(filename: &str) -> Result<PathBuf> {
    default_state_path_from(filename, cfg!(windows), &|k| std::env::var_os(k))
}

fn artifacts_cache_dir_from(
    is_windows: bool,
    get_env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf> {
    if let Some(override_dir) = nonempty_env_from(get_env, "KINVEIL_CACHE_DIR") {
        let s = override_dir.to_string_lossy();
        return Ok(PathBuf::from(s.trim()));
    }
    if let Some(xdg) = nonempty_env_from(get_env, "XDG_CACHE_HOME") {
        let s = xdg.to_string_lossy();
        return Ok(PathBuf::from(s.trim()).join("kinveil").join("artifacts"));
    }
    if !is_windows {
        let home = nonempty_env_from(get_env, "HOME")
            .ok_or_else(|| anyhow::anyhow!("cannot determine HOME directory for artifact cache"))?;
        return Ok(PathBuf::from(home)
            .join(".cache")
            .join("kinveil")
            .join("artifacts"));
    }
    #[cfg(any(windows, test))]
    {
        if let Some(local_app_data) = nonempty_env_from(get_env, "LOCALAPPDATA") {
            return Ok(PathBuf::from(local_app_data)
                .join("kinveil")
                .join("cache")
                .join("artifacts"));
        }
        if let Some(home) = windows_user_home_dir_from(get_env) {
            return Ok(home.join(".cache").join("kinveil").join("artifacts"));
        }
        bail!(
            "cannot determine artifact cache directory: neither LOCALAPPDATA nor USERPROFILE is set"
        )
    }
    #[cfg(not(any(windows, test)))]
    unreachable!()
}

/// Returns the default runtime artifact cache directory.
pub fn artifacts_cache_dir() -> Result<PathBuf> {
    artifacts_cache_dir_from(cfg!(windows), &|k| std::env::var_os(k))
}

fn user_known_hosts_paths_from(
    is_windows: bool,
    get_env: &dyn Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Some(home) = nonempty_env_from(get_env, "HOME") {
        homes.push(PathBuf::from(home));
    }
    #[cfg(any(windows, test))]
    if is_windows
        && let Some(win_home) = windows_user_home_dir_from(get_env)
        && !homes.iter().any(|p| {
            p.to_string_lossy()
                .eq_ignore_ascii_case(&win_home.to_string_lossy())
        })
    {
        homes.push(win_home);
    }
    #[cfg(not(any(windows, test)))]
    let _ = is_windows;
    homes
        .into_iter()
        .map(|h| h.join(".ssh").join("known_hosts"))
        .collect()
}

/// Returns candidate user OpenSSH `known_hosts` paths in priority order.
pub fn user_known_hosts_paths() -> Vec<PathBuf> {
    user_known_hosts_paths_from(cfg!(windows), &|k| std::env::var_os(k))
}

pub fn read_nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Verifies `dir` is an existing real (non-symlink) private directory (`0700` on Unix).
pub fn verify_private_dir(dir: &Path, kind: &str) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting {kind} directory {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to use symlinked {kind} directory {}",
            dir.display()
        );
    }
    if !meta.is_dir() {
        bail!("{kind} path {} is not a directory", dir.display());
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "{kind} directory {} has overly permissive mode {mode:04o}; expected 0700 (no group/other access)",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Verifies `path` is an existing regular (non-symlink) private file (`0600` on Unix).
pub fn verify_private_file(path: &Path, kind: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {kind} file {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to use symlinked {kind} file {}", path.display());
    }
    if !meta.is_file() {
        bail!("{kind} path {} is not a regular file", path.display());
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "{kind} file {} has overly permissive mode {mode:04o}; expected 0600 (no group/other access)",
                path.display()
            );
        }
    }
    Ok(())
}

/// Recursively creates any missing directories in `target` with private permissions.
pub fn create_private_dir_all(target: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cur = target;
    while fs::symlink_metadata(cur).is_err() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    let mut created_top: Option<&Path> = None;
    for dir in missing.into_iter().rev() {
        fs::create_dir(dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
        if created_top.is_none() {
            created_top = Some(dir);
            restrict_private_dir(dir)?;
        }
    }
    Ok(())
}

/// Creates missing directories under an already-private root directory without re-running
/// `icacls.exe` on Windows (children inherit the root's `(OI)(CI)` NTFS ACL).
pub fn create_private_subdir_all(target: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cur = target;
    while fs::symlink_metadata(cur).is_err() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    for dir in missing.into_iter().rev() {
        fs::create_dir(dir)
            .with_context(|| format!("failed to create directory {}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    }
    Ok(())
}

/// Ensures `dir` exists and passes [`verify_private_dir`].
pub fn ensure_private_dir(dir: &Path, kind: &str) -> Result<()> {
    if fs::symlink_metadata(dir).is_err() {
        create_private_dir_all(dir)
            .with_context(|| format!("creating {kind} directory {}", dir.display()))?;
    }
    verify_private_dir(dir, kind)
}

/// Opens or creates an exclusive lock file with private permissions without following symlinks.
pub fn open_private_lock_file(lock_path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        opts.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
        opts.open(lock_path)
    }
    #[cfg(windows)]
    {
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(lock_path)?;
        let meta = file.metadata()?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to lock through reparse point or non-regular file",
            ));
        }
        Ok(file)
    }
}

/// Creates a new temp file inside `parent` with the requested Unix mode.
pub fn create_private_tempfile_in(
    parent: &Path,
    prefix: &str,
    suffix: &str,
    mode: u32,
) -> io::Result<NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    if !suffix.is_empty() {
        builder.suffix(suffix);
    }
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(mode));
    #[cfg(not(unix))]
    let _ = mode;
    builder.tempfile_in(parent)
}

/// Creates a new private temporary directory inside `parent`.
pub fn create_private_tempdir_in(parent: &Path, prefix: &str) -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    let dir = builder
        .tempdir_in(parent)
        .with_context(|| format!("creating temp dir in {}", parent.display()))?;
    restrict_private_dir(dir.path())?;
    Ok(dir)
}

/// Creates a new private temporary directory in the OS temp directory.
#[cfg(any(not(target_os = "linux"), test))]
fn create_private_tempdir(prefix: &str) -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    builder.permissions(fs::Permissions::from_mode(0o700));
    let dir = builder.tempdir().context("creating private temp dir")?;
    restrict_private_dir(dir.path())?;
    Ok(dir)
}

/// Linux `TMPFS_MAGIC` from `<linux/magic.h>`.
#[cfg(target_os = "linux")]
const TMPFS_MAGIC: rustix::fs::FsWord = 0x0102_1994;

/// Verifies `/dev/shm` is a real directory mounted as RAM-backed `tmpfs` on Linux.
#[cfg(target_os = "linux")]
pub fn ensure_shm_tmpfs() -> Result<&'static Path> {
    let shm = Path::new("/dev/shm");
    let meta = fs::symlink_metadata(shm).context("failed to inspect /dev/shm")?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("/dev/shm must be a real directory");
    }
    let st = rustix::fs::statfs(shm).context("statfs(/dev/shm) failed")?;
    if st.f_type != TMPFS_MAGIC {
        bail!("/dev/shm is not mounted as RAM-backed tmpfs; refusing to write plaintext temp data");
    }
    Ok(shm)
}

fn active_secure_dirs() -> &'static Mutex<Vec<PathBuf>> {
    static DIRS: OnceLock<Mutex<Vec<PathBuf>>> = OnceLock::new();
    DIRS.get_or_init(|| Mutex::new(Vec::new()))
}

fn ensure_signal_cleanup_installed() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = ctrlc::set_handler(|| {
            let paths = if let Ok(mut guard) = active_secure_dirs().lock() {
                std::mem::take(&mut *guard)
            } else {
                Vec::new()
            };
            for dir in paths {
                wipe_dir_contents(&dir, 0);
                let _ = fs::remove_dir_all(&dir);
            }
            std::process::exit(130);
        });
    });
}

fn zero_overwrite_file(path: &Path, file_len: u64) {
    let Ok(mut f) = open_existing_file_nofollow_write(path) else {
        return;
    };
    let buf = [0u8; ZERO_CHUNK_SIZE];
    let mut remaining = file_len;
    while remaining > 0 {
        let n = usize::try_from(remaining.min(ZERO_CHUNK_SIZE as u64)).unwrap_or(ZERO_CHUNK_SIZE);
        if f.write_all(&buf[..n]).is_err() {
            break;
        }
        remaining -= n as u64;
    }
    let _ = f.sync_data();
}

fn wipe_dir_contents(dir: &Path, depth: usize) {
    if depth > MAX_WIPE_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            zero_overwrite_file(&p, meta.len());
        } else if meta.is_dir() {
            wipe_dir_contents(&p, depth + 1);
        }
    }
}

/// Private temporary directory that prefers `/dev/shm` tmpfs on Linux (and owner/`SYSTEM`/
/// `Administrators`-only NTFS ACLs on Windows), overwrites regular files with zeroes in fixed-size
/// chunks before deletion on drop, and registers a signal/console-ctrl cleanup hook.
pub struct SecureTempDir {
    dir: TempDir,
}

impl SecureTempDir {
    pub fn create(prefix: &str, warn_non_tmpfs: bool) -> Result<Self> {
        ensure_signal_cleanup_installed();

        #[cfg(target_os = "linux")]
        let dir = {
            let _ = warn_non_tmpfs;
            let shm = ensure_shm_tmpfs()?;
            create_private_tempdir_in(shm, prefix)
                .with_context(|| format!("failed to create tmpfs dir in {}", shm.display()))?
        };

        #[cfg(not(target_os = "linux"))]
        let dir = {
            if warn_non_tmpfs {
                eprintln!(
                    "Warning: host OS lacks /dev/shm tmpfs verification; using private OS temp directory"
                );
            }
            create_private_tempdir(prefix)
                .context("failed to create private temporary directory")?
        };

        if let Ok(mut guard) = active_secure_dirs().lock() {
            guard.push(dir.path().to_path_buf());
        }
        Ok(Self { dir })
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for SecureTempDir {
    fn drop(&mut self) {
        wipe_dir_contents(self.dir.path(), 0);
        if let Ok(mut guard) = active_secure_dirs().lock() {
            guard.retain(|p| p != self.dir.path());
        }
    }
}

/// Flushes parent directory metadata after an atomic rename on Unix.
/// On Windows, opening a directory handle with `File::open` is not permitted (`ERROR_ACCESS_DENIED`),
/// and NTFS journals directory metadata updates automatically.
pub fn sync_parent_dir(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir_handle = File::open(parent)
            .with_context(|| format!("opening {} for directory fsync", parent.display()))?;
        dir_handle
            .sync_all()
            .with_context(|| format!("fsyncing directory {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

/// Creates a brand-new private file without following symlinks/reparse points.
pub fn open_private_new_file(path: &Path, mode: u32) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(mode)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
    }
    #[cfg(windows)]
    {
        let _ = mode;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
}

/// Opens an existing regular file for writing without following symlinks/reparse points.
fn open_existing_file_nofollow_write(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
        opts.open(path)
    }
    #[cfg(windows)]
    {
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to write through reparse point or non-regular file",
            ));
        }
        Ok(file)
    }
}

/// Returns the default editor binary when neither `VISUAL` nor `EDITOR` is configured.
pub fn default_editor() -> &'static str {
    #[cfg(windows)]
    {
        "notepad"
    }
    #[cfg(not(windows))]
    {
        "vi"
    }
}

/// Splits an `EDITOR` / `VISUAL` command string into executable + arguments.
pub fn split_editor_command(raw: &str) -> Result<Vec<String>> {
    #[cfg(unix)]
    {
        shlex::split(raw).ok_or_else(|| anyhow!("invalid quoted EDITOR/VISUAL command"))
    }
    #[cfg(windows)]
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        // Windows users frequently set EDITOR to an unquoted executable path containing spaces.
        if Path::new(trimmed).is_file() {
            return Ok(vec![trimmed.to_owned()]);
        }
        split_windows_command_line(trimmed)
    }
}

/// Parses a Windows command line using `CommandLineToArgvW`-compatible double-quote rules
/// so backslashes in Windows file paths remain intact.
#[cfg(any(windows, test))]
fn split_windows_command_line(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut chars = input.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
            continue;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while let Some(&c) = chars.peek() {
            if !in_quotes && c.is_whitespace() {
                break;
            }
            match c {
                '\\' => {
                    let mut slashes = 0usize;
                    while matches!(chars.peek(), Some('\\')) {
                        chars.next();
                        slashes += 1;
                    }
                    if matches!(chars.peek(), Some('"')) {
                        for _ in 0..(slashes / 2) {
                            arg.push('\\');
                        }
                        if !slashes.is_multiple_of(2) {
                            chars.next();
                            arg.push('"');
                        }
                    } else {
                        for _ in 0..slashes {
                            arg.push('\\');
                        }
                    }
                }
                '"' => {
                    chars.next();
                    in_quotes = !in_quotes;
                }
                _ => {
                    chars.next();
                    arg.push(c);
                }
            }
        }
        if in_quotes {
            bail!("invalid quoted EDITOR/VISUAL command");
        }
        args.push(arg);
    }

    Ok(args)
}

/// Executes `KINVEIL_PASSPHRASE_COMMAND` via the host OS shell with dynamic-linker vars stripped.
pub fn run_passphrase_command(cmd: &str) -> Result<Output> {
    #[cfg(unix)]
    {
        sanitized_command("sh")
            .args(["-c", cmd])
            .output()
            .context("failed to execute KINVEIL_PASSPHRASE_COMMAND")
    }
    #[cfg(windows)]
    {
        if cmd.contains('\0') {
            bail!("KINVEIL_PASSPHRASE_COMMAND must not contain NUL bytes");
        }
        Command::new(system32_exe("cmd.exe"))
            .args(["/d", "/s", "/c"])
            .raw_arg(format!("\"{cmd}\""))
            .output()
            .context("failed to execute KINVEIL_PASSPHRASE_COMMAND")
    }
}

fn read_secret_lines<R: io::BufRead>(mut reader: R) -> Result<VecDeque<Zeroizing<String>>> {
    let mut lines = VecDeque::new();
    loop {
        let mut buf = Zeroizing::new(String::new());
        let n = reader.read_line(&mut buf)?;
        if n == 0 {
            break;
        }
        let trimmed_len = buf.trim_end_matches(['\r', '\n']).len();
        buf.truncate(trimmed_len);
        if !buf.is_empty() {
            lines.push_back(buf);
        }
    }
    Ok(lines)
}

/// Reads secret lines from `KINVEIL_PASSPHRASE_FD`.
/// On Unix, reads `/proc/self/fd/<fd>` or `/dev/fd/<fd>`.
/// On Windows, supports `fd == 0` (stdin).
pub fn read_passphrase_fd_lines(fd_num: i32) -> Result<VecDeque<Zeroizing<String>>> {
    #[cfg(unix)]
    {
        let file = File::open(format!("/proc/self/fd/{fd_num}"))
            .or_else(|_| File::open(format!("/dev/fd/{fd_num}")))
            .context("failed to read from KINVEIL_PASSPHRASE_FD")?;
        read_secret_lines(BufReader::new(file))
    }
    #[cfg(windows)]
    {
        if fd_num != 0 {
            bail!(
                "KINVEIL_PASSPHRASE_FD={fd_num} is not supported on Windows; use KINVEIL_PASSPHRASE_FD=0 (stdin) or KINVEIL_PASSPHRASE_COMMAND"
            );
        }
        let stdin = io::stdin();
        read_secret_lines(BufReader::new(stdin.lock()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::*;

    fn map_env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k| map.get(k).map(OsString::from)
    }

    #[test]
    fn default_paths_and_known_hosts_precedence_across_os() {
        let unix_xdg = map_env(&[("XDG_DATA_HOME", "/xdg/data"), ("HOME", "/home/u")]);
        assert_eq!(
            default_state_path_from("state.enc", false, &unix_xdg).unwrap(),
            PathBuf::from("/xdg/data/kinveil/state.enc")
        );

        let unix_home = map_env(&[("HOME", "/home/u")]);
        assert_eq!(
            default_state_path_from("state.enc", false, &unix_home).unwrap(),
            PathBuf::from("/home/u/.local/share/kinveil/state.enc")
        );
        assert_eq!(
            artifacts_cache_dir_from(false, &unix_home).unwrap(),
            PathBuf::from("/home/u/.cache/kinveil/artifacts")
        );

        let win_local = map_env(&[
            ("LOCALAPPDATA", r"C:\Users\Alice\AppData\Local"),
            ("USERPROFILE", r"C:\Users\Alice"),
        ]);
        assert_eq!(
            default_state_path_from("state.enc", true, &win_local).unwrap(),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("kinveil")
                .join("state.enc")
        );
        assert_eq!(
            artifacts_cache_dir_from(true, &win_local).unwrap(),
            PathBuf::from(r"C:\Users\Alice\AppData\Local")
                .join("kinveil")
                .join("cache")
                .join("artifacts")
        );

        let cache_ovr = map_env(&[
            ("KINVEIL_CACHE_DIR", "  /custom/cache  "),
            ("XDG_CACHE_HOME", "/xdg/cache"),
        ]);
        assert_eq!(
            artifacts_cache_dir_from(true, &cache_ovr).unwrap(),
            PathBuf::from("/custom/cache")
        );

        let win_drive = map_env(&[("HOMEDRIVE", "C:"), ("HOMEPATH", r"\Users\Bob")]);
        assert_eq!(
            default_state_path_from("state.enc", true, &win_drive).unwrap(),
            PathBuf::from(r"C:\Users\Bob")
                .join(".local")
                .join("share")
                .join("kinveil")
                .join("state.enc")
        );

        // Case-insensitive dedup between HOME and USERPROFILE on Windows.
        let win_dedup = map_env(&[
            ("HOME", r"c:\users\alice"),
            ("USERPROFILE", r"C:\Users\Alice"),
        ]);
        assert_eq!(user_known_hosts_paths_from(true, &win_dedup).len(), 1);

        let win_distinct = map_env(&[
            ("HOME", r"C:\msys\home\alice"),
            ("USERPROFILE", r"C:\Users\Alice"),
        ]);
        let khs = user_known_hosts_paths_from(true, &win_distinct);
        assert_eq!(khs.len(), 2);
        assert_eq!(
            khs[0],
            PathBuf::from(r"C:\msys\home\alice")
                .join(".ssh")
                .join("known_hosts")
        );
        assert_eq!(
            khs[1],
            PathBuf::from(r"C:\Users\Alice")
                .join(".ssh")
                .join("known_hosts")
        );
    }

    #[test]
    fn windows_command_line_splitter_preserves_backslashes_and_quotes() {
        assert_eq!(
            split_windows_command_line(r"C:\Windows\System32\notepad.exe").unwrap(),
            vec![r"C:\Windows\System32\notepad.exe"]
        );
        assert_eq!(
            split_windows_command_line(
                r#""C:\Program Files\Microsoft VS Code\bin\code.cmd" --wait"#
            )
            .unwrap(),
            vec![r"C:\Program Files\Microsoft VS Code\bin\code.cmd", "--wait"]
        );
        assert_eq!(
            split_windows_command_line(
                r#"powershell.exe -NoProfile -File "C:\Users\Jane Doe\edit.ps1""#
            )
            .unwrap(),
            vec![
                "powershell.exe",
                "-NoProfile",
                "-File",
                r"C:\Users\Jane Doe\edit.ps1"
            ]
        );
        assert_eq!(
            split_windows_command_line(r#"tool "arg with \"quote\"" "dir\\""#).unwrap(),
            vec!["tool", r#"arg with "quote""#, r"dir\"]
        );
        assert!(split_windows_command_line(r#""unclosed path"#).is_err());
    }

    #[test]
    fn wipe_dir_contents_zeroes_nested_files_in_chunks_and_skips_links() {
        let dir = create_private_tempdir("kinveil-wipe-unit-").unwrap();
        let nested = dir.path().join("sub");
        create_private_subdir_all(&nested).unwrap();
        let payload = vec![0xA5u8; ZERO_CHUNK_SIZE * 2 + 137];
        let f1 = dir.path().join("top.key");
        let f2 = nested.join("nested.key");
        fs::write(&f1, &payload).unwrap();
        fs::write(&f2, &payload).unwrap();

        wipe_dir_contents(dir.path(), 0);
        assert_eq!(fs::read(&f1).unwrap(), vec![0u8; payload.len()]);
        assert_eq!(fs::read(&f2).unwrap(), vec![0u8; payload.len()]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_hardening_reparse_guards_and_shell_helpers() {
        let parent = create_private_tempdir("kinveil-acl-unit-").unwrap();
        let top_created = parent.path().join("sub");
        let nested = top_created.join("vault");
        create_private_dir_all(&nested).unwrap();

        let read_sddl = |target: &Path, name: &str| -> String {
            let sddl_path = parent.path().join(name);
            let save = Command::new(system32_exe("icacls.exe"))
                .arg(target)
                .arg("/save")
                .arg(&sddl_path)
                .arg("/L")
                .output()
                .expect("run icacls /save");
            assert!(save.status.success(), "icacls /save failed");
            let raw = fs::read(&sddl_path).expect("read sddl file");
            let payload = if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
                &raw[2..]
            } else {
                &raw[..]
            };
            let u16s: Vec<u16> = payload
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            String::from_utf16_lossy(&u16s)
        };

        let top_sddl = read_sddl(&top_created, "top.sddl");
        assert!(
            top_sddl.contains("D:P"),
            "expected protected DACL (D:P) on created top dir, got: {top_sddl}"
        );
        let nested_sddl = read_sddl(&nested, "nested.sddl");
        for (label, sddl) in [("top", &top_sddl), ("nested", &nested_sddl)] {
            assert!(
                sddl.contains(";;;SY)") && sddl.contains(";;;BA)"),
                "expected SYSTEM and Administrators ACEs on {label}, got: {sddl}"
            );
            assert!(
                !sddl.contains(";;;BU)") && !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)"),
                "expected no Users/Everyone/Authenticated Users ACEs on {label}, got: {sddl}"
            );
        }

        // Verify restrict_private_file hardens a standalone file directly.
        let standalone = parent.path().join("backup.enc");
        fs::write(&standalone, b"ciphertext").unwrap();
        restrict_private_file(&standalone).unwrap();
        let file_sddl = read_sddl(&standalone, "file.sddl");
        assert!(
            file_sddl.contains("D:P")
                && file_sddl.contains(";;;SY)")
                && file_sddl.contains(";;;BA)")
                && !file_sddl.contains(";;;BU)")
                && !file_sddl.contains(";;;WD)")
                && !file_sddl.contains(";;;AU)"),
            "expected restricted file SDDL, got: {file_sddl}"
        );

        let secret_file = nested.join("config.toml");
        {
            let mut f = open_private_new_file(&secret_file, 0o600).unwrap();
            f.write_all(b"secret").unwrap();
        }
        assert!(open_private_new_file(&secret_file, 0o600).is_err());
        {
            let mut f = open_existing_file_nofollow_write(&secret_file).unwrap();
            f.write_all(&[0u8; 6]).unwrap();
        }
        assert_eq!(fs::read(&secret_file).unwrap(), vec![0u8; 6]);

        // Directory junction must be rejected by open_existing_file_nofollow_write and open_private_lock_file.
        let junc_target = parent.path().join("junc-target");
        fs::create_dir(&junc_target).unwrap();
        let junc = parent.path().join("junc-link");
        let mk = Command::new(system32_exe("cmd.exe"))
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junc)
            .arg(&junc_target)
            .output()
            .expect("mklink /J");
        assert!(mk.status.success(), "mklink /J failed");
        assert!(open_existing_file_nofollow_write(&junc).is_err());
        assert!(open_private_lock_file(&junc).is_err());

        // split_editor_command treats an existing unquoted file path with spaces as one executable.
        let spaced_dir = parent.path().join("Program Files Mock");
        fs::create_dir(&spaced_dir).unwrap();
        let fake_editor = spaced_dir.join("my editor.cmd");
        fs::write(&fake_editor, "@echo off\r\n").unwrap();
        assert_eq!(
            split_editor_command(&fake_editor.display().to_string()).unwrap(),
            vec![fake_editor.display().to_string()]
        );

        // run_passphrase_command rejects NUL bytes and supports quoted paths with spaces.
        assert!(run_passphrase_command("echo ok\0bad").is_err());
        let pass_script = spaced_dir.join("print pass.cmd");
        fs::write(&pass_script, "@echo hunter2-win\r\n").unwrap();
        let out = run_passphrase_command(&format!("\"{}\"", pass_script.display())).unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "hunter2-win");
    }
}
