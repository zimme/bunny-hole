//! Shared private-filesystem helpers enforcing owner-only permissions (`0600` files,
//! `0700` directories), `O_NOFOLLOW`, `O_NONBLOCK`, and effective-UID ownership checks.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Current effective UID using `rustix` (works without procfs on macOS and Linux).
pub(crate) fn effective_uid() -> Option<u32> {
    Some(rustix::process::geteuid().as_raw())
}

/// Ensure `dir` exists (when `create` is true) and is a real directory owned by the
/// effective user with no group/other permissions (`0700`).
pub(crate) fn ensure_private_dir(dir: &Path, create: bool) -> io::Result<()> {
    if create {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || Some(meta.uid()) != effective_uid() {
        return Err(io::Error::from(ErrorKind::PermissionDenied));
    }
    Ok(())
}

/// Open a regular file without following symlinks and verify owner-only mode `0600`
/// (or stricter when `exact_mode` is false) and effective-UID ownership.
pub(crate) fn open_private_file(
    path: &Path,
    write: bool,
    create: bool,
    exact_mode: bool,
) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(write)
        .create(create)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    if create {
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    let mode_ok = if exact_mode {
        meta.mode() & 0o7777 == 0o600
    } else {
        meta.mode() & 0o077 == 0
    };
    if !meta.is_file() || meta.nlink() != 1 || !mode_ok || Some(meta.uid()) != effective_uid() {
        return Err(io::Error::from(ErrorKind::PermissionDenied));
    }
    Ok(file)
}

/// Atomically create a private `0600` file via exclusive temp file + fsync + rename.
pub(crate) fn write_private_atomic(dir: &Path, filename: &str, bytes: &[u8]) -> io::Result<()> {
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| io::Error::other("entropy unavailable"))?;
    let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let temp = dir.join(format!(".{filename}.{suffix}.tmp"));
    let target = dir.join(filename);
    let write_res = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, &target)?;
        File::open(dir)?.sync_all()
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_res
}
