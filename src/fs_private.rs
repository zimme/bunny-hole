//! Shared private-filesystem helpers enforcing owner-only permissions (`0600` files,
//! `0700` directories on Unix; current-user SID ACLs on Windows), no symlink/reparse
//! following, and owner verification.

#[cfg(unix)]
mod imp {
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

    /// Open an existing regular file for reading without following symlinks.
    pub(crate) fn open_nofollow_readonly(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        if !file.metadata()?.is_file() {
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
}

#[cfg(windows)]
mod imp {
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io::{self, ErrorKind, Write};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::process::Command;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    fn current_user_sid() -> io::Result<String> {
        let output = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        let line = String::from_utf8_lossy(&output.stdout);
        let sid = line
            .trim()
            .rsplit(',')
            .next()
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| s.starts_with("S-1-"))
            .ok_or_else(|| io::Error::from(ErrorKind::PermissionDenied))?;
        Ok(sid.to_owned())
    }

    fn restrict_acl(path: &Path, is_dir: bool) -> io::Result<()> {
        let sid = current_user_sid()?;
        let grant = if is_dir {
            format!("*{sid}:(OI)(CI)F")
        } else {
            format!("*{sid}:F")
        };
        let status = Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &grant])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        Ok(())
    }

    fn ensure_not_reparse(meta: &fs::Metadata) -> io::Result<()> {
        if meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        Ok(())
    }

    pub(crate) fn effective_uid() -> Option<u32> {
        None
    }

    pub(crate) fn ensure_private_dir(dir: &Path, create: bool) -> io::Result<()> {
        if create {
            DirBuilder::new().recursive(true).create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        ensure_not_reparse(&meta)?;
        if !meta.is_dir() {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        if create {
            restrict_acl(dir, true)?;
        }
        Ok(())
    }

    pub(crate) fn open_private_file(
        path: &Path,
        write: bool,
        create: bool,
        _exact_mode: bool,
    ) -> io::Result<File> {
        let existed = path.try_exists().unwrap_or(false);
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .create(create)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        ensure_not_reparse(&meta)?;
        if !meta.is_file() {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        if create && !existed {
            restrict_acl(path, false)?;
        }
        Ok(file)
    }

    pub(crate) fn open_nofollow_readonly(path: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        ensure_not_reparse(&meta)?;
        if !meta.is_file() {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        Ok(file)
    }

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
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&temp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            restrict_acl(&temp, false)?;
            fs::rename(&temp, &target)
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_res
    }
}

pub(crate) use imp::{
    effective_uid, ensure_private_dir, open_nofollow_readonly, open_private_file,
    write_private_atomic,
};
