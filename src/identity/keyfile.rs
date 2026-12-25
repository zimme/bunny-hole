//! Host signing key file: `<state>/host.key`, mode 0600, `BHK2` followed by the
//! 64-byte hybrid seed (32-byte Ed25519 seed + 32-byte ML-DSA-65 seed). Creation is
//! exclusive and atomic: the seed is written and synced to a private temporary file,
//! then hard-linked into place, which fails if any key already exists. A reader
//! therefore never sees a partial key, and two concurrent first starts agree on one
//! key. An existing key is never replaced. Once a key is loaded, temporary files
//! abandoned by an interrupted creation are removed. The key is opened without
//! following symlinks and checked through the opened descriptor: a regular file,
//! mode 0600 or stricter, owned by this process's effective user.

use std::fmt;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use zeroize::Zeroizing;

#[cfg(unix)]
use crate::fs_private::effective_uid;

use super::{Entropy, HostIdentity, SEED_LEN, hex};

pub const KEY_FILE: &str = "host.key";
const MAGIC: &[u8; 4] = b"BHK2";
const LEN: usize = 4 + SEED_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    /// No key file and the caller forbade creating one (state already exists).
    Missing,
    /// Wrong length, magic or key material. Never repaired automatically.
    Corrupt,
    /// The key file is readable or writable by group or others.
    Permissions,
    /// The key path is a symlink, directory or other non-regular file.
    NotRegularFile,
    /// The key file is owned by another user, or the effective user is unknown.
    WrongOwner,
    EntropyUnavailable,
    Io(ErrorKind),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("host identity is missing"),
            Self::Corrupt => f.write_str("host identity is corrupt"),
            Self::Permissions => f.write_str("host identity must have mode 0600"),
            Self::NotRegularFile => f.write_str("host identity is not a regular file"),
            Self::WrongOwner => f.write_str("host identity is owned by another user"),
            Self::EntropyUnavailable => f.write_str("no randomness for host identity"),
            Self::Io(kind) => write!(f, "host identity I/O failed: {kind}"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<std::io::Error> for IdentityError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// Load `<dir>/host.key`. If it is absent and `may_create` is true, create it
/// exclusively; otherwise fail with [`IdentityError::Missing`].
pub fn load_or_create(
    dir: &Path,
    entropy: &mut dyn Entropy,
    may_create: bool,
) -> Result<HostIdentity, IdentityError> {
    let path = dir.join(KEY_FILE);
    match load(&path) {
        Err(IdentityError::Io(ErrorKind::NotFound)) if may_create => {}
        Err(IdentityError::Io(ErrorKind::NotFound)) => return Err(IdentityError::Missing),
        Ok(identity) => {
            remove_abandoned(dir)?;
            return Ok(identity);
        }
        other => return other,
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    entropy
        .fill(seed.as_mut())
        .map_err(|_| IdentityError::EntropyUnavailable)?;
    let mut suffix = [0u8; 8];
    entropy
        .fill(&mut suffix)
        .map_err(|_| IdentityError::EntropyUnavailable)?;
    let temporary = dir.join(format!(
        "{TEMPORARY_PREFIX}{}{TEMPORARY_SUFFIX}",
        hex(&suffix)
    ));
    let written = write_private(&temporary, &seed);
    let linked = written.and_then(|()| match fs::hard_link(&temporary, &path) {
        // Another starter won the race; its complete key is loaded below.
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        // A winner already linked its key and removed our abandoned-looking file.
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    });
    let removed = match fs::remove_file(&temporary) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        other => other,
    };
    linked?;
    removed?;
    File::open(dir)?.sync_all()?;
    let identity = load(&path)?;
    remove_abandoned(dir)?;
    Ok(identity)
}

const TEMPORARY_PREFIX: &str = ".host.key.";
const TEMPORARY_SUFFIX: &str = ".tmp";

/// Remove temporary key files. Called only after a key exists, so a concurrent
/// creator whose file disappears finds the linked key instead.
fn remove_abandoned(dir: &Path) -> Result<(), IdentityError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(TEMPORARY_PREFIX)
            && name.ends_with(TEMPORARY_SUFFIX)
            && entry.file_type()?.is_file()
        {
            match fs::remove_file(entry.path()) {
                Err(error) if error.kind() != ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn effective_identity_matches_the_kernel_file_owner() {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(crate::identity::hex(&random));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(effective_uid(), Some(file.metadata().unwrap().uid()));
    }
}

#[cfg(unix)]
fn write_private(path: &Path, seed: &[u8; SEED_LEN]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let mut contents = Zeroizing::new([0u8; LEN]);
    contents[..4].copy_from_slice(MAGIC);
    contents[4..].copy_from_slice(seed);
    file.write_all(contents.as_ref())?;
    file.sync_all()
}

#[cfg(not(unix))]
fn write_private(path: &Path, seed: &[u8; SEED_LEN]) -> std::io::Result<()> {
    let mut file = crate::fs_private::open_private_file(path, true, true, false)?;
    let mut contents = Zeroizing::new([0u8; LEN]);
    contents[..4].copy_from_slice(MAGIC);
    contents[4..].copy_from_slice(seed);
    file.write_all(contents.as_ref())?;
    file.sync_all()
}

#[cfg(unix)]
fn open_key_file(path: &Path) -> Result<File, IdentityError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(IdentityError::NotRegularFile);
        }
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(IdentityError::NotRegularFile);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(IdentityError::Permissions);
    }
    if effective_uid() != Some(meta.uid()) {
        return Err(IdentityError::WrongOwner);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_key_file(path: &Path) -> Result<File, IdentityError> {
    crate::fs_private::open_private_file(path, false, false, false).map_err(|e| {
        if e.kind() == ErrorKind::PermissionDenied {
            IdentityError::NotRegularFile
        } else {
            e.into()
        }
    })
}

fn load(path: &Path) -> Result<HostIdentity, IdentityError> {
    let mut file = open_key_file(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(IdentityError::NotRegularFile);
    }
    // One spare byte detects an over-long file without reading it whole.
    let mut contents = Zeroizing::new([0u8; LEN + 1]);
    let mut filled = 0;
    while filled < contents.len() {
        match file.read(&mut contents[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    if filled != LEN || &contents[..4] != MAGIC {
        return Err(IdentityError::Corrupt);
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&contents[4..LEN]);
    HostIdentity::from_seed(&seed).map_err(|_| IdentityError::Corrupt)
}
