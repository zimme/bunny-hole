//! Host signing key file: `<state>/host.key`, mode 0600, `BHK1` followed by the
//! 32-byte Ed25519 seed. Creation is exclusive and atomic: the seed is written and
//! synced to a private temporary file, then hard-linked into place, which fails if
//! any key already exists. A reader therefore never sees a partial key, and two
//! concurrent first starts agree on one key. An existing key is never replaced.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use zeroize::Zeroizing;

use super::{Entropy, HostIdentity, hex};

pub const KEY_FILE: &str = "host.key";
const MAGIC: &[u8; 4] = b"BHK1";
const LEN: usize = 36;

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
        other => return other,
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    entropy
        .fill(seed.as_mut())
        .map_err(|_| IdentityError::EntropyUnavailable)?;
    let mut suffix = [0u8; 8];
    entropy
        .fill(&mut suffix)
        .map_err(|_| IdentityError::EntropyUnavailable)?;
    let temporary = dir.join(format!(".{KEY_FILE}.{}.tmp", hex(&suffix)));
    let written = write_private(&temporary, &seed);
    let linked = written.and_then(|()| match fs::hard_link(&temporary, &path) {
        // Another starter won the race; its complete key is loaded below.
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        other => other,
    });
    let removed = fs::remove_file(&temporary);
    linked?;
    removed?;
    File::open(dir)?.sync_all()?;
    load(&path)
}

fn write_private(path: &Path, seed: &[u8; 32]) -> std::io::Result<()> {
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

fn load(path: &Path) -> Result<HostIdentity, IdentityError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(IdentityError::NotRegularFile);
    }
    if meta.mode() & 0o077 != 0 {
        return Err(IdentityError::Permissions);
    }
    // One spare byte detects an over-long file without reading it whole.
    let mut contents = Zeroizing::new([0u8; LEN + 1]);
    let mut file = File::open(path)?;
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
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&contents[4..LEN]);
    HostIdentity::from_seed(&seed).map_err(|_| IdentityError::Corrupt)
}
