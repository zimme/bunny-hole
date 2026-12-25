//! Offline restore behavior for the private host identity and SQLite policy state.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::{
    identity::{Entropy, EntropyUnavailable, KEY_FILE},
    store::{BootstrapError, DATABASE_FILE, open_host_state},
};
use std::time::Duration;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};
struct Volume(std::path::PathBuf);
impl Volume {
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Volume {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tempdir() -> std::io::Result<Volume> {
    use std::os::unix::fs::DirBuilderExt;
    let path = std::env::temp_dir().join(format!("ch-restore-{}", getrandom::u64().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    Ok(Volume(path))
}

struct Seed(u8);
impl Entropy for Seed {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), EntropyUnavailable> {
        buf.fill(self.0);
        Ok(())
    }
}
fn open(path: &Path, seed: u8) -> carrothole::store::HostState {
    open_host_state(path, &mut Seed(seed), Duration::from_millis(100)).unwrap()
}

#[test]
fn matching_identity_and_database_restore_on_replacement_volume() {
    let source = tempdir().unwrap();
    let host = open(source.path(), 17);
    let key = host.identity.public_key();
    drop(host);
    let replacement = tempdir().unwrap();
    fs::copy(
        source.path().join(KEY_FILE),
        replacement.path().join(KEY_FILE),
    )
    .unwrap();
    fs::copy(
        source.path().join(DATABASE_FILE),
        replacement.path().join(DATABASE_FILE),
    )
    .unwrap();
    fs::set_permissions(
        replacement.path().join(KEY_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::set_permissions(
        replacement.path().join(DATABASE_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let restored = open(replacement.path(), 99);
    assert_eq!(restored.identity.public_key(), key);
    assert_eq!(restored.store.host_key(), &key);
}

#[test]
fn mismatched_identity_restore_is_rejected_without_replacement() {
    let source = tempdir().unwrap();
    let host = open(source.path(), 11);
    let original_key = host.identity.public_key();
    drop(host);
    let other = tempdir().unwrap();
    let other_host = open(other.path(), 22);
    let wrong_key = other_host.identity.public_key();
    drop(other_host);
    fs::copy(
        source.path().join(DATABASE_FILE),
        other.path().join(DATABASE_FILE),
    )
    .unwrap();
    fs::set_permissions(
        other.path().join(DATABASE_FILE),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let before = fs::read(other.path().join(KEY_FILE)).unwrap();
    let result = open_host_state(other.path(), &mut Seed(33), Duration::from_millis(100));
    assert!(matches!(
        result,
        Err(BootstrapError::Store(
            carrothole::store::StoreError::IdentityMismatch
        ))
    ));
    assert_eq!(fs::read(other.path().join(KEY_FILE)).unwrap(), before);
    assert_ne!(wrong_key, original_key);
}
