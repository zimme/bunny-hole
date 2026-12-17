//! Single in-process publisher. No provider operation holds the host store lock.
use super::{Management, provision::active};
use crate::{
    client::commands::Publication,
    config::IntegratedConfig,
    identity::{Clock, SystemClock, effective_uid},
    provision::{
        Authority, Error, Intent, Ledger, Outcome, ProviderError, SignedIntent, WorkerConfig,
        bunny::{BunnyProvider, ProcessOutput, Runner},
        native::NativeRunner,
        reconcile,
    },
};
use ed25519_dalek::VerifyingKey;
use std::{
    collections::HashMap,
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

fn private_file(path: &Path, ledger: bool) -> io::Result<std::fs::File> {
    let file = OpenOptions::new()
        .read(true)
        .write(ledger)
        .create(ledger)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || Some(meta.uid()) != effective_uid()
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn file_key(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut key = Zeroizing::new(String::new());
    private_file(path, false)?
        .take(514)
        .read_to_string(&mut key)?;
    if key.ends_with('\n') {
        key.pop();
    }
    if !(1..=512).contains(&key.len()) || !key.bytes().all(|c| c.is_ascii_graphic()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(key)
}

struct Live<'a> {
    site: &'a Management,
    stop: &'a watch::Receiver<bool>,
}
impl Live<'_> {
    fn snapshot(&self) -> Result<Vec<Intent>, Error> {
        if *self.stop.borrow() || self.stop.has_changed().is_err() {
            return Ok(vec![]);
        }
        let store = self
            .site
            .database
            .store
            .try_lock()
            .map_err(|_| Error::Storage)?;
        active(
            store.reader(),
            &self.site.zone,
            &self.site.identity,
            &self.site.activity,
            SystemClock.now(),
        )
        .ok_or(Error::Storage)
    }
}
impl Authority for Live<'_> {
    fn current(&mut self, intent: &Intent) -> Result<bool, Error> {
        Ok(self.snapshot()?.contains(intent))
    }
}

// Re-read the live lease after each preflight. This also covers Bunny's GET
// certificate issuance API. No request may leave after shutdown is observed.
struct Checked<'a, R, A> {
    runner: &'a mut R,
    authority: A,
    expected: &'a Intent,
}
impl<R: Runner, A: Authority> Runner for Checked<'_, R, A> {
    fn run(&mut self, exe: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError> {
        if !self
            .authority
            .current(self.expected)
            .map_err(|_| ProviderError::Transient)?
        {
            return Err(ProviderError::Denied);
        }
        self.runner.run(exe, args)
    }
}

struct Publisher<R> {
    runner: R,
    config: WorkerConfig,
    dns: u64,
    ledger: Ledger,
    host: VerifyingKey,
}
impl<R: Runner> Publisher<R> {
    fn publish(&mut self, live: &mut Live<'_>, intent: &Intent) -> Result<Outcome, Error> {
        let signed = SignedIntent {
            signature: live.site.identity.sign(&intent.signing_bytes()),
            intent: intent.clone(),
        };
        let runner = Checked {
            runner: &mut self.runner,
            authority: Live {
                site: live.site,
                stop: live.stop,
            },
            expected: intent,
        };
        let mut provider = BunnyProvider::with_runner(self.dns, "integrated", runner)
            .map_err(|_| Error::InvalidConfiguration)?;
        let now = SystemClock.now();
        if self.ledger.state(&intent.id)?.is_none() {
            match provider.preconfigured(&self.config, intent) {
                Ok(None) => {}
                Ok(Some(true)) => return Ok(Outcome::Ready),
                Ok(Some(false)) | Err(ProviderError::Transient) => {
                    return Ok(Outcome::RetryAt(now + 15));
                }
                Err(_) => return Ok(Outcome::Blocked),
            }
        }
        reconcile(
            &self.config,
            &self.ledger,
            &signed,
            &self.host,
            &mut provider,
            live,
            now,
        )
    }
    fn run(&mut self, site: &Management, stop: &watch::Receiver<bool>) {
        let mut retries = HashMap::new();
        let mut live = Live { site, stop };
        while !*stop.borrow() && stop.has_changed().is_ok() {
            if let Ok(intents) = live.snapshot() {
                retries.retain(|id, _| intents.iter().any(|intent| intent.id == *id));
                for intent in intents {
                    if *stop.borrow() {
                        return;
                    }
                    if site.application.publication(&intent.hostname) != Some(Publication::Pending)
                        || retries
                            .get(&intent.id)
                            .is_some_and(|at| *at > SystemClock.now())
                    {
                        continue;
                    }
                    let outcome = self.publish(&mut live, &intent);
                    if !matches!(live.current(&intent), Ok(true)) {
                        continue;
                    }
                    match outcome {
                        Ok(Outcome::Ready) => site.application.publish(&intent, None),
                        Ok(Outcome::RetryAt(at)) => {
                            retries.insert(intent.id, at);
                        }
                        Err(Error::Storage) => {
                            retries.insert(intent.id, SystemClock.now() + 5);
                        }
                        _ => {
                            site.application
                                .publish(&intent, Some(Publication::Blocked));
                            eprintln!(
                                "Bunny Hole publication blocked. Check DNS and Pull Zone ownership."
                            );
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

pub(super) fn start(
    site: Arc<Management>,
    settings: IntegratedConfig,
    path: std::path::PathBuf,
    stop: watch::Receiver<bool>,
) -> io::Result<tokio::task::JoinHandle<io::Result<()>>> {
    let thread = std::thread::Builder::new()
        .name("bunny-publication".into())
        .spawn(move || {
            let failed =
                || io::Error::other("Bunny publication configuration or storage unavailable");
            let key = match (settings.key, settings.key_file) {
                (Some(value), None) => value,
                (None, Some(file)) => file_key(&file).map_err(|_| failed())?,
                _ => return Err(failed()),
            };
            let runner = NativeRunner::new(key).map_err(|_| failed())?;
            let host = VerifyingKey::from_bytes(site.identity.public_key().as_bytes())
                .map_err(|_| failed())?;
            private_file(&path, true).map_err(|_| failed())?;
            let ledger = Ledger::open(path.to_str().ok_or_else(failed)?).map_err(|_| failed())?;
            let mut publisher = Publisher {
                runner,
                config: settings.config,
                dns: settings.dns_zone_id,
                ledger,
                host,
            };
            publisher.run(&site, &stop);
            Ok(())
        })?;
    Ok(tokio::task::spawn_blocking(move || {
        thread
            .join()
            .map_err(|_| io::Error::other("publisher stopped"))?
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::Operation;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct Fake(usize);
    impl Runner for Fake {
        fn run(&mut self, _: &str, _: &[&str]) -> Result<ProcessOutput, ProviderError> {
            self.0 += 1;
            Ok(ProcessOutput {
                status: 0,
                stdout: vec![],
            })
        }
    }
    struct Current(Option<Intent>);
    impl Authority for Current {
        fn current(&mut self, intent: &Intent) -> Result<bool, Error> {
            Ok(self.0.as_ref() == Some(intent))
        }
    }
    #[test]
    fn delayed_provider_calls_are_fenced_even_for_certificate_gets() {
        let intent = Intent {
            id: [1; 32],
            route_id: [2; 32],
            operation: Operation::Ensure,
            hostname: "app.example.test".into(),
            grant_id: [3; 16],
            grant_revision: 1,
            route_revision: 1,
            session_generation: 1,
        };
        let mut fake = Fake(0);
        let mut checked = Checked {
            runner: &mut fake,
            authority: Current(Some(intent.clone())),
            expected: &intent,
        };
        assert!(
            checked
                .run("bunny", &["api", "GET", "/pullzone/42"])
                .is_ok()
        );
        checked.authority.0.as_mut().unwrap().session_generation += 1;
        assert!(matches!(
            checked.run(
                "bunny",
                &[
                    "api",
                    "GET",
                    "/pullzone/loadFreeCertificate?hostname=app.example.test"
                ]
            ),
            Err(ProviderError::Denied)
        ));
        checked.authority.0 = None;
        assert!(
            checked
                .run("bunny", &["api", "PUT", "/dnszone/42/records"])
                .is_err()
        );
        assert_eq!(fake.0, 1);
    }
    #[test]
    fn file_key_rejects_links_exposure_and_multiple_lines() {
        let mut suffix = [0; 12];
        getrandom::fill(&mut suffix).unwrap();
        let dir = std::env::temp_dir().join(crate::identity::hex(&suffix));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("key");
        let alias = dir.join("alias");
        let write = |bytes: &str| std::fs::write(&path, bytes).unwrap();
        write("fixture\n");
        let chmod =
            |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        chmod(0o644);
        assert!(file_key(&path).is_err());
        chmod(0o600);
        assert!(file_key(&path).is_ok());
        symlink(&path, &alias).unwrap();
        assert!(file_key(&alias).is_err());
        for invalid in ["", "injected\r\nheader", "a\nb", &"x".repeat(513)] {
            write(invalid);
            assert!(file_key(&path).is_err());
        }
        write("fixture");
        std::fs::hard_link(&path, dir.join("hard")).unwrap();
        assert!(file_key(&path).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
