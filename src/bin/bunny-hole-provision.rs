#![forbid(unsafe_code)]

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    unix_app::main()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("bunny-hole-provision: only supported on Unix hosts");
    std::process::ExitCode::FAILURE
}

#[cfg(unix)]
mod unix_app {
    use bunny_hole::discovery::Discovery;
    use bunny_hole::identity::{
        Clock, HostIdentity, OwnerKeyCommitment, PUBLIC_KEY_LEN, PublicKey, SEED_LEN, SystemClock,
    };
    use bunny_hole::provision::ProviderError;
    use bunny_hole::provision::bunny::{BunnyProvider, ProcessOutput, ProcessRunner, Runner};
    use bunny_hole::provision::{
        Authority, Error, Intent, Ledger, Operation, Outcome, SignedIntent, WorkerConfig,
        reconcile, snapshot_request, verify_snapshot,
    };
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Stdio};
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const STATE_DIR: &str = "BUNNY_HOLE_PROVISION_STATE_DIR";
    const DOMAIN: &str = "BUNNY_HOLE_DOMAIN";
    const ZONE_DOMAIN: &str = "BUNNY_HOLE_TRUSTED_HTTP_ZONE";
    const HOST_KEY: &str = "BUNNY_HOLE_PROVISION_HOST_KEY";
    const DNS_ZONE_ID: &str = "BUNNY_HOLE_PROVISION_DNS_ZONE_ID";
    const DNS_TARGET: &str = "BUNNY_HOLE_PROVISION_DNS_TARGET";
    const PULL_ZONE_ID: &str = "BUNNY_HOLE_PROVISION_PULL_ZONE_ID";
    const PROFILE: &str = "BUNNY_HOLE_PROVISION_PROFILE";
    const KEY_FILE: &str = "worker.seed";
    const LEDGER_FILE: &str = "provision.sqlite3";
    const SNAPSHOT_PATH: &str = "/api/v1/provision/snapshot";
    const MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
    const POLL_SECONDS: u64 = 5;
    const MAX_BACKOFF_SECONDS: u64 = 60;
    const STATE_ERROR: &str = "provisioning state is unavailable or has invalid permissions";
    const HELP: &str = "Usage: bunny-hole-provision [--init | --once | --help | --version]";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Init,
        Once,
        Poll,
    }

    pub(super) fn main() -> ExitCode {
        let args: Vec<_> = std::env::args_os().skip(1).take(2).collect();
        let mode = match args.as_slice() {
            [] => Mode::Poll,
            [arg] if arg == "--init" => Mode::Init,
            [arg] if arg == "--once" => Mode::Once,
            [arg] if arg == "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            [arg] if arg == "--version" => {
                println!("bunny-hole-provision {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("{HELP}");
                return ExitCode::FAILURE;
            }
        };
        match run(mode) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("bunny-hole-provision: {message}");
                ExitCode::FAILURE
            }
        }
    }

    fn run(mode: Mode) -> Result<(), &'static str> {
        let dir = state_directory()?;
        // One writer for this worker's ledger, including while initializing its identity.
        let lock = private_file(&dir.join("worker.lock"), true).map_err(|_| STATE_ERROR)?;
        lock.try_lock()
            .map_err(|_| "worker state is already in use")?;
        let key_path = dir.join(KEY_FILE);
        if mode == Mode::Init {
            let key = init_identity(&dir, &key_path).map_err(|_| STATE_ERROR)?;
            println!("{}", OwnerKeyCommitment::from_public_key(&key.public_key()));
            return Ok(());
        }

        let domain = setting(DOMAIN)?;
        let (management_hostname, endpoint) =
            management_endpoint(&domain).ok_or("invalid BUNNY_HOLE_DOMAIN")?;
        let zone_domain = setting(ZONE_DOMAIN)?;
        if !dedicated_zone(&domain, &zone_domain) {
            return Err(
                "BUNNY_HOLE_TRUSTED_HTTP_ZONE must be a dedicated child of BUNNY_HOLE_DOMAIN",
            );
        }
        let host =
            parse_host_key(&setting(HOST_KEY)?).ok_or("invalid BUNNY_HOLE_PROVISION_HOST_KEY")?;
        let dns_zone_id = numeric_id(&setting(DNS_ZONE_ID)?).ok_or("invalid DNS zone ID")?;
        let pull_zone_id = setting(PULL_ZONE_ID)?;
        numeric_id(&pull_zone_id).ok_or("invalid application Pull Zone ID")?;
        let config = WorkerConfig {
            integrated: false,
            management_hostname,
            zone_domain,
            dns_target: setting(DNS_TARGET)?,
            application_pull_zone_id: pull_zone_id,
        };
        config
            .validate_hostname(&format!("a.{}", config.zone_domain))
            .map_err(|_| "invalid provisioning zone or target configuration")?;

        let profile = setting(PROFILE)?;
        BunnyProvider::new(dns_zone_id, &profile)
            .map_err(|_| "invalid provisioning provider configuration")?;
        let key = read_identity(&key_path).map_err(|_| "worker identity missing or invalid")?;
        let ledger_path = dir.join(LEDGER_FILE);
        private_file(&ledger_path, true).map_err(|_| STATE_ERROR)?;
        let ledger =
            Ledger::open(ledger_path.to_str().ok_or(STATE_ERROR)?).map_err(|_| STATE_ERROR)?;
        let client = SnapshotClient {
            endpoint,
            key,
            host,
        };
        let mut backoff = POLL_SECONDS;
        loop {
            let pass = run_pass(&client, &config, &ledger, dns_zone_id, &profile);
            if mode == Mode::Once {
                return pass;
            }
            let delay = match pass {
                Ok(()) => {
                    backoff = POLL_SECONDS;
                    POLL_SECONDS
                }
                Err(message) => {
                    eprintln!("bunny-hole-provision: {message}; retrying in {backoff}s");
                    let delay = backoff;
                    backoff = (2 * backoff).min(MAX_BACKOFF_SECONDS);
                    delay
                }
            };
            std::thread::sleep(Duration::from_secs(delay));
        }
    }

    fn setting(name: &'static str) -> Result<String, &'static str> {
        std::env::var(name)
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or(name)
    }

    fn management_endpoint(domain: &str) -> Option<(String, String)> {
        let hostname = format!("bunny-hole.{domain}");
        let origin = format!("https://{hostname}");
        let discovery = Discovery::parse(domain).ok()?;
        // Require a canonical bare domain and pin the management origin.
        if discovery.primary_url() != format!("{origin}/.well-known/bunny-hole") {
            return None;
        }
        Some((hostname, format!("{origin}{SNAPSHOT_PATH}")))
    }

    fn dedicated_zone(domain: &str, zone: &str) -> bool {
        zone.strip_suffix(&format!(".{domain}"))
            .is_some_and(|label| !label.is_empty() && label != "bunny-hole" && !label.contains('.'))
    }

    fn numeric_id(text: &str) -> Option<u64> {
        let id: u64 = text.parse().ok()?;
        (id != 0 && id.to_string() == text).then_some(id)
    }

    fn parse_host_key(text: &str) -> Option<PublicKey> {
        if text.len() != PUBLIC_KEY_LEN * 2
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        let mut bytes = vec![0; PUBLIC_KEY_LEN];
        for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
            bytes[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        PublicKey::from_slice(&bytes).ok()
    }

    fn effective_uid() -> io::Result<u32> {
        Ok(rustix::process::geteuid().as_raw())
    }

    fn state_directory() -> Result<PathBuf, &'static str> {
        let dir = PathBuf::from(setting(STATE_DIR)?);
        if !dir.is_absolute() {
            return Err("BUNNY_HOLE_PROVISION_STATE_DIR must be absolute");
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(|_| STATE_ERROR)?;
        let metadata = fs::symlink_metadata(&dir).map_err(|_| STATE_ERROR)?;
        if !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != effective_uid().map_err(|_| STATE_ERROR)?
        {
            return Err(STATE_ERROR);
        }
        Ok(dir)
    }

    fn private_file(path: &Path, write: bool) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(write)
            .create(write)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.mode() & 0o7777 != 0o600 || meta.uid() != effective_uid()? {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(file)
    }

    fn read_identity(path: &Path) -> io::Result<HostIdentity> {
        let mut file = private_file(path, false)?;
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        file.read_exact(seed.as_mut())?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        HostIdentity::from_seed(&seed).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
    }

    fn init_identity(dir: &Path, path: &Path) -> io::Result<HostIdentity> {
        match read_identity(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            result => return result,
        }
        // Callers hold the state lock. An interrupted writer may leave this file,
        // but no reader may see a partial seed at the final path.
        let temporary = dir.join(".worker.seed.tmp");
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let mut seed = Zeroizing::new([0; SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| io::Error::other("entropy unavailable"))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = (|| {
            file.write_all(seed.as_ref())?;
            file.sync_all()?;
            fs::hard_link(&temporary, path)?;
            File::open(dir)?.sync_all()
        })();
        let removed = fs::remove_file(&temporary);
        result?;
        removed?;
        read_identity(path)
    }

    struct SnapshotClient {
        endpoint: String,
        key: HostIdentity,
        host: PublicKey,
    }

    impl SnapshotClient {
        fn snapshot(&self) -> Result<Vec<SignedIntent>, Error> {
            let mut nonce = [0; 32];
            getrandom::fill(&mut nonce).map_err(|_| Error::Storage)?;
            let request = snapshot_request(&self.key, &self.host, nonce, SystemClock.now());
            let reply = post_snapshot(&self.endpoint, &request)?;
            verify_snapshot(&reply, &self.host, nonce)
        }
    }

    struct SnapshotAuthority<'a> {
        client: &'a SnapshotClient,
        expected: &'a SignedIntent,
    }

    impl Authority for SnapshotAuthority<'_> {
        fn current(&mut self, intent: &Intent) -> Result<bool, Error> {
            let current = self.client.snapshot()?;
            Ok(exact_current(intent, self.expected, &current))
        }
    }

    fn exact_current(intent: &Intent, expected: &SignedIntent, current: &[SignedIntent]) -> bool {
        expected.intent == *intent && current.contains(expected)
    }

    fn snapshot_command(endpoint: &str) -> Command {
        let mut curl = Command::new("curl");
        curl.env_clear().current_dir("/");
        if let Some(path) = std::env::var_os("PATH") {
            curl.env("PATH", path);
        }
        let limit = MAX_SNAPSHOT_BYTES.to_string();
        curl.args([
            "--disable", // First option: ignore user curl configuration.
            "--silent",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--proxy",
            "",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--max-filesize",
            &limit,
            "--header",
            "Content-Type: application/json",
            "--header",
            "Cache-Control: no-store",
            "--data-binary",
            "@-",
            "--write-out",
            "\n%{http_code}",
            "--url",
            endpoint,
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null());
        curl
    }

    fn post_snapshot(endpoint: &str, request: &[u8]) -> Result<Vec<u8>, Error> {
        if request.len() > 16384 {
            return Err(Error::InvalidConfiguration);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut output, child_output) = UnixStream::pair().map_err(|_| Error::Storage)?;
        output.set_nonblocking(true).map_err(|_| Error::Storage)?;
        let mut child = snapshot_command(endpoint)
            .stdout(Stdio::from(OwnedFd::from(child_output)))
            .spawn()
            .map_err(|_| Error::Storage)?;
        let result = (|| {
            child
                .stdin
                .take()
                .ok_or(Error::Storage)?
                .write_all(request)
                .map_err(|_| Error::Storage)?;
            let mut bytes = Vec::new();
            let mut buffer = [0; 8192];
            let mut eof = false;
            while Instant::now() < deadline {
                if !eof {
                    match output.read(&mut buffer) {
                        Ok(0) => eof = true,
                        Ok(size) => {
                            // The limit also covers curl versions that don't bound
                            // chunked bodies with --max-filesize.
                            if bytes.len() + size > MAX_SNAPSHOT_BYTES + 4 {
                                return Err(Error::Unauthenticated);
                            }
                            bytes.extend_from_slice(&buffer[..size]);
                            continue;
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => return Err(Error::Storage),
                    }
                }
                if eof && let Some(status) = child.try_wait().map_err(|_| Error::Storage)? {
                    if !status.success() {
                        return Err(Error::Storage);
                    }
                    let body_len = snapshot_body_len(&bytes).ok_or(Error::Unauthenticated)?;
                    bytes.truncate(body_len);
                    return Ok(bytes);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(Error::Storage)
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }

    fn snapshot_body_len(output: &[u8]) -> Option<usize> {
        let body = output.strip_suffix(b"\n200")?;
        (body.len() <= MAX_SNAPSHOT_BYTES).then_some(body.len())
    }

    // Only exact metadata reads bypass the last check. Certificate issuance uses GET.
    fn needs_authority(executable: &str, args: &[&str]) -> bool {
        if executable != "bunny" {
            return false;
        }
        if let ["api", "GET", path, ..] = args
            && let Some(id) = path
                .strip_prefix("/dnszone/")
                .or_else(|| path.strip_prefix("/pullzone/"))
            && numeric_id(id).is_some()
        {
            return false;
        }
        true
    }

    struct CheckedRunner<'a> {
        client: &'a SnapshotClient,
        expected: &'a SignedIntent,
    }

    impl Runner for CheckedRunner<'_> {
        fn run(&mut self, executable: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError> {
            if needs_authority(executable, args) {
                let current = self
                    .client
                    .snapshot()
                    .map_err(|_| ProviderError::Transient)?;
                if !exact_current(&self.expected.intent, self.expected, &current) {
                    return Err(ProviderError::Denied);
                }
            }
            ProcessRunner.run(executable, args)
        }
    }

    fn run_pass(
        client: &SnapshotClient,
        config: &WorkerConfig,
        ledger: &Ledger,
        dns_zone_id: u64,
        profile: &str,
    ) -> Result<(), &'static str> {
        let snapshot = client
            .snapshot()
            .map_err(|_| "signed snapshot unavailable")?;
        let mut blocked = false;
        for signed in &snapshot {
            if signed.intent.operation != Operation::Ensure {
                continue;
            }
            let state = ledger.state(&signed.intent.id).map_err(|_| STATE_ERROR)?;
            if matches!(state.as_deref(), Some("blocked" | "quarantined")) {
                blocked = true;
                continue;
            }
            if state.as_deref() == Some("ready") {
                continue;
            }
            let mut authority = SnapshotAuthority {
                client,
                expected: signed,
            };
            let mut provider = BunnyProvider::with_runner(
                dns_zone_id,
                profile,
                CheckedRunner {
                    client,
                    expected: signed,
                },
            )
            .map_err(|_| "invalid provisioning provider configuration")?;
            let outcome = reconcile(
                config,
                ledger,
                signed,
                &client.host,
                &mut provider,
                &mut authority,
                SystemClock.now(),
            )
            .map_err(|_| "provisioning reconciliation interrupted")?;
            blocked |= matches!(outcome, Outcome::Blocked | Outcome::Quarantined);
            match outcome {
                Outcome::Ready => eprintln!(
                    "bunny-hole-provision: publication verified for {}",
                    signed.intent.hostname
                ),
                Outcome::Blocked => eprintln!(
                    "bunny-hole-provision: provisioning blocked for {}",
                    signed.intent.hostname
                ),
                Outcome::Quarantined => eprintln!(
                    "bunny-hole-provision: provisioning quarantined for {}",
                    signed.intent.hostname
                ),
                Outcome::RetryAt(_) | Outcome::Released => {}
            }
        }
        if blocked {
            return Err("publication blocked or quarantined");
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn provider_writes_require_fresh_authority_after_preflight() {
            for (method, path) in [
                ("PUT", "/dnszone/12/records"),
                ("POST", "/pullzone/42/addHostname"),
                (
                    "GET",
                    "/pullzone/loadFreeCertificate?hostname=app.example.com",
                ),
                ("DELETE", "/pullzone/42"),
                ("GET", "/unknown"),
            ] {
                assert!(needs_authority("bunny", &["api", method, path]));
            }
            for path in ["/dnszone/12", "/pullzone/42"] {
                assert!(!needs_authority("bunny", &["api", "GET", path]));
            }
        }

        #[test]
        fn management_origin_is_derived_from_a_canonical_domain() {
            assert_eq!(
                management_endpoint("example.test"),
                Some((
                    "bunny-hole.example.test".to_owned(),
                    "https://bunny-hole.example.test/api/v1/provision/snapshot".to_owned(),
                ))
            );
            for domain in [
                "https://example.test",
                "example.test:443",
                "Example.Test",
                "example.test/",
                "example.test@other.test",
                "example.test.",
                "127.0.0.1",
                "example.test%2Fevil",
            ] {
                assert!(management_endpoint(domain).is_none());
            }
        }

        #[test]
        fn provider_zone_must_be_a_dedicated_child_of_the_site() {
            assert!(dedicated_zone("example.test", "apps.example.test"));
            for zone in [
                "example.test",
                "bunny-hole.example.test",
                "nested.apps.example.test",
                "apps.other.test",
            ] {
                assert!(!dedicated_zone("example.test", zone));
            }
        }

        #[test]
        fn snapshot_response_must_be_http_200_and_bounded() {
            assert_eq!(snapshot_body_len(b"{}\n200"), Some(2));
            for response in [b"{}\n302", b"{}\n404", b"{}\n500", b"{}\n000"] {
                assert_eq!(snapshot_body_len(response), None);
            }
            assert_eq!(snapshot_body_len(b"{}"), None);
            let mut bytes = vec![b'x'; MAX_SNAPSHOT_BYTES];
            bytes.extend_from_slice(b"\n200");
            assert_eq!(snapshot_body_len(&bytes), Some(MAX_SNAPSHOT_BYTES));
            bytes.insert(0, b'x');
            assert_eq!(snapshot_body_len(&bytes), None);
        }

        #[test]
        fn authority_requires_the_exact_signed_intent() {
            let key = HostIdentity::from_seed(&Zeroizing::new([19; SEED_LEN])).unwrap();
            let other = HostIdentity::from_seed(&Zeroizing::new([20; SEED_LEN])).unwrap();
            let intent = Intent {
                id: [1; 32],
                route_id: [2; 32],
                operation: Operation::Ensure,
                hostname: "app.example.test".into(),
                grant_id: [3; 16],
                grant_revision: 4,
                route_revision: 5,
                session_generation: 6,
            };
            let expected = intent.sign(&key);
            assert!(exact_current(
                &intent,
                &expected,
                std::slice::from_ref(&expected)
            ));
            assert!(!exact_current(&intent, &expected, &[]));
            let mut revised = intent.clone();
            revised.session_generation += 1;
            assert!(!exact_current(&intent, &expected, &[revised.sign(&key)]));
            assert!(!exact_current(
                &revised,
                &expected,
                std::slice::from_ref(&expected)
            ));
            assert!(!exact_current(&intent, &expected, &[intent.sign(&other)],));
        }

        #[test]
        fn rejects_weak_or_noncanonical_host_keys_and_ids() {
            let key = HostIdentity::from_seed(&Zeroizing::new([19; SEED_LEN]))
                .unwrap()
                .public_key();
            let public: String = key.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(parse_host_key(&public), Some(key));
            assert!(parse_host_key(&public.to_ascii_uppercase()).is_none());
            assert!(parse_host_key(&"00".repeat(PUBLIC_KEY_LEN)).is_none());
            assert_eq!(numeric_id("47"), Some(47));
            for id in ["", "0", "047", "+47", "47.0", " 47"] {
                assert_eq!(numeric_id(id), None);
            }
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn identity_read_rejects_non_private_linked_and_malformed_files() {
            use std::os::unix::fs::{PermissionsExt, symlink};

            let mut suffix = [0; 8];
            getrandom::fill(&mut suffix).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "worker-identity-test-{}",
                u64::from_ne_bytes(suffix)
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let key = dir.join(KEY_FILE);
            let link = dir.join("link");
            let fixture_seed = Zeroizing::new([42; SEED_LEN]);
            let mut file = private_file(&key, true).unwrap();
            file.write_all(fixture_seed.as_slice()).unwrap();
            let expected_pk = HostIdentity::from_seed(&fixture_seed).unwrap().public_key();
            assert_eq!(read_identity(&key).unwrap().public_key(), expected_pk);
            assert_eq!(init_identity(&dir, &key).unwrap().public_key(), expected_pk);
            symlink(&key, &link).unwrap();
            assert!(read_identity(&link).is_err());
            file.set_permissions(fs::Permissions::from_mode(0o640))
                .unwrap();
            assert!(read_identity(&key).is_err());
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
            file.write_all(&[0]).unwrap();
            assert!(read_identity(&key).is_err());
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
