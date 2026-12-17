use bunny_hole::provision::{
    Authority, Error, Intent, Ledger, Observation, Operation, Outcome, Provider, ProviderError,
    ResourceKind, SignedIntent, WorkerConfig, reconcile,
};
use ed25519_dalek::SigningKey;
use std::sync::{Arc, Barrier};

fn config() -> WorkerConfig {
    WorkerConfig {
        integrated: false,
        zone_domain: "apps.example.com".into(),
        management_hostname: "bunny-hole.example.com".into(),
        dns_target: "application.b-cdn.net".into(),
        application_pull_zone_id: "42".into(),
    }
}

fn intent(id: u8, operation: Operation) -> Intent {
    Intent {
        id: [id; 32],
        route_id: [7; 32],
        operation,
        hostname: "api.apps.example.com".into(),
        grant_id: [3; 16],
        grant_revision: 4,
        route_revision: if operation == Operation::Ensure { 8 } else { 9 },
        session_generation: 12,
    }
}

fn signed(i: Intent, key: &SigningKey) -> SignedIntent {
    i.sign(key)
}

#[derive(Default)]
struct FakeAuthority {
    allowed: bool,
    calls: usize,
    deny_on_call: Option<usize>,
}
impl Authority for FakeAuthority {
    fn current(&mut self, _: &Intent) -> Result<bool, Error> {
        self.calls += 1;
        Ok(self.allowed && self.deny_on_call != Some(self.calls))
    }
}

#[derive(Default)]
struct FakeProvider {
    resources: Vec<(ResourceKind, [u8; 32], String)>,
    foreign: Vec<ResourceKind>,
    deny_observe: Option<ResourceKind>,
    fail_after_create: Option<ResourceKind>,
    transient: Option<ResourceKind>,
    public_ready: bool,
    effects: Vec<String>,
}

impl FakeProvider {
    fn find(&self, kind: ResourceKind, intent: &Intent) -> Option<String> {
        self.resources
            .iter()
            .find(|(k, route, _)| *k == kind && *route == intent.route_id)
            .map(|(_, _, id)| id.clone())
    }
}

impl Provider for FakeProvider {
    fn observe_marker(
        &mut self,
        kind: ResourceKind,
        _: &WorkerConfig,
        intent: &Intent,
    ) -> Result<Observation, ProviderError> {
        if self.deny_observe == Some(kind) {
            return Err(ProviderError::Denied);
        }
        if self.foreign.contains(&kind) {
            return Ok(Observation::Foreign);
        }
        Ok(self
            .find(kind, intent)
            .map(Observation::Owned)
            .unwrap_or(Observation::Absent))
    }

    fn observe_id(
        &mut self,
        kind: ResourceKind,
        _: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<Observation, ProviderError> {
        if self.deny_observe == Some(kind) {
            return Err(ProviderError::Denied);
        }
        if self.foreign.contains(&kind) {
            return Ok(Observation::Foreign);
        }
        Ok(if self.find(kind, intent).as_deref() == Some(id) {
            Observation::Owned(id.into())
        } else {
            Observation::Absent
        })
    }

    fn ensure(
        &mut self,
        kind: ResourceKind,
        _: &WorkerConfig,
        intent: &Intent,
    ) -> Result<String, ProviderError> {
        self.effects.push(format!("ensure:{}", kind.as_str()));
        if self
            .transient
            .take()
            .is_some_and(|error_kind| error_kind == kind)
        {
            return Err(ProviderError::Transient);
        }
        let id = format!("{}-resource", kind.as_str());
        self.resources.push((kind, intent.route_id, id.clone()));
        if self.fail_after_create == Some(kind) {
            self.fail_after_create = None;
            return Err(ProviderError::Transient);
        }
        Ok(id)
    }

    fn delete(
        &mut self,
        kind: ResourceKind,
        _: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<(), ProviderError> {
        self.effects.push(format!("delete:{}", kind.as_str()));
        self.resources.retain(|(k, route, resource_id)| {
            !(*k == kind && *route == intent.route_id && resource_id == id)
        });
        Ok(())
    }

    fn verify_public(
        &mut self,
        _: &WorkerConfig,
        _: &str,
        should_exist: bool,
    ) -> Result<bool, ProviderError> {
        Ok(self.public_ready == should_exist)
    }
}

fn run<P: Provider>(
    ledger: &Ledger,
    req: &SignedIntent,
    key: &SigningKey,
    provider: &mut P,
    authority: &mut FakeAuthority,
    now: u64,
) -> Result<Outcome, Error> {
    reconcile(
        &config(),
        ledger,
        req,
        &key.verifying_key(),
        provider,
        authority,
        now,
    )
}

#[test]
fn validates_exact_dedicated_zone_and_reserved_hostname() {
    let c = config();
    assert!(c.validate_hostname("api.apps.example.com").is_ok());
    for rejected in [
        "apps.example.com",
        "api.example.com",
        "bunny-hole.example.com",
        "*.apps.example.com",
        "Api.apps.example.com",
        "api.apps.example.com.",
    ] {
        assert_eq!(
            c.validate_hostname(rejected),
            Err(Error::InvalidHostname),
            "{rejected}"
        );
    }
    let overlapping_worker_zone = WorkerConfig {
        zone_domain: "example.com".into(),
        ..c
    };
    assert_eq!(
        overlapping_worker_zone.validate_hostname("api.example.com"),
        Err(Error::InvalidConfiguration)
    );
}

#[test]
fn signed_intent_reconciles_dns_hostname_and_tls_then_is_idempotent() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        public_ready: true,
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };

    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 100).unwrap(),
        Outcome::Ready
    );
    assert_eq!(
        provider.effects,
        ["ensure:dns", "ensure:hostname", "ensure:tls"]
    );
    assert_eq!(
        ledger.state(&request.intent.id).unwrap().as_deref(),
        Some("ready")
    );
    assert_eq!(
        ledger.resource_ids(&request.intent.route_id).unwrap(),
        [
            Some("dns-resource".into()),
            Some("hostname-resource".into()),
            Some("tls-resource".into())
        ]
    );
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 101).unwrap(),
        Outcome::Ready
    );
    assert_eq!(provider.effects.len(), 3);
}

#[test]
fn rejects_forgery_and_idempotency_key_reuse_with_changed_contents() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let other = SigningKey::from_bytes(&[8; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let mut provider = FakeProvider::default();
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    let request = signed(intent(1, Operation::Ensure), &key);
    assert_eq!(
        reconcile(
            &config(),
            &ledger,
            &request,
            &other.verifying_key(),
            &mut provider,
            &mut authority,
            1
        ),
        Err(Error::Unauthenticated)
    );
    assert!(provider.effects.is_empty());

    run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap();
    let altered = Intent {
        hostname: "other.apps.example.com".into(),
        ..intent(1, Operation::Ensure)
    }
    .sign(&key);
    assert_eq!(
        run(&ledger, &altered, &key, &mut provider, &mut authority, 2),
        Err(Error::Conflict)
    );
}

#[test]
fn foreign_resource_is_quarantined_without_mutation_or_cleanup() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        foreign: vec![ResourceKind::Dns],
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Quarantined
    );
    assert!(provider.effects.is_empty());
    assert_eq!(
        ledger.state(&request.intent.id).unwrap().as_deref(),
        Some("quarantined")
    );
}

#[test]
fn provider_denial_before_adoption_blocks_without_writing() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        deny_observe: Some(ResourceKind::Dns),
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Blocked
    );
    assert!(provider.effects.is_empty());
    assert_eq!(
        ledger.resource_ids(&request.intent.route_id).unwrap(),
        [None, None, None]
    );
}

#[test]
fn timeout_after_create_is_read_back_before_advancing() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        fail_after_create: Some(ResourceKind::Dns),
        public_ready: true,
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Ready
    );
    assert_eq!(
        provider.effects,
        ["ensure:dns", "ensure:hostname", "ensure:tls"]
    );
    assert_eq!(
        ledger.resource_ids(&request.intent.route_id).unwrap()[0].as_deref(),
        Some("dns-resource")
    );
}

#[test]
fn authorization_is_rechecked_before_writes_and_stale_work_stops() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider::default();
    let mut authority = FakeAuthority {
        allowed: true,
        deny_on_call: Some(2),
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Blocked
    );
    assert!(provider.effects.is_empty());
    assert_eq!(
        ledger.state(&request.intent.id).unwrap().as_deref(),
        Some("blocked")
    );
}

#[test]
fn revocation_after_dns_creation_stops_before_hostname_or_tls() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider::default();
    let mut authority = FakeAuthority {
        allowed: true,
        deny_on_call: Some(3),
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Blocked
    );
    assert_eq!(provider.effects, ["ensure:dns"]);
    assert_eq!(
        ledger.resource_ids(&request.intent.route_id).unwrap(),
        [Some("dns-resource".into()), None, None]
    );
}

#[test]
fn release_deletes_only_ledger_owned_ids_in_reverse_order() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let ensure = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        public_ready: true,
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &ensure, &key, &mut provider, &mut authority, 1).unwrap(),
        Outcome::Ready
    );

    provider.public_ready = false;
    let release = signed(intent(2, Operation::Release), &key);
    assert_eq!(
        run(&ledger, &release, &key, &mut provider, &mut authority, 2).unwrap(),
        Outcome::Released
    );
    assert_eq!(
        &provider.effects[3..],
        ["delete:tls", "delete:hostname", "delete:dns"]
    );
    assert!(provider.resources.is_empty());
    assert_eq!(
        ledger.resource_ids(&release.intent.route_id).unwrap(),
        [None, None, None]
    );
}

#[test]
fn transient_failures_use_bounded_exponential_retry_and_public_verify_gates_ready() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let ledger = Ledger::in_memory().unwrap();
    let request = signed(intent(1, Operation::Ensure), &key);
    let mut provider = FakeProvider {
        transient: Some(ResourceKind::Dns),
        ..Default::default()
    };
    let mut authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 10).unwrap(),
        Outcome::RetryAt(11)
    );
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 10).unwrap(),
        Outcome::RetryAt(11)
    );
    assert_eq!(
        run(&ledger, &request, &key, &mut provider, &mut authority, 11).unwrap(),
        Outcome::RetryAt(13)
    );
}

struct BlockingProvider {
    gate: Arc<Barrier>,
    inner: FakeProvider,
}
impl Provider for BlockingProvider {
    fn observe_marker(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<Observation, ProviderError> {
        self.inner.observe_marker(kind, config, intent)
    }
    fn observe_id(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<Observation, ProviderError> {
        self.inner.observe_id(kind, config, intent, id)
    }
    fn ensure(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
    ) -> Result<String, ProviderError> {
        if kind == ResourceKind::Dns {
            self.gate.wait();
            self.gate.wait();
        }
        self.inner.ensure(kind, config, intent)
    }
    fn delete(
        &mut self,
        kind: ResourceKind,
        config: &WorkerConfig,
        intent: &Intent,
        id: &str,
    ) -> Result<(), ProviderError> {
        self.inner.delete(kind, config, intent, id)
    }
    fn verify_public(
        &mut self,
        config: &WorkerConfig,
        hostname: &str,
        should_exist: bool,
    ) -> Result<bool, ProviderError> {
        self.inner.verify_public(config, hostname, should_exist)
    }
}

#[test]
fn durable_route_claim_serializes_duplicate_delivery_across_worker_connections() {
    let (done, wait) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        exercise_duplicate_delivery();
        done.send(()).unwrap();
    });
    wait.recv_timeout(std::time::Duration::from_secs(10))
        .expect("duplicate claim must finish without deadlock");
    worker.join().unwrap();
}

fn exercise_duplicate_delivery() {
    let path = std::env::temp_dir().join(format!(
        "bunny-hole-provision-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let db_path = path.to_str().unwrap().to_owned();
    let first_ledger = Ledger::open(&db_path).unwrap();
    let second_ledger = Ledger::open(&db_path).unwrap();
    let key = SigningKey::from_bytes(&[9; 32]);
    let request = signed(intent(1, Operation::Ensure), &key);
    let gate = Arc::new(Barrier::new(2));
    let first_gate = gate.clone();
    let first_request = request.clone();
    let first_key = key.clone();
    let first = std::thread::spawn(move || {
        let mut provider = BlockingProvider {
            gate: first_gate,
            inner: FakeProvider {
                public_ready: true,
                ..Default::default()
            },
        };
        let mut authority = FakeAuthority {
            allowed: true,
            ..Default::default()
        };
        run(
            &first_ledger,
            &first_request,
            &first_key,
            &mut provider,
            &mut authority,
            1,
        )
    });
    gate.wait();
    let mut second_provider = FakeProvider {
        public_ready: true,
        ..Default::default()
    };
    let mut second_authority = FakeAuthority {
        allowed: true,
        ..Default::default()
    };
    let Outcome::RetryAt(retry_at) = run(
        &second_ledger,
        &request,
        &key,
        &mut second_provider,
        &mut second_authority,
        1,
    )
    .unwrap() else {
        panic!("duplicate worker did not defer")
    };
    assert!(retry_at > 1);
    assert!(second_provider.effects.is_empty());
    gate.wait();
    assert_eq!(first.join().unwrap().unwrap(), Outcome::Ready);
    drop(second_ledger);

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
}
