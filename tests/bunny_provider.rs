#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::provision::WorkerConfig;
use carrothole::provision::bunny::{BunnyProvider, ProcessOutput, Runner};
use carrothole::provision::{
    Intent, Observation, Operation, Provider, ProviderError, ResourceKind,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};

const HOST: &str = "app.tunnel.example.com";
const TARGET: &str = "worker.b-cdn.net";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----";
const CNAME: &str = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 8\napp.tunnel.example.com.\t60\tIN\tCNAME\tworker.b-cdn.net.\n";

#[derive(Default)]
struct Fake {
    calls: Vec<(String, Vec<String>)>,
    responses: VecDeque<Result<ProcessOutput, ProviderError>>,
}

#[derive(Clone, Default)]
struct FakeRunner(Rc<RefCell<Fake>>);

impl FakeRunner {
    fn json(&self, value: Value) {
        self.output(0, &value.to_string());
    }

    fn output(&self, status: i32, stdout: &str) {
        self.0.borrow_mut().responses.push_back(Ok(ProcessOutput {
            status,
            stdout: stdout.as_bytes().to_vec(),
        }));
    }

    fn timeout(&self) {
        self.0
            .borrow_mut()
            .responses
            .push_back(Err(ProviderError::Transient));
    }
}

impl Runner for FakeRunner {
    fn run(&mut self, executable: &str, args: &[&str]) -> Result<ProcessOutput, ProviderError> {
        let mut fake = self.0.borrow_mut();
        fake.calls.push((
            executable.to_owned(),
            args.iter().map(|arg| arg.to_string()).collect(),
        ));
        fake.responses.pop_front().expect("unexpected subprocess")
    }
}

fn fixture() -> (BunnyProvider<FakeRunner>, FakeRunner, WorkerConfig, Intent) {
    let runner = FakeRunner::default();
    let provider = BunnyProvider::with_runner(11, "worker-profile", runner.clone()).unwrap();
    let config = WorkerConfig {
        integrated: false,
        zone_domain: "tunnel.example.com".to_owned(),
        management_hostname: "carrothole.example.com".to_owned(),
        dns_target: TARGET.to_owned(),
        application_pull_zone_id: "27".to_owned(),
    };
    let intent = Intent {
        id: [1; 32],
        route_id: [2; 32],
        operation: Operation::Ensure,
        hostname: HOST.to_owned(),
        grant_id: [3; 16],
        grant_revision: 4,
        route_revision: 5,
        session_generation: 6,
    };
    (provider, runner, config, intent)
}

fn marker(intent: &Intent) -> String {
    let mut digest = Sha256::new();
    digest.update(b"carrothole/provision-dns/v1");
    digest.update(intent.route_id);
    digest.update(intent.grant_id);
    digest.update(intent.hostname.as_bytes());
    let hex: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("carrothole:v1:{hex}")
}

fn record(intent: &Intent) -> Value {
    json!({"Id": 31, "Name": "app", "Type": 2, "Value": TARGET, "Comment": marker(intent), "Disabled": false, "Accelerated": false})
}

fn dns(records: &[Value]) -> Value {
    json!({"Id": 11, "Domain": "tunnel.example.com", "Records": records})
}

fn pull(host: Option<(u64, bool, Option<&str>)>) -> Value {
    let mut names = vec![
        json!({"Id": 1, "Value": TARGET, "IsSystemHostname": true, "IsManagedHostname": false, "HasCertificate": true}),
    ];
    if let Some((id, installed, certificate)) = host {
        names.push(json!({"Id": id, "Value": HOST, "IsSystemHostname": false,
            "IsManagedHostname": false, "HasCertificate": installed, "Certificate": certificate,
            "CertificateKey": "ignored fictitious sensitive data"}));
    }
    json!({"Id": 27, "Hostnames": names})
}

#[test]
fn dns_requires_exact_comment_target_and_ledger_id() {
    let (mut provider, runner, config, intent) = fixture();
    let owned = record(&intent);
    for (field, wrong) in [
        ("Comment", json!("foreign")),
        ("Value", json!("wrong.b-cdn.net")),
        ("Name", json!("moved")),
        ("Disabled", json!(true)),
    ] {
        let mut foreign = owned.clone();
        foreign[field] = wrong;
        runner.json(dns(&[foreign]));
        assert_eq!(
            provider.observe_marker(ResourceKind::Dns, &config, &intent),
            Ok(Observation::Foreign)
        );
    }
    runner.json(dns(&[owned.clone(), owned.clone()]));
    assert_eq!(
        provider.observe_marker(ResourceKind::Dns, &config, &intent),
        Ok(Observation::Ambiguous)
    );
    runner.json(dns(std::slice::from_ref(&owned)));
    assert_eq!(
        provider.delete(ResourceKind::Dns, &config, &intent, "99"),
        Err(ProviderError::InvalidResponse)
    );
    runner.json(dns(&[owned]));
    runner.output(0, "");
    assert_eq!(
        provider.delete(ResourceKind::Dns, &config, &intent, "31"),
        Ok(())
    );
    let fake = runner.0.borrow();
    assert!(fake.calls[..7].iter().all(|call| call.1[1] == "GET"));
    assert_eq!(
        &fake.calls[7].1[..7],
        [
            "api",
            "DELETE",
            "/dnszone/11/records/31",
            "--profile",
            "worker-profile",
            "--output",
            "json"
        ]
    );
}

#[test]
fn dns_timeout_reads_back_the_same_route_marker_without_a_duplicate_write() {
    let (mut provider, runner, config, intent) = fixture();
    runner.json(dns(&[]));
    runner.json(pull(None));
    runner.timeout();
    runner.json(dns(&[record(&intent)]));
    assert_eq!(
        provider.ensure(ResourceKind::Dns, &config, &intent),
        Err(ProviderError::Transient)
    );
    assert_eq!(
        provider.observe_marker(ResourceKind::Dns, &config, &intent),
        Ok(Observation::Owned("31".to_owned()))
    );
    let fake = runner.0.borrow();
    assert_eq!(&fake.calls[2].1[..3], ["api", "PUT", "/dnszone/11/records"]);
    assert_eq!(
        serde_json::from_str::<Value>(&fake.calls[2].1[8]).unwrap(),
        json!({
            "Name": "app", "Type": 2, "Value": TARGET, "Ttl": 60,
            "Comment": marker(&intent), "Accelerated": false, "Disabled": false, "AutoSslIssuance": false
        })
    );
    assert_eq!(fake.calls.len(), 4);
}

#[test]
fn uncertain_hostname_and_preexisting_certificate_are_never_adopted() {
    let (mut provider, runner, config, intent) = fixture();
    runner.json(pull(None));
    runner.timeout();
    runner.json(pull(Some((41, false, None))));
    runner.json(pull(Some((41, false, None))));
    runner.json(pull(Some((41, true, Some(CERT)))));
    runner.json(pull(Some((41, true, Some(CERT)))));
    assert_eq!(
        provider.ensure(ResourceKind::Hostname, &config, &intent),
        Err(ProviderError::Transient)
    );
    assert_eq!(
        provider.observe_marker(ResourceKind::Hostname, &config, &intent),
        Ok(Observation::Ambiguous)
    );
    assert_eq!(
        provider.ensure(ResourceKind::Tls, &config, &intent),
        Err(ProviderError::InvalidResponse)
    );
    assert_eq!(
        provider.observe_marker(ResourceKind::Tls, &config, &intent),
        Ok(Observation::Ambiguous)
    );
    assert_eq!(
        provider.delete(ResourceKind::Hostname, &config, &intent, "41"),
        Err(ProviderError::InvalidResponse)
    );
    let fake = runner.0.borrow();
    assert_eq!(
        &fake.calls[1].1[..3],
        ["api", "POST", "/pullzone/27/addHostname"]
    );
    assert!(fake.calls.iter().enumerate().all(|(i, call)| i == 1
        || call.1[1] == "GET" && call.1[2] == "/pullzone/27?includeCertificate=true"));
}

#[test]
fn acknowledged_pending_certificate_retries_without_issuing_again_or_enabling_deletion() {
    let (mut provider, runner, config, mut intent) = fixture();
    let pending = pull(Some((41, false, None)));
    runner.json(pull(None));
    runner.output(0, "");
    runner.json(pending.clone());
    runner.json(pending.clone());
    runner.output(0, "");
    runner.json(pending.clone());
    runner.json(pending.clone());
    runner.json(pending);
    assert_eq!(
        provider.ensure(ResourceKind::Hostname, &config, &intent),
        Ok("41".to_owned())
    );
    let tls = provider
        .ensure(ResourceKind::Tls, &config, &intent)
        .unwrap();
    assert_eq!(tls, "41-issued");
    assert_eq!(
        provider.observe_id(ResourceKind::Tls, &config, &intent, &tls),
        Ok(Observation::Owned(tls.clone()))
    );
    assert_eq!(provider.verify_public(&config, HOST, true), Ok(false));
    let installed = pull(Some((41, true, None)));
    intent.operation = Operation::Release;
    runner.json(installed.clone());
    runner.json(installed);
    assert_eq!(
        provider.observe_id(ResourceKind::Tls, &config, &intent, &tls),
        Ok(Observation::Ambiguous)
    );
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Err(ProviderError::InvalidResponse)
    );
    let fake = runner.0.borrow();
    assert_eq!(
        fake.calls
            .iter()
            .filter(
                |call| call.1[2] == "/pullzone/loadFreeCertificate?hostname=app.tunnel.example.com"
            )
            .count(),
        1
    );
    assert!(fake.calls.iter().all(|call| call.1[1] != "DELETE"));
}

#[test]
fn readiness_requires_public_exact_dns_and_verified_https() {
    let (mut provider, runner, config, _) = fixture();
    let installed = pull(Some((41, true, None)));
    runner.json(installed.clone());
    runner.output(0, &CNAME.replace(TARGET, "wrong.b-cdn.net"));
    runner.json(installed.clone());
    runner.output(0, CNAME);
    runner.output(60, "000");
    runner.json(installed);
    runner.output(0, CNAME);
    runner.output(0, "404");
    runner.output(
        0,
        ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 8\n",
    );
    runner.output(
        0,
        ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 8\n",
    );
    assert_eq!(provider.verify_public(&config, HOST, true), Ok(false));
    assert_eq!(provider.verify_public(&config, HOST, true), Ok(false));
    assert_eq!(provider.verify_public(&config, HOST, true), Ok(true));
    assert_eq!(provider.verify_public(&config, HOST, false), Ok(false));
    assert_eq!(provider.verify_public(&config, HOST, false), Ok(true));
    let fake = runner.0.borrow();
    let curl = &fake.calls[4].1;
    assert_eq!(fake.calls[4].0, "curl");
    assert_eq!(curl[0], "-q");
    assert!(curl.windows(2).any(|pair| pair == ["--proto", "=https"]));
    assert!(curl.windows(2).any(|pair| pair == ["--noproxy", "*"]));
    assert!(
        curl.iter()
            .all(|arg| !["--insecure", "-k", "--location", "-L"].contains(&arg.as_str()))
    );
    assert_eq!(curl.last().unwrap(), "https://app.tunnel.example.com/");
    assert!(fake.responses.is_empty());
}

#[test]
fn dns_creation_rejects_a_target_that_is_not_the_application_pull_zone() {
    let (mut provider, runner, mut config, intent) = fixture();
    config.dns_target = "wrong.b-cdn.net".to_owned();
    runner.json(dns(&[]));
    runner.json(pull(None));
    assert_eq!(
        provider.ensure(ResourceKind::Dns, &config, &intent),
        Err(ProviderError::InvalidResponse)
    );
    config.dns_target.clone_from(&config.management_hostname);
    assert_eq!(
        provider.ensure(ResourceKind::Dns, &config, &intent),
        Err(ProviderError::Denied)
    );
    let fake = runner.0.borrow();
    assert_eq!(fake.calls.len(), 2);
    assert!(fake.calls.iter().all(|call| call.1[1] == "GET"));
}

#[test]
fn certificate_deletion_requires_the_exact_hostname_id_and_certificate_fingerprint() {
    let (mut provider, runner, config, mut intent) = fixture();
    let pending = pull(Some((41, false, None)));
    let installed = pull(Some((41, true, Some(CERT))));
    runner.json(pending.clone());
    runner.json(pending);
    runner.output(0, "");
    runner.json(installed.clone());
    runner.output(0, "");
    assert_eq!(
        provider.observe_id(ResourceKind::Hostname, &config, &intent, "41"),
        Ok(Observation::Owned("41".to_owned()))
    );
    let tls = provider
        .ensure(ResourceKind::Tls, &config, &intent)
        .unwrap();
    assert!(tls.starts_with("41-") && tls.len() == 67);
    intent.operation = Operation::Release;
    runner.json(pull(Some((42, true, Some(CERT)))));
    runner.json(pull(Some((
        41,
        true,
        Some("-----BEGIN CERTIFICATE-----\nother\n-----END CERTIFICATE-----"),
    ))));
    runner.json(installed);
    runner.output(0, "");
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Err(ProviderError::InvalidResponse)
    );
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Err(ProviderError::InvalidResponse)
    );
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Ok(())
    );
    let fake = runner.0.borrow();
    assert_eq!(
        &fake.calls[4].1[..3],
        ["api", "POST", "/pullzone/27/setForceSSL"]
    );
    assert_eq!(
        &fake.calls[8].1[..3],
        ["api", "DELETE", "/pullzone/27/removeCertificate"]
    );
    assert_eq!(
        fake.calls
            .iter()
            .filter(|call| call.1[1] == "DELETE")
            .count(),
        1
    );
}

#[test]
fn integrated_reuses_only_an_exact_certified_binding_without_writes() {
    let (mut provider, runner, mut config, intent) = fixture();
    config.integrated = true;
    config.management_hostname = format!("carrothole.{}", config.zone_domain);
    for name in ["carrothole", "mail", "www", "quic", "a.b"] {
        assert!(
            config
                .validate_hostname(&format!("{name}.{}", config.zone_domain))
                .is_err()
        );
    }
    let mut existing = record(&intent);
    existing["Comment"] = Value::Null;
    for (field, value) in [
        ("Comment", json!("other")),
        ("Value", json!("wrong.example.org")),
        ("Disabled", json!(true)),
        ("Type", json!(1)),
    ] {
        let mut wrong = existing.clone();
        wrong[field] = value;
        runner.json(dns(&[wrong]));
        assert_eq!(
            provider.preconfigured(&config, &intent),
            Err(ProviderError::Denied)
        );
    }
    runner.json(dns(std::slice::from_ref(&existing)));
    runner.json(pull(Some((77, false, None))));
    assert_eq!(
        provider.preconfigured(&config, &intent),
        Err(ProviderError::Denied)
    );
    runner.json(dns(&[existing]));
    runner.json(pull(Some((77, true, None))));
    runner.json(pull(Some((77, true, None))));
    runner.output(0, CNAME);
    runner.output(0, "404");
    assert_eq!(provider.preconfigured(&config, &intent), Ok(Some(true)));
    assert!(
        runner
            .0
            .borrow()
            .calls
            .iter()
            .all(|(exe, args)| exe != "bunny"
                || (args[1] == "GET" && !args[2].contains("loadFreeCertificate")))
    );
}

#[test]
fn existing_pull_hostname_blocks_new_dns_in_shared_zone() {
    let (mut provider, runner, mut config, intent) = fixture();
    config.integrated = true;
    config.management_hostname = format!("carrothole.{}", config.zone_domain);
    runner.json(dns(&[]));
    runner.json(pull(Some((77, true, None))));
    assert_eq!(
        provider.ensure(ResourceKind::Dns, &config, &intent),
        Err(ProviderError::Denied)
    );
    assert_eq!(runner.0.borrow().calls.len(), 2);
}

#[test]
fn shared_zone_creates_exact_dns_hostname_then_certificate_and_probes_before_ready() {
    exercise_publication(false);
}

#[test]
fn issuance_timeout_with_verified_hostname_waits_for_edge_without_reissuing() {
    exercise_publication(true);
}

fn exercise_publication(delayed: bool) {
    use carrothole::provision::{Authority, Error, Ledger, Outcome, reconcile};
    struct Approved;
    impl Authority for Approved {
        fn current(&mut self, _: &Intent) -> Result<bool, Error> {
            Ok(true)
        }
    }
    let (mut provider, runner, mut config, intent) = fixture();
    config.integrated = true;
    config.management_hostname = format!("carrothole.{}", config.zone_domain);
    runner.json(dns(&[]));
    assert_eq!(provider.preconfigured(&config, &intent), Ok(None));
    let pending = pull(Some((41, false, None)));
    let issued = pull(Some((41, true, None)));
    let mut issued_forced = issued.clone();
    issued_forced["Hostnames"][1]["ForceSSL"] = json!(true);
    runner.json(dns(&[]));
    runner.json(dns(&[]));
    runner.json(pull(None));
    runner.json(json!({"Id":31}));
    runner.json(dns(&[record(&intent)]));
    runner.json(pull(None));
    runner.json(pull(None));
    runner.output(0, "");
    runner.json(pending.clone());
    runner.json(pending.clone());
    runner.json(pending);
    if delayed {
        runner.timeout();
        runner.json(issued.clone());
        runner.json(issued.clone());
        runner.output(0, "");
        runner.output(0, CNAME);
        runner.timeout();
        runner.json(dns(&[record(&intent)]));
        runner.json(issued_forced.clone());
        runner.json(issued_forced.clone());
    } else {
        runner.output(0, "");
        runner.json(issued.clone());
        runner.output(0, "");
    }
    runner.json(issued_forced);
    runner.output(0, CNAME);
    runner.output(0, "404");
    let key = carrothole::identity::HostIdentity::from_seed(&zeroize::Zeroizing::new(
        [8; carrothole::identity::SEED_LEN],
    ))
    .unwrap();
    let ledger = Ledger::in_memory().unwrap();
    let signed = intent.sign(&key);
    if delayed {
        assert!(matches!(
            reconcile(
                &config,
                &ledger,
                &signed,
                &key.public_key(),
                &mut provider,
                &mut Approved,
                99
            ),
            Ok(Outcome::RetryAt(100))
        ));
    }
    for now in [100, 101] {
        assert_eq!(
            reconcile(
                &config,
                &ledger,
                &signed,
                &key.public_key(),
                &mut provider,
                &mut Approved,
                now
            ),
            Ok(Outcome::Ready)
        );
    }
    let fake = runner.0.borrow();
    assert!(fake.responses.is_empty());
    let writes: Vec<_> = fake
        .calls
        .iter()
        .filter(|(exe, args)| {
            exe == "bunny" && (args[1] != "GET" || args[2].contains("loadFreeCertificate"))
        })
        .map(|(_, args)| args[2].as_str())
        .collect();
    assert_eq!(
        writes,
        [
            "/dnszone/11/records",
            "/pullzone/27/addHostname",
            "/pullzone/loadFreeCertificate?hostname=app.tunnel.example.com",
            "/pullzone/27/setForceSSL",
        ]
    );
}

#[test]
fn observed_certificate_requires_unchanged_hostname_and_cannot_authorize_deletion() {
    let (mut provider, runner, mut config, mut intent) = fixture();
    config.integrated = true;
    config.management_hostname = format!("carrothole.{}", config.zone_domain);
    let issued = pull(Some((41, true, None)));
    runner.json(issued.clone());
    assert_eq!(
        provider.observe_marker(ResourceKind::Tls, &config, &intent),
        Ok(Observation::Ambiguous)
    );
    runner.json(issued.clone());
    assert_eq!(
        provider.observe_id(ResourceKind::Hostname, &config, &intent, "41"),
        Ok(Observation::Owned("41".into()))
    );
    runner.json(pull(Some((42, true, None))));
    assert_eq!(
        provider.observe_marker(ResourceKind::Tls, &config, &intent),
        Ok(Observation::Ambiguous)
    );
    runner.json(issued.clone());
    assert_eq!(
        provider.observe_marker(ResourceKind::Tls, &config, &intent),
        Ok(Observation::Owned("41-observed".into()))
    );
    intent.operation = Operation::Release;
    runner.json(issued.clone());
    assert_eq!(
        provider.observe_id(ResourceKind::Tls, &config, &intent, "41-observed"),
        Ok(Observation::Ambiguous)
    );
    runner.json(issued);
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, "41-observed"),
        Err(ProviderError::InvalidResponse)
    );
    assert!(
        runner
            .0
            .borrow()
            .calls
            .iter()
            .all(|(_, args)| args[1] == "GET")
    );
}

#[test]
fn base64_certificate_from_pullzone_enables_verified_cleanup_and_force_ssl() {
    use base64::Engine;
    let encoded_cert = base64::engine::general_purpose::STANDARD.encode(CERT);
    let expected_hash: String = Sha256::digest(CERT.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected_id = format!("41-{expected_hash}");

    let (mut provider, runner, config, mut intent) = fixture();
    let pending = pull(Some((41, false, None)));
    let installed_b64 = pull(Some((41, true, Some(&encoded_cert))));
    let bogus_b64 = pull(Some((
        41,
        true,
        Some(&base64::engine::general_purpose::STANDARD.encode("not-a-pem-cert")),
    )));

    runner.json(pending.clone());
    runner.json(pending);
    runner.output(0, "");
    runner.json(installed_b64.clone());
    runner.output(0, "");
    assert_eq!(
        provider.observe_id(ResourceKind::Hostname, &config, &intent, "41"),
        Ok(Observation::Owned("41".to_owned()))
    );
    let tls = provider
        .ensure(ResourceKind::Tls, &config, &intent)
        .unwrap();
    assert_eq!(tls, expected_id);

    // Non-PEM base64 must never authorize deletion.
    intent.operation = Operation::Release;
    runner.json(bogus_b64);
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Err(ProviderError::InvalidResponse)
    );

    // Real base64-encoded PEM authorizes exact certificate deletion.
    runner.json(installed_b64);
    runner.output(0, "");
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &tls),
        Ok(())
    );

    let fake = runner.0.borrow();
    assert_eq!(
        &fake.calls[0].1[..3],
        ["api", "GET", "/pullzone/27?includeCertificate=true"]
    );
    assert_eq!(
        &fake.calls[4].1[..3],
        ["api", "POST", "/pullzone/27/setForceSSL"]
    );
    assert_eq!(
        serde_json::from_str::<Value>(&fake.calls[4].1[8]).unwrap(),
        json!({ "Hostname": HOST, "ForceSSL": true })
    );
    assert_eq!(
        &fake.calls[7].1[..3],
        ["api", "DELETE", "/pullzone/27/removeCertificate"]
    );
}

#[test]
fn rotated_certificate_on_owned_hostname_updates_digest_on_ensure_but_blocks_stale_release() {
    use base64::Engine;
    let cert_a = base64::engine::general_purpose::STANDARD.encode(CERT);
    let cert_b_pem = "-----BEGIN CERTIFICATE-----\nrotated\n-----END CERTIFICATE-----";
    let cert_b = base64::engine::general_purpose::STANDARD.encode(cert_b_pem);
    let expected_b_hash: String = Sha256::digest(cert_b_pem.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let expected_b_id = format!("41-{expected_b_hash}");

    let (mut provider, runner, config, mut intent) = fixture();
    let pending = pull(Some((41, false, None)));
    let installed_a = pull(Some((41, true, Some(&cert_a))));
    let installed_b = pull(Some((41, true, Some(&cert_b))));

    runner.json(pending.clone());
    runner.json(pending);
    runner.output(0, "");
    runner.json(installed_a);
    runner.output(0, "");
    assert_eq!(
        provider.observe_id(ResourceKind::Hostname, &config, &intent, "41"),
        Ok(Observation::Owned("41".to_owned()))
    );
    let tls_a = provider
        .ensure(ResourceKind::Tls, &config, &intent)
        .unwrap();

    // On Ensure with a verified hostname receipt, a rotated cert updates the digest.
    runner.json(installed_b.clone());
    assert_eq!(
        provider.observe_id(ResourceKind::Tls, &config, &intent, &tls_a),
        Ok(Observation::Owned(expected_b_id.clone()))
    );

    // On Release, stale digest tls_a must still be rejected as Foreign, while updated digest deletes cleanly.
    intent.operation = Operation::Release;
    runner.json(installed_b.clone());
    assert_eq!(
        provider.observe_id(ResourceKind::Tls, &config, &intent, &tls_a),
        Ok(Observation::Foreign)
    );
    runner.json(installed_b);
    runner.output(0, "");
    assert_eq!(
        provider.delete(ResourceKind::Tls, &config, &intent, &expected_b_id),
        Ok(())
    );
}
