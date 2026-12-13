use super::*;
use crate::{api::server, config::HostConfig, identity::PublicKey};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn pairing_requires_tls_confirmation_and_persistent_host_identity() {
    let mut random = [0; 12];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(hex(&random));
    let state = dir.join("client");
    let name = "bunny-hole.example.test";
    let discovery = Discovery::parse("example.test").unwrap();
    let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let der = cert.cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let tls =
        crate::tls_config::server(&[der], &cert.signing_key.serialize_der(), b"http/1.1").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Some(listener.local_addr().unwrap());
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = backend.local_addr().unwrap();
    let gateway = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.clone();
            connections.spawn(async move {
                if let Ok(mut stream) = tls.accept(socket).await {
                    let mut origin = TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
                }
            });
        }
    });
    let config = HostConfig {
        domain: "example.test".into(),
        state_dir: dir.join("host"),
        management_listen: target,
        application_listen: "127.0.0.1:0".parse().unwrap(),
        owner_public_key: PublicKey::from_slice(
            ed25519_dalek::SigningKey::from_bytes(&[13; 32])
                .verifying_key()
                .as_bytes(),
        )
        .unwrap(),
    };
    drop(backend);
    let host = tokio::spawn(server::run(config.clone()));
    let never = |_: &str, _: &str| -> bool { panic!("unexpected confirmation") };
    assert_eq!(
        pair(&discovery, &state, never, RootCertStore::empty(), address).await,
        Err(NETWORK)
    );
    assert_eq!(
        pair(&discovery, &state, |_, _| false, roots.clone(), address).await,
        Err("pairing declined")
    );
    assert!(!state.join("pairing/pin").exists());
    assert!(!state.join("pairing/host.key").exists());
    let result = pair(
        &discovery,
        &state,
        |origin, fingerprint| {
            assert_eq!(origin, "https://bunny-hole.example.test");
            assert!(!fingerprint.is_empty());
            true
        },
        roots.clone(),
        address,
    )
    .await
    .unwrap();
    assert_eq!(
        pair(&discovery, &state, never, roots.clone(), address)
            .await
            .unwrap(),
        result
    );
    let pin = state.join("pairing/pin");
    let original = fs::read(&pin).unwrap();
    assert_eq!(fs::metadata(&pin).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        pair(
            &Discovery::parse("other.test").unwrap(),
            &state,
            never,
            roots.clone(),
            address
        )
        .await,
        Err(PIN)
    );
    host.abort();
    let _ = host.await;
    let host = tokio::spawn(server::run(HostConfig {
        state_dir: dir.join("replacement"),
        ..config
    }));
    assert_eq!(
        pair(&discovery, &state, never, roots.clone(), address).await,
        Err(PIN)
    );
    assert_eq!(fs::read(&pin).unwrap(), original);
    fs::write(&pin, b"broken").unwrap();
    assert_eq!(
        pair(&discovery, &state, never, roots.clone(), address).await,
        Err(PIN)
    );
    fs::remove_file(&pin).unwrap();
    assert_eq!(
        pair(&discovery, &state, never, roots, address).await,
        Err(PIN)
    );
    gateway.abort();
    host.abort();
    let _ = gateway.await;
    let _ = host.await;
    fs::remove_dir_all(dir).unwrap();
}
