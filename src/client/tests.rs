use super::*;
use crate::{
    api::server,
    config::HostConfig,
    identity::{HostIdentity, OwnerKeyCommitment, SEED_LEN},
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test]
async fn pairing_requires_tls_confirmation_and_persistent_host_identity() {
    exercise_connector(false, crate::identity::descriptor::Transport::Quic).await;
}

#[tokio::test]
async fn paired_device_discovers_temporary_quic_certificate_after_restart() {
    exercise_connector(true, crate::identity::descriptor::Transport::Quic).await;
}

#[tokio::test]
async fn paired_device_uses_signed_ephemeral_bundle_for_wss_sessions() {
    exercise_connector(true, crate::identity::descriptor::Transport::Wss).await;
}

#[tokio::test]
async fn auto_connector_falls_back_to_wss_when_quic_is_unreachable() {
    let mut random = [0; 12];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(hex(&random));
    let state = dir.join("client");
    let name = "carrothole.example.test";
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
    drop(backend);
    let gateway = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        while let Ok((socket, _)) = listener.accept().await {
            let tls = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut stream) = tls.accept(socket).await {
                    let mut origin = TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
                }
            });
        }
    });
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct = udp.local_addr().unwrap();
    drop(udp);
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_listen = app_listener.local_addr().unwrap();
    drop(app_listener);
    let owner_id = HostIdentity::from_seed(&zeroize::Zeroizing::new([7; SEED_LEN])).unwrap();
    let owner_key = OwnerKeyCommitment::from_public_key(&owner_id.public_key());
    let config = HostConfig {
        domain: "example.test".into(),
        quic: Some(crate::config::QuicHostConfig {
            tcp: crate::config::PortExposure::Loopback,
            udp: crate::config::PortExposure::Loopback,
            listen: direct,
            credentials: crate::config::QuicCredentials::Ephemeral,
            authority: format!("quic.example.test:{}", direct.port()),
        }),
        trusted_http_zone: None,
        integrated: None,
        provision_public_key: None,
        state_dir: dir.join("host"),
        management_listen: target,
        application_listen: app_listen,
        public_http: false,
        websocket_hosts: Default::default(),
        owner_public_key: owner_key,
    };
    let host = tokio::spawn(server::run(config.clone()));
    for _ in 0..50 {
        if TcpStream::connect(target).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (_, _) = pair(
        &discovery,
        &state,
        "auto-test",
        |_, _| true,
        roots.clone(),
        address,
    )
    .await
    .unwrap();
    let (pin, id, key) = status::registration(&state).unwrap();
    host.abort();
    let _ = host.await;
    {
        use crate::identity::{OfflineOwnerProof, VerifiedStatusQuery, status_request_message};
        use crate::owner::{ObjectDigest, OwnerAction, OwnerAuthority, RelyingParty};
        let mut stored = crate::store::open_host_state(
            &config.state_dir,
            &mut OsEntropy,
            Duration::from_secs(2),
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let owner = OwnerAuthority::bootstrap(
            &mut stored.store,
            owner_key,
            RelyingParty::for_management_host("carrothole.example.test").unwrap(),
            now,
        )
        .unwrap()
        .0;
        let device = key.public_key();
        let sig = key.sign(&status_request_message(&pin.host_key, &device, &id, now));
        let query =
            VerifiedStatusQuery::verify(&pin.host_key, device.as_bytes(), id, now, &sig, now)
                .unwrap();
        let view = stored.store.device_enrollment_status(&query, now).unwrap();
        let cmd = owner
            .begin_key_command(
                &mut stored.store,
                OwnerAction::ApproveEnrollment,
                ObjectDigest::enrollment(&view),
                0,
                now,
                &mut OsEntropy,
            )
            .unwrap();
        let proof = OfflineOwnerProof {
            public_key: owner_id.public_key(),
            signature: owner_id.sign(&cmd.message(&pin.host_key)),
        };
        let proof = owner
            .finish_key_command(&mut stored.store, &cmd.ceremony, &proof, now)
            .unwrap();
        stored.store.approve_device(proof, &id, now).unwrap();
    }
    let host = tokio::spawn(server::run(config.clone()));
    for _ in 0..50 {
        if TcpStream::connect(target).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let local = crate::config::ConnectorConfig {
        state_dir: state.clone(),
        control_socket: state.join("auto.sock"),
    };
    let client_state = local.clone();
    let management_roots = roots.clone();
    let connector = tokio::spawn(async move {
        connector::run_at_preference(
            &client_state,
            connector::TrustSource::Discovery(management_roots, address),
            address,
            connector::TransportPreference::Auto,
            move |chosen| {
                let _ = ready_tx.send(chosen);
            },
        )
        .await
    });
    let chosen = timeout(Duration::from_secs(10), ready_rx)
        .await
        .expect("auto connector did not become ready")
        .expect("auto connector exited early");
    assert_eq!(chosen, crate::identity::descriptor::Transport::Wss);
    assert!(list_tunnels(&local).await.unwrap().is_empty());
    connector.abort();
    let _ = connector.await;
    host.abort();
    let _ = host.await;
    gateway.abort();
    let _ = gateway.await;
    let _ = fs::remove_dir_all(dir);
}

async fn exercise_connector(discover: bool, transport: crate::identity::descriptor::Transport) {
    let preference = match transport {
        crate::identity::descriptor::Transport::Quic => connector::TransportPreference::Quic,
        crate::identity::descriptor::Transport::Wss => connector::TransportPreference::Wss,
    };
    exercise_connector_pref(discover, transport, preference).await;
}

async fn exercise_connector_pref(
    discover: bool,
    transport: crate::identity::descriptor::Transport,
    preference: connector::TransportPreference,
) {
    let mut random = [0; 12];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(hex(&random));
    let state = dir.join("client");
    let name = "carrothole.example.test";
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
    let (disconnect, mut disconnected) =
        tokio::sync::mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
    let gateway = tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let (socket, _) = tokio::select! {
                accepted = listener.accept() => accepted.unwrap(),
                Some(done) = disconnected.recv() => {
                    connections.shutdown().await;
                    let _ = done.send(());
                    continue;
                }
            };
            let tls = acceptor.clone();
            connections.spawn(async move {
                if let Ok(mut stream) = tls.accept(socket).await {
                    let mut origin = TcpStream::connect(target).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut origin).await;
                }
            });
        }
    });
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let direct = udp.local_addr().unwrap();
    drop(udp);
    let public = dir.join("public.der");
    let private = dir.join("private.der");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&public, cert.cert.der()).unwrap();
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        opts.open(&private)
            .unwrap()
            .write_all(&cert.signing_key.serialize_der())
            .unwrap();
    }
    let app_bind = if transport == crate::identity::descriptor::Transport::Wss {
        "0.0.0.0:0"
    } else {
        "127.0.0.1:0"
    };
    let app_listener = TcpListener::bind(app_bind).await.unwrap();
    let app_listen = app_listener.local_addr().unwrap();
    let app = std::net::SocketAddr::from(([127, 0, 0, 1], app_listen.port()));
    drop(app_listener);
    let config = HostConfig {
        domain: "example.test".into(),
        quic: Some(crate::config::QuicHostConfig {
            tcp: crate::config::PortExposure::Loopback,
            udp: crate::config::PortExposure::Loopback,
            listen: direct,
            credentials: crate::config::QuicCredentials::Files {
                certificate_der: public.clone(),
                private_key_der: private,
            },
            authority: format!("{name}:{}", direct.port()),
        }),
        state_dir: dir.join("host"),
        management_listen: target,
        application_listen: app_listen,
        trusted_http_zone: None,
        integrated: None,
        provision_public_key: None,
        websocket_hosts: ["api.example.test".to_owned()].into_iter().collect(),
        public_http: transport == crate::identity::descriptor::Transport::Wss,
        owner_public_key: OwnerKeyCommitment::from_public_key(
            &HostIdentity::from_seed(&zeroize::Zeroizing::new([13; SEED_LEN]))
                .unwrap()
                .public_key(),
        ),
    };
    drop(backend);
    let host = tokio::spawn(server::run(config.clone()));
    let never = |_: &str, _: &str| -> bool { panic!("unexpected confirmation") };
    assert_eq!(
        pair(
            &discovery,
            &state,
            "laptop",
            never,
            RootCertStore::empty(),
            address
        )
        .await,
        Err(NETWORK)
    );
    assert_eq!(
        pair(
            &discovery,
            &state,
            "laptop",
            |_, _| false,
            roots.clone(),
            address
        )
        .await,
        Err("pairing declined")
    );
    assert!(!state.join("pairing/pin").exists());
    assert!(!state.join("pairing/host.key").exists());
    let result = pair(
        &discovery,
        &state,
        "laptop",
        |origin, fingerprint| {
            assert_eq!(origin, "https://carrothole.example.test");
            assert!(!fingerprint.is_empty());
            true
        },
        roots.clone(),
        address,
    )
    .await
    .unwrap();
    assert_eq!(
        pair(&discovery, &state, "laptop", never, roots.clone(), address)
            .await
            .unwrap(),
        result
    );
    assert_eq!(
        status::query(&state, roots.clone(), address).await,
        Ok((result.0, "pending"))
    );
    let registered = state.join("pairing/registered");
    let saved = fs::read(&registered).unwrap();
    let mut altered: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    altered["device"] = serde_json::json!("wrong");
    fs::write(&registered, altered.to_string()).unwrap();
    assert_eq!(
        status::query(&state, roots.clone(), address).await,
        Err(STATE)
    );
    fs::write(&registered, &saved).unwrap();
    let pin = state.join("pairing/pin");
    let original = fs::read(&pin).unwrap();
    assert_eq!(
        persist(&state.join("pairing"), "pin", b"replacement", false),
        Err(STATE)
    );
    assert_eq!(fs::read(&pin).unwrap(), original);
    #[cfg(unix)]
    assert_eq!(fs::metadata(&registered).unwrap().mode() & 0o777, 0o600);
    fs::remove_file(&registered).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&pin, &registered).unwrap();
        assert_eq!(
            status::query(&state, roots.clone(), address).await,
            Err(STATE)
        );
    }
    persist(&state.join("pairing"), "registered", &saved, true).unwrap();
    assert_eq!(fs::read(&pin).unwrap(), original);
    #[cfg(unix)]
    assert_eq!(fs::metadata(&pin).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        pair(
            &Discovery::parse("other.test").unwrap(),
            &state,
            "laptop",
            never,
            roots.clone(),
            address
        )
        .await,
        Err(PIN)
    );
    host.abort();
    let _ = host.await;
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp_service = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_hold = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_hold.local_addr().unwrap();
    let viewer_port = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ingress = viewer_port.local_addr().unwrap();
    {
        use crate::identity::{OfflineOwnerProof, VerifiedStatusQuery, status_request_message};
        use crate::owner::{ObjectDigest, OwnerAction, OwnerAuthority, RelyingParty};
        let owner_id = HostIdentity::from_seed(&zeroize::Zeroizing::new([13; SEED_LEN])).unwrap();
        let mut stored = crate::store::open_host_state(
            &config.state_dir,
            &mut OsEntropy,
            Duration::from_secs(2),
        )
        .unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let owner = OwnerAuthority::bootstrap(
            &mut stored.store,
            config.owner_public_key,
            RelyingParty::for_management_host(name).unwrap(),
            now,
        )
        .unwrap()
        .0;
        let (pin, id, key) = status::registration(&state).unwrap();
        let device = key.public_key();
        let sig = key.sign(&status_request_message(&pin.host_key, &device, &id, now));
        let query =
            VerifiedStatusQuery::verify(&pin.host_key, device.as_bytes(), id, now, &sig, now)
                .unwrap();
        let view = stored.store.device_enrollment_status(&query, now).unwrap();
        let cmd = owner
            .begin_key_command(
                &mut stored.store,
                OwnerAction::ApproveEnrollment,
                ObjectDigest::enrollment(&view),
                0,
                now,
                &mut OsEntropy,
            )
            .unwrap();
        let signature = owner_id.sign(&cmd.message(&pin.host_key));
        let proof = OfflineOwnerProof {
            public_key: owner_id.public_key(),
            signature,
        };
        let proof = owner
            .finish_key_command(&mut stored.store, &cmd.ceremony, &proof, now)
            .unwrap();
        stored.store.approve_device(proof, &id, now).unwrap();
        use crate::policy::{GrantScope, GrantSpec, Hostname, PortRange, Reserved};
        let spec = GrantSpec {
            scope: GrantScope::Tcp(PortRange::new(3100, 3101).unwrap()),
            consent: crate::Consent::Confirm,
            private_network: false,
            persistent: false,
            max_lifetime: 3600,
            quota: 2,
            expires_at: now + 7200,
        };
        for (revision, spec) in [
            (1, spec.clone()),
            (
                2,
                GrantSpec {
                    scope: GrantScope::Tcp(PortRange::new(ingress.port(), ingress.port()).unwrap()),
                    consent: crate::Consent::Automatic,
                    ..spec.clone()
                },
            ),
            (
                3,
                GrantSpec {
                    scope: GrantScope::Http(Hostname::parse("api.example.test").unwrap()),
                    consent: crate::Consent::Automatic,
                    ..spec.clone()
                },
            ),
            (
                4,
                GrantSpec {
                    scope: GrantScope::Udp(
                        PortRange::new(udp_addr.port(), udp_addr.port()).unwrap(),
                    ),
                    consent: crate::Consent::Automatic,
                    ..spec.clone()
                },
            ),
            (
                5,
                GrantSpec {
                    scope: GrantScope::Http(Hostname::parse("persist.example.test").unwrap()),
                    consent: crate::Consent::Automatic,
                    persistent: true,
                    ..spec.clone()
                },
            ),
            (
                6,
                GrantSpec {
                    scope: GrantScope::Http(Hostname::parse("compose.example.test").unwrap()),
                    consent: crate::Consent::Automatic,
                    persistent: true,
                    private_network: true,
                    ..spec.clone()
                },
            ),
            (
                7,
                GrantSpec {
                    scope: GrantScope::Http(Hostname::parse("cluster.example.test").unwrap()),
                    consent: crate::Consent::Automatic,
                    persistent: true,
                    private_network: true,
                    ..spec
                },
            ),
        ] {
            let cmd = owner
                .begin_key_command(
                    &mut stored.store,
                    OwnerAction::ChangeGrant,
                    spec.creation_digest(&id),
                    revision,
                    now,
                    &mut OsEntropy,
                )
                .unwrap();
            let sig = owner_id.sign(&cmd.message(&pin.host_key));
            let proof = OfflineOwnerProof {
                public_key: owner_id.public_key(),
                signature: sig,
            };
            let proof = owner
                .finish_key_command(&mut stored.store, &cmd.ceremony, &proof, now)
                .unwrap();
            let reserved = Reserved::new(
                Hostname::parse("example.test").unwrap(),
                Hostname::parse(name).unwrap(),
                vec![],
                vec![],
            );
            stored
                .store
                .create_grant(proof, &id, &spec, &reserved, now, &mut OsEntropy)
                .unwrap();
        }
    }
    let mut live = config.clone();
    // In the Linux fixture, probe a second loopback address to distinguish
    // wildcard binds from 127.0.0.1 without depending on external networking.
    let exposed = cfg!(target_os = "linux")
        && discover
        && transport == crate::identity::descriptor::Transport::Quic;
    let alternate = |port| std::net::SocketAddr::from(([127, 0, 0, 2], port));
    if exposed {
        let q = live.quic.as_mut().unwrap();
        q.tcp = crate::config::PortExposure::Public([ingress.port()].into());
        q.udp = crate::config::PortExposure::Public([udp_addr.port()].into());
    }
    if discover {
        live.quic.as_mut().unwrap().credentials = crate::config::QuicCredentials::Ephemeral;
    }
    let host = tokio::spawn(server::run(live.clone()));
    assert_eq!(
        status::query(&state, roots.clone(), address).await,
        Ok((result.0, "active"))
    );
    let (ready, wait) = tokio::sync::oneshot::channel();
    let local = crate::config::ConnectorConfig {
        state_dir: state.clone(),
        control_socket: state.join("other.sock"),
    };
    let client_state = local.clone();
    let management_roots = roots.clone();
    let mut connector = tokio::spawn(async move {
        let source = if discover {
            connector::TrustSource::Discovery(management_roots, address)
        } else {
            connector::TrustSource::File(&public)
        };
        let override_address = if transport == crate::identity::descriptor::Transport::Wss {
            address
        } else {
            Some(direct)
        };
        connector::run_at_preference(
            &client_state,
            source,
            override_address,
            preference,
            move |chosen| {
                assert_eq!(chosen, transport);
                ready.send(()).unwrap();
            },
        )
        .await
    });
    if timeout(Duration::from_secs(8), wait)
        .await
        .unwrap()
        .is_err()
    {
        panic!("connector exited before readiness: {:?}", connector.await);
    }
    assert!(ipc::bind(&local).is_err());
    let ask = |port: &str| crate::cli::parse(&["tcp", "22", "--public-port", port]).unwrap();
    let (a, b) = tokio::join!(
        submit_structured(&local, ask("3100")),
        submit_structured(&local, ask("3101"))
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.binding.as_deref(), Some("tcp/3100"));
    assert_eq!(a.state, "awaiting");
    assert_eq!(b.binding.as_deref(), Some("tcp/3101"));
    assert_eq!(b.state, "awaiting");
    let a_num = a.number.expect("tunnel number for a");
    let b_num = b.number.expect("tunnel number for b");
    assert_ne!(a_num, b_num);
    let listed = list_tunnels(&local).await.unwrap();
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .any(|t| t.number == a_num && t.binding == "tcp/3100")
    );
    assert!(
        listed
            .iter()
            .any(|t| t.number == b_num && t.binding == "tcp/3101")
    );
    assert!(submit(&local, ask("3102")).await.is_err());
    let request = a.request_id.as_deref().unwrap();
    assert!(
        submit(&local, crate::cli::parse(&["start", request]).unwrap())
            .await
            .is_err()
    );
    let a_num_str = a_num.to_string();
    let released = submit_structured(&local, crate::cli::parse(&["stop", &a_num_str]).unwrap())
        .await
        .unwrap();
    assert_eq!(released.state, "released");
    assert_eq!(released.binding.as_deref(), Some("tcp/3100"));
    assert_eq!(released.request_id.as_deref(), Some(request));
    assert_eq!(released.number, Some(a_num));
    assert!(
        submit_structured(&local, crate::cli::parse(&["stop", &a_num_str]).unwrap())
            .await
            .is_err(),
        "stopped tunnel number must not resolve again"
    );
    let status_after = submit_structured(&local, crate::cli::parse(&["status", request]).unwrap())
        .await
        .unwrap();
    assert_eq!(status_after.state, "released");
    assert_eq!(status_after.binding.as_deref(), Some("tcp/3100"));
    assert!(matches!(
        ipc::call(
            &local,
            commands::IpcCommand::Wire(commands::Command::QueryV1 {
                request: request.into()
            })
        )
        .await
        .unwrap(),
        commands::IpcReply::Wire {
            reply: commands::Reply::RequestV1 {
                status: commands::Decision::Released,
                ..
            },
            ..
        }
    ));
    drop(udp_hold);
    let intent = crate::cli::parse(&[
        "udp",
        &udp_service.local_addr().unwrap().port().to_string(),
        "--public-port",
        &udp_addr.port().to_string(),
    ])
    .unwrap();
    let opened = submit_structured(&local, intent).await;
    if transport == crate::identity::descriptor::Transport::Quic {
        let active = opened.unwrap();
        assert_eq!(active.state, "listening");
        assert!(
            active.message.contains("listening on host UDP port"),
            "{}",
            active.message
        );
        timeout(Duration::from_secs(5), async {
            let a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = [0; 32];
            a.send_to(
                b"alpha",
                if exposed {
                    alternate(udp_addr.port())
                } else {
                    udp_addr
                },
            )
            .await
            .unwrap();
            let (len, first) = udp_service.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"alpha");
            b.send_to(b"beta", udp_addr).await.unwrap();
            let (len, second) = udp_service.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..len], b"beta");
            assert_ne!(first, second);
            udp_service.send_to(b"second", second).await.unwrap();
            if exposed {
                assert!(
                    timeout(Duration::from_millis(150), b.recv_from(&mut buf))
                        .await
                        .is_err()
                );
                udp_service.send_to(b"echo", second).await.unwrap();
            }
            udp_service.send_to(b"first", first).await.unwrap();
            for (peer, expected) in [(&a, "first"), (&b, if exposed { "echo" } else { "second" })] {
                let (len, source) = peer.recv_from(&mut buf).await.unwrap();
                assert_eq!(source, udp_addr);
                assert_eq!(&buf[..len], expected.as_bytes());
            }
            let request = active.request_id.as_deref().unwrap();
            let released =
                submit_structured(&local, crate::cli::parse(&["stop", request]).unwrap())
                    .await
                    .unwrap();
            assert_eq!(released.state, "released");
            udp_service.send_to(b"late", first).await.unwrap();
            assert!(
                timeout(Duration::from_millis(100), a.recv_from(&mut buf))
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    } else {
        assert!(opened.is_err(), "WSS must not accept UDP: {opened:?}");
    }
    drop(tokio::net::UdpSocket::bind(udp_addr).await.unwrap());
    drop(viewer_port);
    let intent = crate::cli::parse(&[
        "tcp",
        &origin.local_addr().unwrap().port().to_string(),
        "--public-port",
        &ingress.port().to_string(),
    ])
    .unwrap();
    let active = submit_structured(&local, intent).await.unwrap();
    assert_eq!(active.state, "listening");
    assert!(
        active.message.contains("listening on host TCP port"),
        "{}",
        active.message
    );
    timeout(Duration::from_secs(5), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut viewer = TcpStream::connect(if exposed {
            alternate(ingress.port())
        } else {
            ingress
        })
        .await
        .unwrap();
        viewer.write_all(b"ping").await.unwrap();
        let (mut service, _) = origin.accept().await.unwrap();
        let mut buf = [0; 4];
        service.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        service.write_all(b"pong").await.unwrap();
        viewer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        let request = active.request_id.as_deref().unwrap();
        let stopped = submit_structured(&local, crate::cli::parse(&["stop", request]).unwrap())
            .await
            .unwrap();
        assert_eq!(stopped.state, "released");
        assert!(matches!(service.read(&mut buf).await, Ok(0) | Err(_)));
        while TcpStream::connect(ingress).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    let web = submit_structured(
        &local,
        crate::cli::parse(&[
            "http",
            &origin.local_addr().unwrap().port().to_string(),
            "--name",
            "api",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(web.state, "serving");
    assert!(
        web.message.contains("serving api.example.test"),
        "{}",
        web.message
    );
    let web_num = web.number.expect("tunnel number for http route");
    assert!(
        web_num > b_num,
        "expected monotonic number > {b_num}, got {web_num}"
    );
    let listed_http = list_tunnels(&local).await.unwrap();
    assert!(listed_http.iter().any(|t| {
        t.number == web_num
            && t.state == "serving"
            && t.binding == "https://api.example.test"
            && Some(t.request_id.as_str()) == web.request_id.as_deref()
    }));
    timeout(Duration::from_secs(20), async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rejected = || async {
            let mut socket = TcpStream::connect(app).await.unwrap();
            socket
                .write_all(b"GET / HTTP/1.1\r\nHost: other.example.test\r\n\r\n")
                .await
                .unwrap();
            let mut data = String::new();
            socket.read_to_string(&mut data).await.unwrap();
            assert!(data.starts_with("HTTP/1.1 404"));
        };
        rejected().await;
        let mut viewer = TcpStream::connect(app).await.unwrap();
        let request = concat!(
            "GET /events HTTP/1.1\r\n",
            "Host: api.example.test\r\n",
            "X-Forwarded-Host: forged\r\n\r\n"
        );
        viewer.write_all(request.as_bytes()).await.unwrap();
        let (mut service, _) = origin.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(service.read_u8().await.unwrap());
            assert!(head.len() < 8192);
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("GET /events HTTP/1.1"));
        assert!(!head.contains("forged"));
        service
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: public, max-age=3600\r\n\r\ndata: ping\n\n")
            .await
            .unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"data: ping\n\n") {
            data.push(viewer.read_u8().await.unwrap());
            assert!(data.len() < 8192);
        }
        let response = String::from_utf8_lossy(&data).to_ascii_lowercase();
        assert!(response.contains("cache-control: no-store"));
        assert!(!response.contains("max-age=3600"));
        // A live SSE stream must not block an independent upgraded connection.
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::{accept_async, client_async, tungstenite::Message};
        let upgrade = async {
            let socket = TcpStream::connect(app).await.unwrap();
            client_async("ws://api.example.test/socket", socket).await.unwrap().0
        };
        let accept = async {
            let (socket, _) = origin.accept().await.unwrap();
            accept_async(socket).await.unwrap()
        };
        let (mut viewer_ws, mut origin_ws) = tokio::join!(upgrade, accept);
        let message = Message::text("independent stream");
        viewer_ws.send(message.clone()).await.unwrap();
        assert_eq!(origin_ws.next().await.unwrap().unwrap(), message);
        origin_ws.send(message.clone()).await.unwrap();
        assert_eq!(viewer_ws.next().await.unwrap().unwrap(), message);
        let web_num_str = web_num.to_string();
        assert_eq!(
            submit_structured(&local, crate::cli::parse(&["stop", &web_num_str]).unwrap())
                .await
                .unwrap()
                .state,
            "released"
        );
        let mut fresh = TcpStream::connect(app).await.unwrap();
        fresh.write_all(b"GET / HTTP/1.1\r\nHost: api.example.test\r\nConnection: close\r\n\r\n")
            .await.unwrap();
        let mut response = Vec::new();
        fresh.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 404"), "{response:?}");
        assert!(service.read_u8().await.is_err());
        assert!(!matches!(viewer_ws.next().await, Some(Ok(Message::Text(_)))));
        assert!(!matches!(origin_ws.next().await, Some(Ok(Message::Text(_)))));
    })
    .await
    .unwrap();
    let mut host = host;
    if transport == crate::identity::descriptor::Transport::Wss {
        if let Ok(ip) = std::env::var("CARROTHOLE_TEST_PRIVATE_IP") {
            for kube in [false, true] {
                controller_probe(&local, app, ip.parse().unwrap(), kube).await;
            }
        }
        let local_port = origin.local_addr().unwrap().port().to_string();
        let prepared = submit_structured(
            &local,
            crate::cli::parse(&["http", &local_port, "--name", "persist", "--persistent"]).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            prepared.binding.as_deref(),
            Some("https://persist.example.test")
        );
        assert_eq!(prepared.state, "approved");
        let persist_num = prepared.number.expect("tunnel number for persistent route");
        let persist_num_str = persist_num.to_string();
        let request = prepared.request_id.as_deref().unwrap();
        let start = || crate::cli::parse(&["start", request]).unwrap();
        let status = || crate::cli::parse(&["status", request]).unwrap();
        assert_eq!(
            submit_structured(&local, status()).await.unwrap().state,
            "approved"
        );
        assert!(
            submit(&local, start())
                .await
                .unwrap()
                .contains("serving persist.example.test")
        );
        assert!(
            submit(&local, status())
                .await
                .unwrap()
                .contains("serving persist.example.test")
        );
        host.abort();
        let _ = host.await;

        // The TLS proxy runs in this test process. Explicitly drop its
        // upgraded sockets to reproduce a host process losing all descriptors.
        let (done, closed) = tokio::sync::oneshot::channel();
        disconnect.send(done).await.unwrap();
        closed.await.unwrap();
        wait_for_udp_release(direct).await;
        // The same foreground connector must reauthenticate from the pairing
        // pin and restore the acknowledged route on the new host session.
        host = tokio::spawn(server::run(live));
        timeout(Duration::from_secs(10), async {
            loop {
                if connector.is_finished() {
                    panic!(
                        "connector exited before restoring: {:?}",
                        (&mut connector).await
                    );
                }
                if host.is_finished() {
                    panic!("host restart failed: {:?}", (&mut host).await);
                }
                if submit(&local, status())
                    .await
                    .is_ok_and(|view| view.contains("serving persist.example.test"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap();
        // A fresh connector has no in-memory routes. It must reauthenticate
        // and query the host before resuming the exact locally started binding.
        connector.abort();
        let _ = connector.await;
        let restarted_local = local.clone();
        let restarted_roots = roots.clone();
        connector = tokio::spawn(async move {
            connector::run_at_transport(
                &restarted_local,
                connector::TrustSource::Discovery(restarted_roots, address),
                address,
                transport,
                || {},
            )
            .await
        });
        timeout(Duration::from_secs(15), async {
            loop {
                if connector.is_finished() {
                    panic!("connector restart failed: {:?}", (&mut connector).await);
                }
                if submit(
                    &local,
                    crate::cli::parse(&["status", &persist_num_str]).unwrap(),
                )
                .await
                .is_ok_and(|v| v.contains("serving persist.example.test"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            list_tunnels(&local)
                .await
                .unwrap()
                .iter()
                .any(|t| t.number == persist_num && t.request_id == request && t.persistent),
            "persistent route number must survive connector restart"
        );
        let old_id = crate::policy::RequestId::parse(request).unwrap();
        let origin_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_b = std::num::NonZeroU16::new(origin_b.local_addr().unwrap().port()).unwrap();
        async fn probe_http(
            app: std::net::SocketAddr,
            listener: &TcpListener,
            body: &'static [u8],
        ) {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let fetch = async {
                let mut viewer = TcpStream::connect(app).await.unwrap();
                viewer
                    .write_all(
                        b"GET /swap HTTP/1.1\r\nHost: persist.example.test\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut reply = String::new();
                viewer.read_to_string(&mut reply).await.unwrap();
                reply
            };
            let serve = async {
                let (mut service, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 8192);
                    head.push(service.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"GET /swap "));
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                service.write_all(header.as_bytes()).await.unwrap();
                service.write_all(body).await.unwrap();
            };
            let (reply, ()) = tokio::join!(fetch, serve);
            assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
            assert!(
                reply.ends_with(std::str::from_utf8(body).unwrap()),
                "{reply}"
            );
        }
        // Predecessor serves origin A before replacement.
        timeout(
            Duration::from_secs(5),
            probe_http(app, &origin, b"origin-a"),
        )
        .await
        .unwrap();
        // Direct wire-only replacement commands over local IPC are rejected.
        assert!(
            super::ipc::call(
                &local,
                super::commands::IpcCommand::Wire(super::commands::Command::StageReplaceHttpV1 {
                    predecessor: request.into(),
                    operation: crate::policy::OperationId::from_bytes([0xaa; 16]).to_string(),
                    local: port_b,
                    private_ip: None,
                    name: "persist".into(),
                    expected_zone: "example.test".into(),
                })
            )
            .await
            .is_err()
        );
        assert!(
            super::ipc::call(
                &local,
                super::commands::IpcCommand::Wire(super::commands::Command::CommitReplaceHttpV1 {
                    predecessor: request.into(),
                    request: crate::policy::RequestId::from_bytes([0xbb; 16]).to_string(),
                    operation: crate::policy::OperationId::from_bytes([0xaa; 16]).to_string(),
                    hostname: "persist.example.test".into(),
                    local: port_b,
                    private_ip: None,
                })
            )
            .await
            .is_err()
        );
        // Denied replacement (private IP without private grant) leaves origin A serving.
        assert!(
            super::commands::replace_persistent_http(
                &local,
                old_id,
                crate::policy::OperationId::from_bytes([0xc1; 16]),
                super::commands::PersistentRoute::Http {
                    local: port_b,
                    private_ip: Some(std::net::Ipv4Addr::new(10, 0, 0, 9)),
                    name: "persist".into(),
                    zone: "example.test".into(),
                },
            )
            .await
            .is_err()
        );
        timeout(
            Duration::from_secs(5),
            probe_http(app, &origin, b"origin-a"),
        )
        .await
        .unwrap();
        // Eligible atomic replacement drains in-flight origin A requests while
        // routing new requests immediately to origin B with zero gap.
        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let inflight = tokio::spawn({
            let viewer_addr = app;
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut viewer = TcpStream::connect(viewer_addr).await.unwrap();
                viewer
                    .write_all(
                        b"GET /swap HTTP/1.1\r\nHost: persist.example.test\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut reply = String::new();
                viewer.read_to_string(&mut reply).await.unwrap();
                reply
            }
        });
        let origin_a_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut service, _) = origin.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 8192);
                head.push(service.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /swap "));
            let _ = arrived_tx.send(());
            let _ = release_rx.await;
            let body = b"origin-a-drained";
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            service.write_all(header.as_bytes()).await.unwrap();
            service.write_all(body).await.unwrap();
        });
        timeout(Duration::from_secs(5), arrived_rx)
            .await
            .unwrap()
            .unwrap();
        let (new_id, swap_status) = super::commands::replace_persistent_http(
            &local,
            old_id,
            crate::policy::OperationId::from_bytes([0xc2; 16]),
            super::commands::PersistentRoute::Http {
                local: port_b,
                private_ip: None,
                name: "persist".into(),
                zone: "example.test".into(),
            },
        )
        .await
        .unwrap();
        assert_ne!(new_id, old_id);
        assert_eq!(swap_status, super::commands::PersistentStatus::Active);
        // New request hits origin B while origin A is still held mid-flight.
        timeout(
            Duration::from_secs(5),
            probe_http(app, &origin_b, b"origin-b"),
        )
        .await
        .unwrap();
        // Release the in-flight origin A request and confirm it drains cleanly.
        let _ = release_tx.send(());
        let drained_reply = timeout(Duration::from_secs(5), inflight)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), origin_a_task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            drained_reply.starts_with("HTTP/1.1 200 OK"),
            "{drained_reply}"
        );
        assert!(
            drained_reply.ends_with("origin-a-drained"),
            "{drained_reply}"
        );

        // Stopping the successor route immediately cancels any draining predecessor request.
        let origin_c = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_c = std::num::NonZeroU16::new(origin_c.local_addr().unwrap().port()).unwrap();
        let (arrived_b_tx, arrived_b_rx) = tokio::sync::oneshot::channel();
        let (hold_b_tx, hold_b_rx) = tokio::sync::oneshot::channel::<()>();
        let inflight_b = tokio::spawn({
            let viewer_addr = app;
            async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut viewer = TcpStream::connect(viewer_addr).await.unwrap();
                viewer
                    .write_all(
                        b"GET /swap HTTP/1.1\r\nHost: persist.example.test\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut reply = String::new();
                viewer.read_to_string(&mut reply).await.unwrap();
                reply
            }
        });
        let origin_b_held = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut service, _) = origin_b.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 8192);
                head.push(service.read_u8().await.unwrap());
            }
            let _ = arrived_b_tx.send(());
            let _ = hold_b_rx.await;
        });
        timeout(Duration::from_secs(5), arrived_b_rx)
            .await
            .unwrap()
            .unwrap();
        let (third_id, third_status) = super::commands::replace_persistent_http(
            &local,
            new_id,
            crate::policy::OperationId::from_bytes([0xc3; 16]),
            super::commands::PersistentRoute::Http {
                local: port_c,
                private_ip: None,
                name: "persist".into(),
                zone: "example.test".into(),
            },
        )
        .await
        .unwrap();
        assert_eq!(third_status, super::commands::PersistentStatus::Active);
        assert_eq!(
            submit_structured(&local, status()).await.unwrap().state,
            "released"
        );
        let third_request = third_id.to_string();
        assert_eq!(
            submit_structured(
                &local,
                crate::cli::parse(&["stop", &third_request]).unwrap()
            )
            .await
            .unwrap()
            .state,
            "released"
        );
        let cancelled_reply = timeout(Duration::from_secs(2), inflight_b)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !cancelled_reply.starts_with("HTTP/1.1 200 OK"),
            "stopping successor must cancel draining predecessor: {cancelled_reply}"
        );
        let _ = hold_b_tx.send(());
        let _ = origin_b_held.await;
        let _ = origin_c;
    }
    connector.abort();
    let _ = connector.await;
    assert!(!local.control_socket.exists());
    host.abort();
    let _ = host.await;
    wait_for_udp_release(direct).await;
    if transport == crate::identity::descriptor::Transport::Wss {
        // Recover a release that committed before the previous process exited.
        let restarted = tokio::spawn(server::run(config.clone()));
        timeout(Duration::from_secs(5), async {
            while TcpStream::connect(target).await.is_err() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            status::query(&state, roots.clone(), address).await,
            Ok((result.0, "active"))
        );
        restarted.abort();
        let _ = restarted.await;
        let mut stored = crate::store::open_host_state(
            &config.state_dir,
            &mut OsEntropy,
            Duration::from_secs(2),
        )
        .unwrap();
        let rows = stored.store.route_reservations().unwrap();
        let row = rows
            .iter()
            .find(|r| {
                r.request
                    == crate::policy::RequestId::parse(web.request_id.as_deref().unwrap()).unwrap()
            })
            .unwrap();
        assert_eq!(row.state, crate::routes::ReservationState::Retiring);
        let until = row.quarantine_until.unwrap();
        assert!(
            rows.iter()
                .any(|r| matches!(r.public, crate::policy::PublicBinding::Tcp(_))
                    && r.state == crate::routes::ReservationState::Retiring
                    && r.quarantine_until.is_some())
        );
        stored.store.sweep_policy(until - 1).unwrap();
        assert!(
            stored
                .store
                .route_reservations()
                .unwrap()
                .iter()
                .any(|r| r.request == row.request)
        );
        stored.store.sweep_policy(until).unwrap();
        assert!(
            !stored
                .store
                .route_reservations()
                .unwrap()
                .iter()
                .any(|r| r.request == row.request)
        );
    }
    let host = tokio::spawn(server::run(HostConfig {
        state_dir: dir.join("replacement"),
        ..config
    }));
    assert_eq!(
        pair(&discovery, &state, "laptop", never, roots.clone(), address).await,
        Err(PIN)
    );
    assert_eq!(
        status::query(&state, roots.clone(), address).await,
        Err(PIN)
    );
    assert_eq!(fs::read(&pin).unwrap(), original);
    fs::write(&pin, b"broken").unwrap();
    assert_eq!(
        pair(&discovery, &state, "laptop", never, roots.clone(), address).await,
        Err(PIN)
    );
    fs::remove_file(&pin).unwrap();
    assert_eq!(
        pair(&discovery, &state, "laptop", never, roots, address).await,
        Err(PIN)
    );
    gateway.abort();
    host.abort();
    let _ = gateway.await;
    let _ = host.await;
    fs::remove_dir_all(dir).unwrap();
}

async fn wait_for_udp_release(direct: std::net::SocketAddr) {
    // The QUIC driver can still be draining when the outer host task exits.
    // It must give the port back within a bounded interval.
    timeout(Duration::from_secs(5), async {
        loop {
            match tokio::net::UdpSocket::bind(direct).await {
                Ok(socket) => break drop(socket),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(e) => panic!("QUIC socket reuse failed: {e}"),
            }
        }
    })
    .await
    .unwrap();
}

// Opt in only on the dedicated Compose bridge. The origin binds a single
// container address and never publishes a host port.
async fn controller_probe(
    local: &crate::config::ConnectorConfig,
    app: std::net::SocketAddr,
    ip: std::net::Ipv4Addr,
    kube: bool,
) {
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    assert!(ip.is_private());
    let origin = TcpListener::bind((ip, 0)).await.unwrap();
    let dest = origin.local_addr().unwrap();
    let port = dest.port();
    let state = &local.state_dir;
    let (kind, uid, key, name) = if kube {
        ("kubernetes", "route-1", "app/app/gateway-1/web", "cluster")
    } else {
        ("compose", "demo/api", "api", "compose")
    };
    let hostname = format!("{name}.example.test");
    let allow = json!([{"key":{"adapter":kind,"scope_id":"demo","resource_uid":uid,"route_name":key},
        "route":{"binding":{"protocol":"http","hostname":hostname},"destination":dest.to_string(),"private_network":true,"persistent":true}}]);
    let snapshot = if kube {
        json!({
          "gateways":{"items":[{"metadata":{"name":"edge","namespace":"app","uid":"gateway-1"},"spec":{"gatewayClassName":"bunny","listeners":[{"name":"web","port":443,"protocol":"HTTPS","allowedRoutes":{"namespaces":{"from":"Same"},"kinds":[{"kind":"HTTPRoute"}]}}]}}]},
          "httproutes":{"items":[{"metadata":{"name":"api","namespace":"app","uid":"route-1","generation":3,"annotations":{"dev.carrothole/allow-private-network":"true"}},
              "spec":{"parentRefs":[{"name":"edge","namespace":"app","sectionName":"web"}],"hostnames":[hostname],"rules":[{"backendRefs":[{"name":"api","port":port}]}]}}]},
          "tcproutes":{"items":[]},"udproutes":{"items":[]},"referencegrants":{"items":[]},
          "services":{"items":[{"metadata":{"name":"api","namespace":"app"},"spec":{"clusterIP":ip,"ports":[{"port":port}]}}]},
          "namespaces":{"items":[{"metadata":{"name":"app","labels":{}}}]}
        })
    } else {
        json!({"name":"demo","services":{"api":{"labels":{
          "dev.carrothole.routes.api.protocol":"http","dev.carrothole.routes.api.name":name,
          "dev.carrothole.routes.api.target-port":port.to_string(),"dev.carrothole.routes.api.target-address":ip.to_string(),
          "dev.carrothole.routes.api.allow-private-network":"true"
        }}}})
    };
    persist(
        state,
        "inventory",
        &serde_json::to_vec(&snapshot).unwrap(),
        true,
    )
    .unwrap();
    persist(state, "allow", &serde_json::to_vec(&allow).unwrap(), true).unwrap();
    struct Controller(std::process::Child);
    impl Drop for Controller {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut cmd =
        std::process::Command::new(std::env::var_os("CARROTHOLE_TEST_CONTROLLER").unwrap());
    cmd.env_clear()
        .env("CARROTHOLE_STATE_DIR", state)
        .env("CARROTHOLE_CONTROL_SOCKET", &local.control_socket)
        .arg(kind);
    if kube {
        cmd.args([
            "--scope",
            "demo",
            "--gateway-class",
            "bunny",
            "--namespace",
            "app",
        ]);
    } else {
        cmd.args(["--project", "demo"]);
    }
    let mut process = Controller(
        cmd.args(["--zone", "example.test", "--snapshot"])
            .arg(state.join("inventory"))
            .arg("--private-routes")
            .arg(state.join("allow"))
            .spawn()
            .unwrap(),
    );
    let request = format!("GET /proof HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    timeout(Duration::from_secs(14),async {
        for active in [true,false]{
            loop {
                assert!(process.0.try_wait().unwrap().is_none());
                let mut viewer=TcpStream::connect(app).await.unwrap();
                viewer.write_all(request.as_bytes()).await.unwrap();
                let mut reply=String::new();
                tokio::select!{
                    res=viewer.read_to_string(&mut reply)=>{res.unwrap();assert!(reply.starts_with("HTTP/1.1 404"),"{reply}");if !active{break}},
                    accepted=origin.accept()=>{
                        let (mut service,_)=accepted.unwrap();
                        let mut head=Vec::new();
                        while !head.ends_with(b"\r\n\r\n"){assert!(head.len()<8192);head.push(service.read_u8().await.unwrap());}
                        assert!(head.starts_with(b"GET /proof "));
                        service.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nmarker").await.unwrap();
                        viewer.read_to_string(&mut reply).await.unwrap();
                        assert!(reply.ends_with("marker"));
                        if active {break}
                    }
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            if active {
                let mut empty=snapshot.clone();
                if kube {empty["httproutes"]["items"]=json!([]);}else{empty["services"]=json!({});}
                persist(state,"inventory",&serde_json::to_vec(&empty).unwrap(),true).unwrap();
            }
        }
    }).await.expect("controller did not publish and withdraw private origin");
}
