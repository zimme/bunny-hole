#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::collections::HashMap;

use carrothole::config::*;

fn host_env() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        (DOMAIN, "example.com"),
        (STATE_DIR, "/var/lib/carrothole"),
        (MANAGEMENT_LISTEN, "127.0.0.1:8443"),
        (APPLICATION_LISTEN, "127.0.0.1:8444"),
        // RFC 8032 test 1 public key: a synthetic, well-known value.
        (
            OWNER_PUBLIC_KEY,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
    ])
}

fn host(env: &HashMap<&'static str, &'static str>) -> Result<HostConfig, ConfigError> {
    HostConfig::from_lookup(|k| env.get(k).map(|v| v.to_string()))
}

#[test]
fn complete_host_configuration_is_accepted() {
    let config = host(&host_env()).unwrap();
    assert_eq!(config.management_host(), "carrothole.example.com");
}

#[test]
fn every_missing_or_blank_required_host_setting_is_rejected() {
    for key in HostConfig::REQUIRED_KEYS {
        let mut env = host_env();
        env.remove(key);
        assert_eq!(host(&env), Err(ConfigError::Missing(key)));
        env.insert(key, "  ");
        assert_eq!(host(&env), Err(ConfigError::Missing(key)));
    }
}

#[test]
fn quic_settings_are_opt_in_and_must_be_complete() {
    let mut env = host_env();
    assert_eq!(host(&env).unwrap().quic, None);

    env.extend([
        (QUIC_LISTEN, "0.0.0.0:443"),
        (QUIC_CERT_DER, "/etc/carrothole/quic-chain.der"),
        (QUIC_KEY_DER, "/etc/carrothole/quic-key.der"),
        (QUIC_AUTHORITY, "quic.example.com"),
    ]);
    let quic = host(&env).unwrap().quic.unwrap();
    assert_eq!(quic.listen.to_string(), "0.0.0.0:443");
    assert_eq!(
        quic.credentials,
        QuicCredentials::Files {
            certificate_der: "/etc/carrothole/quic-chain.der".into(),
            private_key_der: "/etc/carrothole/quic-key.der".into(),
        }
    );
    assert_eq!(quic.authority, "quic.example.com");
    assert!(!quic.tcp.enabled());
    assert!(!quic.udp.enabled());
    env.insert(UDP_LOOPBACK, "true");
    assert!(
        host(&env)
            .unwrap()
            .quic
            .unwrap()
            .udp
            .address(3000)
            .unwrap()
            .is_loopback()
    );
    env.insert(UDP_LOOPBACK, "bad");
    assert!(host(&env).is_err());
    env.remove(UDP_LOOPBACK);
    env.insert(TCP_LOOPBACK, "true");
    assert!(
        host(&env)
            .unwrap()
            .quic
            .unwrap()
            .tcp
            .address(3000)
            .unwrap()
            .is_loopback()
    );
    env.insert(TCP_LOOPBACK, "1");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(TCP_LOOPBACK, Invalid::NotBoolean))
    );
    env.remove(TCP_LOOPBACK);

    env.remove(QUIC_KEY_DER);
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(QUIC_LISTEN, Invalid::IncompleteQuic))
    );
}

#[test]
fn ephemeral_quic_credentials_are_explicit_and_exclusive() {
    let mut env = host_env();
    env.extend([
        (QUIC_LISTEN, "0.0.0.0:443"),
        (QUIC_AUTHORITY, "quic.example.com"),
        (QUIC_EPHEMERAL, "true"),
    ]);
    let quic = host(&env).unwrap().quic.unwrap();
    assert_eq!(quic.credentials, QuicCredentials::Ephemeral);

    env.insert(QUIC_CERT_DER, "/cert.der");
    env.insert(QUIC_KEY_DER, "/key.der");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(
            QUIC_EPHEMERAL,
            Invalid::ConflictingQuicCredentials
        ))
    );
    env.remove(QUIC_CERT_DER);
    env.insert(QUIC_EPHEMERAL, "yes");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(QUIC_EPHEMERAL, Invalid::NotBoolean))
    );
}

#[test]
fn invalid_quic_authorities_paths_and_blank_settings_are_rejected() {
    let mut env = host_env();
    for bad in [
        "Example.com",
        "https://quic.example.com",
        "quic.example.com:0",
    ] {
        env.insert(QUIC_LISTEN, "127.0.0.1:443");
        env.insert(QUIC_CERT_DER, "/cert.der");
        env.insert(QUIC_KEY_DER, "/key.der");
        env.insert(QUIC_AUTHORITY, bad);
        assert_eq!(
            host(&env),
            Err(ConfigError::Invalid(QUIC_AUTHORITY, Invalid::NotAuthority))
        );
    }
    env.insert(QUIC_AUTHORITY, "quic.example.com");
    env.insert(QUIC_CERT_DER, "relative.der");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(
            QUIC_CERT_DER,
            Invalid::NotAbsolutePath
        ))
    );
    env.insert(QUIC_CERT_DER, "/cert.der");
    env.insert(QUIC_KEY_DER, " ");
    assert_eq!(host(&env), Err(ConfigError::Missing(QUIC_KEY_DER)));
}

#[test]
fn invalid_host_values_are_rejected_without_echoing_them() {
    for bad in [
        "example",
        "Example.com",
        "-a.example.com",
        "a..com",
        "example.com.",
        "127.0.0.1",
        "1.2.3.4",
        "ex ample.com",
    ] {
        let mut env = host_env();
        env.insert(DOMAIN, bad);
        let error = host(&env).unwrap_err();
        assert_eq!(
            error,
            ConfigError::Invalid(DOMAIN, Invalid::NotDomain),
            "{bad}"
        );
        assert!(!error.to_string().contains(bad) || bad.is_empty());
    }
    let mut env = host_env();
    env.insert(STATE_DIR, "relative/state");
    assert!(matches!(
        host(&env),
        Err(ConfigError::Invalid(STATE_DIR, Invalid::NotAbsolutePath))
    ));
    let mut env = host_env();
    env.insert(MANAGEMENT_LISTEN, "localhost:8443");
    assert!(matches!(
        host(&env),
        Err(ConfigError::Invalid(
            MANAGEMENT_LISTEN,
            Invalid::NotSocketAddress
        ))
    ));
    // Owner key commitment: wrong length, upper case, and non-hex.
    for bad in [
        "d75a9801",
        "D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A",
        "z75a980182b10ab7d5412343c964073a0ee172f3daa62325af021a68f707511a",
    ] {
        let mut env = host_env();
        env.insert(OWNER_PUBLIC_KEY, bad);
        let error = host(&env).unwrap_err();
        assert_eq!(
            error,
            ConfigError::Invalid(OWNER_PUBLIC_KEY, Invalid::NotPublicKey)
        );
        assert!(!error.to_string().contains(bad));
    }
}

#[test]
fn management_and_application_listeners_must_differ() {
    let mut env = host_env();
    env.insert(APPLICATION_LISTEN, "127.0.0.1:8443");
    assert_eq!(
        host(&env),
        Err(ConfigError::Invalid(
            APPLICATION_LISTEN,
            Invalid::SameListener
        ))
    );
}

#[test]
fn connector_requires_state_and_defaults_only_the_socket() {
    let missing = ConnectorConfig::from_lookup(|_| None);
    assert_eq!(missing, Err(ConfigError::Missing(STATE_DIR)));
    let config =
        ConnectorConfig::from_lookup(|k| (k == STATE_DIR).then(|| "/home/u/.bh".into())).unwrap();
    assert_eq!(
        config.control_socket.to_str(),
        Some("/home/u/.bh/control.sock")
    );
    let relative = ConnectorConfig::from_lookup(|k| match k {
        STATE_DIR => Some("/s".into()),
        CONTROL_SOCKET => Some("sock".into()),
        _ => None,
    });
    assert_eq!(
        relative,
        Err(ConfigError::Invalid(
            CONTROL_SOCKET,
            Invalid::NotAbsolutePath
        ))
    );
}

#[test]
fn connector_default_state_dir_respects_override_and_fallbacks() {
    assert_eq!(
        ConnectorConfig::from_lookup_or_default(|_| None),
        Err(ConfigError::Missing(STATE_DIR))
    );
    let explicit = ConnectorConfig::from_lookup_or_default(|k| match k {
        STATE_DIR => Some("/custom/state".into()),
        "HOME" => Some("/home/alice".into()),
        "XDG_CONFIG_HOME" => Some("/xdg/config".into()),
        _ => None,
    })
    .unwrap();
    assert_eq!(explicit.state_dir.to_str(), Some("/custom/state"));
    assert_eq!(
        explicit.control_socket.to_str(),
        Some("/custom/state/control.sock")
    );
    #[cfg(unix)]
    {
        let xdg = ConnectorConfig::from_lookup_or_default(|k| match k {
            "XDG_CONFIG_HOME" => Some("/xdg/config".into()),
            "HOME" => Some("/home/alice".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(xdg.state_dir.to_str(), Some("/xdg/config/carrothole"));
        let home = ConnectorConfig::from_lookup_or_default(|k| match k {
            "XDG_CONFIG_HOME" => Some("relative/config".into()),
            "HOME" => Some("/home/alice".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            home.state_dir.to_str(),
            Some("/home/alice/.config/carrothole")
        );
        assert_eq!(
            ConnectorConfig::from_lookup_or_default(|k| (k == "HOME").then(|| "relative".into())),
            Err(ConfigError::Missing(STATE_DIR))
        );
    }
}

#[test]
fn unknown_prefixed_settings_are_rejected_but_foreign_names_are_ignored() {
    assert_eq!(
        reject_unknown(["CARROTHOLE_UNKNOWN", "PATH"], &HostConfig::KEYS),
        Err(ConfigError::Unknown("CARROTHOLE_UNKNOWN".into()))
    );
    assert_eq!(reject_unknown(["PATH", DOMAIN], &HostConfig::KEYS), Ok(()));
}

#[test]
fn public_http_requires_explicit_opt_in() {
    let mut env = host_env();
    assert!(host(&env).unwrap().application_enabled());
    for listener in ["0.0.0.0:8081", "[::]:8081", "10.0.0.1:8081"] {
        env.insert(APPLICATION_LISTEN, listener);
        env.remove(PUBLIC_HTTP);
        assert!(!host(&env).unwrap().application_enabled());
        env.insert(PUBLIC_HTTP, "false");
        assert!(!host(&env).unwrap().application_enabled());
        env.insert(PUBLIC_HTTP, "true");
        assert!(host(&env).unwrap().application_enabled());
        env.insert(PUBLIC_HTTP, "1");
        assert_eq!(
            host(&env),
            Err(ConfigError::Invalid(PUBLIC_HTTP, Invalid::NotBoolean))
        );
    }
}

#[test]
fn websocket_opt_in_is_exact_and_excludes_management() {
    let mut env = host_env();
    assert!(host(&env).unwrap().websocket_hosts.is_empty());
    for name in [
        "*.example.com",
        "carrothole.example.com",
        "bad",
        "one.example.com,one.example.com",
        "",
    ] {
        env.insert(WEBSOCKET_HOSTS, name);
        assert!(host(&env).is_err(), "{name}");
    }
    env.insert(WEBSOCKET_HOSTS, "one.example.com,two.example.com");
    let names = host(&env).unwrap().websocket_hosts;
    assert!(names.contains("one.example.com"));
    assert!(!names.contains("other.example.com"));
}

#[test]
fn public_ports_are_exact_separate_and_opt_in() {
    use std::net::Ipv4Addr;
    let mut env = host_env();
    env.insert(PUBLIC_TCP_PORTS, "31001,31003");
    assert!(host(&env).is_err());
    env.extend([
        (QUIC_LISTEN, "0.0.0.0:7443"),
        (QUIC_EPHEMERAL, "true"),
        (QUIC_AUTHORITY, "quic.example.com:7443"),
    ]);
    let q = host(&env).unwrap().quic.unwrap();
    assert_eq!(q.tcp.address(31003), Some(Ipv4Addr::UNSPECIFIED));
    assert_eq!(q.tcp.address(31002), None);
    assert_eq!(q.udp.address(31001), None);
    env.insert(PUBLIC_UDP_PORTS, "31002");
    let q = host(&env).unwrap().quic.unwrap();
    assert_eq!(q.udp.address(31002), Some(Ipv4Addr::UNSPECIFIED));
    assert_eq!(q.udp.address(31001), None);
    for (key, local) in [
        (PUBLIC_TCP_PORTS, TCP_LOOPBACK),
        (PUBLIC_UDP_PORTS, UDP_LOOPBACK),
    ] {
        let mut bad = env.clone();
        bad.insert(local, "true");
        assert!(host(&bad).is_err());
        bad.remove(local);
        for value in [
            "",
            "0",
            "1023",
            "65536",
            "03100",
            "3100,",
            "3100,3100",
            "3100-3101",
            "8443",
            "8444",
            "7443",
            "*",
        ] {
            bad.insert(key, value);
            assert!(host(&bad).is_err(), "{key} accepted {value}");
        }
    }
}

#[test]
fn provisioning_requires_a_separate_key_and_dedicated_child_zone() {
    let mut env = host_env();
    env.insert(
        PROVISION_PUBLIC_KEY,
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    );
    assert!(host(&env).is_err());
    for name in [
        "example.com",
        "carrothole.example.com",
        "other.net",
        "nested.apps.example.com",
        "quic.example.com",
    ] {
        env.insert(TRUSTED_HTTP_ZONE, name);
        assert!(host(&env).is_err());
    }
    env.insert(TRUSTED_HTTP_ZONE, "apps.example.com");
    assert!(host(&env).is_ok());
    env.insert(PROVISION_PUBLIC_KEY, env[OWNER_PUBLIC_KEY]);
    assert!(host(&env).is_err());
    env.remove(PROVISION_PUBLIC_KEY);
    env.insert(TRUSTED_HTTP_ZONE, "example.com");
    assert!(host(&env).is_ok());
}

#[test]
fn integrated_publication_requires_complete_scoped_settings_and_redacts_keys() {
    let mut env = host_env();
    env.insert(TRUSTED_HTTP_ZONE, "example.com");
    env.extend([
        (API_KEY, "synthetic-private-value"),
        (DNS_ZONE_ID, "11"),
        (PULL_ZONE_ID, "27"),
        (DNS_TARGET, "demo.b-cdn.net"),
    ]);
    let config = host(&env).unwrap();
    assert!(config.integrated.is_some());
    assert!(!format!("{config:?}").contains("synthetic-private-value"));
    for key in [
        API_KEY,
        DNS_ZONE_ID,
        PULL_ZONE_ID,
        DNS_TARGET,
        TRUSTED_HTTP_ZONE,
    ] {
        let mut partial = env.clone();
        partial.remove(key);
        assert!(host(&partial).is_err());
    }
    for (key, value) in [
        (API_KEY, "private\r\nvalue"),
        (API_KEY_FILE, "/data/key"),
        (DNS_ZONE_ID, "0"),
        (PULL_ZONE_ID, "01"),
        (DNS_TARGET, "cdn.example.com"),
        (DNS_TARGET, "a.b.b-cdn.net"),
        (TRUSTED_HTTP_ZONE, "apps.example.com"),
    ] {
        let mut bad = env.clone();
        bad.insert(key, value);
        assert!(host(&bad).is_err(), "{key}");
    }
    env.remove(API_KEY);
    env.insert(API_KEY_FILE, "relative");
    assert!(host(&env).is_err());
    env.insert(API_KEY_FILE, "/data/provision-api-key");
    assert!(host(&env).is_ok());
}
