#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::discovery::{Discovery, DiscoveryError, DiscoveryFailure};

#[test]
fn bare_name_uses_management_then_apex_descriptor() {
    let discovery = Discovery::parse("Example.COM").unwrap();
    assert_eq!(
        discovery.primary_url(),
        "https://carrothole.example.com/.well-known/carrothole"
    );
    assert_eq!(
        discovery.fallback_after(DiscoveryFailure::AuthoritativeNxDomain),
        Some("https://example.com/.well-known/carrothole")
    );
}

#[test]
fn explicit_origin_and_pinned_origin_have_one_candidate() {
    for discovery in [
        Discovery::parse("https://EXAMPLE.com:443/").unwrap(),
        Discovery::parse("HtTpS://EXAMPLE.com:443/").unwrap(),
        Discovery::pinned("https://EXAMPLE.com:443").unwrap(),
    ] {
        assert_eq!(
            discovery.primary_url(),
            "https://example.com:443/.well-known/carrothole"
        );
        assert_eq!(
            discovery.fallback_after(DiscoveryFailure::AuthoritativeNxDomain),
            None
        );
    }
}

#[test]
fn fallback_is_permitted_only_for_authoritative_nxdomain() {
    let discovery = Discovery::parse("example.com").unwrap();
    assert_eq!(
        discovery.fallback_after(DiscoveryFailure::AuthoritativeNxDomain),
        Some("https://example.com/.well-known/carrothole")
    );
    for failure in [
        DiscoveryFailure::NoAddress,
        DiscoveryFailure::Timeout,
        DiscoveryFailure::TlsError,
        DiscoveryFailure::Redirect,
        DiscoveryFailure::HttpStatus,
        DiscoveryFailure::InvalidDescriptor,
        DiscoveryFailure::IdentityMismatch,
    ] {
        assert_eq!(discovery.fallback_after(failure), None, "{failure:?}");
    }
}

#[test]
fn validates_domain_label_and_prefixed_total_lengths() {
    let label63 = format!("{}.example", "a".repeat(63));
    assert!(Discovery::parse(&label63).is_ok());
    let label64 = format!("{}.example", "a".repeat(64));
    assert_eq!(
        Discovery::parse(&label64),
        Err(DiscoveryError::InvalidOrigin)
    );

    // The 11-byte "carrothole." prefix leaves 242 bytes for the apex.
    let max_apex = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(50)
    );
    assert_eq!(max_apex.len(), 242);
    assert!(Discovery::parse(&max_apex).is_ok());

    let over_apex = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(51)
    );
    assert_eq!(over_apex.len(), 243);
    assert_eq!(
        Discovery::parse(&over_apex),
        Err(DiscoveryError::InvalidOrigin)
    );
}

#[test]
fn rejects_ambiguous_or_invalid_origins() {
    for value in [
        "",
        "example",
        "127.0.0.1",
        "0x7f.0x1",
        "example.123",
        "example.-com",
        "-example.com",
        "example-.com",
        "example..com",
        "*.example.com",
        "bad_label.com",
        "example.com ",
        " example.com",
        "https://user@example.com",
        "http://example.com",
        "https://example.com/path",
        "https://example.com//",
        "https://example.com?x=1",
        "https://example.com#fragment",
        "https://example.com:0",
        "https://example.com:65536",
        "https://example.com:abc",
        "https://example.com:",
        "https://example.com:000001",
        "https://[::1]",
    ] {
        assert_eq!(
            Discovery::parse(value),
            Err(DiscoveryError::InvalidOrigin),
            "accepted {value:?}"
        );
    }
    assert_eq!(
        Discovery::parse(&"a".repeat(513)),
        Err(DiscoveryError::InvalidOrigin)
    );
}

#[test]
fn explicit_https_port_boundaries_are_validated() {
    assert!(Discovery::parse("https://example.com:1").is_ok());
    assert!(Discovery::parse("https://example.com:65535").is_ok());
}
