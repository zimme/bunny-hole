#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use carrothole::{Consent, Decision, Device, Endpoint, Route};

const KEY: [u8; 32] = [7; 32];

fn route(public: Endpoint) -> Route {
    Route {
        public,
        target: "127.0.0.1:8080".parse().unwrap(),
        persistent: false,
    }
}

fn approved_device() -> Device {
    let mut device = Device::pending(KEY, 10);
    assert!(device.approve(&KEY, 1));
    device
}

#[test]
fn expired_grants_release_capacity_at_the_exclusive_expiry_boundary() {
    let mut device = approved_device();
    for port in 1..=256 {
        assert!(device.grant(
            route(Endpoint::Tcp(port.try_into().unwrap())),
            Consent::Automatic,
            5,
            2
        ));
    }
    let extra = route(Endpoint::Tcp(257.try_into().unwrap()));
    assert!(!device.grant(extra.clone(), Consent::Automatic, 20, 2));

    // `until` is exclusive: at t=5 all earlier grants have expired and a slot is reusable.
    assert!(device.grant(extra.clone(), Consent::Automatic, 20, 5));
    assert_eq!(device.decision(&KEY, &extra, 5), Decision::Allow);
}

#[test]
fn tcp_and_udp_may_share_the_same_numeric_public_port() {
    let mut device = approved_device();
    let tcp = route(Endpoint::Tcp(9000.try_into().unwrap()));
    let udp = route(Endpoint::Udp(9000.try_into().unwrap()));

    assert!(device.grant(tcp.clone(), Consent::Automatic, 30, 2));
    assert!(device.grant(udp.clone(), Consent::Automatic, 30, 2));
    assert_eq!(device.decision(&KEY, &tcp, 3), Decision::Allow);
    assert_eq!(device.decision(&KEY, &udp, 3), Decision::Allow);
}

#[test]
fn grant_rejects_zero_target_port() {
    let mut device = approved_device();
    let invalid = Route {
        target: "127.0.0.1:0".parse().unwrap(),
        ..route(Endpoint::Tcp(9000.try_into().unwrap()))
    };

    assert!(!device.grant(invalid.clone(), Consent::Automatic, 30, 2));
    assert_eq!(device.decision(&KEY, &invalid, 3), Decision::Deny);
}

#[test]
fn approval_is_key_bound_and_expires_at_its_deadline() {
    let mut pending = Device::pending(KEY, 10);
    assert!(!pending.approve(&[8; 32], 9));
    assert!(!pending.approve(&KEY, 10));
    assert!(pending.approve(&KEY, 9));

    let mut device = approved_device();
    let protected = route(Endpoint::Tcp(9001.try_into().unwrap()));
    assert!(device.grant(protected.clone(), Consent::Confirm, 20, 2));
    assert_eq!(
        device.decision(&KEY, &protected, 3),
        Decision::RequestApproval
    );
    assert!(!device.confirm(&[8; 32], &protected, 8, 3));
    assert!(!device.confirm(&KEY, &protected, 21, 3));
    assert!(device.confirm(&KEY, &protected, 8, 3));
    assert_eq!(device.decision(&KEY, &protected, 7), Decision::Allow);
    assert_eq!(
        device.decision(&KEY, &protected, 8),
        Decision::RequestApproval
    );
    assert_eq!(device.decision(&KEY, &protected, 20), Decision::Deny);
}
