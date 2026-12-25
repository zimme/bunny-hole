//! Carrothole runtime components for device enrollment, durable route policy,
//! authenticated transport and forwarding. The small policy model below remains
//! independent of the store and network adapters.
#![forbid(unsafe_code)]

pub mod api;
pub mod cli;
pub mod client;
pub mod config;
pub mod controllers;
pub mod deploy;
pub mod discovery;
pub mod http_bridge;
pub mod identity;
pub mod owner;
pub mod policy;
pub mod provision;
pub mod quic;
pub mod routes;
pub mod session;
pub mod store;
pub mod stream;
pub mod tcp;
pub mod transport;
pub mod udp;
pub mod wss;

pub(crate) mod fs_private;
pub(crate) mod names;
mod shutdown;
mod tls_config;

use std::net::SocketAddr;
use std::num::NonZeroU16;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Endpoint {
    Http(String),
    Tcp(NonZeroU16),
    Udp(NonZeroU16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Route {
    pub public: Endpoint,
    pub target: SocketAddr,
    pub persistent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Consent {
    Automatic,
    Confirm,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Decision {
    Deny,
    RequestApproval,
    Allow,
}

struct Grant {
    route: Route,
    consent: Consent,
    until: u64,
    confirmed_until: Option<u64>,
}

enum State {
    Pending { until: u64 },
    Active(Vec<Grant>),
    Revoked,
}

/// One enrollment, owned by a single policy writer. Times are exclusive Unix seconds.
/// Approval methods are for the authenticated owner only.
pub struct Device {
    key: [u8; 32],
    state: State,
}

impl Device {
    pub fn pending(key: [u8; 32], until: u64) -> Self {
        Self {
            key,
            state: State::Pending { until },
        }
    }

    pub fn approve(&mut self, verified_key: &[u8; 32], now: u64) -> bool {
        if verified_key != &self.key
            || !matches!(self.state, State::Pending { until } if now < until)
        {
            return false;
        }
        self.state = State::Active(Vec::new());
        true
    }

    // Only loopback targets are supported until explicit private-network policy exists.
    pub fn grant(&mut self, route: Route, consent: Consent, until: u64, now: u64) -> bool {
        let State::Active(grants) = &mut self.state else {
            return false;
        };
        if now >= until || route.target.port() == 0 || !route.target.ip().is_loopback() {
            return false;
        }
        if let Endpoint::Http(name) = &route.public {
            let valid = name.len() <= 253
                && name.contains('.')
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                });
            if !valid {
                return false;
            }
        }
        grants.retain(|g| now < g.until);
        if grants.len() >= 256 || grants.iter().any(|g| g.route.public == route.public) {
            return false;
        }
        grants.push(Grant {
            route,
            consent,
            until,
            confirmed_until: None,
        });
        true
    }

    pub fn decision(&self, key: &[u8; 32], route: &Route, now: u64) -> Decision {
        let State::Active(grants) = &self.state else {
            return Decision::Deny;
        };
        if key != &self.key {
            return Decision::Deny;
        }
        let Some(g) = grants.iter().find(|g| g.route == *route && now < g.until) else {
            return Decision::Deny;
        };
        if g.consent == Consent::Automatic || g.confirmed_until.is_some_and(|end| now < end) {
            Decision::Allow
        } else {
            Decision::RequestApproval
        }
    }

    /// Confirm only the exact grant shown to the owner, for at most its remaining life.
    pub fn confirm(&mut self, key: &[u8; 32], route: &Route, until: u64, now: u64) -> bool {
        if now >= until || self.decision(key, route, now) != Decision::RequestApproval {
            return false;
        }
        let State::Active(grants) = &mut self.state else {
            return false;
        };
        let Some(g) = grants.iter_mut().find(|g| g.route == *route) else {
            return false;
        };
        if until > g.until {
            return false;
        }
        g.confirmed_until = Some(until);
        true
    }

    pub fn revoke(&mut self) {
        self.state = State::Revoked;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: [u8; 32] = [1; 32];
    fn route() -> Route {
        Route {
            public: Endpoint::Tcp(2222.try_into().unwrap()),
            target: "127.0.0.1:22".parse().unwrap(),
            persistent: false,
        }
    }

    #[test]
    fn registration_is_key_bound_and_does_not_publish() {
        let mut d = Device::pending(KEY, 10);
        assert!(!d.grant(route(), Consent::Automatic, 20, 1));
        assert!(!d.approve(&[2; 32], 1));
        assert!(!Device::pending(KEY, 10).approve(&KEY, 10));
        assert!(d.approve(&KEY, 2));
        assert!(!d.approve(&KEY, 3));
        assert_eq!(d.decision(&KEY, &route(), 3), Decision::Deny);
    }

    #[test]
    fn confirmation_binds_device_protocol_ports_lifetime_and_target() {
        let mut d = Device::pending(KEY, 10);
        assert!(d.approve(&KEY, 1));
        assert!(d.grant(route(), Consent::Confirm, 20, 2));
        assert!(!d.grant(route(), Consent::Automatic, 30, 2));
        assert_eq!(d.decision(&KEY, &route(), 3), Decision::RequestApproval);
        assert!(!d.confirm(&KEY, &route(), 21, 3));
        assert!(d.confirm(&KEY, &route(), 12, 3));
        assert!(!d.confirm(&KEY, &route(), 15, 4));
        assert_eq!(d.decision(&KEY, &route(), 4), Decision::Allow);
        assert_eq!(d.decision(&[2; 32], &route(), 4), Decision::Deny);
        for changed in [
            Route {
                public: Endpoint::Udp(2222.try_into().unwrap()),
                ..route()
            },
            Route {
                public: Endpoint::Tcp(2223.try_into().unwrap()),
                ..route()
            },
            Route {
                persistent: true,
                ..route()
            },
            Route {
                target: "127.0.0.1:23".parse().unwrap(),
                ..route()
            },
        ] {
            assert_eq!(d.decision(&KEY, &changed, 4), Decision::Deny);
        }
        assert_eq!(d.decision(&KEY, &route(), 12), Decision::RequestApproval);
        assert_eq!(d.decision(&KEY, &route(), 20), Decision::Deny);
    }

    #[test]
    fn revocation_is_terminal() {
        let mut d = Device::pending(KEY, 10);
        assert!(d.approve(&KEY, 1));
        assert!(d.grant(route(), Consent::Automatic, 20, 2));
        assert_eq!(d.decision(&KEY, &route(), 3), Decision::Allow);
        d.revoke();
        d.revoke();
        assert_eq!(d.decision(&KEY, &route(), 4), Decision::Deny);
        assert!(!d.approve(&KEY, 4));
        assert!(!d.confirm(&KEY, &route(), 10, 4));
    }

    #[test]
    fn grants_require_exact_names_and_loopback() {
        let mut d = Device::pending(KEY, 10);
        assert!(d.approve(&KEY, 1));
        for name in ["*.example.com", "app..test", "-app.test", "app.test:80"] {
            assert!(!d.grant(
                Route {
                    public: Endpoint::Http(name.into()),
                    ..route()
                },
                Consent::Automatic,
                10,
                2
            ));
        }
        assert!(!d.grant(
            Route {
                target: "192.0.2.1:22".parse().unwrap(),
                ..route()
            },
            Consent::Automatic,
            10,
            2
        ));
        assert!(d.grant(
            Route {
                public: Endpoint::Http("app.test".into()),
                ..route()
            },
            Consent::Automatic,
            10,
            2
        ));
    }
}
