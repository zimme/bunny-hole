//! Bounded admission controls for unauthenticated management requests.
//!
//! The caller must pass the transport's trusted peer address, never a forwarding
//! header. Each purpose has its own fixed-size table so traffic in one budget
//! cannot consume another purpose's capacity. Full tables deny new identities;
//! entries are reused only after their fixed window ends.

pub mod server;
use std::collections::HashMap;
use std::net::IpAddr;

const WINDOW_MS: u64 = 60_000;
const ENROLLMENT: BudgetConfig = BudgetConfig {
    limit: 10,
    capacity: 4096,
};
const OWNER_START: BudgetConfig = BudgetConfig {
    limit: 6,
    capacity: 2048,
};
const OWNER_FINISH: BudgetConfig = BudgetConfig {
    limit: 10,
    capacity: 2048,
};
const DEVICE_AUTH_FAILURE: BudgetConfig = BudgetConfig {
    limit: 20,
    capacity: 4096,
};

/// Independent unauthenticated operation budgets. Record a device-auth attempt
/// only after its signature/authentication has failed.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Purpose {
    Enrollment,
    OwnerCeremonyStart,
    OwnerCeremonyFinish,
    FailedDeviceAuthentication,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Allowed,
    Limited,
}

#[derive(Clone, Copy, Debug)]
struct BudgetConfig {
    limit: u32,
    capacity: usize,
}

impl Purpose {
    fn config(self) -> BudgetConfig {
        match self {
            Self::Enrollment => ENROLLMENT,
            Self::OwnerCeremonyStart => OWNER_START,
            Self::OwnerCeremonyFinish => OWNER_FINISH,
            Self::FailedDeviceAuthentication => DEVICE_AUTH_FAILURE,
        }
    }
}

#[derive(Default)]
struct Window {
    number: u64,
    counts: HashMap<IpAddr, u32>,
}

/// Fixed one-minute windows measured from a monotonic process clock.
/// Saturation never evicts clients. A full table takes constant expected time
/// to reject another peer, and is cleared at most once per minute.
#[derive(Default)]
pub struct PreAuthLimiter {
    windows: [Window; 4],
}

impl PreAuthLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Charge the request before starting the operation. For device proofs call
    /// this only on failure, and call can_authenticate before attempting verification.
    pub fn admit(&mut self, purpose: Purpose, peer: IpAddr, now_ms: u64) -> Admission {
        self.check(purpose, peer, now_ms, true)
    }

    /// Successful device authentications never consume the failed-proof budget.
    pub fn can_authenticate(&mut self, peer: IpAddr, now_ms: u64) -> Admission {
        self.check(Purpose::FailedDeviceAuthentication, peer, now_ms, false)
    }

    fn check(&mut self, purpose: Purpose, peer: IpAddr, now_ms: u64, charge: bool) -> Admission {
        let config = purpose.config();
        let table = &mut self.windows[purpose as usize];
        let peer = canonical_ip(peer);
        let window = now_ms / WINDOW_MS;
        if window < table.number {
            return Admission::Limited;
        }
        if window > table.number {
            table.number = window;
            table.counts.clear();
        }
        if let Some(used) = table.counts.get_mut(&peer) {
            if *used >= config.limit {
                return Admission::Limited;
            }
            if charge {
                *used += 1;
            }
        } else {
            if table.counts.len() >= config.capacity {
                return Admission::Limited;
            }
            if charge {
                table.counts.insert(peer, 1);
            }
        }
        Admission::Allowed
    }

    #[cfg(test)]
    fn entries(&self, purpose: Purpose) -> usize {
        self.windows[purpose as usize].counts.len()
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let mut octets = ip.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn each_purpose_has_an_independent_budget() {
        let mut limiter = PreAuthLimiter::new();
        let peer = ip("192.0.2.7");
        for _ in 0..ENROLLMENT.limit {
            assert_eq!(
                limiter.admit(Purpose::Enrollment, peer, 0),
                Admission::Allowed
            );
        }
        assert_eq!(
            limiter.admit(Purpose::Enrollment, peer, 0),
            Admission::Limited
        );
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, peer, 0),
            Admission::Allowed
        );
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyFinish, peer, 0),
            Admission::Allowed
        );
        assert_eq!(
            limiter.admit(Purpose::FailedDeviceAuthentication, peer, 0),
            Admission::Allowed
        );
    }

    #[test]
    fn canonicalizes_mapped_ipv4_and_ipv6_prefixes() {
        let mut limiter = PreAuthLimiter::new();
        assert_eq!(
            limiter.admit(
                Purpose::Enrollment,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                0
            ),
            Admission::Allowed
        );
        assert_eq!(
            limiter.admit(Purpose::Enrollment, ip("::ffff:192.0.2.1"), 0),
            Admission::Allowed
        );
        assert_eq!(limiter.entries(Purpose::Enrollment), 1);

        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, ip("2001:db8:1::1"), 0),
            Admission::Allowed
        );
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, ip("2001:db8:1::ffff"), 0),
            Admission::Allowed
        );
        assert_eq!(limiter.entries(Purpose::OwnerCeremonyStart), 1);
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, ip("2001:db8:2::1"), 0),
            Admission::Allowed
        );
        assert_eq!(limiter.entries(Purpose::OwnerCeremonyStart), 2);
    }

    #[test]
    fn fixed_window_resets_at_boundary_and_clock_rollback_fails_closed() {
        let mut limiter = PreAuthLimiter::new();
        let peer = ip("198.51.100.4");
        for _ in 0..OWNER_START.limit {
            assert_eq!(
                limiter.admit(Purpose::OwnerCeremonyStart, peer, 59_999),
                Admission::Allowed
            );
        }
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, peer, 59_999),
            Admission::Limited
        );
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, peer, 60_000),
            Admission::Allowed
        );
        assert_eq!(
            limiter.admit(Purpose::OwnerCeremonyStart, peer, 59_999),
            Admission::Limited
        );
    }

    #[test]
    fn full_table_denies_new_keys_without_eviction_then_reclaims_expired_entries() {
        let mut limiter = PreAuthLimiter::new();
        for last in 0..ENROLLMENT.capacity {
            let peer = IpAddr::V4(Ipv4Addr::new(10, (last / 256) as u8, (last % 256) as u8, 1));
            assert_eq!(
                limiter.admit(Purpose::Enrollment, peer, 0),
                Admission::Allowed
            );
        }
        assert_eq!(limiter.entries(Purpose::Enrollment), ENROLLMENT.capacity);
        assert_eq!(
            limiter.admit(Purpose::Enrollment, ip("203.0.113.1"), 0),
            Admission::Limited
        );
        assert_eq!(limiter.entries(Purpose::Enrollment), ENROLLMENT.capacity);
        assert_eq!(
            limiter.admit(Purpose::Enrollment, ip("203.0.113.1"), WINDOW_MS),
            Admission::Allowed
        );
        assert_eq!(limiter.entries(Purpose::Enrollment), 1);

        // IPv6 normalization clears the host half of the address.
        assert_eq!(
            canonical_ip(ip("2001:db8::1")),
            IpAddr::V6("2001:db8::".parse::<Ipv6Addr>().unwrap())
        );
    }

    #[test]
    fn authentication_precheck_is_free_but_rejects_exhausted_peers() {
        let mut limiter = PreAuthLimiter::new();
        let peer = ip("192.0.2.12");
        for _ in 0..DEVICE_AUTH_FAILURE.limit {
            assert_eq!(limiter.can_authenticate(peer, 0), Admission::Allowed);
            assert_eq!(
                limiter.admit(Purpose::FailedDeviceAuthentication, peer, 0),
                Admission::Allowed
            );
        }
        assert_eq!(limiter.can_authenticate(peer, 0), Admission::Limited);
        assert_eq!(
            limiter.can_authenticate(peer, WINDOW_MS),
            Admission::Allowed
        );
        assert_eq!(
            limiter.can_authenticate(ip("192.0.2.13"), 0),
            Admission::Limited
        );
    }
}
