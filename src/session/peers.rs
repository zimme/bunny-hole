//! Per-peer cap on unauthenticated (pending) connections, shared by every transport.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};

/// One IPv4 address, or one IPv6 /64 (a single host commonly holds a whole /64).
/// IPv4-mapped IPv6 addresses count as their IPv4 address.
fn peer_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// Counts pending connections per peer. A permit is held from address validation until
/// the connection is bound or dropped. The map holds only peers with a permit, so it is
/// bounded by the transport's global pending cap.
pub struct PeerLimiter {
    max: u32,
    counts: Mutex<HashMap<IpAddr, u32>>,
}

impl PeerLimiter {
    pub fn new(max: u32) -> Arc<Self> {
        Arc::new(Self {
            max,
            counts: Mutex::new(HashMap::new()),
        })
    }

    /// A permit for one more pending connection from `ip`, or `None` at the cap.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PeerPermit> {
        let key = peer_key(ip);
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_insert(0);
        if *count >= self.max {
            if *count == 0 {
                counts.remove(&key);
            }
            return None;
        }
        *count += 1;
        Some(PeerPermit {
            limiter: Arc::clone(self),
            key,
        })
    }

    /// Pending connections currently counted for `ip`'s peer.
    pub fn pending(&self, ip: IpAddr) -> u32 {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.get(&peer_key(ip)).copied().unwrap_or(0)
    }

    /// Peers with at least one pending connection.
    pub fn peers(&self) -> usize {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl fmt::Debug for PeerLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerLimiter")
            .field("max", &self.max)
            .field("peers", &self.peers())
            .finish()
    }
}

/// Releases its slot on drop.
pub struct PeerPermit {
    limiter: Arc<PeerLimiter>,
    key: IpAddr,
}

impl Drop for PeerPermit {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

/// The peer address is never printed.
impl fmt::Debug for PeerPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerPermit(..)")
    }
}
