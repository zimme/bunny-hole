//! Runtime envelope inside an admitted QUIC connection. A random peer token
//! never encodes a source address. Only the host knows the viewer socket.
use crate::policy::RequestId;
use std::{
    num::{NonZeroU16, NonZeroU64},
    time::Duration,
};

pub(crate) const HEADER: usize = 26;
pub(crate) const MAX: usize = 1150;
pub(crate) const IDLE: Duration = Duration::from_secs(30);
pub(crate) const PEERS: usize = 64;
pub(crate) const RATE: u32 = 128;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct Key {
    pub request: RequestId,
    pub port: NonZeroU16,
    pub peer: NonZeroU64,
}

impl Key {
    pub fn packet(self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() > MAX - HEADER {
            return None;
        }
        let mut bytes = Vec::with_capacity(HEADER + data.len());
        bytes.extend(self.request.as_bytes());
        bytes.extend(self.port.get().to_be_bytes());
        bytes.extend(self.peer.get().to_be_bytes());
        bytes.extend(data);
        Some(bytes)
    }

    pub fn parse(bytes: &[u8]) -> Option<(Self, &[u8])> {
        if !(HEADER..=MAX).contains(&bytes.len()) {
            return None;
        }
        let request = RequestId::from_bytes(bytes[..16].try_into().ok()?);
        let port = NonZeroU16::new(u16::from_be_bytes(bytes[16..18].try_into().ok()?))?;
        let peer = NonZeroU64::new(u64::from_be_bytes(bytes[18..26].try_into().ok()?))?;
        Some((
            Self {
                request,
                port,
                peer,
            },
            &bytes[HEADER..],
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_udp_envelope_rejects_malformed_associations() {
        let key = Key {
            request: RequestId::from_bytes([5; 16]),
            port: NonZeroU16::new(3000).unwrap(),
            peer: NonZeroU64::new(7).unwrap(),
        };
        for size in [0, 1, MAX - HEADER] {
            let body = vec![6; size];
            let encoded = key.packet(&body).unwrap();
            assert_eq!(Key::parse(&encoded), Some((key, body.as_slice())));
        }
        assert!(key.packet(&[0; MAX - HEADER + 1]).is_none());
        assert!(Key::parse(&[1; MAX + 1]).is_none());
        assert!(Key::parse(&[1; HEADER - 1]).is_none());
        assert!(Key::parse(&[0; HEADER]).is_none());
        let mut bad = key.packet(&[]).unwrap();
        bad[18..].fill(0);
        assert!(Key::parse(&bad).is_none());
    }
}
