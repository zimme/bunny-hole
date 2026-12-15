//! A fixed schema, independent of user input. Samples are process-local totals.
use crate::{quic::StreamBudget, transport::CloseReason};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

#[derive(Default)]
pub(super) struct Counters {
    peers: Arc<AtomicU64>,
    udp_bytes: AtomicU64,
    udp_limit: AtomicU64,
    tcp_bytes: AtomicU64,
    closed: [AtomicU64; CloseReason::ALL.len()],
}

pub(super) struct Association(Arc<AtomicU64>);
impl Drop for Association {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

impl Counters {
    pub fn association(&self) -> Association {
        self.peers.fetch_add(1, Relaxed);
        Association(self.peers.clone())
    }
    pub fn udp_forwarded(&self, n: usize) {
        self.udp_bytes.fetch_add(n as u64, Relaxed);
    }
    pub fn udp_limit(&self) {
        self.udp_limit.fetch_add(1, Relaxed);
    }
    pub fn tcp_completed(&self, a: u64, b: u64) {
        self.tcp_bytes.fetch_add(a.saturating_add(b), Relaxed);
    }
    pub fn closed(&self, reason: CloseReason) {
        if let Some(i) = CloseReason::ALL.iter().position(|r| *r == reason) {
            self.closed[i].fetch_add(1, Relaxed);
        }
    }
    pub fn sample(&self, sessions: usize, budget: &StreamBudget) -> serde_json::Value {
        let closes: std::collections::BTreeMap<_, _> = CloseReason::ALL
            .iter()
            .zip(&self.closed)
            .map(|(reason, count)| (format!("{reason:?}"), count.load(Relaxed)))
            .collect();
        serde_json::json!({
            "event":"TransportSample","active_sessions":sessions,
            "active_streams":budget.in_use(),"stream_limit_rejections":budget.rejected(),
            "udp_associations":self.peers.load(Relaxed),"udp_forwarded_bytes":self.udp_bytes.load(Relaxed),
            "udp_limit_rejections":self.udp_limit.load(Relaxed),"completed_tcp_bytes":self.tcp_bytes.load(Relaxed),
            "session_closes":closes
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample_tracks_capacity_recovery_and_bounded_close_labels() {
        let metrics = Counters::default();
        let budget = StreamBudget::new(1);
        let permit = budget.try_acquire().unwrap();
        assert!(budget.try_acquire().is_none());
        let peer = metrics.association();
        metrics.udp_forwarded(12);
        metrics.udp_limit();
        metrics.tcp_completed(19, 23);
        metrics.closed(CloseReason::Timeout);
        let sample = metrics.sample(1, &budget);
        assert_eq!(sample["active_streams"], 1);
        assert_eq!(sample["stream_limit_rejections"], 1);
        assert_eq!(sample["udp_associations"], 1);
        assert_eq!(sample["udp_forwarded_bytes"], 12);
        assert_eq!(sample["udp_limit_rejections"], 1);
        assert_eq!(sample["completed_tcp_bytes"], 42);
        assert_eq!(sample["session_closes"]["Timeout"], 1);
        assert_eq!(
            sample["session_closes"].as_object().unwrap().len(),
            CloseReason::ALL.len()
        );
        drop((peer, permit));
        let sample = metrics.sample(0, &budget);
        assert_eq!(sample["active_streams"], 0);
        assert_eq!(sample["udp_associations"], 0);
        assert!(budget.try_acquire().is_some());
    }
}
