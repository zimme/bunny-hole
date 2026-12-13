//! Jittered, bounded reconnect delays for the connector.

use super::HandshakeError;
use crate::identity::Entropy;
use std::time::Duration;

/// Longest permitted reconnect delay.
pub const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(60 * 60);

/// Exponential backoff with equal jitter: attempt `n` waits between half and all of
/// `min(max, base * 2^n)`. Every attempt runs a full handshake with a fresh challenge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconnectPolicy {
    base: Duration,
    max: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            base: Duration::from_millis(500),
            max: Duration::from_secs(60),
        }
    }
}

impl ReconnectPolicy {
    /// `0 < base <= max <= MAX_RECONNECT_DELAY`.
    pub fn new(base: Duration, max: Duration) -> Option<Self> {
        (!base.is_zero() && base <= max && max <= MAX_RECONNECT_DELAY).then_some(Self { base, max })
    }

    /// The upper bound for attempt `attempt` (zero-based).
    pub fn ceiling(&self, attempt: u32) -> Duration {
        self.base
            .saturating_mul(1u32 << attempt.min(20))
            .min(self.max)
    }

    /// The delay before attempt `attempt`. Without entropy the full ceiling is used.
    pub fn delay(&self, attempt: u32, entropy: &mut dyn Entropy) -> Duration {
        let ceiling = self.ceiling(attempt);
        let half = ceiling / 2;
        let span = u64::try_from((ceiling - half).as_nanos()).unwrap_or(u64::MAX);
        let mut bytes = [0u8; 8];
        if entropy.fill(&mut bytes).is_err() {
            return ceiling;
        }
        let jitter = u64::from_be_bytes(bytes) % span.saturating_add(1);
        half + Duration::from_nanos(jitter)
    }

    /// The delay before retrying after `error`, or `None` when the error is final
    /// (identity, policy, protocol or supersession).
    pub fn after(
        &self,
        error: &HandshakeError,
        attempt: u32,
        entropy: &mut dyn Entropy,
    ) -> Option<Duration> {
        error.permits_retry().then(|| self.delay(attempt, entropy))
    }
}
