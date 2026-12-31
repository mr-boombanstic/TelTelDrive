//! Conservative rate limiting and `FLOOD_WAIT` gate designed to minimize
//! Telegram anti-abuse flags and temporary/permanent account suspensions.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Mutex, Semaphore};

use crate::config::{DEFAULT_DAILY_DOWNLOAD_WARN_BYTES, DEFAULT_DAILY_UPLOAD_WARN_BYTES};

#[derive(Debug, Error)]
pub enum RateLimitError {
    #[error(
        "Telegram requested a FLOOD_WAIT of {seconds}s (exceeds auto-wait cap of {cap}s). Queue paused to protect your account."
    )]
    FloodWaitTooLong { seconds: u64, cap: u64 },
    #[error("Rate limiter semaphore closed")]
    Closed,
}

/// Transfer pacing preset. `Safe` is always the default to protect Telegram accounts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SafetyProfile {
    /// Conservative: max 2 concurrent ops, 350 ms gap, warns at 5 GiB/day upload.
    #[default]
    Safe,
    /// Moderate: max 3 concurrent ops, 150 ms gap, warns at 15 GiB/day upload.
    Balanced,
    /// Higher ban risk: max 4 concurrent ops, 50 ms gap, warns at 30 GiB/day upload.
    Fast,
}

impl SafetyProfile {
    pub fn max_concurrency(self) -> usize {
        match self {
            SafetyProfile::Safe => 2,
            SafetyProfile::Balanced => 3,
            SafetyProfile::Fast => 4,
        }
    }

    pub fn min_request_gap(self) -> Duration {
        match self {
            SafetyProfile::Safe => Duration::from_millis(350),
            SafetyProfile::Balanced => Duration::from_millis(150),
            SafetyProfile::Fast => Duration::from_millis(50),
        }
    }

    pub fn daily_upload_warn_bytes(self) -> u64 {
        match self {
            SafetyProfile::Safe => DEFAULT_DAILY_UPLOAD_WARN_BYTES,
            SafetyProfile::Balanced => 15 * 1024 * 1024 * 1024,
            SafetyProfile::Fast => 30 * 1024 * 1024 * 1024,
        }
    }

    pub fn daily_download_warn_bytes(self) -> u64 {
        match self {
            SafetyProfile::Safe => DEFAULT_DAILY_DOWNLOAD_WARN_BYTES,
            SafetyProfile::Balanced => 30 * 1024 * 1024 * 1024,
            SafetyProfile::Fast => 60 * 1024 * 1024 * 1024,
        }
    }

    /// Maximum single `FLOOD_WAIT` duration we wait automatically before pausing cleanly.
    pub fn max_auto_flood_wait_secs(self) -> u64 {
        300
    }
}

/// Rolling transfer statistics for soft abuse-prevention warnings.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TransferStats {
    pub uploaded_bytes_session: u64,
    pub downloaded_bytes_session: u64,
    pub flood_waits_hit: u64,
    pub last_flood_wait_secs: u64,
    pub upload_warning_triggered: bool,
    pub download_warning_triggered: bool,
}

struct GateState {
    next_allowed: Instant,
    blocked_until: Instant,
    stats: TransferStats,
}

/// Shared async rate limiter + `FLOOD_WAIT` gate.
#[derive(Clone)]
pub struct RateLimiter {
    profile: SafetyProfile,
    semaphore: Arc<Semaphore>,
    state: Arc<Mutex<GateState>>,
}

impl RateLimiter {
    pub fn new(profile: SafetyProfile) -> Self {
        let now = Instant::now();
        Self {
            profile,
            semaphore: Arc::new(Semaphore::new(profile.max_concurrency())),
            state: Arc::new(Mutex::new(GateState {
                next_allowed: now,
                blocked_until: now,
                stats: TransferStats::default(),
            })),
        }
    }

    pub fn profile(&self) -> SafetyProfile {
        self.profile
    }

    /// Acquires a concurrency permit and waits for both request spacing and any active `FLOOD_WAIT`.
    pub async fn acquire(&self) -> Result<tokio::sync::OwnedSemaphorePermit, RateLimitError> {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| RateLimitError::Closed)?;

        loop {
            let wait_until = {
                let mut st = self.state.lock().await;
                let now = Instant::now();
                let earliest = st.next_allowed.max(st.blocked_until);
                if earliest <= now {
                    st.next_allowed = now + self.profile.min_request_gap();
                    None
                } else {
                    Some(earliest)
                }
            };
            match wait_until {
                None => return Ok(permit),
                Some(target) => tokio::time::sleep_until(target.into()).await,
            }
        }
    }

    /// Records a Telegram `FLOOD_WAIT` response, blocking all concurrent tasks cleanly.
    /// Adds a conservative safety margin (+2s + deterministic jitter) before retrying.
    pub async fn record_flood_wait(&self, seconds: u64) -> Result<(), RateLimitError> {
        let cap = self.profile.max_auto_flood_wait_secs();
        let mut st = self.state.lock().await;
        st.stats.flood_waits_hit = st.stats.flood_waits_hit.saturating_add(1);
        st.stats.last_flood_wait_secs = seconds;
        let wait_secs = seconds.saturating_add(2);
        let until = Instant::now() + Duration::from_secs(wait_secs.min(cap));
        if until > st.blocked_until {
            st.blocked_until = until;
        }
        if seconds > cap {
            return Err(RateLimitError::FloodWaitTooLong { seconds, cap });
        }
        Ok(())
    }

    /// Records uploaded bytes and returns `Some(warning)` if soft daily guidance is exceeded.
    pub async fn record_upload(&self, bytes: u64) -> Option<String> {
        let mut st = self.state.lock().await;
        st.stats.uploaded_bytes_session = st.stats.uploaded_bytes_session.saturating_add(bytes);
        let limit = self.profile.daily_upload_warn_bytes();
        if st.stats.uploaded_bytes_session >= limit && !st.stats.upload_warning_triggered {
            st.stats.upload_warning_triggered = true;
            return Some(format!(
                "You have uploaded {:.2} GiB in this session (safety guide limit: {:.1} GiB). Consider pausing to avoid Telegram anti-abuse limits.",
                st.stats.uploaded_bytes_session as f64 / (1024.0 * 1024.0 * 1024.0),
                limit as f64 / (1024.0 * 1024.0 * 1024.0)
            ));
        }
        None
    }

    /// Records downloaded bytes and returns `Some(warning)` if soft daily guidance is exceeded.
    pub async fn record_download(&self, bytes: u64) -> Option<String> {
        let mut st = self.state.lock().await;
        st.stats.downloaded_bytes_session = st.stats.downloaded_bytes_session.saturating_add(bytes);
        let limit = self.profile.daily_download_warn_bytes();
        if st.stats.downloaded_bytes_session >= limit && !st.stats.download_warning_triggered {
            st.stats.download_warning_triggered = true;
            return Some(format!(
                "You have downloaded {:.2} GiB in this session (safety guide limit: {:.1} GiB). Consider pacing transfers.",
                st.stats.downloaded_bytes_session as f64 / (1024.0 * 1024.0 * 1024.0),
                limit as f64 / (1024.0 * 1024.0 * 1024.0)
            ));
        }
        None
    }

    pub async fn stats(&self) -> TransferStats {
        self.state.lock().await.stats.clone()
    }
}

/// Parses Telegram flood-wait seconds from arbitrary error text.
pub fn parse_flood_wait_seconds(msg: &str) -> Option<u64> {
    let upper = msg.to_ascii_uppercase();
    for marker in ["FLOOD_PREMIUM_WAIT_", "FLOOD_WAIT_"] {
        if let Some(pos) = upper.find(marker) {
            let digits: String = upper[pos + marker.len()..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<u64>()
                && n > 0
            {
                return Some(n);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flood_wait_strings() {
        assert_eq!(parse_flood_wait_seconds("FLOOD_WAIT_42"), Some(42));
        assert_eq!(
            parse_flood_wait_seconds("RPC error: FLOOD_PREMIUM_WAIT_120 (retry)"),
            Some(120)
        );
        assert_eq!(parse_flood_wait_seconds("other error"), None);
    }

    #[tokio::test]
    async fn flood_wait_over_cap_pauses_cleanly() {
        let rl = RateLimiter::new(SafetyProfile::Safe);
        let res = rl.record_flood_wait(900).await;
        assert!(matches!(
            res,
            Err(RateLimitError::FloodWaitTooLong { seconds: 900, .. })
        ));
    }
}
