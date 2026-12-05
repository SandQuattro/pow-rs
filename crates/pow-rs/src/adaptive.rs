use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::protocol::Difficulty;

const HISTORY_SLOTS: usize = 64;

/// Configuration for [`AdaptiveDifficulty`].
#[derive(Debug, Clone, Copy)]
pub struct AdaptiveConfig {
    /// Baseline difficulty under normal load (never drops below this).
    pub base_bits: u8,
    /// Upper difficulty cap under heavy DDoS load.
    pub max_bits: u8,
    /// Challenge request rate (requests/sec) above which difficulty starts scaling up.
    /// Each doubling of RPS above `threshold_rps` adds +1 bit (2× client work) up to `max_bits`.
    pub threshold_rps: u64,
    /// Sliding-window duration for RPS estimation (default: 10 seconds).
    pub window: Duration,
    /// Grace period matching challenge `timelimit` so legitimate in-flight solutions
    /// issued just before a difficulty step-up remain accepted until they expire.
    pub grace_period: Duration,
}

impl Default for AdaptiveConfig {
    fn default() -> Self {
        Self {
            base_bits: Difficulty::EASY.as_bits(), // 16 bits
            max_bits: 22,                          // ~4.2M hashes (~60-200 ms WASM)
            threshold_rps: 25,
            window: Duration::from_secs(10),
            grace_period: Duration::from_secs(30),
        }
    }
}

/// Snapshot of the adaptive controller's live state (for metrics and debugging).
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AdaptiveSnapshot {
    pub current_bits: u8,
    pub min_accepted_bits: u8,
    pub base_bits: u8,
    pub max_bits: u8,
    pub estimated_rps: f64,
}

#[derive(Clone, Copy, Default)]
struct IssuedSlot {
    sec: u64,
    min_bits: u8,
}

struct Inner {
    origin: Instant,
    window_index: u64,
    prev_count: u64,
    curr_count: u64,
    /// Fixed 64-entry ring buffer tracking the minimum difficulty issued in each second.
    /// Zero allocations, exact grace-period tracking across rapid load spikes.
    issued_history: [IssuedSlot; HISTORY_SLOTS],
}

/// Zero-allocation adaptive difficulty controller.
///
/// Uses a two-bucket sliding window counter to estimate live challenge request rate (RPS)
/// and scales required leading zero bits logarithmically (`+1 bit` per `2×` traffic above
/// `threshold_rps`), bounded within `base_bits..=max_bits`.
///
/// Also computes [`AdaptiveDifficulty::min_accepted_bits`] over the configured `grace_period`
/// (typically equal to the server's challenge `timelimit`), preventing legitimate in-flight
/// clients from failing during a sudden step-up while strictly preventing difficulty downgrade.
pub struct AdaptiveDifficulty {
    cfg: AdaptiveConfig,
    inner: Mutex<Inner>,
}

impl AdaptiveDifficulty {
    pub fn new(mut cfg: AdaptiveConfig) -> Self {
        cfg.base_bits = cfg.base_bits.max(1);
        cfg.max_bits = cfg.max_bits.max(cfg.base_bits);
        cfg.threshold_rps = cfg.threshold_rps.max(1);
        if cfg.window.is_zero() {
            cfg.window = Duration::from_secs(1);
        }
        Self {
            cfg,
            inner: Mutex::new(Inner {
                origin: Instant::now(),
                window_index: 0,
                prev_count: 0,
                curr_count: 0,
                issued_history: [IssuedSlot::default(); HISTORY_SLOTS],
            }),
        }
    }

    /// Returns the baseline minimum difficulty configured on this controller.
    #[inline]
    pub fn base_difficulty(&self) -> Difficulty {
        Difficulty::bits(self.cfg.base_bits).expect("base_bits >= 1")
    }

    /// Returns the maximum difficulty configured on this controller.
    #[inline]
    pub fn max_difficulty(&self) -> Difficulty {
        Difficulty::bits(self.cfg.max_bits).expect("max_bits >= 1")
    }

    /// Records an incoming challenge request, updates the sliding-window load estimate,
    /// and returns the [`Difficulty`] the server should issue for this request.
    pub fn record_and_issue(&self) -> Difficulty {
        self.record_and_issue_at(Instant::now())
    }

    /// Deterministic clock variant of [`Self::record_and_issue`] (useful for tests).
    pub fn record_and_issue_at(&self, now: Instant) -> Difficulty {
        let mut inner = self.inner.lock();
        let elapsed = now.saturating_duration_since(inner.origin);
        self.advance_window(&mut inner, elapsed);
        inner.curr_count = inner.curr_count.saturating_add(1);

        let rps = self.estimate_rps_locked(&inner, elapsed);
        let bits = self.bits_for_rps(rps);

        // Record the issued difficulty into the 1-second ring buffer (1-indexed sec to distinguish empty=0).
        let sec_key = elapsed.as_secs().saturating_add(1);
        let slot_idx = (sec_key as usize) % HISTORY_SLOTS;
        let slot = &mut inner.issued_history[slot_idx];
        if slot.sec == sec_key {
            slot.min_bits = slot.min_bits.min(bits);
        } else {
            slot.sec = sec_key;
            slot.min_bits = bits;
        }

        Difficulty::bits(bits).expect("bits >= 1")
    }

    /// Returns the currently computed difficulty without incrementing the load counter.
    pub fn current_difficulty(&self) -> Difficulty {
        self.current_difficulty_at(Instant::now())
    }

    /// Deterministic clock variant of [`Self::current_difficulty`].
    pub fn current_difficulty_at(&self, now: Instant) -> Difficulty {
        let mut inner = self.inner.lock();
        let elapsed = now.saturating_duration_since(inner.origin);
        self.advance_window(&mut inner, elapsed);
        let rps = self.estimate_rps_locked(&inner, elapsed);
        let bits = self.bits_for_rps(rps);
        Difficulty::bits(bits).expect("bits >= 1")
    }

    /// Returns the minimum difficulty that verification should accept right now.
    ///
    /// Equal to the lowest difficulty issued by this controller within `grace_period`,
    /// clamped to `base_bits..=current_bits`. Never drops below `base_bits`.
    pub fn min_accepted_difficulty(&self) -> Difficulty {
        self.min_accepted_difficulty_at(Instant::now())
    }

    /// Deterministic clock variant of [`Self::min_accepted_difficulty`].
    pub fn min_accepted_difficulty_at(&self, now: Instant) -> Difficulty {
        let mut inner = self.inner.lock();
        let elapsed = now.saturating_duration_since(inner.origin);
        self.advance_window(&mut inner, elapsed);
        let rps = self.estimate_rps_locked(&inner, elapsed);
        let current = self.bits_for_rps(rps);
        let min_bits = self.min_accepted_locked(&inner, elapsed, current);
        Difficulty::bits(min_bits).expect("min_bits >= 1")
    }

    /// Returns a point-in-time snapshot for observability / metrics.
    pub fn snapshot(&self) -> AdaptiveSnapshot {
        self.snapshot_at(Instant::now())
    }

    /// Deterministic clock variant of [`Self::snapshot`].
    pub fn snapshot_at(&self, now: Instant) -> AdaptiveSnapshot {
        let mut inner = self.inner.lock();
        let elapsed = now.saturating_duration_since(inner.origin);
        self.advance_window(&mut inner, elapsed);
        let estimated_rps = self.estimate_rps_locked(&inner, elapsed);
        let current_bits = self.bits_for_rps(estimated_rps);
        let min_accepted_bits = self.min_accepted_locked(&inner, elapsed, current_bits);
        AdaptiveSnapshot {
            current_bits,
            min_accepted_bits,
            base_bits: self.cfg.base_bits,
            max_bits: self.cfg.max_bits,
            estimated_rps,
        }
    }

    fn advance_window(&self, inner: &mut Inner, elapsed: Duration) {
        let win_nanos = self.cfg.window.as_nanos().max(1);
        let idx = (elapsed.as_nanos() / win_nanos) as u64;
        if idx > inner.window_index {
            let diff = idx - inner.window_index;
            if diff == 1 {
                inner.prev_count = inner.curr_count;
            } else {
                inner.prev_count = 0;
            }
            inner.curr_count = 0;
            inner.window_index = idx;
        }
    }

    fn estimate_rps_locked(&self, inner: &Inner, elapsed: Duration) -> f64 {
        let win_secs = self.cfg.window.as_secs_f64();
        let win_nanos = self.cfg.window.as_nanos().max(1);
        let offset_nanos = elapsed.as_nanos() % win_nanos;
        let frac_elapsed = (offset_nanos as f64) / (win_nanos as f64);
        let weighted_count = (inner.prev_count as f64) * (1.0 - frac_elapsed) + (inner.curr_count as f64);
        weighted_count / win_secs
    }

    fn bits_for_rps(&self, rps: f64) -> u8 {
        let threshold = self.cfg.threshold_rps as f64;
        if rps <= threshold {
            return self.cfg.base_bits;
        }
        let ratio = rps / threshold;
        // +1 bit per 2× above threshold (e.g. 2× -> +1, 4× -> +2, 8× -> +3)
        let extra = ratio.log2().floor().max(0.0) as u8;
        self.cfg.base_bits.saturating_add(extra).min(self.cfg.max_bits)
    }

    fn min_accepted_locked(&self, inner: &Inner, elapsed: Duration, current_bits: u8) -> u8 {
        let now_sec = elapsed.as_secs().saturating_add(1);
        let grace_secs = self.cfg.grace_period.as_secs().min((HISTORY_SLOTS - 1) as u64);
        let cutoff = now_sec.saturating_sub(grace_secs);

        let mut min_issued = current_bits;
        for slot in &inner.issued_history {
            if slot.sec >= cutoff && slot.sec <= now_sec && slot.min_bits > 0 {
                min_issued = min_issued.min(slot.min_bits);
            }
        }
        min_issued.max(self.cfg.base_bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scales_up_under_load_and_respects_grace_period() {
        let adaptive = AdaptiveDifficulty::new(AdaptiveConfig {
            base_bits: 16,
            max_bits: 22,
            threshold_rps: 10,
            window: Duration::from_secs(10),
            grace_period: Duration::from_secs(30),
        });

        let t0 = adaptive.inner.lock().origin;

        // Low load: stays at base_bits = 16
        assert_eq!(adaptive.record_and_issue_at(t0).as_bits(), 16);
        assert_eq!(adaptive.min_accepted_difficulty_at(t0).as_bits(), 16);

        // Spike to 500 requests in 10s window = 50 RPS (>= 4× threshold -> +2 bits = 18)
        let t1 = t0 + Duration::from_secs(2);
        let mut last = Difficulty::EASY;
        for _ in 0..500 {
            last = adaptive.record_and_issue_at(t1);
        }
        assert_eq!(last.as_bits(), 18);

        // Within grace period (t0 is 2s ago < 30s): in-flight 16-bit solutions still accepted
        assert_eq!(adaptive.min_accepted_difficulty_at(t1).as_bits(), 16);

        // Sustain high load across windows past grace_period (t = 12s, 22s, 32s, 35s)
        // so every challenge issued in the last 30s is at elevated difficulty (>= 18 bits).
        for secs in [12u64, 22, 32, 35] {
            let t = t0 + Duration::from_secs(secs);
            for _ in 0..500 {
                last = adaptive.record_and_issue_at(t);
            }
            assert!(last.as_bits() >= 18);
        }
        let t2 = t0 + Duration::from_secs(35);
        // Old t0/t1 (16-bit) have aged out (> 30s), so min_accepted_bits rises to >= 18!
        assert!(adaptive.min_accepted_difficulty_at(t2).as_bits() >= 18);

        // After traffic subsides for 2+ windows, difficulty drops back to base_bits (16)
        let t3 = t2 + Duration::from_secs(25);
        assert_eq!(adaptive.current_difficulty_at(t3).as_bits(), 16);
        assert_eq!(adaptive.min_accepted_difficulty_at(t3).as_bits(), 16);
    }
}
