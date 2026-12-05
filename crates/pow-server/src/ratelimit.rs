use std::time::Instant;

use parking_lot::Mutex;

const WAYS: usize = 4;

/// Rate-limit check outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after_secs: u64 },
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    key_hash: u64,
    /// Fixed-point token count scaled by 1,000 for sub-second smooth refill.
    tokens_milli: u64,
    last_refill_ms: u64,
}

#[repr(align(64))]
#[derive(Clone, Copy, Default)]
struct BucketSet {
    entries: [Bucket; WAYS],
}

/// Cache-line-padded shard lock to eliminate false sharing across worker threads.
#[repr(align(64))]
struct PaddedShard(Mutex<Box<[BucketSet]>>);

/// Bounded, fixed-memory, sharded 4-way set-associative per-IP token-bucket rate limiter.
///
/// Designed to protect unauthenticated PoW endpoints (like `GET /challenge`) without
/// allocating per-IP heap entries, making it immune to memory-exhaustion (OOM) attacks
/// under random-IP floods.
pub struct BoundedRateLimiter {
    shards: Box<[PaddedShard]>,
    shard_mask: usize,
    set_mask: usize,
    origin: Instant,
    seed: u64,
    burst_milli: u64,
    /// Tokens refilled per millisecond (equals `refill_per_sec` in milli-tokens/ms).
    refill_per_sec: u64,
}

impl BoundedRateLimiter {
    /// Creates a bounded rate limiter with `burst` capacity and `refill_per_sec` sustained rate.
    ///
    /// Default table: 128 shards × 128 sets × 4 ways = 65,536 tracked clients (~1.5 MiB fixed RAM).
    pub fn new(burst: u64, refill_per_sec: u64) -> Self {
        Self::with_shards_and_sets(128, 128, burst, refill_per_sec)
    }

    pub fn with_shards_and_sets(
        num_shards: usize,
        sets_per_shard: usize,
        burst: u64,
        refill_per_sec: u64,
    ) -> Self {
        let num_shards = num_shards.next_power_of_two().max(1);
        let sets_per_shard = sets_per_shard.next_power_of_two().max(1);
        let burst = burst.max(1);
        let refill_per_sec = refill_per_sec.max(1);

        let shards = (0..num_shards)
            .map(|_| {
                PaddedShard(Mutex::new(
                    vec![BucketSet::default(); sets_per_shard].into_boxed_slice(),
                ))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        // Per-process CSPRNG seed prevents attackers from precomputing hash collisions.
        let seed_bytes = pow_rs::generate_secret_key();
        let seed = u64::from_le_bytes(seed_bytes[..8].try_into().unwrap());

        Self {
            shards,
            shard_mask: num_shards - 1,
            set_mask: sets_per_shard - 1,
            origin: Instant::now(),
            seed,
            burst_milli: burst.saturating_mul(1_000),
            refill_per_sec,
        }
    }

    /// Consumes 1 token for `client_key` at the current wall-clock monotonic time.
    #[inline]
    pub fn check(&self, client_key: &[u8]) -> RateLimitDecision {
        self.check_at(client_key, Instant::now())
    }

    /// Deterministic clock variant of [`Self::check`] (for unit tests).
    #[inline]
    pub fn check_at(&self, client_key: &[u8], now: Instant) -> RateLimitDecision {
        let now_ms = now
            .saturating_duration_since(self.origin)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        // Ensure hash is non-zero so `key_hash == 0` unambiguously marks an unused slot.
        let key_hash = self.hash_key(client_key).max(1);
        let shard_idx = (key_hash as usize) & self.shard_mask;
        let set_idx = ((key_hash >> 16) as usize) & self.set_mask;

        let mut shard = self.shards[shard_idx].0.lock();
        let set = &mut shard[set_idx];

        let mut victim_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (idx, bucket) in set.entries.iter_mut().enumerate() {
            if bucket.key_hash == key_hash {
                let elapsed_ms = now_ms.saturating_sub(bucket.last_refill_ms);
                let added = elapsed_ms.saturating_mul(self.refill_per_sec);
                let available = bucket.tokens_milli.saturating_add(added).min(self.burst_milli);
                bucket.last_refill_ms = now_ms;

                if available >= 1_000 {
                    bucket.tokens_milli = available - 1_000;
                    return RateLimitDecision::Allowed;
                } else {
                    bucket.tokens_milli = available;
                    let missing = 1_000 - available;
                    let retry_ms = missing.div_ceil(self.refill_per_sec);
                    let retry_after_secs = retry_ms.div_ceil(1_000).max(1);
                    return RateLimitDecision::Limited { retry_after_secs };
                }
            }

            if bucket.key_hash == 0 {
                oldest_ts = 0;
                victim_idx = idx;
            } else if oldest_ts != 0 && bucket.last_refill_ms < oldest_ts {
                oldest_ts = bucket.last_refill_ms;
                victim_idx = idx;
            }
        }

        // First request from this client (or evicted stale entry): initialize full burst minus 1 token.
        set.entries[victim_idx] = Bucket {
            key_hash,
            tokens_milli: self.burst_milli.saturating_sub(1_000),
            last_refill_ms: now_ms,
        };
        RateLimitDecision::Allowed
    }

    #[inline(always)]
    fn hash_key(&self, key: &[u8]) -> u64 {
        // Keyed FNV-1a + SplitMix64 avalanche finalizer.
        let mut h = 0xcbf29ce484222325u64 ^ self.seed;
        for &b in key {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h = h.wrapping_add(0x9e3779b97f4a7c15);
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d049bb133111eb);
        h ^ (h >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn enforces_burst_and_refills_over_time() {
        let rl = BoundedRateLimiter::with_shards_and_sets(4, 4, 3, 1);
        let t0 = rl.origin;

        assert_eq!(rl.check_at(b"203.0.113.10", t0), RateLimitDecision::Allowed);
        assert_eq!(rl.check_at(b"203.0.113.10", t0), RateLimitDecision::Allowed);
        assert_eq!(rl.check_at(b"203.0.113.10", t0), RateLimitDecision::Allowed);
        assert!(matches!(
            rl.check_at(b"203.0.113.10", t0),
            RateLimitDecision::Limited {
                retry_after_secs: 1
            }
        ));

        // Different IP is unaffected
        assert_eq!(rl.check_at(b"198.51.100.7", t0), RateLimitDecision::Allowed);

        // After 1 second, 1 token has refilled
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(rl.check_at(b"203.0.113.10", t1), RateLimitDecision::Allowed);
        assert!(matches!(
            rl.check_at(b"203.0.113.10", t1),
            RateLimitDecision::Limited { .. }
        ));
    }
}
