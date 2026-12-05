use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

const WAYS: usize = 4;

/// Pluggable anti-replay storage backend for spent challenge nonces.
///
/// Implement this trait to back `PowEngine` with a shared distributed store
/// (e.g. Redis/Valkey `SET NX PX` or Memcached `ADD`) in multi-replica deployments.
/// Single-node deployments can use the built-in zero-allocation [`ReplayGuard`].
pub trait ReplayStore: Send + Sync {
    /// Read-only check whether `nonce` is currently recorded and unexpired.
    ///
    /// Called before computing SHA-256 so replayed solutions are dropped cheaply
    /// without letting unverified requests burn a legitimate client's nonce.
    fn is_spent(&self, nonce: u64, now_micros: i64) -> bool;

    /// Atomically checks and records `nonce` until `expires_at_micros`.
    ///
    /// Returns `true` if `nonce` was not yet spent and is now recorded;
    /// returns `false` if `nonce` was already active (replay detected).
    fn try_mark_spent(&self, nonce: u64, expires_at_micros: i64, now_micros: i64) -> bool;
}

/// One cache-line-aligned 4-way set (4 * 16 bytes = 64 bytes).
#[repr(align(64))]
#[derive(Clone, Copy)]
struct CacheSet {
    entries: [Entry; WAYS],
}

#[derive(Clone, Copy, Default)]
struct Entry {
    nonce: u64,
    expires_at: i64,
}

impl Default for CacheSet {
    fn default() -> Self {
        Self {
            entries: [Entry::default(); WAYS],
        }
    }
}

struct Shard {
    sets: Box<[CacheSet]>,
}

/// Bounded, sharded, zero-allocation-per-op anti-replay cache for spent challenge nonces.
///
/// Uses a fixed-memory 4-way set-associative table where each set fits inside a single
/// 64-byte CPU cache line. This makes lookups and inserts O(1) (~15–25 ns) and completely
/// immune to OOM attacks under DDoS floods.
///
/// Monitor [`ReplayGuard::eviction_count`] in production: non-zero live evictions indicate
/// that active valid solutions exceeded the configured slot capacity within `timelimit`
/// and capacity should be increased via [`ReplayGuard::recommended_capacity`].
pub struct ReplayGuard {
    shards: Box<[Mutex<Shard>]>,
    shard_mask: usize,
    set_mask: usize,
    live_evictions: AtomicU64,
}

impl Default for ReplayGuard {
    /// Default guard: 64 shards * 256 sets * 4 ways = 65,536 concurrent active nonces (~1 MiB RAM).
    fn default() -> Self {
        Self::with_shards_and_sets(64, 256)
    }
}

impl ReplayGuard {
    /// Computes a recommended slot capacity for `expected_peak_rps` valid solutions per second
    /// over a challenge `timelimit`, with a 2× headroom factor to minimize set-associative
    /// evictions (minimum 65,536 slots).
    pub fn recommended_capacity(expected_peak_rps: usize, timelimit: Duration) -> usize {
        let ttl_secs = timelimit.as_secs().max(1) as usize;
        expected_peak_rps
            .saturating_mul(ttl_secs)
            .saturating_mul(2)
            .max(65_536)
    }

    /// Creates a `ReplayGuard` with at least `min_entries` total slots (rounded up to power-of-two sets).
    pub fn with_capacity(min_entries: usize) -> Self {
        let num_shards = 64usize;
        let min_sets = min_entries
            .max(num_shards * WAYS)
            .div_ceil(num_shards * WAYS);
        let sets_per_shard = min_sets.next_power_of_two().max(1);
        Self::with_shards_and_sets(num_shards, sets_per_shard)
    }

    /// Creates a `ReplayGuard` with explicit power-of-two `num_shards` and `sets_per_shard`.
    pub fn with_shards_and_sets(num_shards: usize, sets_per_shard: usize) -> Self {
        let num_shards = num_shards.next_power_of_two().max(1);
        let sets_per_shard = sets_per_shard.next_power_of_two().max(1);

        let shards = (0..num_shards)
            .map(|_| {
                Mutex::new(Shard {
                    sets: vec![CacheSet::default(); sets_per_shard].into_boxed_slice(),
                })
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            shards,
            shard_mask: num_shards - 1,
            set_mask: sets_per_shard - 1,
            live_evictions: AtomicU64::new(0),
        }
    }

    /// Total fixed slot capacity of this guard.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.shards.len() * (self.set_mask + 1) * WAYS
    }

    /// Number of still-unexpired entries prematurely evicted due to set saturation.
    ///
    /// A rising counter indicates the cache is undersized for the current rate of
    /// valid solutions within `timelimit` (or that a distributed [`ReplayStore`] is needed).
    #[inline]
    pub fn eviction_count(&self) -> u64 {
        self.live_evictions.load(Ordering::Relaxed)
    }

    /// Read-only check whether `nonce` is currently recorded and unexpired.
    ///
    /// Called before computing SHA-256 so replayed solutions are dropped cheaply without
    /// letting unverified requests burn a legitimate client's nonce.
    #[inline]
    pub fn is_spent(&self, nonce: u64, now_micros: i64) -> bool {
        let (shard_idx, set_idx) = self.locate(nonce);
        let shard = self.shards[shard_idx].lock();
        let set = &shard.sets[set_idx];
        for entry in &set.entries {
            if entry.expires_at > now_micros && entry.nonce == nonce {
                return true;
            }
        }
        false
    }

    /// Atomically checks and records `nonce` until `expires_at_micros`.
    ///
    /// Returns `true` if `nonce` was not yet spent and is now recorded;
    /// returns `false` if `nonce` was already active (replay detected).
    #[inline]
    pub fn try_mark_spent(&self, nonce: u64, expires_at_micros: i64, now_micros: i64) -> bool {
        let (shard_idx, set_idx) = self.locate(nonce);
        let mut shard = self.shards[shard_idx].lock();
        let set = &mut shard.sets[set_idx];

        let mut victim_idx = 0usize;
        let mut earliest_expiry = i64::MAX;

        for (idx, entry) in set.entries.iter().enumerate() {
            if entry.expires_at > now_micros {
                if entry.nonce == nonce {
                    return false;
                }
                if entry.expires_at < earliest_expiry {
                    earliest_expiry = entry.expires_at;
                    victim_idx = idx;
                }
            } else {
                // Free or expired slot — prefer it immediately as eviction candidate.
                earliest_expiry = i64::MIN;
                victim_idx = idx;
            }
        }

        if earliest_expiry != i64::MIN {
            self.live_evictions.fetch_add(1, Ordering::Relaxed);
        }

        set.entries[victim_idx] = Entry {
            nonce,
            expires_at: expires_at_micros,
        };
        true
    }

    #[inline(always)]
    fn locate(&self, nonce: u64) -> (usize, usize) {
        // SplitMix64 finalizer for uniform shard/set distribution even on adversarial inputs.
        let mut h = nonce.wrapping_add(0x9e3779b97f4a7c15);
        h = (h ^ (h >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        h = (h ^ (h >> 27)).wrapping_mul(0x94d049bb133111eb);
        h ^= h >> 31;

        let shard_idx = (h as usize) & self.shard_mask;
        let set_idx = ((h >> 16) as usize) & self.set_mask;
        (shard_idx, set_idx)
    }
}

impl ReplayStore for ReplayGuard {
    #[inline]
    fn is_spent(&self, nonce: u64, now_micros: i64) -> bool {
        ReplayGuard::is_spent(self, nonce, now_micros)
    }

    #[inline]
    fn try_mark_spent(&self, nonce: u64, expires_at_micros: i64, now_micros: i64) -> bool {
        ReplayGuard::try_mark_spent(self, nonce, expires_at_micros, now_micros)
    }
}
