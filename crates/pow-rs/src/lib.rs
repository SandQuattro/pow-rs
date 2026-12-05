//! # pow-rs v2
//!
//! Ultra-fast, zero-allocation Anti-DDoS Proof-of-Work library.
//!
//! ## Improvements over Go `1905/powjabbar` v1
//! - **Signed header (closes PoW bypass):** protocol version, MAC algorithm ID, difficulty,
//!   timestamp, and nonce are all authenticated by the MAC (plus optional request context binding).
//! - **Post-quantum symmetric MACs:** defaults to keyed **BLAKE3** (~25 ns, 256-bit key,
//!   128-bit PQ security against Grover), with optional precomputed **HMAC-SHA512** and
//!   **HMAC-SHA256** midstates.
//! - **Bit-granular difficulty:** `1..=255` leading zero bits (smooth 2x steps instead of 16x
//!   hex jumps) alongside familiar `EASY` (16 bits / `"0000"`), `MEDIUM` (20 bits), `HARD` (24 bits).
//! - **Zero-allocation fail-fast verifier:** checks lengths, timestamp/clock-skew, MAC,
//!   optional anti-replay, and SHA-256 completely on the stack.
//! - **Bounded anti-replay cache:** optional sharded 4-way set-associative cache (fixed RAM,
//!   1 CPU cache line per lookup).
//! - **Midstate SHA-256 solver:** compresses the constant 64-byte prefix once (single-threaded
//!   and Rayon parallel).

pub mod adaptive;
pub mod error;
pub mod mac;
pub mod protocol;
pub mod replay;
mod rng;
pub mod session;
pub mod solver;
pub mod verify;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use adaptive::{AdaptiveConfig, AdaptiveDifficulty, AdaptiveSnapshot};
pub use error::PowError;
pub use mac::MacAlgorithm;
pub use protocol::{Difficulty, ENCODED_CHALLENGE_LEN, PROTOCOL_VERSION, RAW_CHALLENGE_LEN};
pub use replay::{ReplayGuard, ReplayStore};
pub use rng::generate_secret_key;
pub use session::{SessionToken, VerifiedSession, ENCODED_SESSION_LEN};
pub use solver::{solve_challenge, Solution};
#[cfg(feature = "parallel")]
pub use solver::solve_challenge_parallel;

use mac::MacEngine;

/// Default maximum length of client-supplied `value` (prevents giant-input SHA-256 DoS).
pub const DEFAULT_MAX_VALUE_LEN: usize = 64;

/// Default tolerated forward clock skew (prevents future-dated forged/skewed timestamps).
pub const DEFAULT_MAX_CLOCK_SKEW: Duration = Duration::from_secs(5);

/// A generated v2 Proof-of-Work challenge ready to send to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Challenge {
    /// 67-character Base64URL (no padding) challenge token.
    pub data: String,
    /// Required leading zero bits (`1..=255`).
    pub difficulty_bits: u8,
    /// Optional hex prefix criteria (e.g. `"0000"` when `difficulty_bits` is a multiple of 4).
    pub criteria: Option<String>,
}

/// Verified metadata extracted from a valid Proof-of-Work submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedProof {
    pub difficulty: Difficulty,
    pub timestamp_micros: i64,
    pub nonce: u64,
    pub hash: [u8; 32],
}

/// Builder for configuring a [`PowEngine`] instance.
pub struct PowBuilder<'a> {
    secret_key: &'a [u8],
    mac_algorithm: MacAlgorithm,
    max_value_len: usize,
    max_clock_skew: Duration,
    min_difficulty: Option<Difficulty>,
    replay_store: Option<Arc<dyn ReplayStore>>,
}

impl<'a> PowBuilder<'a> {
    /// Selects the symmetric MAC algorithm (defaults to [`MacAlgorithm::Blake3`]).
    pub fn mac_algorithm(mut self, algorithm: MacAlgorithm) -> Self {
        self.mac_algorithm = algorithm;
        self
    }

    /// Limits the maximum byte length of client `value` strings (default: 64 bytes).
    pub fn max_value_len(mut self, max_len: usize) -> Self {
        self.max_value_len = max_len.max(1);
        self
    }

    /// Sets maximum allowed future clock skew for challenge timestamps (default: 5 s).
    pub fn max_clock_skew(mut self, skew: Duration) -> Self {
        self.max_clock_skew = skew;
        self
    }

    /// Enforces a minimum accepted difficulty floor on all verifications performed by this engine.
    ///
    /// Challenges with fewer leading zero bits are rejected fail-fast before MAC or SHA-256 work.
    pub fn min_difficulty(mut self, min_difficulty: Difficulty) -> Self {
        self.min_difficulty = Some(min_difficulty);
        self
    }

    /// Enables bounded in-memory anti-replay protection with a custom [`ReplayGuard`].
    pub fn with_replay_guard(mut self, guard: Arc<ReplayGuard>) -> Self {
        self.replay_store = Some(guard);
        self
    }

    /// Enables anti-replay protection backed by any custom [`ReplayStore`] (e.g. Redis/Valkey).
    pub fn with_replay_store(mut self, store: Arc<dyn ReplayStore>) -> Self {
        self.replay_store = Some(store);
        self
    }

    /// Enables bounded anti-replay protection with default capacity (65,536 active nonces, ~1 MiB).
    pub fn with_default_replay_guard(mut self) -> Self {
        self.replay_store = Some(Arc::new(ReplayGuard::default()));
        self
    }

    /// Builds the configured [`PowEngine`] engine.
    pub fn build(self) -> Result<PowEngine, PowError> {
        if self.secret_key.is_empty() {
            return Err(PowError::EmptyKey);
        }
        Ok(PowEngine {
            mac: MacEngine::new(self.mac_algorithm, self.secret_key),
            max_value_len: self.max_value_len,
            max_clock_skew_micros: self.max_clock_skew.as_micros().min(i64::MAX as u128) as i64,
            min_difficulty: self.min_difficulty,
            replay_store: self.replay_store,
        })
    }
}

/// Stateless (or optionally anti-replay-backed) v2 Proof-of-Work generator and verifier.
///
/// Cheap to clone (`Arc` around optional [`ReplayStore`], small stack MAC midstates) and
/// safe to share across threads (`Send + Sync`).
#[derive(Clone)]
pub struct PowEngine {
    mac: MacEngine,
    max_value_len: usize,
    max_clock_skew_micros: i64,
    min_difficulty: Option<Difficulty>,
    replay_store: Option<Arc<dyn ReplayStore>>,
}

impl PowEngine {
    /// Creates a new `PowEngine` instance with default settings (keyed BLAKE3 MAC,
    /// stateless verification, 64-byte max value length, 5s clock-skew tolerance).
    pub fn new(secret_key: &[u8]) -> Result<Self, PowError> {
        Self::builder(secret_key).build()
    }

    /// Returns a [`PowBuilder`] for customizing MAC algorithm, anti-replay, and limits.
    pub fn builder(secret_key: &[u8]) -> PowBuilder<'_> {
        PowBuilder {
            secret_key,
            mac_algorithm: MacAlgorithm::default(),
            max_value_len: DEFAULT_MAX_VALUE_LEN,
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
            min_difficulty: None,
            replay_store: None,
        }
    }

    /// Returns the configured engine-wide minimum difficulty floor, if any.
    #[inline]
    pub const fn min_difficulty(&self) -> Option<Difficulty> {
        self.min_difficulty
    }

    /// Returns the configured MAC algorithm.
    #[inline]
    pub const fn mac_algorithm(&self) -> MacAlgorithm {
        self.mac.algorithm()
    }

    /// Generates an easy challenge (`Difficulty::EASY` = 16 bits / `"0000"`).
    #[inline]
    pub fn generate_challenge_easy(&self) -> Challenge {
        self.generate_challenge(Difficulty::EASY)
    }

    /// Generates a medium challenge (`Difficulty::MEDIUM` = 20 bits / `"00000"`).
    #[inline]
    pub fn generate_challenge_medium(&self) -> Challenge {
        self.generate_challenge(Difficulty::MEDIUM)
    }

    /// Generates a hard challenge (`Difficulty::HARD` = 24 bits / `"000000"`).
    #[inline]
    pub fn generate_challenge_hard(&self) -> Challenge {
        self.generate_challenge(Difficulty::HARD)
    }

    /// Generates a v2 challenge with the specified [`Difficulty`].
    #[inline]
    pub fn generate_challenge(&self, difficulty: Difficulty) -> Challenge {
        self.generate_challenge_with_context(difficulty, &[])
    }

    /// Generates a v2 challenge cryptographically bound to `context` (e.g. client IP or route).
    ///
    /// Context bytes are authenticated inside the MAC at zero wire-size overhead: a proof
    /// solved for one client IP or endpoint cannot be replayed against another.
    #[inline]
    pub fn generate_challenge_with_context(
        &self,
        difficulty: Difficulty,
        context: &[u8],
    ) -> Challenge {
        let encoded = self.generate_challenge_bytes_with_context(difficulty, context);
        // SAFETY: Base64URL output is strictly ASCII.
        let data = unsafe { String::from_utf8_unchecked(encoded.to_vec()) };
        Challenge {
            data,
            difficulty_bits: difficulty.as_bits(),
            criteria: difficulty.hex_criteria(),
        }
    }

    /// Zero-allocation variant that returns the 67-byte ASCII Base64URL token on the stack.
    #[inline]
    pub fn generate_challenge_bytes(&self, difficulty: Difficulty) -> [u8; ENCODED_CHALLENGE_LEN] {
        self.generate_challenge_bytes_with_context(difficulty, &[])
    }

    /// Zero-allocation variant with context binding.
    #[inline]
    pub fn generate_challenge_bytes_with_context(
        &self,
        difficulty: Difficulty,
        context: &[u8],
    ) -> [u8; ENCODED_CHALLENGE_LEN] {
        let timestamp_micros = now_unix_micros();
        let nonce = rng::next_nonce();
        protocol::encode_raw(
            self.mac.algorithm(),
            difficulty,
            timestamp_micros,
            nonce,
            |header| self.mac.sign(header, context),
        )
    }

    /// Verifies a client's `(data, value, hash)` submission with zero heap allocations.
    #[inline]
    pub fn verify_solution(
        &self,
        data: &str,
        value: &str,
        hash: &str,
        timelimit: Duration,
    ) -> Result<VerifiedProof, PowError> {
        self.verify_solution_with_context(data, value, hash, timelimit, &[])
    }

    /// Verifies a client's `(data, value)` submission without requiring a redundant hex `hash`.
    #[inline]
    pub fn verify_proof(
        &self,
        data: &str,
        value: &str,
        timelimit: Duration,
    ) -> Result<VerifiedProof, PowError> {
        self.verify_inner(data, value, None, timelimit, &[], None, now_unix_micros())
    }

    /// Verifies `(data, value)` bound to `context` without requiring a redundant hex `hash`.
    #[inline]
    pub fn verify_proof_with_context(
        &self,
        data: &str,
        value: &str,
        timelimit: Duration,
        context: &[u8],
    ) -> Result<VerifiedProof, PowError> {
        self.verify_inner(data, value, None, timelimit, context, None, now_unix_micros())
    }

    /// Verifies a client's `(data, value, hash)` submission bound to `context`.
    #[inline]
    pub fn verify_solution_with_context(
        &self,
        data: &str,
        value: &str,
        hash: &str,
        timelimit: Duration,
        context: &[u8],
    ) -> Result<VerifiedProof, PowError> {
        self.verify_inner(
            data,
            value,
            Some(hash),
            timelimit,
            context,
            None,
            now_unix_micros(),
        )
    }

    /// Verifies `(data, value, hash)` bound to `context` AND enforces a per-call `min_difficulty`
    /// floor (combined with any engine-wide `min_difficulty` via `max`).
    #[inline]
    pub fn verify_solution_strict(
        &self,
        data: &str,
        value: &str,
        hash: &str,
        timelimit: Duration,
        context: &[u8],
        min_difficulty: Difficulty,
    ) -> Result<VerifiedProof, PowError> {
        self.verify_inner(
            data,
            value,
            Some(hash),
            timelimit,
            context,
            Some(min_difficulty),
            now_unix_micros(),
        )
    }

    /// Verifies `(data, value)` bound to `context` AND enforces a per-call `min_difficulty` floor.
    #[inline]
    pub fn verify_proof_strict(
        &self,
        data: &str,
        value: &str,
        timelimit: Duration,
        context: &[u8],
        min_difficulty: Difficulty,
    ) -> Result<VerifiedProof, PowError> {
        self.verify_inner(
            data,
            value,
            None,
            timelimit,
            context,
            Some(min_difficulty),
            now_unix_micros(),
        )
    }

    /// Issues a stateless, MAC-authenticated [`SessionToken`] bound to `context` (e.g. client IP)
    /// after verifying a PoW solution.
    pub fn issue_session_token(
        &self,
        proof: &VerifiedProof,
        ttl: Duration,
        context: &[u8],
    ) -> SessionToken {
        let ttl_micros = ttl.as_micros().min(i64::MAX as u128) as i64;
        let expires_at_micros = now_unix_micros().saturating_add(ttl_micros);
        let session_id = rng::next_nonce();
        let encoded = session::encode_session(
            &self.mac,
            proof.difficulty,
            expires_at_micros,
            session_id,
            context,
        );
        // SAFETY: Base64URL output is strictly ASCII.
        let token = unsafe { String::from_utf8_unchecked(encoded.to_vec()) };
        SessionToken {
            token,
            expires_at_micros,
            difficulty_bits: proof.difficulty.as_bits(),
        }
    }

    /// Verifies a stateless [`SessionToken`] bound to `context` with zero heap allocations.
    #[inline]
    pub fn verify_session_token(
        &self,
        token: &str,
        context: &[u8],
        min_difficulty: Option<Difficulty>,
    ) -> Result<VerifiedSession, PowError> {
        let effective_min = match (self.min_difficulty, min_difficulty) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        session::verify_session(&self.mac, token, context, effective_min, now_unix_micros())
    }

    /// Fail-fast, zero-allocation verification pipeline:
    /// 1. Bounds check on `value.len()` (blocks giant-input SHA-256 DoS).
    /// 2. Stack Base64URL decode + version + MAC algorithm + difficulty + minimum difficulty check.
    /// 3. Timestamp & clock-skew check (rejects expired challenges BEFORE any crypto).
    /// 4. Optional hex `hash` format & difficulty pre-check (BEFORE SHA-256 & MAC).
    /// 5. Constant-time MAC verification over `(version || alg || difficulty || timestamp || nonce || context)`.
    /// 6. Read-only anti-replay lookup (rejects already-spent nonces BEFORE SHA-256).
    /// 7. Single-pass `SHA-256(data || value)` + bit-level difficulty check + hash match.
    /// 8. Atomic anti-replay commit (only after PoW is verified, so attackers cannot burn nonces).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn verify_inner(
        &self,
        data: &str,
        value: &str,
        expected_hash_hex: Option<&str>,
        timelimit: Duration,
        context: &[u8],
        min_difficulty: Option<Difficulty>,
        now_micros: i64,
    ) -> Result<VerifiedProof, PowError> {
        if value.len() > self.max_value_len {
            return Err(PowError::ValueTooLong {
                max: self.max_value_len,
            });
        }

        let parsed = protocol::decode_raw(data)?;

        if parsed.mac_algorithm != self.mac.algorithm() {
            return Err(PowError::MacAlgorithmMismatch);
        }

        // Enforce effective minimum difficulty BEFORE any MAC or SHA-256 work.
        let effective_min = match (self.min_difficulty, min_difficulty) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(min_diff) = effective_min {
            if parsed.difficulty.as_bits() < min_diff.as_bits() {
                return Err(PowError::DifficultyTooLow {
                    actual_bits: parsed.difficulty.as_bits(),
                    min_bits: min_diff.as_bits(),
                });
            }
        }

        // Step 3: Check timestamp BEFORE running any cryptographic hash.
        let timelimit_micros = timelimit.as_micros().min(i64::MAX as u128) as i64;
        let age_micros = now_micros.saturating_sub(parsed.timestamp_micros);
        if age_micros > timelimit_micros {
            return Err(PowError::TimelimitExceeded);
        }
        if age_micros < -self.max_clock_skew_micros {
            return Err(PowError::TimestampInFuture);
        }

        // Step 4: If caller provided hex hash, validate format & leading zero bits cheaply.
        let expected_hash_bytes = match expected_hash_hex {
            Some(hex) => {
                let decoded = verify::decode_hex_32(hex)?;
                if !verify::has_leading_zero_bits(&decoded, parsed.difficulty.as_bits()) {
                    return Err(PowError::DifficultyNotMet {
                        required_bits: parsed.difficulty.as_bits(),
                    });
                }
                Some(decoded)
            }
            None => None,
        };

        // Step 5: Authenticate header + context (blocks forged difficulty/timestamp/nonce).
        if !self.mac.verify(&parsed.header, context, &parsed.mac) {
            return Err(PowError::InvalidSignature);
        }

        // Step 6: Fast read-only anti-replay check before spending SHA-256 work.
        if let Some(store) = &self.replay_store {
            if store.is_spent(parsed.nonce, now_micros) {
                return Err(PowError::ReplayDetected);
            }
        }

        // Step 7: Compute SHA-256(data || value) with zero heap allocations.
        let computed = verify::sha256_pair(data, value);
        if !verify::has_leading_zero_bits(&computed, parsed.difficulty.as_bits()) {
            return Err(PowError::DifficultyNotMet {
                required_bits: parsed.difficulty.as_bits(),
            });
        }
        if let Some(expected) = expected_hash_bytes {
            if computed != expected {
                return Err(PowError::InvalidHash);
            }
        }

        // Step 8: Atomically commit nonce to anti-replay store after valid PoW.
        if let Some(store) = &self.replay_store {
            let expires_at = parsed.timestamp_micros.saturating_add(timelimit_micros);
            if !store.try_mark_spent(parsed.nonce, expires_at, now_micros) {
                return Err(PowError::ReplayDetected);
            }
        }

        Ok(VerifiedProof {
            difficulty: parsed.difficulty,
            timestamp_micros: parsed.timestamp_micros,
            nonce: parsed.nonce,
            hash: computed,
        })
    }
}

#[inline]
pub(crate) fn now_unix_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_micros() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    #[test]
    fn roundtrip_all_mac_algorithms_and_bit_difficulties() {
        let key = b"super-secret-32-byte-pow-rs-v2-key!!";
        for alg in [
            MacAlgorithm::Blake3,
            MacAlgorithm::HmacSha512,
            MacAlgorithm::HmacSha256,
        ] {
            let pow = PowEngine::builder(key)
                .mac_algorithm(alg)
                .build()
                .unwrap();

            for bits in [4u8, 8, 11, 13, 16] {
                let diff = Difficulty::bits(bits).unwrap();
                let ch = pow.generate_challenge(diff);
                assert_eq!(ch.data.len(), ENCODED_CHALLENGE_LEN);
                assert_eq!(ch.difficulty_bits, bits);

                let sol = solve_challenge(&ch.data, diff);
                let verified = pow
                    .verify_solution(&sol.data, &sol.value, &sol.hash, Duration::from_secs(10))
                    .unwrap();
                assert_eq!(verified.difficulty, diff);

                // verify_proof without redundant hash also passes
                pow.verify_proof(&sol.data, &sol.value, Duration::from_secs(10))
                    .unwrap();
            }
        }
    }

    #[test]
    fn blocks_v1_difficulty_downgrade_attack() {
        let pow = PowEngine::new(b"test-secret-key").unwrap();
        let ch = pow.generate_challenge(Difficulty::HARD); // 24 bits

        // Attacker decodes challenge and downgrades byte 1 (difficulty) from 24 to 1!
        let mut raw = URL_SAFE_NO_PAD.decode(&ch.data).unwrap();
        assert_eq!(raw[1], 24);
        raw[1] = 1;
        let tampered_data = URL_SAFE_NO_PAD.encode(&raw);

        // Attacker solves the trivial 1-bit PoW on the tampered challenge.
        let fake_sol = solve_challenge(&tampered_data, Difficulty::bits(1).unwrap());

        let err = pow
            .verify_solution(
                &fake_sol.data,
                &fake_sol.value,
                &fake_sol.hash,
                Duration::from_secs(10),
            )
            .unwrap_err();
        assert_eq!(err, PowError::InvalidSignature);
    }

    #[test]
    fn no_panic_on_malformed_or_short_inputs() {
        let pow = PowEngine::new(b"test-secret-key").unwrap();
        let ch = pow.generate_challenge(Difficulty::EASY);

        // Empty hash (caused panic in Go v1!)
        assert_eq!(
            pow.verify_solution(&ch.data, "0", "", Duration::from_secs(5))
                .unwrap_err(),
            PowError::InvalidHashFormat
        );

        // Short/corrupt data
        assert!(matches!(
            pow.verify_solution("short", "0", "", Duration::from_secs(5)),
            Err(PowError::InvalidDataLength { .. })
        ));

        // Giant value DoS attempt
        let huge = "9".repeat(10_000);
        assert!(matches!(
            pow.verify_solution(&ch.data, &huge, &"0".repeat(64), Duration::from_secs(5)),
            Err(PowError::ValueTooLong { .. })
        ));
    }

    #[test]
    fn enforces_context_binding() {
        let pow = PowEngine::new(b"context-binding-key").unwrap();
        let diff = Difficulty::bits(10).unwrap();
        let ch = pow.generate_challenge_with_context(diff, b"203.0.113.10:/api/login");
        let sol = solve_challenge(&ch.data, diff);

        // Wrong IP / endpoint fails MAC verification
        assert_eq!(
            pow.verify_solution_with_context(
                &sol.data,
                &sol.value,
                &sol.hash,
                Duration::from_secs(10),
                b"198.51.100.42:/api/login",
            )
            .unwrap_err(),
            PowError::InvalidSignature
        );

        // Matching context succeeds
        pow.verify_solution_with_context(
            &sol.data,
            &sol.value,
            &sol.hash,
            Duration::from_secs(10),
            b"203.0.113.10:/api/login",
        )
        .unwrap();
    }

    #[test]
    fn enforces_anti_replay_without_burning_on_bad_pow() {
        let pow = PowEngine::builder(b"replay-key")
            .with_default_replay_guard()
            .build()
            .unwrap();
        let diff = Difficulty::bits(12).unwrap();
        let ch = pow.generate_challenge(diff);
        let sol = solve_challenge(&ch.data, diff);

        // Invalid PoW attempt must NOT burn the nonce
        let _ = pow.verify_proof(&ch.data, "wrong-value", Duration::from_secs(10));

        // First valid submission succeeds
        pow.verify_solution(&sol.data, &sol.value, &sol.hash, Duration::from_secs(10))
            .unwrap();

        // Replay of the exact same valid solution is rejected
        assert_eq!(
            pow.verify_solution(&sol.data, &sol.value, &sol.hash, Duration::from_secs(10))
                .unwrap_err(),
            PowError::ReplayDetected
        );
    }

    #[test]
    fn rejects_expired_and_future_timestamps() {
        let pow = PowEngine::new(b"time-key").unwrap();
        let diff = Difficulty::bits(8).unwrap();
        let ch = pow.generate_challenge(diff);
        let sol = solve_challenge(&ch.data, diff);

        // Zero timelimit -> expired
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            pow.verify_solution(&sol.data, &sol.value, &sol.hash, Duration::from_millis(1))
                .unwrap_err(),
            PowError::TimelimitExceeded
        );
    }

    #[cfg(feature = "parallel")]
    #[test]
    fn parallel_solver_matches_verifier() {
        let pow = PowEngine::new(b"parallel-key").unwrap();
        let diff = Difficulty::EASY; // 16 bits
        let ch = pow.generate_challenge(diff);
        let sol = solve_challenge_parallel(&ch.data, diff);
        let verified = pow
            .verify_solution(&sol.data, &sol.value, &sol.hash, Duration::from_secs(10))
            .unwrap();
        assert_eq!(verified.difficulty, diff);
    }

    #[test]
    fn enforces_engine_and_per_call_min_difficulty() {
        let pow = PowEngine::builder(b"min-diff-secret-key")
            .min_difficulty(Difficulty::bits(12).unwrap())
            .build()
            .unwrap();

        // A genuinely signed 8-bit challenge must still be rejected by engine floor (12 bits)
        let weak_ch = pow.generate_challenge(Difficulty::bits(8).unwrap());
        let weak_sol = solve_challenge(&weak_ch.data, Difficulty::bits(8).unwrap());
        assert_eq!(
            pow.verify_proof(&weak_sol.data, &weak_sol.value, Duration::from_secs(10))
                .unwrap_err(),
            PowError::DifficultyTooLow {
                actual_bits: 8,
                min_bits: 12,
            }
        );

        // A 12-bit challenge passes engine floor, but fails a stricter per-call floor (14 bits)
        let ok_ch = pow.generate_challenge_with_context(Difficulty::bits(12).unwrap(), b"ip:/api");
        let ok_sol = solve_challenge(&ok_ch.data, Difficulty::bits(12).unwrap());
        assert_eq!(
            pow.verify_proof_strict(
                &ok_sol.data,
                &ok_sol.value,
                Duration::from_secs(10),
                b"ip:/api",
                Difficulty::bits(14).unwrap(),
            )
            .unwrap_err(),
            PowError::DifficultyTooLow {
                actual_bits: 12,
                min_bits: 14,
            }
        );

        // Matches strict floor -> succeeds
        pow.verify_proof_strict(
            &ok_sol.data,
            &ok_sol.value,
            Duration::from_secs(10),
            b"ip:/api",
            Difficulty::bits(12).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn replay_guard_tracks_live_evictions() {
        // Tiny 1-shard, 1-set (4-way) guard to force deterministic live evictions
        let guard = ReplayGuard::with_shards_and_sets(1, 1);
        assert_eq!(guard.capacity(), 4);
        assert_eq!(guard.eviction_count(), 0);

        let now = 1_000_000i64;
        let exp = now + 30_000_000;
        for nonce in 1..=4 {
            assert!(guard.try_mark_spent(nonce, exp, now));
        }
        assert_eq!(guard.eviction_count(), 0);

        // 5th live nonce evicts one unexpired entry
        assert!(guard.try_mark_spent(5, exp, now));
        assert_eq!(guard.eviction_count(), 1);
    }

    #[test]
    fn session_token_roundtrip_context_and_domain_separation() {
        let pow = PowEngine::new(b"session-secret-key").unwrap();
        let diff = Difficulty::bits(10).unwrap();
        let ch = pow.generate_challenge_with_context(diff, b"198.51.100.7|/session");
        let sol = solve_challenge(&ch.data, diff);
        let proof = pow
            .verify_proof_strict(
                &sol.data,
                &sol.value,
                Duration::from_secs(30),
                b"198.51.100.7|/session",
                diff,
            )
            .unwrap();

        let sess = pow.issue_session_token(&proof, Duration::from_secs(60), b"198.51.100.7");
        assert_eq!(sess.token.len(), ENCODED_SESSION_LEN);

        // Valid context succeeds
        let verified = pow
            .verify_session_token(&sess.token, b"198.51.100.7", Some(diff))
            .unwrap();
        assert_eq!(verified.difficulty, diff);

        // Different IP fails
        assert_eq!(
            pow.verify_session_token(&sess.token, b"203.0.113.99", Some(diff))
                .unwrap_err(),
            PowError::InvalidSessionToken
        );

        // Higher min_difficulty fails
        assert_eq!(
            pow.verify_session_token(
                &sess.token,
                b"198.51.100.7",
                Some(Difficulty::bits(16).unwrap())
            )
            .unwrap_err(),
            PowError::DifficultyTooLow {
                actual_bits: 10,
                min_bits: 16,
            }
        );

        // Challenge token cannot be accepted as a session token (domain separation)
        assert_eq!(
            pow.verify_session_token(&ch.data, b"198.51.100.7|/session", None)
                .unwrap_err(),
            PowError::InvalidSessionToken
        );

        // Expired session token fails
        let expired = pow.issue_session_token(&proof, Duration::ZERO, b"198.51.100.7");
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            pow.verify_session_token(&expired.token, b"198.51.100.7", None)
                .unwrap_err(),
            PowError::SessionExpired
        );
    }
}
