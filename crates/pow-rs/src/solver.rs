use sha2::{Digest, Sha256};

use crate::protocol::Difficulty;
use crate::verify::{encode_hex_32, has_leading_zero_bits};

/// Standard SHA-256 initial hash values (FIPS 180-4).
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A solved Proof-of-Work tuple ready to submit to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Solution {
    pub data: String,
    pub value: String,
    pub hash: String,
    pub iterations: u64,
}

/// Checks whether a raw SHA-256 state `[u32; 8]` has at least `bits` leading zero bits.
/// For `bits <= 32` this compiles down to a single `lzcnt` + compare instruction!
#[inline(always)]
fn state_meets_difficulty(state: &[u32; 8], bits: u8) -> bool {
    if bits <= 32 {
        return state[0].leading_zeros() >= bits as u32;
    }
    let full_words = (bits / 32) as usize;
    let rem_bits = (bits % 32) as u32;
    for &word in &state[..full_words] {
        if word != 0 {
            return false;
        }
    }
    rem_bits == 0 || state[full_words].leading_zeros() >= rem_bits
}

#[inline]
fn state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &w) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Precomputed SHA-256 midstate for all full 64-byte prefix blocks of `data`.
struct Midstate<'a> {
    state: [u32; 8],
    tail: &'a [u8],
    prefix_len: usize,
}

impl<'a> Midstate<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut state = SHA256_IV;
        let full_blocks = data.len() / 64;
        for b in 0..full_blocks {
            let block: [u8; 64] = data[b * 64..(b + 1) * 64].try_into().unwrap();
            sha2::compress256(&mut state, &[block.into()]);
        }
        Self {
            state,
            tail: &data[full_blocks * 64..],
            prefix_len: data.len(),
        }
    }

    #[inline(always)]
    fn can_use_single_block(&self) -> bool {
        // Max u64 decimal length is 20 digits; single SHA-256 padded block holds <= 55 bytes.
        self.tail.len() <= 35
    }

    #[inline(always)]
    fn hash_candidate_single_block(&self, template: &[u8; 64], candidate: u64, itoa_buf: &mut itoa::Buffer) -> [u32; 8] {
        let digits = itoa_buf.format(candidate).as_bytes();
        let tail_len = self.tail.len();
        let block_msg_len = tail_len + digits.len();

        let mut block = *template;
        block[tail_len..block_msg_len].copy_from_slice(digits);
        block[block_msg_len] = 0x80;
        let total_bits = ((self.prefix_len + digits.len()) as u64) * 8;
        block[56..64].copy_from_slice(&total_bits.to_be_bytes());

        let mut state = self.state;
        sha2::compress256(&mut state, &[block.into()]);
        state
    }
}

/// High-speed single-threaded SHA-256 midstate PoW solver.
///
/// For v2 challenges (67 bytes), the first 64-byte SHA-256 block is compressed **once**,
/// and each candidate nonce performs only **1** hardware-accelerated SHA-256 compression
/// with zero heap allocations and no hex encoding in the inner loop.
pub fn solve_challenge(data: &str, difficulty: Difficulty) -> Solution {
    let bits = difficulty.as_bits();
    let mid = Midstate::new(data.as_bytes());
    let mut itoa_buf = itoa::Buffer::new();

    if mid.can_use_single_block() {
        let mut template = [0u8; 64];
        template[..mid.tail.len()].copy_from_slice(mid.tail);

        let mut i: u64 = 0;
        loop {
            let state = mid.hash_candidate_single_block(&template, i, &mut itoa_buf);
            if state_meets_difficulty(&state, bits) {
                let digest = state_to_bytes(&state);
                return Solution {
                    data: data.to_owned(),
                    value: itoa_buf.format(i).to_owned(),
                    hash: encode_hex_32(&digest),
                    iterations: i + 1,
                };
            }
            i = i.wrapping_add(1);
        }
    }

    // Fallback for arbitrary strings where `data.len() % 64 > 35`.
    let mut base = Sha256::new();
    base.update(data.as_bytes());
    let mut i: u64 = 0;
    loop {
        let digits = itoa_buf.format(i);
        let mut hasher = base.clone();
        hasher.update(digits.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        if has_leading_zero_bits(&digest, bits) {
            return Solution {
                data: data.to_owned(),
                value: digits.to_owned(),
                hash: encode_hex_32(&digest),
                iterations: i + 1,
            };
        }
        i = i.wrapping_add(1);
    }
}

/// Multi-threaded SHA-256 midstate PoW solver using Rayon across all CPU cores.
///
/// Falls back to [`solve_challenge`] for very low difficulties (`< 16` bits) where
/// thread-dispatch overhead exceeds search time.
#[cfg(feature = "parallel")]
pub fn solve_challenge_parallel(data: &str, difficulty: Difficulty) -> Solution {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use rayon::prelude::*;

    let bits = difficulty.as_bits();
    if bits < 16 {
        return solve_challenge(data, difficulty);
    }

    let mid = Midstate::new(data.as_bytes());
    if !mid.can_use_single_block() {
        return solve_challenge(data, difficulty);
    }

    let mut template = [0u8; 64];
    template[..mid.tail.len()].copy_from_slice(mid.tail);

    let num_threads = rayon::current_num_threads().max(1);
    let chunk_size: u64 = 16_384;
    let next_chunk = AtomicU64::new(0);
    let found = AtomicBool::new(false);
    let total_checked = AtomicU64::new(0);

    let winner: Option<(u64, [u32; 8])> = (0..num_threads)
        .into_par_iter()
        .find_map_any(|_| {
            let mut itoa_buf = itoa::Buffer::new();
            let mut local_checked: u64 = 0;

            while !found.load(Ordering::Relaxed) {
                let start = next_chunk.fetch_add(chunk_size, Ordering::Relaxed);
                let end = start.saturating_add(chunk_size);
                for candidate in start..end {
                    let state = mid.hash_candidate_single_block(&template, candidate, &mut itoa_buf);
                    local_checked += 1;
                    if state_meets_difficulty(&state, bits) {
                        found.store(true, Ordering::Relaxed);
                        total_checked.fetch_add(local_checked, Ordering::Relaxed);
                        return Some((candidate, state));
                    }
                }
            }
            total_checked.fetch_add(local_checked, Ordering::Relaxed);
            None
        });

    let (candidate, state) = winner.expect("unbounded search always finds a solution");
    let digest = state_to_bytes(&state);
    let mut itoa_buf = itoa::Buffer::new();
    Solution {
        data: data.to_owned(),
        value: itoa_buf.format(candidate).to_owned(),
        hash: encode_hex_32(&digest),
        iterations: total_checked.load(Ordering::Relaxed),
    }
}
