//! Compact, zero-dependency WebAssembly SHA-256 midstate PoW solver for `pow-rs` v2.
//!
//! Compiles to a standalone `.wasm` module (~10 KB) with no `wasm-bindgen` runtime required.
//! Uses SHA-256 midstate precomputation on the constant 64-byte prefix of the challenge so
//! every candidate nonce performs only 1 SHA-256 compression block with zero heap allocations.

#![allow(static_mut_refs)]

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Static input buffer for challenge data (JS writes UTF-8 ASCII bytes here).
static mut DATA_BUF: [u8; 256] = [0u8; 256];

/// Static output buffer layout:
/// - `[0..64]`: 64-byte lowercase ASCII hex digest
/// - `[64..96]`: decimal ASCII value (length returned via `get_value_len`)
static mut RESULT_BUF: [u8; 96] = [0u8; 96];
static mut RESULT_VALUE_LEN: usize = 0;

/// Returns a pointer to the 256-byte input buffer in WASM linear memory.
#[no_mangle]
pub extern "C" fn get_data_ptr() -> *mut u8 {
    unsafe { DATA_BUF.as_mut_ptr() }
}

/// Returns a pointer to the 96-byte result buffer (`[0..64]` = hex hash, `[64..64+len]` = value).
#[no_mangle]
pub extern "C" fn get_result_ptr() -> *const u8 {
    unsafe { RESULT_BUF.as_ptr() }
}

/// Returns the byte length of the solved decimal value stored at `get_result_ptr() + 64`.
#[no_mangle]
pub extern "C" fn get_value_len() -> usize {
    unsafe { RESULT_VALUE_LEN }
}

#[inline(always)]
fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().enumerate().take(16) {
        let j = i * 4;
        *slot = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[inline(always)]
fn state_meets_bits(state: &[u32; 8], bits: u8) -> bool {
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

#[inline(always)]
fn format_u64_decimal(mut n: u64, buf: &mut [u8; 20]) -> usize {
    if n == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut len = 0;
    while n > 0 {
        tmp[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    for i in 0..len {
        buf[i] = tmp[len - 1 - i];
    }
    len
}

fn write_hex_state(state: &[u32; 8], out: &mut [u8; 64]) {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    for (i, &word) in state.iter().enumerate() {
        let bytes = word.to_be_bytes();
        for (j, &b) in bytes.iter().enumerate() {
            let idx = (i * 4 + j) * 2;
            out[idx] = LUT[(b >> 4) as usize];
            out[idx + 1] = LUT[(b & 0x0f) as usize];
        }
    }
}

/// Core solver usable from both WASM and native Rust tests.
pub fn solve_range(
    data: &[u8],
    difficulty_bits: u8,
    start: u64,
    max_iters: u64,
) -> Option<(u64, [u8; 64], [u8; 20], usize)> {
    if difficulty_bits == 0 || data.is_empty() {
        return None;
    }

    let mut midstate = SHA256_IV;
    let full_blocks = data.len() / 64;
    for b in 0..full_blocks {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[b * 64..(b + 1) * 64]);
        compress_block(&mut midstate, &blk);
    }

    let tail = &data[full_blocks * 64..];
    let tail_len = tail.len();
    let mut template = [0u8; 64];
    template[..tail_len].copy_from_slice(tail);

    let mut digits = [0u8; 20];
    let mut iter = 0u64;
    let mut candidate = start;

    while iter < max_iters {
        let dlen = format_u64_decimal(candidate, &mut digits);
        let msg_in_blk = tail_len + dlen;
        let total_bits = ((data.len() + dlen) as u64) * 8;

        let mut state = midstate;
        if msg_in_blk <= 55 {
            // Fast path (always taken for 67-byte v2 challenges: tail_len = 3, 3 + dlen <= 23).
            let mut blk = template;
            blk[tail_len..msg_in_blk].copy_from_slice(&digits[..dlen]);
            blk[msg_in_blk] = 0x80;
            blk[56..64].copy_from_slice(&total_bits.to_be_bytes());
            compress_block(&mut state, &blk);
        } else {
            // Two-block tail fallback for arbitrary data lengths where `data.len() % 64 > 35`.
            let mut blk1 = template;
            let mut blk2 = [0u8; 64];
            if msg_in_blk < 64 {
                blk1[tail_len..msg_in_blk].copy_from_slice(&digits[..dlen]);
                blk1[msg_in_blk] = 0x80;
            } else {
                let first_part = 64 - tail_len;
                blk1[tail_len..64].copy_from_slice(&digits[..first_part]);
                let rem = dlen - first_part;
                blk2[..rem].copy_from_slice(&digits[first_part..dlen]);
                blk2[rem] = 0x80;
            }
            blk2[56..64].copy_from_slice(&total_bits.to_be_bytes());
            compress_block(&mut state, &blk1);
            compress_block(&mut state, &blk2);
        }

        if state_meets_bits(&state, difficulty_bits) {
            let mut hex = [0u8; 64];
            write_hex_state(&state, &mut hex);
            return Some((candidate, hex, digits, dlen));
        }

        candidate = candidate.wrapping_add(1);
        iter += 1;
    }

    None
}

/// Searches `[start, start + max_iters)` for a valid PoW nonce (`start = (start_hi << 32) | start_lo`).
///
/// Returns:
/// - `1` if found (result written into `RESULT_BUF`: `[0..64]` = hex hash, `[64..64+value_len]` = value)
/// - `0` if not found within `max_iters` (JS can yield to UI and continue with next chunk)
/// - `-1` on invalid input
#[no_mangle]
pub extern "C" fn solve_chunk(
    data_len: usize,
    difficulty_bits: u8,
    start_lo: u32,
    start_hi: u32,
    max_iters: u32,
) -> i32 {
    if data_len == 0 || data_len > 256 || difficulty_bits == 0 {
        return -1;
    }
    let start = ((start_hi as u64) << 32) | (start_lo as u64);
    let data = unsafe { &DATA_BUF[..data_len] };
    match solve_range(data, difficulty_bits, start, max_iters as u64) {
        Some((_nonce, hex, digits, dlen)) => {
            unsafe {
                RESULT_BUF[..64].copy_from_slice(&hex);
                RESULT_BUF[64..64 + dlen].copy_from_slice(&digits[..dlen]);
                RESULT_VALUE_LEN = dlen;
            }
            1
        }
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_and_known_vector() {
        // Test "abc" -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let mut blk = [0u8; 64];
        blk[0] = b'a';
        blk[1] = b'b';
        blk[2] = b'c';
        blk[3] = 0x80;
        blk[63] = 24;
        let mut st = SHA256_IV;
        compress_block(&mut st, &blk);
        let mut hex = [0u8; 64];
        write_hex_state(&st, &mut hex);
        assert_eq!(
            core::str::from_utf8(&hex).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn solves_67_byte_challenge() {
        let data = b"IAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        assert_eq!(data.len(), 67);
        let (nonce, hex, digits, dlen) = solve_range(data, 12, 0, 1_000_000).unwrap();
        let hex_str = core::str::from_utf8(&hex).unwrap();
        assert!(hex_str.starts_with("000"), "got {hex_str}");
        assert_eq!(
            core::str::from_utf8(&digits[..dlen]).unwrap(),
            nonce.to_string()
        );
    }
}
