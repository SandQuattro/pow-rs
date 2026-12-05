use sha2::{Digest, Sha256};

use crate::error::PowError;

/// Checks whether a 32-byte SHA-256 digest starts with at least `bits` leading zero bits.
#[inline]
pub fn has_leading_zero_bits(digest: &[u8; 32], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;

    let mut i = 0;
    while i < full_bytes {
        if digest[i] != 0 {
            return false;
        }
        i += 1;
    }

    if rem_bits == 0 {
        return true;
    }

    let mask = 0xFFu8 << (8 - rem_bits);
    (digest[full_bytes] & mask) == 0
}

/// Decodes a 64-char ASCII hex string into `[u8; 32]` completely on the stack.
#[inline]
pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], PowError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(PowError::InvalidHashFormat);
    }

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or(PowError::InvalidHashFormat)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(PowError::InvalidHashFormat)?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Ok(out)
}

/// Encodes `[u8; 32]` into a lowercase 64-char hex string.
pub fn encode_hex_32(digest: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        let b = digest[i];
        buf[i * 2] = LUT[(b >> 4) as usize];
        buf[i * 2 + 1] = LUT[(b & 0x0f) as usize];
        i += 1;
    }
    // SAFETY: `buf` contains exclusively ASCII bytes from `LUT`.
    unsafe { String::from_utf8_unchecked(buf.to_vec()) }
}

#[inline(always)]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Computes `SHA-256(data || value)` with zero heap allocations.
#[inline]
pub fn sha256_pair(data: &str, value: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data.as_bytes());
    hasher.update(value.as_bytes());
    hasher.finalize().into()
}
