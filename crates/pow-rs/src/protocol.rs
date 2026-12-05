use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::PowError;
use crate::mac::MacAlgorithm;

/// Protocol version stored in the high nibble of byte 0.
pub const PROTOCOL_VERSION: u8 = 2;

/// Header layout:
/// - byte 0:     `(version << 4) | mac_alg_id`
/// - byte 1:     `difficulty_bits` (1..=255)
/// - bytes 2..10:  `timestamp_micros` (i64 big-endian)
/// - bytes 10..18: `nonce` (u64 big-endian)
pub const HEADER_LEN: usize = 18;

/// MAC length in bytes (256-bit tag).
pub const MAC_LEN: usize = 32;

/// Raw binary challenge payload length (50 bytes).
pub const RAW_CHALLENGE_LEN: usize = HEADER_LEN + MAC_LEN;

/// Base64URL (no padding) encoded challenge length (`ceil(50 * 4 / 3) = 67` ASCII bytes).
pub const ENCODED_CHALLENGE_LEN: usize = 67;

/// Bit-granular Proof-of-Work difficulty (1..=255 leading zero bits in the SHA-256 digest).
///
/// Unlike v1's hex-nibble difficulty (where each +1 step jumps 16x), bit-granular difficulty
/// lets you scale work smoothly in 2x steps (e.g. 16, 17, 18, 19, 20 bits).
/// Every multiple of 4 bits corresponds directly to `bits / 4` leading `'0'` hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Difficulty(u8);

impl Difficulty {
    /// 16 leading zero bits (4 hex zeros, ~65,536 hashes avg, ~1–5 ms in WASM).
    pub const EASY: Self = Self(16);
    /// 20 leading zero bits (5 hex zeros, ~1,048,576 hashes avg, ~15–60 ms in WASM).
    pub const MEDIUM: Self = Self(20);
    /// 24 leading zero bits (6 hex zeros, ~16,777,216 hashes avg, ~0.3–1.5 s in WASM).
    pub const HARD: Self = Self(24);

    /// Creates a difficulty specified in leading zero **bits** (`1..=255`).
    #[inline]
    pub const fn bits(bits: u8) -> Result<Self, PowError> {
        if bits == 0 {
            Err(PowError::InvalidDifficulty)
        } else {
            Ok(Self(bits))
        }
    }

    /// Creates a difficulty specified in leading zero **hex characters** (`1..=63`, each = 4 bits).
    #[inline]
    pub const fn hex_zeros(hex_zeros: u8) -> Result<Self, PowError> {
        if hex_zeros == 0 || hex_zeros > 63 {
            Err(PowError::InvalidDifficulty)
        } else {
            Ok(Self(hex_zeros * 4))
        }
    }

    /// Number of required leading zero bits (`1..=255`).
    #[inline]
    pub const fn as_bits(self) -> u8 {
        self.0
    }

    /// Number of full leading `'0'` hex characters (`bits / 4`).
    #[inline]
    pub const fn full_hex_zeros(self) -> u8 {
        self.0 / 4
    }

    /// Optional hex criteria string (e.g. `"0000"` for 16 bits) when `bits % 4 == 0`.
    pub fn hex_criteria(self) -> Option<String> {
        if self.0.is_multiple_of(4) {
            Some("0".repeat((self.0 / 4) as usize))
        } else {
            None
        }
    }
}

/// Decoded challenge payload (stack-allocated, zero heap allocations).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedChallenge {
    pub mac_algorithm: MacAlgorithm,
    pub difficulty: Difficulty,
    pub timestamp_micros: i64,
    pub nonce: u64,
    pub header: [u8; HEADER_LEN],
    pub mac: [u8; MAC_LEN],
}

/// Encodes a v2 challenge payload into a stack-allocated 67-byte Base64URL buffer.
#[inline]
pub(crate) fn encode_raw(
    mac_algorithm: MacAlgorithm,
    difficulty: Difficulty,
    timestamp_micros: i64,
    nonce: u64,
    sign_fn: impl FnOnce(&[u8; HEADER_LEN]) -> [u8; MAC_LEN],
) -> [u8; ENCODED_CHALLENGE_LEN] {
    let mut raw = [0u8; RAW_CHALLENGE_LEN];

    raw[0] = (PROTOCOL_VERSION << 4) | (mac_algorithm.id() & 0x0f);
    raw[1] = difficulty.as_bits();
    raw[2..10].copy_from_slice(&timestamp_micros.to_be_bytes());
    raw[10..18].copy_from_slice(&nonce.to_be_bytes());

    let header: &[u8; HEADER_LEN] = raw[..HEADER_LEN]
        .try_into()
        .expect("HEADER_LEN slice matches array size");
    let mac = sign_fn(header);
    raw[HEADER_LEN..].copy_from_slice(&mac);

    let mut encoded = [0u8; ENCODED_CHALLENGE_LEN];
    let written = URL_SAFE_NO_PAD
        .encode_slice(raw, &mut encoded)
        .expect("ENCODED_CHALLENGE_LEN holds 50 base64url bytes");
    debug_assert_eq!(written, ENCODED_CHALLENGE_LEN);
    encoded
}

/// Decodes a 67-byte Base64URL challenge string completely on the stack.
#[inline]
pub(crate) fn decode_raw(data: &str) -> Result<ParsedChallenge, PowError> {
    let bytes = data.as_bytes();
    if bytes.len() != ENCODED_CHALLENGE_LEN {
        return Err(PowError::InvalidDataLength {
            expected: ENCODED_CHALLENGE_LEN,
            actual: bytes.len(),
        });
    }

    // base64::decode_slice requires output buffer >= ceil(len / 4) * 3 = 51 bytes on some versions;
    // allocating 51 bytes on stack is free and guarantees no OutputSliceTooSmall error.
    let mut raw = [0u8; RAW_CHALLENGE_LEN + 1];
    let decoded_len = URL_SAFE_NO_PAD
        .decode_slice(bytes, &mut raw)
        .map_err(|_| PowError::InvalidDataEncoding)?;
    if decoded_len != RAW_CHALLENGE_LEN {
        return Err(PowError::InvalidDataLength {
            expected: RAW_CHALLENGE_LEN,
            actual: decoded_len,
        });
    }

    let version = raw[0] >> 4;
    if version != PROTOCOL_VERSION {
        return Err(PowError::UnsupportedVersion(version));
    }

    let mac_algorithm =
        MacAlgorithm::from_id(raw[0] & 0x0f).ok_or(PowError::MacAlgorithmMismatch)?;
    let difficulty = Difficulty::bits(raw[1])?;
    let timestamp_micros = i64::from_be_bytes(raw[2..10].try_into().unwrap());
    let nonce = u64::from_be_bytes(raw[10..18].try_into().unwrap());

    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);

    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&raw[HEADER_LEN..RAW_CHALLENGE_LEN]);

    Ok(ParsedChallenge {
        mac_algorithm,
        difficulty,
        timestamp_micros,
        nonce,
        header,
        mac,
    })
}
