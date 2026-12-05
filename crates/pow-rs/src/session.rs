use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use crate::error::PowError;
use crate::mac::{MacAlgorithm, MacEngine};
use crate::protocol::{Difficulty, HEADER_LEN, MAC_LEN, RAW_CHALLENGE_LEN};

/// Session protocol version stored in the high nibble of byte 0.
pub const SESSION_VERSION: u8 = 1;

/// Domain-separation prefix authenticated inside every session MAC so session tokens
/// can never collide with or be confused for PoW challenge tokens.
const SESSION_MAC_DOMAIN: &[u8] = b"pow-rs-session-v1:";

/// Encoded Base64URL (no padding) length of a v1 session token (50 raw bytes -> 67 ASCII bytes).
pub const ENCODED_SESSION_LEN: usize = 67;

/// A stateless, MAC-authenticated PoW session pass issued after solving a valid challenge.
///
/// Bound to client `context` (e.g. IP/subnet) so web clients do not have to burn CPU on
/// every page navigation or asset/API call while still requiring PoW to mint the pass.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SessionToken {
    /// 67-character Base64URL (no padding) signed session token.
    pub token: String,
    /// Expiration timestamp in Unix microseconds.
    pub expires_at_micros: i64,
    /// Difficulty of the PoW that earned this session pass.
    pub difficulty_bits: u8,
}

/// Verified metadata extracted from a valid [`SessionToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedSession {
    pub difficulty: Difficulty,
    pub expires_at_micros: i64,
    pub session_id: u64,
}

/// Encodes a stateless session token on the stack (50 raw bytes -> 67 ASCII Base64URL bytes).
///
/// Layout:
/// - byte 0:       `(SESSION_VERSION << 4) | mac_alg_id`
/// - byte 1:       `difficulty_bits`
/// - bytes 2..10:  `expires_at_micros` (i64 big-endian)
/// - bytes 10..18: `session_id` (u64 big-endian CSPRNG)
/// - bytes 18..50: 32-byte MAC over `(SESSION_MAC_DOMAIN || raw[0..18] || context)`
#[inline]
pub(crate) fn encode_session(
    mac: &MacEngine,
    difficulty: Difficulty,
    expires_at_micros: i64,
    session_id: u64,
    context: &[u8],
) -> [u8; ENCODED_SESSION_LEN] {
    let mut raw = [0u8; RAW_CHALLENGE_LEN];
    raw[0] = (SESSION_VERSION << 4) | (mac.algorithm().id() & 0x0f);
    raw[1] = difficulty.as_bits();
    raw[2..10].copy_from_slice(&expires_at_micros.to_be_bytes());
    raw[10..18].copy_from_slice(&session_id.to_be_bytes());

    let tag = mac.sign_domain(SESSION_MAC_DOMAIN, &raw[..HEADER_LEN], context);
    raw[HEADER_LEN..].copy_from_slice(&tag);

    let mut encoded = [0u8; ENCODED_SESSION_LEN];
    let written = URL_SAFE_NO_PAD
        .encode_slice(raw, &mut encoded)
        .expect("ENCODED_SESSION_LEN holds 50 base64url bytes");
    debug_assert_eq!(written, ENCODED_SESSION_LEN);
    encoded
}

/// Verifies a stateless session token completely on the stack with zero heap allocations.
#[inline]
pub(crate) fn verify_session(
    mac: &MacEngine,
    token: &str,
    context: &[u8],
    min_difficulty: Option<Difficulty>,
    now_micros: i64,
) -> Result<VerifiedSession, PowError> {
    let bytes = token.as_bytes();
    if bytes.len() != ENCODED_SESSION_LEN {
        return Err(PowError::InvalidSessionToken);
    }

    let mut raw = [0u8; RAW_CHALLENGE_LEN + 1];
    let decoded_len = URL_SAFE_NO_PAD
        .decode_slice(bytes, &mut raw)
        .map_err(|_| PowError::InvalidSessionToken)?;
    if decoded_len != RAW_CHALLENGE_LEN {
        return Err(PowError::InvalidSessionToken);
    }

    let version = raw[0] >> 4;
    if version != SESSION_VERSION {
        return Err(PowError::InvalidSessionToken);
    }

    let alg = MacAlgorithm::from_id(raw[0] & 0x0f).ok_or(PowError::InvalidSessionToken)?;
    if alg != mac.algorithm() {
        return Err(PowError::InvalidSessionToken);
    }

    let difficulty = Difficulty::bits(raw[1]).map_err(|_| PowError::InvalidSessionToken)?;
    let expires_at_micros = i64::from_be_bytes(raw[2..10].try_into().unwrap());
    let session_id = u64::from_be_bytes(raw[10..18].try_into().unwrap());

    // Fail-fast expiry check before MAC computation.
    if now_micros >= expires_at_micros {
        return Err(PowError::SessionExpired);
    }

    if let Some(min_diff) = min_difficulty {
        if difficulty.as_bits() < min_diff.as_bits() {
            return Err(PowError::DifficultyTooLow {
                actual_bits: difficulty.as_bits(),
                min_bits: min_diff.as_bits(),
            });
        }
    }

    let mut expected_mac = [0u8; MAC_LEN];
    expected_mac.copy_from_slice(&raw[HEADER_LEN..RAW_CHALLENGE_LEN]);

    if !mac.verify_domain(SESSION_MAC_DOMAIN, &raw[..HEADER_LEN], context, &expected_mac) {
        return Err(PowError::InvalidSessionToken);
    }

    Ok(VerifiedSession {
        difficulty,
        expires_at_micros,
        session_id,
    })
}
