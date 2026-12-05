use thiserror::Error;

/// Errors returned by challenge generation, parsing, and verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PowError {
    #[error("secret key must not be empty")]
    EmptyKey,

    #[error("difficulty must be between 1 and 255 bits (or 1..=64 hex zeros)")]
    InvalidDifficulty,

    #[error("invalid challenge data encoding")]
    InvalidDataEncoding,

    #[error("invalid challenge data length (expected {expected} bytes, got {actual})")]
    InvalidDataLength { expected: usize, actual: usize },

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("MAC algorithm mismatch in challenge header")]
    MacAlgorithmMismatch,

    #[error("solution value exceeds maximum allowed length ({max} bytes)")]
    ValueTooLong { max: usize },

    #[error("invalid solution hash format (expected 64 lowercase/uppercase hex chars)")]
    InvalidHashFormat,

    #[error("challenge timestamp expired")]
    TimelimitExceeded,

    #[error("challenge timestamp is too far in the future")]
    TimestampInFuture,

    #[error("solution does not meet required difficulty ({required_bits} leading zero bits)")]
    DifficultyNotMet { required_bits: u8 },

    #[error("challenge difficulty ({actual_bits} bits) is below minimum required ({min_bits} bits)")]
    DifficultyTooLow { actual_bits: u8, min_bits: u8 },

    #[error("solution hash does not match computed SHA-256 digest")]
    InvalidHash,

    #[error("challenge MAC signature is invalid")]
    InvalidSignature,

    #[error("challenge nonce was already used (replay detected)")]
    ReplayDetected,

    #[error("invalid session token format or signature")]
    InvalidSessionToken,

    #[error("session token expired")]
    SessionExpired,
}
