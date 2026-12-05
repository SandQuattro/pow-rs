use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Symmetric MAC algorithm used to authenticate v2 challenges.
///
/// All options use symmetric primitives and are post-quantum resistant:
/// - [`MacAlgorithm::Blake3`] (default): fastest (~25 ns), 256-bit derived key,
///   128-bit post-quantum security against Grover's algorithm.
/// - [`MacAlgorithm::HmacSha512`]: precomputed HMAC-SHA512 midstates (512-bit internal
///   state, truncated to 32-byte wire tag), NIST FIPS-style with maximum key margin.
/// - [`MacAlgorithm::HmacSha256`]: precomputed HMAC-SHA256 midstates (~2x fewer
///   compressions than standard uncached HMAC-SHA256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum MacAlgorithm {
    #[default]
    Blake3 = 0,
    HmacSha512 = 1,
    HmacSha256 = 2,
}

impl MacAlgorithm {
    #[inline]
    pub const fn id(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            0 => Some(Self::Blake3),
            1 => Some(Self::HmacSha512),
            2 => Some(Self::HmacSha256),
            _ => None,
        }
    }
}

const BLAKE3_KEY_CONTEXT: &str = "pow-rs v2 challenge mac key 2026";

/// Precomputed, zero-allocation MAC engine.
#[derive(Clone)]
pub(crate) enum MacEngine {
    Blake3(Blake3Engine),
    HmacSha512(Box<HmacSha512Engine>),
    HmacSha256(Box<HmacSha256Engine>),
}

#[derive(Clone)]
pub(crate) struct Blake3Engine {
    key: [u8; 32],
}

impl Drop for Blake3Engine {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Precomputed HMAC-SHA256 inner/outer SHA-256 states after absorbing `key ^ ipad` and `key ^ opad`.
#[derive(Clone)]
pub(crate) struct HmacSha256Engine {
    inner: Sha256,
    outer: Sha256,
}

/// Precomputed HMAC-SHA512 inner/outer SHA-512 states after absorbing `key ^ ipad` and `key ^ opad`.
#[derive(Clone)]
pub(crate) struct HmacSha512Engine {
    inner: Sha512,
    outer: Sha512,
}

impl MacEngine {
    pub(crate) fn new(algorithm: MacAlgorithm, secret_key: &[u8]) -> Self {
        match algorithm {
            MacAlgorithm::Blake3 => {
                let derived = blake3::derive_key(BLAKE3_KEY_CONTEXT, secret_key);
                Self::Blake3(Blake3Engine { key: derived })
            }
            MacAlgorithm::HmacSha256 => {
                let mut block = [0u8; 64];
                if secret_key.len() > 64 {
                    let hashed = Sha256::digest(secret_key);
                    block[..32].copy_from_slice(&hashed);
                } else {
                    block[..secret_key.len()].copy_from_slice(secret_key);
                }

                let mut ipad = [0x36u8; 64];
                let mut opad = [0x5cu8; 64];
                for i in 0..64 {
                    ipad[i] ^= block[i];
                    opad[i] ^= block[i];
                }

                let mut inner = Sha256::new();
                inner.update(ipad);
                let mut outer = Sha256::new();
                outer.update(opad);

                block.zeroize();
                ipad.zeroize();
                opad.zeroize();

                Self::HmacSha256(Box::new(HmacSha256Engine { inner, outer }))
            }
            MacAlgorithm::HmacSha512 => {
                let mut block = [0u8; 128];
                if secret_key.len() > 128 {
                    let hashed = Sha512::digest(secret_key);
                    block[..64].copy_from_slice(&hashed);
                } else {
                    block[..secret_key.len()].copy_from_slice(secret_key);
                }

                let mut ipad = [0x36u8; 128];
                let mut opad = [0x5cu8; 128];
                for i in 0..128 {
                    ipad[i] ^= block[i];
                    opad[i] ^= block[i];
                }

                let mut inner = Sha512::new();
                inner.update(ipad);
                let mut outer = Sha512::new();
                outer.update(opad);

                block.zeroize();
                ipad.zeroize();
                opad.zeroize();

                Self::HmacSha512(Box::new(HmacSha512Engine { inner, outer }))
            }
        }
    }

    #[inline]
    pub(crate) const fn algorithm(&self) -> MacAlgorithm {
        match self {
            Self::Blake3(_) => MacAlgorithm::Blake3,
            Self::HmacSha512(_) => MacAlgorithm::HmacSha512,
            Self::HmacSha256(_) => MacAlgorithm::HmacSha256,
        }
    }

    /// Computes a 32-byte MAC over fixed-size `header` + optional `context` with zero heap allocations.
    #[inline]
    pub(crate) fn sign(&self, header: &[u8; 18], context: &[u8]) -> [u8; 32] {
        match self {
            Self::Blake3(engine) => {
                if context.is_empty() {
                    *blake3::keyed_hash(&engine.key, header).as_bytes()
                } else {
                    let mut hasher = blake3::Hasher::new_keyed(&engine.key);
                    hasher.update(header);
                    hasher.update(context);
                    *hasher.finalize().as_bytes()
                }
            }
            Self::HmacSha256(engine) => {
                let mut inner = engine.inner.clone();
                inner.update(header);
                if !context.is_empty() {
                    inner.update(context);
                }
                let inner_digest = inner.finalize();

                let mut outer = engine.outer.clone();
                outer.update(inner_digest);
                outer.finalize().into()
            }
            Self::HmacSha512(engine) => {
                let mut inner = engine.inner.clone();
                inner.update(header);
                if !context.is_empty() {
                    inner.update(context);
                }
                let inner_digest = inner.finalize();

                let mut outer = engine.outer.clone();
                outer.update(inner_digest);
                let full = outer.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&full[..32]);
                out
            }
        }
    }

    /// Computes a domain-separated 32-byte MAC over `(domain || body || context)` with zero heap allocations.
    #[inline]
    pub(crate) fn sign_domain(&self, domain: &[u8], body: &[u8], context: &[u8]) -> [u8; 32] {
        match self {
            Self::Blake3(engine) => {
                let mut hasher = blake3::Hasher::new_keyed(&engine.key);
                hasher.update(domain);
                hasher.update(body);
                if !context.is_empty() {
                    hasher.update(context);
                }
                *hasher.finalize().as_bytes()
            }
            Self::HmacSha256(engine) => {
                let mut inner = engine.inner.clone();
                inner.update(domain);
                inner.update(body);
                if !context.is_empty() {
                    inner.update(context);
                }
                let inner_digest = inner.finalize();

                let mut outer = engine.outer.clone();
                outer.update(inner_digest);
                outer.finalize().into()
            }
            Self::HmacSha512(engine) => {
                let mut inner = engine.inner.clone();
                inner.update(domain);
                inner.update(body);
                if !context.is_empty() {
                    inner.update(context);
                }
                let inner_digest = inner.finalize();

                let mut outer = engine.outer.clone();
                outer.update(inner_digest);
                let full = outer.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&full[..32]);
                out
            }
        }
    }

    /// Constant-time MAC verification.
    #[inline]
    pub(crate) fn verify(&self, header: &[u8; 18], context: &[u8], expected: &[u8; 32]) -> bool {
        let computed = self.sign(header, context);
        bool::from(computed.ct_eq(expected))
    }

    /// Constant-time domain-separated MAC verification.
    #[inline]
    pub(crate) fn verify_domain(
        &self,
        domain: &[u8],
        body: &[u8],
        context: &[u8],
        expected: &[u8; 32],
    ) -> bool {
        let computed = self.sign_domain(domain, body, context);
        bool::from(computed.ct_eq(expected))
    }
}
