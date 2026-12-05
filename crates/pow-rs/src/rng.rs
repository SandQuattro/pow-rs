use std::cell::RefCell;

use rand_chacha::ChaCha12Rng;
use rand_core::{OsRng, RngCore, SeedableRng};

/// Re-seed thread-local CSPRNG from OS entropy periodically for defense-in-depth.
const RESEED_INTERVAL: u32 = 1 << 20;

struct LocalCsprng {
    rng: ChaCha12Rng,
    remaining: u32,
}

impl LocalCsprng {
    fn new() -> Self {
        Self {
            rng: ChaCha12Rng::from_rng(OsRng).expect("OS CSPRNG unavailable"),
            remaining: RESEED_INTERVAL,
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        if self.remaining == 0 {
            self.rng = ChaCha12Rng::from_rng(OsRng).expect("OS CSPRNG unavailable");
            self.remaining = RESEED_INTERVAL;
        }
        self.remaining -= 1;
        self.rng.next_u64()
    }
}

thread_local! {
    static CSPRNG: RefCell<LocalCsprng> = RefCell::new(LocalCsprng::new());
}

/// Generate a cryptographically secure 64-bit nonce without an OS syscall on the hot path.
#[inline]
pub fn next_nonce() -> u64 {
    CSPRNG.with(|cell| cell.borrow_mut().next_u64())
}

/// Generate a cryptographically secure 256-bit secret key directly from the OS CSPRNG.
pub fn generate_secret_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    key
}
