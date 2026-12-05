# pow-rs (v2)

Ultra-fast, zero-allocation Anti-DDoS Proof-of-Work library, WebAssembly midstate solver, and Axum HTTP server/middleware in Rust — redesigned from [1905/powjabbar](https://github.com/1905/powjabbar) with major performance and security upgrades.

## What Was Improved Over Go `powjabbar` v1

### Security & Protocol Fixes (v2)
- **Closes critical difficulty-downgrade bypass:** In Go v1, byte 0 (`difficulty`) was *not* covered by the HMAC, allowing attackers to downgrade difficulty `6` → `0` or `1` without invalidating the signature. In v2, the entire 18-byte header (`version | mac_alg | difficulty_bits | timestamp | nonce`) plus optional request `context` is authenticated.
- **No remote DoS panics or giant-input hashing:** Bounded `value` length (default 64 bytes), strict fixed-length Base64URL (67 chars) and hex (64 chars) validation, and zero slice-index panics.
- **Post-quantum symmetric MACs:**
  - `MacAlgorithm::Blake3` (default): 256-bit derived key, 1 compression (~25 ns), 128-bit post-quantum security against Grover.
  - `MacAlgorithm::HmacSha512`: precomputed HMAC-SHA512 midstates (512-bit internal state).
  - `MacAlgorithm::HmacSha256`: precomputed HMAC-SHA256 midstates (~2x fewer compressions than Go `crypto/hmac`).
- **Bit-granular difficulty (`1..=255` bits):** Smooth 2× scaling per bit instead of coarse 16× hex-nibble cliffs, alongside `EASY` (16 bits / `"0000"`), `MEDIUM` (20 bits), and `HARD` (24 bits).
- **Timestamp + future clock-skew protection** checked *before* any cryptographic work.
- **Zero-overhead Context Binding:** Bind a challenge to client IP, route, or session inside the MAC at 0 extra bytes on the wire.
- **Bounded Anti-Replay Cache (`ReplayGuard`):** Optional fixed-memory, 64-shard 4-way set-associative cache (1 CPU cache line per lookup, zero allocations per op, immune to OOM floods).

### Performance Architecture
- **0 heap allocations on `verify_solution` / `verify_proof`** (vs 16 allocs / 1,016 B/op in Go).
- **Thread-local ChaCha12 CSPRNG** seeded from OS entropy (eliminates `getrandom` syscall on every challenge).
- **SHA-256 midstate solver (Native + WASM):** Pre-compresses the constant 64-byte challenge prefix *once*; every candidate nonce runs 1 SHA-256 block compression with a single `lzcnt` check and zero allocations in the inner loop.
- **23 KB standalone `.wasm` browser solver** (zero dependencies, no `wasm-pack` needed) with optimized pure-JS WebCrypto fallback.

## Wire Format (v2 — 50 bytes raw / 67 chars Base64URL no-pad)

```text
Offset  Size  Field
------  ----  --------------------------------------------------------
0       1     (version=2 << 4) | mac_alg_id   (0=BLAKE3, 1=SHA512, 2=SHA256)
1       1     difficulty_bits                 (1..=255 leading zero bits)
2..10   8     timestamp_micros                (i64 big-endian Unix µs)
10..18  8     nonce                           (u64 CSPRNG)
18..50  32    mac                             MAC(key, raw[0..18] || context)
```

## Head-to-Head Benchmarks (Intel Core i5-12400, Linux x86_64)

Measured with `./bench-vs-go/run_comparison.sh` against upstream `github.com/1905/powjabbar` on the same machine:

| Benchmark | Go `1905/powjabbar` | Rust `pow-rs` v2 | Speedup | Allocs (Go → Rust) |
|---|---:|---:|---:|---:|
| **GenerateChallenge** | 1,304 ns/op (800 B) | **127.15 ns/op** (BLAKE3) / **111.82 ns/op** (stack) | **10.3× – 11.7×** | 13 → **0–1** |
| **GenerateChallenge (HMAC-SHA256)** | 1,304 ns/op | **167.14 ns/op** | **7.8×** | 13 → **1** |
| **VerifySolution (Valid)** | 1,940 ns/op (1,016 B) | **253.84 ns/op** (BLAKE3+hash) / **212.83 ns/op** (proof) | **7.6× – 9.1×** | 16 → **0** |
| **VerifySolution (Valid, HMAC-SHA256)** | 1,940 ns/op | **300.16 ns/op** | **6.5×** | 16 → **0** |
| **Reject Garbage DDoS** | 183.4 ns/op (80 B) | **17.80 ns/op** | **10.3×** | 3 → **0** |
| **Reject Expired** | 1,784 ns/op (1,016 B) | **44.11 ns/op** | **40.4×** | 16 → **0** |
| **Reject Tampered MAC** | 1,789 ns/op (1,016 B) | **162.55 ns/op** | **11.0×** | 16 → **0** |
| **Reject Anti-Replay Hit** | *(vulnerable)* | **169.28 ns/op** | — | **0** |
| **Solve 16-bit (1 thread)** | 122.28 ms/op (72.9 MB) | **2.12 ms/op** (21.74 MH/s) | **57.7×** | 1.4M → **0** |
| **Solve 20-bit (12 threads)** | ~1,950 ms est. | **5.74 ms/op** (170.97 MH/s) | **>300×** | **0** |
| **Browser Solver 16-bit (WASM vs JS)** | 350.73 ms (WebCrypto) | **8.03 ms** (23 KB WASM midstate) | **43.7×** | — |

## Workspace Structure

- `crates/pow-rs` — Core library (`PowEngine`, `Difficulty`, `MacAlgorithm`, `ReplayGuard`, midstate solvers, Criterion benchmarks).
- `crates/pow-wasm` — Zero-dependency Rust WASM SHA-256 midstate solver (`pow_wasm.wasm`, 23 KB).
- `crates/pow-server` — Axum HTTP server with `/challenge`, `/solution`, reusable `require_pow` middleware on `/api/protected`, and interactive JS/WASM demo UI.
- `bench-vs-go` — Reproducible Go vs Rust benchmark comparison suite.

## Quick Start

```bash
# Run all unit & HTTP integration tests
make test

# Build stripped 23 KB WASM solver into crates/pow-server/static/
make wasm

# Run Axum HTTP server + interactive WASM/JS demo at http://127.0.0.1:8080
make server

# Run head-to-head Go vs Rust benchmarks
make bench-vs-go

# Run Criterion benchmarks
make bench
```

## Library Usage

```rust
use std::time::Duration;
use pow_rs::{Difficulty, MacAlgorithm, PowEngine, solve_challenge};

let pow = PowEngine::builder(b"32-byte-secret-key-in-production")
    .mac_algorithm(MacAlgorithm::Blake3)
    .with_default_replay_guard()
    .build()?;

// Bind challenge to client IP / endpoint at zero wire overhead
let ctx = b"203.0.113.10:/api/login";
let challenge = pow.generate_challenge_with_context(Difficulty::bits(18)?, ctx);

// Client solves PoW (native, parallel, WASM, or JS)
let sol = solve_challenge(&challenge.data, Difficulty::bits(18)?);

// Server verifies with zero heap allocations
let verified = pow.verify_solution_with_context(
    &sol.data,
    &sol.value,
    &sol.hash,
    Duration::from_secs(30),
    ctx,
)?;
```
