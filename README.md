# pow-rs

Ultra-fast, zero-allocation Anti-DDoS Proof-of-Work library, WebAssembly midstate solver, and Axum HTTP server/middleware in Rust — highly inspired by [1905/powjabbar](https://github.com/1905/powjabbar) with major performance and security upgrades.

## What Was Improved Over Go `POW` v1

### Security & Protocol Fixes (v2)
- **Closes critical difficulty-downgrade bypass:** In Go v1, byte 0 (`difficulty`) was *not* covered by the HMAC, allowing attackers to downgrade difficulty `6` → `0` or `1` without invalidating the signature. In v2, the entire 18-byte header (`version | mac_alg | difficulty_bits | timestamp | nonce`) plus optional request `context` is authenticated.
- **No remote DoS panics or giant-input hashing:** Bounded `value` length (default 64 bytes), strict fixed-length Base64URL (67 chars) and hex (64 chars) validation, and zero slice-index panics.
- **Post-quantum symmetric MACs:**
  - `MacAlgorithm::Blake3` (default): 256-bit derived key, 1 compression (~25 ns), 128-bit post-quantum security against Grover.
  - `MacAlgorithm::HmacSha512`: precomputed HMAC-SHA512 midstates (512-bit internal state).
  - `MacAlgorithm::HmacSha256`: precomputed HMAC-SHA256 midstates (~2x fewer compressions than Go `crypto/hmac`).
- **Bit-granular difficulty (`1..=255` bits):** Smooth 2× scaling per bit instead of coarse 16× hex-nibble cliffs, alongside `EASY` (16 bits / `"0000"`), `MEDIUM` (20 bits), and `HARD` (24 bits).
- **Timestamp + future clock-skew protection** checked *before* any cryptographic work.
- **Zero-overhead Context Binding:** Bind a challenge to client IP (or IPv6 `/64` prefix) and target route inside the MAC at 0 extra bytes on the wire.
- **Server-enforced Minimum Difficulty & Adaptive Scaling (`AdaptiveDifficulty`):** Rejects client downgrade attempts (`?bits=4`) fail-fast before any crypto, automatically scales difficulty up logarithmically under request spikes, and tracks a grace window so legitimate in-flight solutions succeed.
- **Pluggable Anti-Replay (`ReplayStore` + `ReplayGuard`):** Built-in fixed-memory 64-shard 4-way set-associative cache (1 CPU cache line per lookup, zero allocations, live-eviction counter + `recommended_capacity` helper) plus a `ReplayStore` trait for distributed Redis/Valkey backends in multi-replica deployments.
- **Stateless IP-bound PoW Session Passes (`SessionToken`):** Domain-separated MAC-signed session tokens (`POST /session` → `HttpOnly` cookie, ~50 ns verification) so web clients solve PoW once per session while sensitive routes (`/api/protected`) still enforce strict per-request PoW.
- **Hardened Axum Server (`pow-server`):** Bounded fixed-memory per-IP token-bucket rate limiter on `/challenge`, `/solution`, and `/session`; opt-in proxy header trust (`POW_TRUST_PROXY_HEADERS`); 4 KB request body cap; OS CSPRNG dev keys with strict 32-byte key enforcement in `POW_ENV=production`.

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

### Live HTTP Flood Benchmarks (96 concurrent workers, 8 s, localhost)

| Scenario | Upstream Go (`net/http`) | Rust `pow-server` (Axum, optimized) | Server CPU / req |
|---|---:|---:|---:|
| **`GET /challenge` flood** (4M rotating IPs) | 128,910 req/s (37.4 s CPU) | **194,589 req/s** (**15.6 s CPU**: 7.1 s user / 8.4 s sys) | **9.99 µs** vs 36.3 µs (**3.6× less CPU**) |
| **`GET /api/protected` blind flood** (no PoW → `403`) | — | **307,583 req/s** (**21.3 s CPU**: 8.6 s user / 12.8 s sys) | **8.62 µs** (3.46 µs user / 5.16 µs kernel) |

> **Why Rust vs. Go looks like 10× in micro-benchmarks and ~1.5–3.6× over HTTP:**
> - **Security comes from the v2 protocol & server architecture** (authenticated header, fail-fast timestamp/floor checks, IP+route binding, bounded rate limiter, adaptive difficulty, anti-replay) — not the language alone.
> - **Over HTTP, Amdahl's law dominates:** once PoW verification is ~0.25 µs and `/challenge` handler logic adds only ~1.1 µs over a bare `403`, **54–60% of server CPU is the Linux TCP stack** (`sys`), not application code. (An optimized Go server without per-request logging/reflection would close part of the gap to ~1.5–2× CPU/req.)
> - **Where Rust pays off under DDoS:** ~1.5–3.6× lower CPU per request, flat memory with zero GC pauses under garbage floods, and a **23 KB zero-dependency WASM solver** shipped from the same codebase.

## Workspace Structure

- `crates/pow-rs` — Core library (`PowEngine`, `Difficulty`, `AdaptiveDifficulty`, `MacAlgorithm`, `ReplayGuard`, `ReplayStore`, `SessionToken`, midstate solvers, Criterion benchmarks).
- `crates/pow-wasm` — Zero-dependency Rust WASM SHA-256 midstate solver (`pow_wasm.wasm`, 23 KB).
- `crates/pow-server` — Hardened Axum HTTP server with bounded per-IP rate limiting on `/challenge`, `/solution`, `/session`, `/status`, strict `require_pow` middleware on `/api/protected`, session-aware `require_pow_or_session` middleware on `/api/web`, and interactive JS/WASM demo UI.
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
use pow_rs::{
    AdaptiveConfig, AdaptiveDifficulty, Difficulty, MacAlgorithm, PowEngine, ReplayGuard,
    solve_challenge,
};

let timelimit = Duration::from_secs(30);
let replay_cap = ReplayGuard::recommended_capacity(2_000, timelimit);

let pow = PowEngine::builder(b"32-byte-secret-key-in-production")
    .mac_algorithm(MacAlgorithm::Blake3)
    .min_difficulty(Difficulty::EASY) // engine-wide floor (16 bits)
    .with_replay_guard(std::sync::Arc::new(ReplayGuard::with_capacity(replay_cap)))
    .build()?;

// Adaptive controller scales difficulty smoothly under traffic spikes
let adaptive = AdaptiveDifficulty::new(AdaptiveConfig {
    base_bits: 16,
    max_bits: 22,
    threshold_rps: 25,
    window: Duration::from_secs(10),
    grace_period: timelimit,
});

// Bind challenge to client IP (or IPv6 /64) + target route at zero wire overhead
let ctx = b"203.0.113.10|/api/login";
let diff = adaptive.record_and_issue();
let challenge = pow.generate_challenge_with_context(diff, ctx);

// Client solves PoW (native, parallel, WASM, or JS)
let sol = solve_challenge(&challenge.data, diff);

// Server verifies strictly with zero heap allocations
let verified = pow.verify_solution_strict(
    &sol.data,
    &sol.value,
    &sol.hash,
    timelimit,
    ctx,
    adaptive.min_accepted_difficulty(),
)?;

// Optional: exchange a solved PoW for a stateless, IP-bound session token (~50 ns verify)
let session = pow.issue_session_token(&verified, Duration::from_secs(300), b"203.0.113.10");
let _ok = pow.verify_session_token(&session.token, b"203.0.113.10", Some(Difficulty::EASY))?;
```

## HTTP Server Endpoints & Configuration (`pow-server`)

### Endpoints

| Method & Path | Protection | Purpose |
|---|---|---|
| `GET /challenge?scope=/api/protected` | Bounded per-IP rate limit | Issues a server-dictated adaptive challenge bound to `client_ip\|scope`. Rejects any downgrade attempt (`?bits < required`) with `400`. |
| `POST /solution` | Bounded per-IP rate limit | Verifies a `{ data, value, hash?, scope? }` submission strictly against `client_ip\|scope` and `min_accepted_difficulty`. |
| `POST /session` | Bounded per-IP rate limit | Exchanges a `/session`-scoped PoW for a stateless signed `HttpOnly; SameSite=Lax` `pow_session` cookie bound to the client IP / `/64`. |
| `GET /api/protected` | `require_pow` middleware | Strict per-request PoW (ideal for login, registration, search, or expensive APIs). |
| `GET /api/web` | `require_pow_or_session` middleware | Accepts a valid IP-bound `pow_session` cookie (~50 ns) or a fresh per-request PoW. |
| `GET /status` | — | Live adaptive difficulty snapshot (`current_bits`, `min_accepted_bits`, `estimated_rps`) and `ReplayGuard` capacity / `replay_live_evictions`. |

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `POW_ENV` | `development` | Set to `production` to enforce a ≥ 32-byte `POW_SECRET_KEY` and `Secure` cookies by default. |
| `POW_SECRET_KEY` | *(ephemeral CSPRNG in dev)* | Secret MAC key (**required**, ≥ 32 bytes when `POW_ENV=production`). |
| `POW_MAC_ALG` | `blake3` | `blake3`, `hmac-sha512`, or `hmac-sha256`. |
| `POW_LISTEN_ADDR` | `127.0.0.1:8080` | Bind address (`host:port`). |
| `POW_BASE_BITS` / `POW_MAX_BITS` | `16` / `22` | Adaptive difficulty bounds (leading zero bits). |
| `POW_ADAPTIVE_THRESHOLD_RPS` | `25` | Challenge RPS above which difficulty increases (+1 bit per 2× RPS). |
| `POW_CHALLENGE_BURST` / `POW_CHALLENGE_RPS` | `20` / `5` | Per-IP token-bucket rate limit for `/challenge`, `/solution`, `/session`. |
| `POW_TIMELIMIT_SECS` | `30` | Challenge validity TTL and adaptive grace window. |
| `POW_SESSION_TTL_SECS` | `300` | Stateless `pow_session` cookie lifetime. |
| `POW_REPLAY_PEAK_RPS` | `2000` | Peak valid RPS used to size `ReplayGuard` (`2× peak × TTL`). |
| `POW_TRUST_PROXY_HEADERS` | `false` | Enable **only** behind a trusted reverse proxy that sets `X-Real-IP` / appends `X-Forwarded-For`. |
| `POW_COOKIE_SECURE` | `true` in prod, `false` in dev | Adds `; Secure` to `pow_session` cookies. |

## Live Attack Harness

`bench-vs-go/attacker` is a self-contained Go load/attack generator that drives the real HTTP surface
(including SHA-256 solving) and spoofs client IPs through `X-Real-IP`:

```bash
cd bench-vs-go && go build -o /tmp/pow-attack ./attacker

# server must trust proxy headers so each simulated bot gets its own identity
POW_TRUST_PROXY_HEADERS=true ./target/release/pow-server &

/tmp/pow-attack -mode blind      -workers 128 -duration 10s   # /api/protected with no PoW
/tmp/pow-attack -mode challenge  -workers 96  -duration 10s   # /challenge from rotating IPs
/tmp/pow-attack -mode ratelimit  -workers 32  -duration 10s   # one IP, measures burst + 5 req/s refill
/tmp/pow-attack -mode solve      -workers 64  -duration 30s   # challenge -> solve -> /api/protected
/tmp/pow-attack -mode prepared   -n 5000 -workers 48          # pre-solved wave, isolates verify capacity
/tmp/pow-attack -mode session    -workers 128 -duration 10s   # one session PoW -> /api/web flood
/tmp/pow-attack -mode replay     -n 10                        # reuse one solution
/tmp/pow-attack -mode cross                                   # wrong IP / wrong route checks
```

Measured on a 12-vCPU Linux box with client and server sharing the same CPU (so these are conservative):

| Scenario | Throughput | Notes |
|---|---:|---|
| Unsolved flood on `/api/protected` | **~324k req/s** | all 403, ~3 server cores, ~10 µs CPU/request |
| `/challenge` flood, rotating IPs | **~211k req/s** | adaptive difficulty stepped 16 → 22 bits |
| `/challenge`, single IP | **70 accepted / 10 s** | burst 20 + 5 req/s refill, rest instant 429 |
| Full challenge → solve → verify | **~200 req/s per client node** | CPU-bound in the *client*, server used 0.34 s CPU / 10 s |
| Pre-solved wave (5000 distinct PoW) | **~173k req/s** | server verify 1.0 µs avg, 5 000 × 200 OK in 29 ms |
| `/api/web` with one session PoW | **~314k req/s** | 3.16M requests from a single solved challenge |
| Replay one solution ×10 | **1 × 200, 9 × 403** | atomic nonce commit |
| Cross-IP / cross-route solution | **403** | context binding inside the MAC |

## Threat Model & Layered DDoS Defense

Proof-of-Work is an **L7 application-layer barrier**, not a standalone network DDoS shield:
- Pair `pow-rs` with L3/L4 and edge protections (Cloudflare / DDoS-Guard / XDP / Nginx `limit_req`) to absorb volumetric UDP/SYN/TLS connection floods before traffic reaches the application.
- For multi-replica deployments without sticky IP routing, implement the [`ReplayStore`](crates/pow-rs/src/replay.rs) trait backed by Redis/Valkey (`SET NX PX`) so spent challenge nonces cannot be replayed across replicas, and monitor `replay_live_evictions` on `/status` for single-node sizing.
