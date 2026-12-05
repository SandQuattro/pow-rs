use std::time::{Duration, Instant};

use pow_rs::{
    solve_challenge, solve_challenge_parallel, Difficulty, MacAlgorithm, PowEngine,
};

fn measure<F: FnMut()>(name: &str, iters: u64, mut f: F) {
    // Warmup
    for _ in 0..(iters / 10).max(10) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    println!("{name:<42} {ns_per_op:>10.2} ns/op  ({iters} iters)");
}

fn main() {
    let key = b"super-secret-32-byte-benchmark-key!!";
    let ttl = Duration::from_secs(60);

    let pow_b3 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::Blake3)
        .build()
        .unwrap();
    let pow_h256 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .build()
        .unwrap();
    let pow_h512 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha512)
        .build()
        .unwrap();
    let pow_replay = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::Blake3)
        .with_default_replay_guard()
        .build()
        .unwrap();

    let ch_b3 = pow_b3.generate_challenge(Difficulty::EASY);
    let sol_b3 = solve_challenge(&ch_b3.data, Difficulty::EASY);

    let ch_h256 = pow_h256.generate_challenge(Difficulty::EASY);
    let sol_h256 = solve_challenge(&ch_h256.data, Difficulty::EASY);

    let ch_h512 = pow_h512.generate_challenge(Difficulty::EASY);
    let sol_h512 = solve_challenge(&ch_h512.data, Difficulty::EASY);

    let mut tampered = sol_b3.data.clone().into_bytes();
    tampered[25] = if tampered[25] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(tampered).unwrap();

    // Pre-solve a challenge for replay rejection test
    let ch_rep = pow_replay.generate_challenge(Difficulty::EASY);
    let sol_rep = solve_challenge(&ch_rep.data, Difficulty::EASY);
    pow_replay
        .verify_solution(&sol_rep.data, &sol_rep.value, &sol_rep.hash, ttl)
        .unwrap();

    println!("=== Rust pow-rs v2 (release) ===");
    measure("GenerateChallenge (BLAKE3, String)", 2_000_000, || {
        std::hint::black_box(pow_b3.generate_challenge(Difficulty::EASY));
    });
    measure("GenerateChallenge (BLAKE3, stack 0-alloc)", 2_000_000, || {
        std::hint::black_box(pow_b3.generate_challenge_bytes(Difficulty::EASY));
    });
    measure("GenerateChallenge (HMAC-SHA256, String)", 2_000_000, || {
        std::hint::black_box(pow_h256.generate_challenge(Difficulty::EASY));
    });
    measure("GenerateChallenge (HMAC-SHA512, String)", 2_000_000, || {
        std::hint::black_box(pow_h512.generate_challenge(Difficulty::EASY));
    });
    measure("VerifySolution Valid (BLAKE3 + hash)", 2_000_000, || {
        let _ = std::hint::black_box(pow_b3.verify_solution(
            std::hint::black_box(&sol_b3.data),
            std::hint::black_box(&sol_b3.value),
            std::hint::black_box(&sol_b3.hash),
            ttl,
        ));
    });
    measure("VerifyProof Valid (BLAKE3, no hex hash)", 2_000_000, || {
        let _ = std::hint::black_box(pow_b3.verify_proof(
            std::hint::black_box(&sol_b3.data),
            std::hint::black_box(&sol_b3.value),
            ttl,
        ));
    });
    measure("VerifySolution Valid (HMAC-SHA256)", 2_000_000, || {
        let _ = std::hint::black_box(pow_h256.verify_solution(
            std::hint::black_box(&sol_h256.data),
            std::hint::black_box(&sol_h256.value),
            std::hint::black_box(&sol_h256.hash),
            ttl,
        ));
    });
    measure("VerifySolution Valid (HMAC-SHA512)", 2_000_000, || {
        let _ = std::hint::black_box(pow_h512.verify_solution(
            std::hint::black_box(&sol_h512.data),
            std::hint::black_box(&sol_h512.value),
            std::hint::black_box(&sol_h512.hash),
            ttl,
        ));
    });
    measure("VerifySolution Reject (Garbage DDoS)", 5_000_000, || {
        let _ = std::hint::black_box(pow_b3.verify_solution(
            std::hint::black_box("garbage-input"),
            std::hint::black_box("1"),
            std::hint::black_box("0000"),
            ttl,
        ));
    });
    measure("VerifySolution Reject (Expired)", 5_000_000, || {
        let _ = std::hint::black_box(pow_b3.verify_solution(
            std::hint::black_box(&sol_b3.data),
            std::hint::black_box(&sol_b3.value),
            std::hint::black_box(&sol_b3.hash),
            Duration::ZERO,
        ));
    });
    measure("VerifySolution Reject (Tampered MAC)", 2_000_000, || {
        let _ = std::hint::black_box(pow_b3.verify_solution(
            std::hint::black_box(&tampered),
            std::hint::black_box(&sol_b3.value),
            std::hint::black_box(&sol_b3.hash),
            ttl,
        ));
    });
    measure("VerifySolution Reject (Anti-Replay hit)", 2_000_000, || {
        let _ = std::hint::black_box(pow_replay.verify_solution(
            std::hint::black_box(&sol_rep.data),
            std::hint::black_box(&sol_rep.value),
            std::hint::black_box(&sol_rep.hash),
            ttl,
        ));
    });

    // Solver benchmarks (same fixed challenge across iterations)
    let solve_start = Instant::now();
    let iters = 100u64;
    let mut total_hashes = 0u64;
    for _ in 0..iters {
        let s = solve_challenge(std::hint::black_box(&ch_b3.data), Difficulty::EASY);
        total_hashes += s.iterations;
        std::hint::black_box(s);
    }
    let solve_ns = solve_start.elapsed().as_nanos() as f64 / iters as f64;
    let mh_s = (total_hashes as f64) / solve_start.elapsed().as_secs_f64() / 1e6;
    println!(
        "{:<42} {:>10.2} ms/op ({:.2} MH/s, 1 thread)",
        "SolveChallenge 16-bit (Midstate 1T)",
        solve_ns / 1e6,
        mh_s
    );

    // Parallel solver on 20-bit (5 hex zeros)
    let ch_med = pow_b3.generate_challenge(Difficulty::MEDIUM);
    let par_start = Instant::now();
    let par_iters = 10u64;
    let mut par_hashes = 0u64;
    for _ in 0..par_iters {
        let s = solve_challenge_parallel(std::hint::black_box(&ch_med.data), Difficulty::MEDIUM);
        par_hashes += s.iterations;
        std::hint::black_box(s);
    }
    let par_ms = par_start.elapsed().as_secs_f64() * 1000.0 / par_iters as f64;
    let par_mh_s = (par_hashes as f64) / par_start.elapsed().as_secs_f64() / 1e6;
    println!(
        "{:<42} {:>10.2} ms/op ({:.2} MH/s, parallel)",
        "SolveChallenge 20-bit (Midstate MT)",
        par_ms,
        par_mh_s
    );
}
