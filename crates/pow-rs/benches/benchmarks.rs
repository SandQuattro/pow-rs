use std::time::Duration;

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use pow_rs::{
    solve_challenge, solve_challenge_parallel, Difficulty, MacAlgorithm, PowEngine,
};

fn bench_generate(c: &mut Criterion) {
    let key = b"super-secret-32-byte-benchmark-key!!";

    let pow_blake3 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::Blake3)
        .build()
        .unwrap();
    let pow_hmac512 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha512)
        .build()
        .unwrap();
    let pow_hmac256 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .build()
        .unwrap();

    let mut group = c.benchmark_group("generate_challenge");
    group.bench_function("v2_blake3_string", |b| {
        b.iter(|| black_box(pow_blake3.generate_challenge(Difficulty::EASY)))
    });
    group.bench_function("v2_blake3_stack_zero_alloc", |b| {
        b.iter(|| black_box(pow_blake3.generate_challenge_bytes(Difficulty::EASY)))
    });
    group.bench_function("v2_hmac_sha512_string", |b| {
        b.iter(|| black_box(pow_hmac512.generate_challenge(Difficulty::EASY)))
    });
    group.bench_function("v2_hmac_sha256_string", |b| {
        b.iter(|| black_box(pow_hmac256.generate_challenge(Difficulty::EASY)))
    });
    group.finish();
}

fn bench_verify(c: &mut Criterion) {
    let key = b"super-secret-32-byte-benchmark-key!!";
    let ttl = Duration::from_secs(60);

    let pow_blake3 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::Blake3)
        .build()
        .unwrap();
    let pow_hmac256 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .build()
        .unwrap();
    let pow_hmac512 = PowEngine::builder(key)
        .mac_algorithm(MacAlgorithm::HmacSha512)
        .build()
        .unwrap();

    let ch_b3 = pow_blake3.generate_challenge(Difficulty::EASY);
    let sol_b3 = solve_challenge(&ch_b3.data, Difficulty::EASY);

    let ch_h256 = pow_hmac256.generate_challenge(Difficulty::EASY);
    let sol_h256 = solve_challenge(&ch_h256.data, Difficulty::EASY);

    let ch_h512 = pow_hmac512.generate_challenge(Difficulty::EASY);
    let sol_h512 = solve_challenge(&ch_h512.data, Difficulty::EASY);

    let mut group = c.benchmark_group("verify_solution");
    group.bench_function("valid_blake3_with_hash", |b| {
        b.iter(|| {
            black_box(
                pow_blake3
                    .verify_solution(
                        black_box(&sol_b3.data),
                        black_box(&sol_b3.value),
                        black_box(&sol_b3.hash),
                        ttl,
                    )
                    .unwrap(),
            )
        })
    });
    group.bench_function("valid_blake3_proof_only", |b| {
        b.iter(|| {
            black_box(
                pow_blake3
                    .verify_proof(black_box(&sol_b3.data), black_box(&sol_b3.value), ttl)
                    .unwrap(),
            )
        })
    });
    group.bench_function("valid_hmac_sha256_with_hash", |b| {
        b.iter(|| {
            black_box(
                pow_hmac256
                    .verify_solution(
                        black_box(&sol_h256.data),
                        black_box(&sol_h256.value),
                        black_box(&sol_h256.hash),
                        ttl,
                    )
                    .unwrap(),
            )
        })
    });
    group.bench_function("valid_hmac_sha512_with_hash", |b| {
        b.iter(|| {
            black_box(
                pow_hmac512
                    .verify_solution(
                        black_box(&sol_h512.data),
                        black_box(&sol_h512.value),
                        black_box(&sol_h512.hash),
                        ttl,
                    )
                    .unwrap(),
            )
        })
    });
    group.bench_function("reject_garbage_ddos", |b| {
        b.iter(|| {
            black_box(pow_blake3.verify_solution(
                black_box("not-a-valid-challenge"),
                black_box("123"),
                black_box("deadbeef"),
                ttl,
            ))
        })
    });
    group.bench_function("reject_expired_before_crypto", |b| {
        b.iter(|| {
            black_box(pow_blake3.verify_solution(
                black_box(&sol_b3.data),
                black_box(&sol_b3.value),
                black_box(&sol_b3.hash),
                Duration::ZERO,
            ))
        })
    });
    group.bench_function("reject_tampered_mac", |b| {
        let mut tampered = sol_b3.data.clone().into_bytes();
        tampered[20] = if tampered[20] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        b.iter(|| {
            black_box(pow_blake3.verify_solution(
                black_box(&tampered),
                black_box(&sol_b3.value),
                black_box(&sol_b3.hash),
                ttl,
            ))
        })
    });
    group.finish();
}

fn bench_solver(c: &mut Criterion) {
    let pow = PowEngine::new(b"solver-bench-key").unwrap();
    let ch = pow.generate_challenge(Difficulty::EASY); // 16 bits

    let mut group = c.benchmark_group("solver");
    group.sample_size(20);
    group.bench_function("solve_16bit_single_thread", |b| {
        b.iter(|| black_box(solve_challenge(black_box(&ch.data), Difficulty::EASY)))
    });
    group.bench_function("solve_16bit_parallel", |b| {
        b.iter(|| black_box(solve_challenge_parallel(black_box(&ch.data), Difficulty::EASY)))
    });
    group.finish();
}

criterion_group!(benches, bench_generate, bench_verify, bench_solver);
criterion_main!(benches);
