mod middleware;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::middleware as axum_mw;
use axum::response::Redirect;
use axum::routing::{get, post};
use axum::{Json, Router};
use pow_rs::{Difficulty, MacAlgorithm, PowEngine};
use serde::{Deserialize, Serialize};
use tower_http::services::ServeDir;

use crate::middleware::{require_pow, AppState};

const MIN_ALLOWED_BITS: u8 = 4;
const MAX_ALLOWED_BITS: u8 = 26;

#[derive(Deserialize)]
struct ChallengeQuery {
    /// Bit-granular difficulty (e.g. `bits=18`).
    bits: Option<u8>,
    /// Legacy hex-zeros alias (`difficulty=4` -> 16 bits).
    difficulty: Option<u8>,
    /// Preset name: `easy` (16), `medium` (20), `hard` (24).
    preset: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ChallengeResponse {
    data: String,
    difficulty_bits: u8,
    criteria: Option<String>,
    timelimit_ms: u64,
    mac_algorithm: String,
}

#[derive(Deserialize)]
struct SolutionRequest {
    data: String,
    value: String,
    hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SolutionResponse {
    success: bool,
    verify_time_ns: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ProtectedResponse {
    ok: bool,
    message: String,
}

async fn get_challenge(
    State(state): State<AppState>,
    Query(q): Query<ChallengeQuery>,
) -> Result<Json<ChallengeResponse>, (StatusCode, String)> {
    let bits = if let Some(b) = q.bits {
        b
    } else if let Some(hex) = q.difficulty {
        hex.saturating_mul(4)
    } else if let Some(preset) = q.preset.as_deref() {
        match preset {
            "easy" => Difficulty::EASY.as_bits(),
            "medium" => Difficulty::MEDIUM.as_bits(),
            "hard" => Difficulty::HARD.as_bits(),
            _ => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "unknown preset (expected easy, medium, or hard)".to_owned(),
                ))
            }
        }
    } else {
        state.default_bits
    };

    if !(MIN_ALLOWED_BITS..=MAX_ALLOWED_BITS).contains(&bits) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("difficulty bits must be between {MIN_ALLOWED_BITS} and {MAX_ALLOWED_BITS}"),
        ));
    }

    let diff = Difficulty::bits(bits).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let challenge = state.pow.generate_challenge(diff);

    Ok(Json(ChallengeResponse {
        data: challenge.data,
        difficulty_bits: challenge.difficulty_bits,
        criteria: challenge.criteria,
        timelimit_ms: state.timelimit.as_millis() as u64,
        mac_algorithm: format!("{:?}", state.pow.mac_algorithm()),
    }))
}

async fn verify_solution(
    State(state): State<AppState>,
    Json(req): Json<SolutionRequest>,
) -> Json<SolutionResponse> {
    let started = Instant::now();
    let result = match req.hash.as_deref() {
        Some(hash) => state
            .pow
            .verify_solution(&req.data, &req.value, hash, state.timelimit),
        None => state
            .pow
            .verify_proof(&req.data, &req.value, state.timelimit),
    };
    let verify_time_ns = started.elapsed().as_nanos();

    match result {
        Ok(_) => Json(SolutionResponse {
            success: true,
            verify_time_ns,
            error: None,
        }),
        Err(err) => Json(SolutionResponse {
            success: false,
            verify_time_ns,
            error: Some(err.to_string()),
        }),
    }
}

async fn protected_endpoint() -> Json<ProtectedResponse> {
    Json(ProtectedResponse {
        ok: true,
        message: "Access granted! Proof-of-Work verified by Axum middleware.".to_owned(),
    })
}

pub fn build_router(state: AppState, static_dir: PathBuf) -> Router {
    let protected = Router::new()
        .route("/api/protected", get(protected_endpoint))
        .route_layer(axum_mw::from_fn_with_state(state.clone(), require_pow));

    Router::new()
        .route("/", get(|| async { Redirect::temporary("/static/index.html") }))
        .route("/challenge", get(get_challenge))
        .route("/solution", post(verify_solution))
        .merge(protected)
        .nest_service("/static", ServeDir::new(static_dir))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let secret = std::env::var("POW_SECRET_KEY")
        .unwrap_or_else(|_| "replace-with-32-byte-production-secret-key!".to_owned());
    let mac_alg = match std::env::var("POW_MAC_ALG").as_deref() {
        Ok("hmac-sha512") => MacAlgorithm::HmacSha512,
        Ok("hmac-sha256") => MacAlgorithm::HmacSha256,
        _ => MacAlgorithm::Blake3,
    };

    let pow = PowEngine::builder(secret.as_bytes())
        .mac_algorithm(mac_alg)
        .with_default_replay_guard()
        .build()
        .expect("failed to initialize PowEngine");

    let state = AppState {
        pow: Arc::new(pow),
        timelimit: Duration::from_secs(30),
        default_bits: Difficulty::EASY.as_bits(),
    };

    let static_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static");
    let app = build_router(state, static_dir);

    let addr: SocketAddr = std::env::var("POW_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()
        .expect("invalid POW_LISTEN_ADDR");

    println!("pow-rs v2 server listening on http://{addr}");
    println!("  MAC algorithm : {mac_alg:?} + bounded Anti-Replay enabled");
    println!("  Demo UI       : http://{addr}/static/index.html");
    println!("  Challenge API : GET  http://{addr}/challenge?bits=16");
    println!("  Verify API    : POST http://{addr}/solution");
    println!("  Protected API : GET  http://{addr}/api/protected");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app).await.expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use pow_rs::solve_challenge;
    use tower::ServiceExt;

    fn test_app() -> Router {
        let pow = PowEngine::builder(b"integration-test-secret-key")
            .mac_algorithm(MacAlgorithm::Blake3)
            .with_default_replay_guard()
            .build()
            .unwrap();
        let state = AppState {
            pow: Arc::new(pow),
            timelimit: Duration::from_secs(30),
            default_bits: 12,
        };
        build_router(state, PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static"))
    }

    #[tokio::test]
    async fn end_to_end_challenge_solution_and_replay_rejection() {
        let app = test_app();

        // 1. Fetch challenge
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/challenge?bits=12")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let ch: ChallengeResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ch.difficulty_bits, 12);

        // 2. Solve client-side
        let sol = solve_challenge(&ch.data, Difficulty::bits(12).unwrap());

        // 3. Access middleware-protected route without headers -> 403
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/protected")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::FORBIDDEN);

        // 4. Access middleware-protected route WITH valid PoW headers -> 200
        let auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/protected")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), StatusCode::OK);
        assert!(auth.headers().contains_key("x-pow-verify-ns"));

        // 5. Replaying the exact same PoW headers -> 403 ReplayDetected!
        let replay = app
            .oneshot(
                Request::builder()
                    .uri("/api/protected")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }
}
