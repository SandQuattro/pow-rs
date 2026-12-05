use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use pow_rs::PowEngine;
use serde::Serialize;

/// Shared application state for endpoints and PoW middleware.
#[derive(Clone)]
pub struct AppState {
    pub pow: Arc<PowEngine>,
    pub timelimit: Duration,
    pub default_bits: u8,
}

#[derive(Serialize)]
struct MiddlewareError {
    success: bool,
    error: String,
    verify_time_ns: u128,
}

/// Reusable Axum middleware protecting any route behind a valid `pow-rs` v2 Proof-of-Work.
///
/// Expected headers:
/// - `X-Pow-Data`: 67-char Base64URL challenge token
/// - `X-Pow-Value`: decimal solution value found by client
/// - `X-Pow-Hash` (optional): 64-char hex SHA-256 hash
pub async fn require_pow(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();

    let Some(data) = headers.get("x-pow-data").and_then(|v| v.to_str().ok()) else {
        return (
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: "missing X-Pow-Data header".to_owned(),
                verify_time_ns: 0,
            }),
        )
            .into_response();
    };

    let Some(value) = headers.get("x-pow-value").and_then(|v| v.to_str().ok()) else {
        return (
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: "missing X-Pow-Value header".to_owned(),
                verify_time_ns: 0,
            }),
        )
            .into_response();
    };

    let hash_opt = headers.get("x-pow-hash").and_then(|v| v.to_str().ok());

    let started = Instant::now();
    let result = match hash_opt {
        Some(hash) => state.pow.verify_solution(data, value, hash, state.timelimit),
        None => state.pow.verify_proof(data, value, state.timelimit),
    };
    let elapsed_ns = started.elapsed().as_nanos();

    match result {
        Ok(_verified) => {
            let mut resp = next.run(req).await;
            if let Ok(val) = elapsed_ns.to_string().parse() {
                resp.headers_mut().insert("x-pow-verify-ns", val);
            }
            resp
        }
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: err.to_string(),
                verify_time_ns: elapsed_ns,
            }),
        )
            .into_response(),
    }
}
