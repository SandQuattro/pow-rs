use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use pow_rs::{AdaptiveDifficulty, PowEngine, ReplayGuard};
use serde::Serialize;

use crate::client_ip::{build_context, extract_client_key};
use crate::ratelimit::BoundedRateLimiter;

pub const SESSION_COOKIE_NAME: &str = "pow_session";

/// Shared application state for hardened endpoints and PoW middlewares.
#[derive(Clone)]
pub struct AppState {
    pub pow: Arc<PowEngine>,
    pub replay_guard: Arc<ReplayGuard>,
    pub adaptive: Arc<AdaptiveDifficulty>,
    pub challenge_limiter: Arc<BoundedRateLimiter>,
    pub timelimit: Duration,
    pub session_ttl: Duration,
    pub trust_proxy_headers: bool,
    pub cookie_secure: bool,
}

#[derive(Serialize)]
struct MiddlewareError {
    success: bool,
    error: String,
    verify_time_ns: u128,
}

fn peer_addr_from_req(req: &Request) -> Option<SocketAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
}

fn extract_session_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(tok) = headers.get("x-pow-session").and_then(|v| v.to_str().ok()) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    let cookie_header = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix(SESSION_COOKIE_NAME) {
            if let Some(token) = val.strip_prefix('=') {
                let token = token.trim();
                if !token.is_empty() {
                    return Some(token);
                }
            }
        }
    }
    None
}

fn verify_request_pow(
    state: &AppState,
    headers: &HeaderMap,
    client_key: &str,
    scope: &str,
) -> Result<u128, (StatusCode, Json<MiddlewareError>)> {
    let Some(data) = headers.get("x-pow-data").and_then(|v| v.to_str().ok()) else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: "missing X-Pow-Data header".to_owned(),
                verify_time_ns: 0,
            }),
        ));
    };

    let Some(value) = headers.get("x-pow-value").and_then(|v| v.to_str().ok()) else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: "missing X-Pow-Value header".to_owned(),
                verify_time_ns: 0,
            }),
        ));
    };

    let hash_opt = headers.get("x-pow-hash").and_then(|v| v.to_str().ok());
    let context = build_context(client_key, scope);
    let min_diff = state.adaptive.min_accepted_difficulty();

    let started = Instant::now();
    let result = match hash_opt {
        Some(hash) => state.pow.verify_solution_strict(
            data,
            value,
            hash,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
        None => state.pow.verify_proof_strict(
            data,
            value,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
    };
    let elapsed_ns = started.elapsed().as_nanos();

    match result {
        Ok(_verified) => Ok(elapsed_ns),
        Err(err) => Err((
            StatusCode::FORBIDDEN,
            Json(MiddlewareError {
                success: false,
                error: err.to_string(),
                verify_time_ns: elapsed_ns,
            }),
        )),
    }
}

/// Strict per-request Proof-of-Work middleware (recommended for expensive API endpoints
/// such as `/login`, `/register`, search, or AI inference).
///
/// Enforces:
/// - Client IP / `/64` + route context binding (`"{client_key}|{path}"`)
/// - Adaptive server-side minimum difficulty floor (`adaptive.min_accepted_difficulty()`)
/// - Anti-replay protection and challenge TTL
pub async fn require_pow(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let peer = peer_addr_from_req(&req);
    let client_key = extract_client_key(req.headers(), peer, state.trust_proxy_headers);
    let scope = req.uri().path().to_owned();

    match verify_request_pow(&state, req.headers(), &client_key, &scope) {
        Ok(elapsed_ns) => {
            let mut resp = next.run(req).await;
            if let Ok(val) = elapsed_ns.to_string().parse() {
                resp.headers_mut().insert("x-pow-verify-ns", val);
            }
            resp.headers_mut()
                .insert("x-pow-auth", HeaderValue::from_static("pow"));
            resp
        }
        Err(err_resp) => err_resp.into_response(),
    }
}

/// Web-friendly Proof-of-Work middleware that accepts EITHER:
/// 1. A valid short-lived stateless signed `pow_session` cookie (or `X-Pow-Session` header)
///    bound to the client's IP/subnet (~50 ns verification, zero client CPU per navigation), OR
/// 2. A fresh per-request PoW via `X-Pow-Data` / `X-Pow-Value` headers.
pub async fn require_pow_or_session(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let peer = peer_addr_from_req(&req);
    let client_key = extract_client_key(req.headers(), peer, state.trust_proxy_headers);

    if let Some(token) = extract_session_token(req.headers()) {
        let started = Instant::now();
        let min_session_diff = Some(state.adaptive.base_difficulty());
        if state
            .pow
            .verify_session_token(token, client_key.as_bytes(), min_session_diff)
            .is_ok()
        {
            let elapsed_ns = started.elapsed().as_nanos();
            let mut resp = next.run(req).await;
            if let Ok(val) = elapsed_ns.to_string().parse() {
                resp.headers_mut().insert("x-pow-verify-ns", val);
            }
            resp.headers_mut()
                .insert("x-pow-auth", HeaderValue::from_static("session"));
            return resp;
        }
    }

    let scope = req.uri().path().to_owned();
    match verify_request_pow(&state, req.headers(), &client_key, &scope) {
        Ok(elapsed_ns) => {
            let mut resp = next.run(req).await;
            if let Ok(val) = elapsed_ns.to_string().parse() {
                resp.headers_mut().insert("x-pow-verify-ns", val);
            }
            resp.headers_mut()
                .insert("x-pow-auth", HeaderValue::from_static("pow"));
            resp
        }
        Err(err_resp) => err_resp.into_response(),
    }
}
