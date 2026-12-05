use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use bytes::Bytes;
use pow_rs::{AdaptiveDifficulty, PowEngine, PowError, ReplayGuard};

use crate::client_ip::{extract_client_key, ClientKey, ContextBuf};
use crate::ratelimit::BoundedRateLimiter;

pub const SESSION_COOKIE_NAME: &str = "pow_session";

static CONTENT_TYPE_JSON: HeaderValue = HeaderValue::from_static("application/json");
static AUTH_POW: HeaderValue = HeaderValue::from_static("pow");
static AUTH_SESSION: HeaderValue = HeaderValue::from_static("session");

const MISSING_DATA_BODY: &[u8] =
    br#"{"success":false,"error":"missing X-Pow-Data header","verify_time_ns":0}"#;
const MISSING_VALUE_BODY: &[u8] =
    br#"{"success":false,"error":"missing X-Pow-Value header","verify_time_ns":0}"#;

/// Inner shared state stored behind a single `Arc` so cloning `AppState` per request
/// costs 1 atomic refcount bump instead of 4.
pub struct AppStateInner {
    pub pow: PowEngine,
    pub replay_guard: Arc<ReplayGuard>,
    pub adaptive: AdaptiveDifficulty,
    pub challenge_limiter: BoundedRateLimiter,
    pub timelimit: Duration,
    pub timelimit_ms: u64,
    pub session_ttl: Duration,
    pub mac_algorithm_str: &'static str,
    pub trust_proxy_headers: bool,
    pub cookie_secure: bool,
}

/// Cheaply cloneable handle to shared application state (single `Arc`).
#[derive(Clone)]
pub struct AppState(pub Arc<AppStateInner>);

impl std::ops::Deref for AppState {
    type Target = AppStateInner;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[inline]
pub fn static_json_response(status: StatusCode, body: &'static [u8]) -> Response {
    let mut resp = Response::new(Body::from(Bytes::from_static(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, CONTENT_TYPE_JSON.clone());
    resp
}

#[inline]
pub fn stack_json_response(status: StatusCode, bytes: &[u8]) -> Response {
    let mut resp = Response::new(Body::from(Bytes::copy_from_slice(bytes)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, CONTENT_TYPE_JSON.clone());
    resp
}

#[inline]
fn peer_addr_from_req(req: &Request) -> Option<SocketAddr> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0)
}

#[inline]
fn extract_session_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(tok) = headers.get("x-pow-session").and_then(|v| v.to_str().ok()) {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }

    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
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

#[inline]
fn pow_error_reason(err: &PowError) -> &'static str {
    match err {
        PowError::EmptyKey => "secret key must not be empty",
        PowError::InvalidDifficulty => "invalid difficulty",
        PowError::InvalidDataEncoding => "invalid challenge data encoding",
        PowError::InvalidDataLength { .. } => "invalid challenge data length",
        PowError::UnsupportedVersion(_) => "unsupported protocol version",
        PowError::MacAlgorithmMismatch => "MAC algorithm mismatch",
        PowError::ValueTooLong { .. } => "solution value exceeds maximum allowed length",
        PowError::InvalidHashFormat => "invalid solution hash format",
        PowError::TimelimitExceeded => "challenge timestamp expired",
        PowError::TimestampInFuture => "challenge timestamp is too far in the future",
        PowError::DifficultyNotMet { .. } => "solution does not meet required difficulty",
        PowError::DifficultyTooLow { .. } => "challenge difficulty is below minimum required",
        PowError::InvalidHash => "solution hash does not match computed SHA-256 digest",
        PowError::InvalidSignature => "challenge MAC signature is invalid",
        PowError::ReplayDetected => "challenge nonce was already used (replay detected)",
        PowError::InvalidSessionToken => "invalid session token format or signature",
        PowError::SessionExpired => "session token expired",
    }
}

#[inline]
fn forbidden_error_response(err: &PowError, verify_time_ns: u128) -> Response {
    let reason = pow_error_reason(err);
    let mut num = itoa::Buffer::new();
    let ns_bytes = num.format(verify_time_ns).as_bytes();

    let mut buf = [0u8; 192];
    let mut pos = 0usize;
    let mut push = |s: &[u8]| {
        buf[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
    };
    push(br#"{"success":false,"error":""#);
    push(reason.as_bytes());
    push(br#"","verify_time_ns":"#);
    push(ns_bytes);
    push(b"}");
    stack_json_response(StatusCode::FORBIDDEN, &buf[..pos])
}

#[inline]
fn insert_verify_ns(resp: &mut Response, elapsed_ns: u128) {
    let mut num = itoa::Buffer::new();
    if let Ok(val) = HeaderValue::from_bytes(num.format(elapsed_ns).as_bytes()) {
        resp.headers_mut().insert("x-pow-verify-ns", val);
    }
}

#[inline]
fn verify_pow_headers(
    state: &AppState,
    data: &str,
    value: &str,
    hash_opt: Option<&str>,
    client_key: &ClientKey,
    scope: &str,
) -> Result<u128, Response> {
    let context = ContextBuf::new(client_key, scope);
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
        Ok(_) => Ok(elapsed_ns),
        Err(err) => Err(forbidden_error_response(&err, elapsed_ns)),
    }
}

/// Strict per-request Proof-of-Work middleware (recommended for expensive API endpoints
/// such as `/login`, `/register`, search, or AI inference).
///
/// Zero-allocation fail-fast on unauthenticated flood: checks `X-Pow-Data` / `X-Pow-Value`
/// headers before extracting peer IP or building context.
pub async fn require_pow(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();

    let Some(data) = headers.get("x-pow-data").and_then(|v| v.to_str().ok()) else {
        return static_json_response(StatusCode::FORBIDDEN, MISSING_DATA_BODY);
    };
    let Some(value) = headers.get("x-pow-value").and_then(|v| v.to_str().ok()) else {
        return static_json_response(StatusCode::FORBIDDEN, MISSING_VALUE_BODY);
    };
    let hash_opt = headers.get("x-pow-hash").and_then(|v| v.to_str().ok());

    let peer = peer_addr_from_req(&req);
    let client_key = extract_client_key(headers, peer, state.trust_proxy_headers);
    let scope = req.uri().path();

    match verify_pow_headers(&state, data, value, hash_opt, &client_key, scope) {
        Ok(elapsed_ns) => {
            let mut resp = next.run(req).await;
            insert_verify_ns(&mut resp, elapsed_ns);
            resp.headers_mut().insert("x-pow-auth", AUTH_POW.clone());
            resp
        }
        Err(err_resp) => err_resp,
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
    let headers = req.headers();
    let session_opt = extract_session_token(headers);
    let data_opt = headers.get("x-pow-data").and_then(|v| v.to_str().ok());

    // Fail-fast with zero allocations if neither session token nor PoW data is present.
    if session_opt.is_none() && data_opt.is_none() {
        return static_json_response(StatusCode::FORBIDDEN, MISSING_DATA_BODY);
    }

    let peer = peer_addr_from_req(&req);
    let client_key = extract_client_key(headers, peer, state.trust_proxy_headers);

    if let Some(token) = session_opt {
        let started = Instant::now();
        let min_session_diff = Some(state.adaptive.base_difficulty());
        if state
            .pow
            .verify_session_token(token, client_key.as_bytes(), min_session_diff)
            .is_ok()
        {
            let elapsed_ns = started.elapsed().as_nanos();
            let mut resp = next.run(req).await;
            insert_verify_ns(&mut resp, elapsed_ns);
            resp.headers_mut()
                .insert("x-pow-auth", AUTH_SESSION.clone());
            return resp;
        }
    }

    let Some(data) = data_opt else {
        return static_json_response(StatusCode::FORBIDDEN, MISSING_DATA_BODY);
    };
    let Some(value) = headers.get("x-pow-value").and_then(|v| v.to_str().ok()) else {
        return static_json_response(StatusCode::FORBIDDEN, MISSING_VALUE_BODY);
    };
    let hash_opt = headers.get("x-pow-hash").and_then(|v| v.to_str().ok());
    let scope = req.uri().path();

    match verify_pow_headers(&state, data, value, hash_opt, &client_key, scope) {
        Ok(elapsed_ns) => {
            let mut resp = next.run(req).await;
            insert_verify_ns(&mut resp, elapsed_ns);
            resp.headers_mut().insert("x-pow-auth", AUTH_POW.clone());
            resp
        }
        Err(err_resp) => err_resp,
    }
}
