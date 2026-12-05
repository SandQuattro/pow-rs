mod client_ip;
mod middleware;
mod ratelimit;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pow_rs::{
    AdaptiveConfig, AdaptiveDifficulty, AdaptiveSnapshot, Difficulty, MacAlgorithm, PowEngine,
    ReplayGuard,
};
use serde::{Deserialize, Serialize};
use tower_http::services::ServeDir;

use crate::client_ip::{extract_client_key, ContextBuf, OptionalPeerAddr};
use crate::middleware::{
    require_pow, require_pow_or_session, stack_json_response, static_json_response, AppState,
    AppStateInner, SESSION_COOKIE_NAME,
};
use crate::ratelimit::{BoundedRateLimiter, RateLimitDecision};

const MAX_ALLOWED_BITS: u8 = 26;
const MAX_SCOPE_LEN: usize = 128;
const MAX_REQUEST_BODY_BYTES: usize = 4096;
const DEFAULT_SCOPE: &str = "/api/protected";

const PROTECTED_OK_BODY: &[u8] = br#"{"ok":true,"message":"Access granted! Strict per-request PoW verified (IP + route bound)."}"#;
const WEB_OK_BODY: &[u8] = br#"{"ok":true,"message":"Access granted! Verified via stateless IP-bound PoW session or per-request PoW."}"#;
const BAD_SCOPE_BODY: &[u8] =
    br#"{"success":false,"error":"invalid scope (must start with '/', <= 128 chars, safe ASCII)"}"#;
const BAD_PRESET_BODY: &[u8] =
    br#"{"success":false,"error":"unknown preset (expected easy, medium, or hard)"}"#;
const BAD_BITS_BODY: &[u8] =
    br#"{"success":false,"error":"invalid numeric difficulty parameter"}"#;

#[derive(Deserialize)]
struct SolutionRequest {
    data: String,
    value: String,
    hash: Option<String>,
    /// Scope used when requesting the challenge (default: `/api/protected`).
    scope: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SolutionResponse {
    success: bool,
    verify_time_ns: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct SessionResponse {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_micros: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    difficulty_bits: Option<u8>,
    verify_time_ns: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StatusResponse {
    adaptive: AdaptiveSnapshot,
    replay_capacity: usize,
    replay_live_evictions: u64,
    timelimit_ms: u64,
    session_ttl_secs: u64,
}

#[inline]
fn mac_algorithm_name(alg: MacAlgorithm) -> &'static str {
    match alg {
        MacAlgorithm::Blake3 => "Blake3",
        MacAlgorithm::HmacSha512 => "HmacSha512",
        MacAlgorithm::HmacSha256 => "HmacSha256",
    }
}

#[inline]
fn static_hex_criteria(bits: u8) -> Option<&'static str> {
    if !bits.is_multiple_of(4) {
        return None;
    }
    const ZEROS: &str = "0000000000000000";
    let hex_len = (bits / 4) as usize;
    ZEROS.get(..hex_len)
}

#[inline]
fn is_valid_scope(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= MAX_SCOPE_LEN
        && scope.starts_with('/')
        && !scope
            .bytes()
            .any(|b| b == b'|' || b == b'"' || b == b'\\' || b.is_ascii_control())
}

#[inline]
fn enforce_rate_limit(state: &AppState, client_key: &[u8]) -> Option<Response> {
    match state.challenge_limiter.check(client_key) {
        RateLimitDecision::Allowed => None,
        RateLimitDecision::Limited { retry_after_secs } => {
            let mut num = itoa::Buffer::new();
            let retry_bytes = num.format(retry_after_secs).as_bytes();
            let mut buf = [0u8; 96];
            let mut pos = 0usize;
            let mut push = |s: &[u8]| {
                buf[pos..pos + s.len()].copy_from_slice(s);
                pos += s.len();
            };
            push(br#"{"success":false,"error":"rate limit exceeded","retry_after_secs":"#);
            push(retry_bytes);
            push(b"}");

            let mut resp = stack_json_response(StatusCode::TOO_MANY_REQUESTS, &buf[..pos]);
            if let Ok(val) = HeaderValue::from_bytes(retry_bytes) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            Some(resp)
        }
    }
}

/// Zero-allocation query parser for `GET /challenge`.
/// Supports `bits`, `difficulty`, `preset`, and `scope` (including `%2F` decoding for `/` in scope).
struct ParsedChallengeQuery<'a> {
    bits: Option<u8>,
    difficulty: Option<u8>,
    preset: Option<&'a str>,
    scope_buf: [u8; MAX_SCOPE_LEN],
    scope_len: Option<usize>,
}

#[inline]
fn parse_challenge_query<'a>(
    query: Option<&'a str>,
) -> Result<ParsedChallengeQuery<'a>, Response> {
    let mut parsed = ParsedChallengeQuery {
        bits: None,
        difficulty: None,
        preset: None,
        scope_buf: [0u8; MAX_SCOPE_LEN],
        scope_len: None,
    };
    let Some(q) = query else {
        return Ok(parsed);
    };
    if q.is_empty() {
        return Ok(parsed);
    }

    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "bits" => {
                parsed.bits = Some(
                    v.parse::<u8>()
                        .map_err(|_| static_json_response(StatusCode::BAD_REQUEST, BAD_BITS_BODY))?,
                );
            }
            "difficulty" => {
                parsed.difficulty = Some(
                    v.parse::<u8>()
                        .map_err(|_| static_json_response(StatusCode::BAD_REQUEST, BAD_BITS_BODY))?,
                );
            }
            "preset" => {
                parsed.preset = Some(v);
            }
            "scope" => {
                let len = decode_percent_stack(v.as_bytes(), &mut parsed.scope_buf)
                    .ok_or_else(|| static_json_response(StatusCode::BAD_REQUEST, BAD_SCOPE_BODY))?;
                parsed.scope_len = Some(len);
            }
            _ => {}
        }
    }
    Ok(parsed)
}

#[inline]
fn decode_percent_stack(src: &[u8], dst: &mut [u8; MAX_SCOPE_LEN]) -> Option<usize> {
    let mut i = 0usize;
    let mut out = 0usize;
    while i < src.len() {
        if out >= MAX_SCOPE_LEN {
            return None;
        }
        if src[i] == b'%' {
            if i + 2 >= src.len() {
                return None;
            }
            let hi = hex_val(src[i + 1])?;
            let lo = hex_val(src[i + 2])?;
            dst[out] = (hi << 4) | lo;
            i += 3;
        } else {
            dst[out] = src[i];
            i += 1;
        }
        out += 1;
    }
    Some(out)
}

#[inline(always)]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn get_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
) -> Response {
    let client_key = extract_client_key(&headers, peer, state.trust_proxy_headers);
    if let Some(limited) = enforce_rate_limit(&state, client_key.as_bytes()) {
        return limited;
    }

    let q = match parse_challenge_query(uri.query()) {
        Ok(q) => q,
        Err(resp) => return resp,
    };

    let scope: &str = match q.scope_len {
        Some(len) => match std::str::from_utf8(&q.scope_buf[..len]) {
            Ok(s) if is_valid_scope(s) => s,
            _ => return static_json_response(StatusCode::BAD_REQUEST, BAD_SCOPE_BODY),
        },
        None => DEFAULT_SCOPE,
    };

    let required = state.adaptive.record_and_issue();
    let required_bits = required.as_bits();

    let requested_bits = if let Some(b) = q.bits {
        Some(b)
    } else if let Some(hex) = q.difficulty {
        Some(hex.saturating_mul(4))
    } else if let Some(preset) = q.preset {
        match preset {
            "easy" => Some(Difficulty::EASY.as_bits()),
            "medium" => Some(Difficulty::MEDIUM.as_bits()),
            "hard" => Some(Difficulty::HARD.as_bits()),
            _ => return static_json_response(StatusCode::BAD_REQUEST, BAD_PRESET_BODY),
        }
    } else {
        None
    };

    let bits = match requested_bits {
        Some(req_b) if req_b < required_bits => {
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "difficulty downgrade rejected: server requires at least {required_bits} bits (requested {req_b})"
                ),
            )
                .into_response();
        }
        Some(req_b) if req_b > MAX_ALLOWED_BITS => {
            return (
                StatusCode::BAD_REQUEST,
                format!("difficulty bits must not exceed {MAX_ALLOWED_BITS}"),
            )
                .into_response();
        }
        Some(req_b) => req_b,
        None => required_bits,
    };

    let diff = match Difficulty::bits(bits) {
        Ok(d) => d,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    let context = ContextBuf::new(&client_key, scope);
    let encoded_data = state
        .pow
        .generate_challenge_bytes_with_context(diff, context.as_bytes());

    // Format fixed-schema JSON directly onto the stack (zero serde_json / String allocations).
    let mut buf = [0u8; 384];
    let mut pos = 0usize;
    let mut push = |s: &[u8]| {
        buf[pos..pos + s.len()].copy_from_slice(s);
        pos += s.len();
    };
    let mut n1 = itoa::Buffer::new();
    let mut n2 = itoa::Buffer::new();
    let mut n3 = itoa::Buffer::new();

    push(br#"{"data":""#);
    push(&encoded_data);
    push(br#"","difficulty_bits":"#);
    push(n1.format(bits).as_bytes());
    push(br#","min_required_bits":"#);
    push(n2.format(required_bits).as_bytes());
    push(br#","scope":""#);
    push(scope.as_bytes());
    push(br#"","criteria":"#);
    match static_hex_criteria(bits) {
        Some(c) => {
            push(b"\"");
            push(c.as_bytes());
            push(b"\"");
        }
        None => push(b"null"),
    }
    push(br#","timelimit_ms":"#);
    push(n3.format(state.timelimit_ms).as_bytes());
    push(br#","mac_algorithm":""#);
    push(state.mac_algorithm_str.as_bytes());
    push(br#""}"#);

    stack_json_response(StatusCode::OK, &buf[..pos])
}

async fn verify_solution(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    Json(req): Json<SolutionRequest>,
) -> Response {
    let client_key = extract_client_key(&headers, peer, state.trust_proxy_headers);
    if let Some(limited) = enforce_rate_limit(&state, client_key.as_bytes()) {
        return limited;
    }

    let scope = req.scope.as_deref().unwrap_or(DEFAULT_SCOPE);
    if !is_valid_scope(scope) {
        return static_json_response(StatusCode::BAD_REQUEST, BAD_SCOPE_BODY);
    }

    let context = ContextBuf::new(&client_key, scope);
    let min_diff = state.adaptive.min_accepted_difficulty();

    let started = Instant::now();
    let result = match req.hash.as_deref() {
        Some(hash) => state.pow.verify_solution_strict(
            &req.data,
            &req.value,
            hash,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
        None => state.pow.verify_proof_strict(
            &req.data,
            &req.value,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
    };
    let verify_time_ns = started.elapsed().as_nanos();

    match result {
        Ok(_) => Json(SolutionResponse {
            success: true,
            verify_time_ns,
            error: None,
        })
        .into_response(),
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(SolutionResponse {
                success: false,
                verify_time_ns,
                error: Some(err.to_string()),
            }),
        )
            .into_response(),
    }
}

/// Exchanges a solved `/session`-scoped PoW challenge for a short-lived stateless signed
/// `pow_session` cookie bound to the client's IP/subnet.
async fn create_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    Json(req): Json<SolutionRequest>,
) -> Response {
    let client_key = extract_client_key(&headers, peer, state.trust_proxy_headers);
    if let Some(limited) = enforce_rate_limit(&state, client_key.as_bytes()) {
        return limited;
    }

    let context = ContextBuf::new(&client_key, "/session");
    let min_diff = state.adaptive.min_accepted_difficulty();

    let started = Instant::now();
    let result = match req.hash.as_deref() {
        Some(hash) => state.pow.verify_solution_strict(
            &req.data,
            &req.value,
            hash,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
        None => state.pow.verify_proof_strict(
            &req.data,
            &req.value,
            state.timelimit,
            context.as_bytes(),
            min_diff,
        ),
    };
    let verify_time_ns = started.elapsed().as_nanos();

    match result {
        Ok(proof) => {
            let sess =
                state
                    .pow
                    .issue_session_token(&proof, state.session_ttl, client_key.as_bytes());
            let secure_attr = if state.cookie_secure { "; Secure" } else { "" };
            let cookie = format!(
                "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
                sess.token,
                state.session_ttl.as_secs()
            );

            let mut resp = Json(SessionResponse {
                success: true,
                token: Some(sess.token),
                expires_at_micros: Some(sess.expires_at_micros),
                difficulty_bits: Some(sess.difficulty_bits),
                verify_time_ns,
                error: None,
            })
            .into_response();
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(SessionResponse {
                success: false,
                token: None,
                expires_at_micros: None,
                difficulty_bits: None,
                verify_time_ns,
                error: Some(err.to_string()),
            }),
        )
            .into_response(),
    }
}

async fn protected_endpoint() -> Response {
    static_json_response(StatusCode::OK, PROTECTED_OK_BODY)
}

async fn web_endpoint() -> Response {
    static_json_response(StatusCode::OK, WEB_OK_BODY)
}

async fn status_endpoint(State(state): State<AppState>) -> Json<StatusResponse> {
    Json(StatusResponse {
        adaptive: state.adaptive.snapshot(),
        replay_capacity: state.replay_guard.capacity(),
        replay_live_evictions: state.replay_guard.eviction_count(),
        timelimit_ms: state.timelimit_ms,
        session_ttl_secs: state.session_ttl.as_secs(),
    })
}

pub fn build_router(state: AppState, static_dir: PathBuf) -> Router {
    let strict_protected = Router::new()
        .route("/api/protected", get(protected_endpoint))
        .route_layer(axum_mw::from_fn_with_state(state.clone(), require_pow));

    let web_protected = Router::new()
        .route("/api/web", get(web_endpoint))
        .route_layer(axum_mw::from_fn_with_state(
            state.clone(),
            require_pow_or_session,
        ));

    // Apply body-size cap only to POST endpoints so GET hot paths avoid an extra Tower layer.
    let post_endpoints = Router::new()
        .route("/solution", post(verify_solution))
        .route("/session", post(create_session))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES));

    Router::new()
        .route("/", get(|| async { Redirect::temporary("/static/index.html") }))
        .route("/challenge", get(get_challenge))
        .route("/status", get(status_endpoint))
        .merge(post_endpoints)
        .merge(strict_protected)
        .merge(web_protected)
        .nest_service("/static", ServeDir::new(static_dir))
        .with_state(state)
}

fn env_u8(name: &str, default: u8) -> u8 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name).as_deref() {
        Ok("1" | "true" | "TRUE" | "yes") => true,
        Ok("0" | "false" | "FALSE" | "no") => false,
        _ => default,
    }
}

fn load_secret_key(is_production: bool) -> Vec<u8> {
    match std::env::var("POW_SECRET_KEY") {
        Ok(secret) if !secret.is_empty() => {
            if is_production && secret.len() < 32 {
                panic!(
                    "POW_SECRET_KEY must be at least 32 bytes when POW_ENV=production (got {} bytes)",
                    secret.len()
                );
            }
            secret.into_bytes()
        }
        _ => {
            if is_production {
                panic!("POW_SECRET_KEY must be set when POW_ENV=production");
            }
            eprintln!(
                "WARNING: POW_SECRET_KEY not set — generated ephemeral CSPRNG key for dev mode (set POW_SECRET_KEY in production)."
            );
            pow_rs::generate_secret_key().to_vec()
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let is_production = matches!(
        std::env::var("POW_ENV").as_deref(),
        Ok("production" | "prod")
    );
    let secret = load_secret_key(is_production);

    let mac_alg = match std::env::var("POW_MAC_ALG").as_deref() {
        Ok("hmac-sha512") => MacAlgorithm::HmacSha512,
        Ok("hmac-sha256") => MacAlgorithm::HmacSha256,
        _ => MacAlgorithm::Blake3,
    };

    let timelimit = Duration::from_secs(env_u64("POW_TIMELIMIT_SECS", 30).max(5));
    let session_ttl = Duration::from_secs(env_u64("POW_SESSION_TTL_SECS", 300).max(10));
    let base_bits = env_u8("POW_BASE_BITS", Difficulty::EASY.as_bits()).clamp(1, MAX_ALLOWED_BITS);
    let max_bits = env_u8("POW_MAX_BITS", 22).clamp(base_bits, MAX_ALLOWED_BITS);
    let threshold_rps = env_u64("POW_ADAPTIVE_THRESHOLD_RPS", 25).max(1);
    let rl_burst = env_u64("POW_CHALLENGE_BURST", 20).max(1);
    let rl_rps = env_u64("POW_CHALLENGE_RPS", 5).max(1);
    let replay_peak_rps = env_u64("POW_REPLAY_PEAK_RPS", 2_000) as usize;
    let trust_proxy_headers = env_bool("POW_TRUST_PROXY_HEADERS", false);
    let cookie_secure = env_bool("POW_COOKIE_SECURE", is_production);

    let replay_cap = ReplayGuard::recommended_capacity(replay_peak_rps, timelimit);
    let replay_guard = Arc::new(ReplayGuard::with_capacity(replay_cap));

    let pow = PowEngine::builder(&secret)
        .mac_algorithm(mac_alg)
        .min_difficulty(Difficulty::bits(base_bits).expect("valid base_bits"))
        .with_replay_guard(replay_guard.clone())
        .build()
        .expect("failed to initialize PowEngine");

    let adaptive = AdaptiveDifficulty::new(AdaptiveConfig {
        base_bits,
        max_bits,
        threshold_rps,
        window: Duration::from_secs(10),
        grace_period: timelimit,
    });

    let state = AppState(Arc::new(AppStateInner {
        pow,
        replay_guard: replay_guard.clone(),
        adaptive,
        challenge_limiter: BoundedRateLimiter::new(rl_burst, rl_rps),
        timelimit,
        timelimit_ms: timelimit.as_millis() as u64,
        session_ttl,
        mac_algorithm_str: mac_algorithm_name(mac_alg),
        trust_proxy_headers,
        cookie_secure,
    }));

    let static_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static");
    let app = build_router(state, static_dir);

    let addr: SocketAddr = std::env::var("POW_LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()
        .expect("invalid POW_LISTEN_ADDR");

    println!("pow-rs v2 hardened server listening on http://{addr}");
    println!("  MAC algorithm     : {mac_alg:?}");
    println!("  Adaptive bits     : {base_bits}..={max_bits} (step-up > {threshold_rps} RPS)");
    println!("  Challenge limit   : burst={rl_burst}, refill={rl_rps}/s per IP");
    println!(
        "  Replay guard      : {} slots (~{} KiB)",
        replay_guard.capacity(),
        replay_guard.capacity() * 16 / 1024
    );
    println!("  Proxy headers     : trust={trust_proxy_headers}, cookie_secure={cookie_secure}");
    println!("  Demo UI           : http://{addr}/static/index.html");
    println!("  Endpoints         : GET /challenge | POST /solution | POST /session | GET /api/protected | GET /api/web | GET /status");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server error");
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use pow_rs::solve_challenge;
    use tower::ServiceExt;

    #[derive(Deserialize)]
    struct ChallengeResponse {
        data: String,
        difficulty_bits: u8,
        min_required_bits: u8,
        scope: String,
        criteria: Option<String>,
        timelimit_ms: u64,
        mac_algorithm: String,
    }

    fn test_app_with(base_bits: u8, burst: u64, threshold_rps: u64) -> Router {
        let timelimit = Duration::from_secs(30);
        let replay_guard = Arc::new(ReplayGuard::default());
        let pow = PowEngine::builder(b"integration-test-secret-key-32-bytes!!")
            .mac_algorithm(MacAlgorithm::Blake3)
            .min_difficulty(Difficulty::bits(base_bits).unwrap())
            .with_replay_guard(replay_guard.clone())
            .build()
            .unwrap();
        let adaptive = AdaptiveDifficulty::new(AdaptiveConfig {
            base_bits,
            max_bits: 20,
            threshold_rps,
            window: Duration::from_secs(10),
            grace_period: timelimit,
        });
        let state = AppState(Arc::new(AppStateInner {
            pow,
            replay_guard,
            adaptive,
            challenge_limiter: BoundedRateLimiter::new(burst, 1),
            timelimit,
            timelimit_ms: timelimit.as_millis() as u64,
            session_ttl: Duration::from_secs(120),
            mac_algorithm_str: mac_algorithm_name(MacAlgorithm::Blake3),
            trust_proxy_headers: false,
            cookie_secure: false,
        }));
        build_router(state, PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static"))
    }

    fn with_peer(mut req: Request<Body>, ip: &str) -> Request<Body> {
        let addr: SocketAddr = format!("{ip}:40000").parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(addr));
        req
    }

    #[tokio::test]
    async fn blocks_difficulty_downgrade_and_enforces_ip_and_route_binding() {
        let app = test_app_with(12, 50, 100);

        // 1. Attempting to downgrade below server base_bits (12 -> 4) is rejected with 400!
        let downgrade = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/challenge?bits=4")
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.10",
            ))
            .await
            .unwrap();
        assert_eq!(downgrade.status(), StatusCode::BAD_REQUEST);

        // 2. Fetch valid server-dictated challenge for IP A & /api/protected (including percent-encoded scope)
        let resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/challenge?scope=%2Fapi%2Fprotected")
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.10",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let ch: ChallengeResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(ch.difficulty_bits, 12);
        assert_eq!(ch.min_required_bits, 12);
        assert_eq!(ch.scope, "/api/protected");
        assert_eq!(ch.criteria.as_deref(), Some("000"));
        assert_eq!(ch.timelimit_ms, 30_000);
        assert_eq!(ch.mac_algorithm, "Blake3");

        let sol = solve_challenge(&ch.data, Difficulty::bits(12).unwrap());

        // 3. Reusing IP A's solved PoW from IP B -> 403 InvalidSignature!
        let wrong_ip = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/protected")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
                "198.51.100.99",
            ))
            .await
            .unwrap();
        assert_eq!(wrong_ip.status(), StatusCode::FORBIDDEN);

        // 4. Reusing /api/protected PoW against /api/web -> 403 InvalidSignature!
        let wrong_route = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/web")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.10",
            ))
            .await
            .unwrap();
        assert_eq!(wrong_route.status(), StatusCode::FORBIDDEN);

        // 5. Same IP + matching route -> 200 OK!
        let auth = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/protected")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.10",
            ))
            .await
            .unwrap();
        assert_eq!(auth.status(), StatusCode::OK);
        assert!(auth.headers().contains_key("x-pow-verify-ns"));

        // 6. Replay from same IP + same route -> 403 ReplayDetected!
        let replay = app
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/protected")
                    .header("x-pow-data", &sol.data)
                    .header("x-pow-value", &sol.value)
                    .header("x-pow-hash", &sol.hash)
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.10",
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn session_cookie_flow_and_ip_binding() {
        let app = test_app_with(10, 50, 100);

        // 1. Get challenge scoped to /session
        let resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/challenge?scope=/session")
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.20",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let ch: ChallengeResponse = serde_json::from_slice(&bytes).unwrap();
        let sol = solve_challenge(&ch.data, Difficulty::bits(10).unwrap());

        // 2. Exchange PoW for stateless session cookie
        let payload = serde_json::json!({
            "data": sol.data,
            "value": sol.value,
            "hash": sol.hash,
        });
        let sess_resp = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .method("POST")
                    .uri("/session")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
                "203.0.113.20",
            ))
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), StatusCode::OK);
        let set_cookie = sess_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(set_cookie.contains("pow_session="));
        assert!(set_cookie.contains("HttpOnly"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

        // 3. Access /api/web twice using the session cookie (no new PoW needed!)
        for _ in 0..2 {
            let ok = app
                .clone()
                .oneshot(with_peer(
                    Request::builder()
                        .uri("/api/web")
                        .header(header::COOKIE, &cookie_pair)
                        .body(Body::empty())
                        .unwrap(),
                    "203.0.113.20",
                ))
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
            assert_eq!(ok.headers().get("x-pow-auth").unwrap(), "session");
        }

        // 4. Stolen session cookie used from a different IP -> 403!
        let stolen = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/web")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
                "198.51.100.77",
            ))
            .await
            .unwrap();
        assert_eq!(stolen.status(), StatusCode::FORBIDDEN);

        // 5. Session cookie does NOT bypass strict per-request /api/protected!
        let strict = app
            .oneshot(with_peer(
                Request::builder()
                    .uri("/api/protected")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.20",
            ))
            .await
            .unwrap();
        assert_eq!(strict.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rate_limits_challenge_endpoint_per_ip() {
        let app = test_app_with(10, 2, 100);

        for _ in 0..2 {
            let ok = app
                .clone()
                .oneshot(with_peer(
                    Request::builder()
                        .uri("/challenge")
                        .body(Body::empty())
                        .unwrap(),
                    "203.0.113.55",
                ))
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
        }

        // 3rd immediate request from same IP -> 429 Too Many Requests + Retry-After
        let limited = app
            .clone()
            .oneshot(with_peer(
                Request::builder()
                    .uri("/challenge")
                    .body(Body::empty())
                    .unwrap(),
                "203.0.113.55",
            ))
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));

        // Another IP still succeeds
        let other = app
            .oneshot(with_peer(
                Request::builder()
                    .uri("/challenge")
                    .body(Body::empty())
                    .unwrap(),
                "198.51.100.55",
            ))
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::OK);
    }
}
