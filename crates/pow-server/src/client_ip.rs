use std::convert::Infallible;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::HeaderMap;

/// Infallible Axum extractor for the optional peer `SocketAddr` from `ConnectInfo<SocketAddr>`.
#[derive(Debug, Clone, Copy)]
pub struct OptionalPeerAddr(pub Option<SocketAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalPeerAddr {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let addr = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0);
        Ok(Self(addr))
    }
}

/// Extracts a normalized client identity key (IPv4 address or IPv6 `/64` prefix)
/// for context binding and per-client rate limiting.
///
/// Security model:
/// - When `trust_proxy_headers` is `false` (default), `X-Real-IP` and `X-Forwarded-For`
///   are strictly ignored so clients cannot spoof arbitrary IPs.
/// - When `trust_proxy_headers` is `true` (only behind a trusted reverse proxy that
///   overwrites `X-Real-IP` or appends the real peer IP to `X-Forwarded-For`), we check
///   `X-Real-IP` first, then the rightmost valid IP in `X-Forwarded-For`, falling back
///   to the TCP peer address.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4.
/// - IPv6 addresses are masked to `/64` so clients cannot rotate across 2^64 host bits
///   within a single residential/VPS `/64` allocation.
pub fn extract_client_key(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> String {
    let ip = if trust_proxy_headers {
        header_ip(headers)
            .or_else(|| peer_addr.map(|s| s.ip()))
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    } else {
        peer_addr
            .map(|s| s.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
    };

    normalize_ip(ip)
}

/// Builds the canonical context bytes binding a challenge to both client identity and scope/route.
pub fn build_context(client_key: &str, scope: &str) -> String {
    let mut out = String::with_capacity(client_key.len() + 1 + scope.len());
    out.push_str(client_key);
    out.push('|');
    out.push_str(scope);
    out
}

fn header_ip(headers: &HeaderMap) -> Option<IpAddr> {
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return Some(real_ip);
    }

    // Take the rightmost valid IP in X-Forwarded-For (the hop appended by the trusted edge proxy),
    // preventing attackers from spoofing an arbitrary leftmost X-Forwarded-For prefix.
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        for part in xff.rsplit(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }

    None
}

fn normalize_ip(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let prefix = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
            format!("{prefix}/64")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn ignores_proxy_headers_when_untrusted() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.insert("x-real-ip", HeaderValue::from_static("5.6.7.8"));
        let peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();

        assert_eq!(extract_client_key(&headers, Some(peer), false), "203.0.113.10");
    }

    #[test]
    fn uses_rightmost_xff_or_x_real_ip_when_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 198.51.100.42"),
        );
        let peer: SocketAddr = "10.0.0.1:443".parse().unwrap();

        assert_eq!(extract_client_key(&headers, Some(peer), true), "198.51.100.42");

        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(extract_client_key(&headers, Some(peer), true), "203.0.113.7");
    }

    #[test]
    fn normalizes_ipv6_to_slash_64_and_unwraps_v4_mapped() {
        let headers = HeaderMap::new();
        let peer_v6_a: SocketAddr = "[2001:db8:abcd:1234::1]:1000".parse().unwrap();
        let peer_v6_b: SocketAddr = "[2001:db8:abcd:1234:ffff:eeee:dddd:cccc]:2000"
            .parse()
            .unwrap();
        assert_eq!(
            extract_client_key(&headers, Some(peer_v6_a), false),
            "2001:db8:abcd:1234::/64"
        );
        assert_eq!(
            extract_client_key(&headers, Some(peer_v6_b), false),
            "2001:db8:abcd:1234::/64"
        );

        let peer_mapped: SocketAddr = "[::ffff:192.0.2.55]:1234".parse().unwrap();
        assert_eq!(extract_client_key(&headers, Some(peer_mapped), false), "192.0.2.55");
    }
}
