use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::HeaderMap;

/// Stack-allocated normalized client key (IPv4 or IPv6 `/64` prefix) — zero heap allocations.
#[derive(Clone, Copy)]
pub struct ClientKey {
    buf: [u8; 48],
    len: u8,
}

impl ClientKey {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[cfg(test)]
    #[inline]
    pub fn as_str(&self) -> &str {
        // SAFETY: only ASCII IP characters and `/64` are ever written into `buf`.
        unsafe { std::str::from_utf8_unchecked(self.as_bytes()) }
    }

    #[inline]
    fn from_ipv4(v4: Ipv4Addr) -> Self {
        let octets = v4.octets();
        let mut buf = [0u8; 48];
        let mut pos = 0usize;
        let mut num = itoa::Buffer::new();

        for (i, &oct) in octets.iter().enumerate() {
            if i > 0 {
                buf[pos] = b'.';
                pos += 1;
            }
            let s = num.format(oct).as_bytes();
            buf[pos..pos + s.len()].copy_from_slice(s);
            pos += s.len();
        }
        Self {
            buf,
            len: pos as u8,
        }
    }

    fn from_ipv6_slash64(v6: Ipv6Addr) -> Self {
        let segs = v6.segments();
        let prefix = Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0);
        let mut w = StackWriter {
            buf: [0u8; 48],
            len: 0,
        };
        let _ = write!(&mut w, "{prefix}/64");
        Self {
            buf: w.buf,
            len: w.len as u8,
        }
    }
}

struct StackWriter<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> std::fmt::Write for StackWriter<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let bytes = s.as_bytes();
        let rem = N.saturating_sub(self.len);
        let n = bytes.len().min(rem);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

/// Stack-allocated context buffer (`"{client_key}|{scope}"`) — zero heap allocations.
#[derive(Clone, Copy)]
pub struct ContextBuf {
    buf: [u8; 192],
    len: u8,
}

impl ContextBuf {
    #[inline]
    pub fn new(client_key: &ClientKey, scope: &str) -> Self {
        let mut buf = [0u8; 192];
        let ck = client_key.as_bytes();
        let ck_len = ck.len();
        buf[..ck_len].copy_from_slice(ck);
        buf[ck_len] = b'|';
        let sc = scope.as_bytes();
        let max_sc = 192 - ck_len - 1;
        let sc_len = sc.len().min(max_sc);
        buf[ck_len + 1..ck_len + 1 + sc_len].copy_from_slice(&sc[..sc_len]);
        Self {
            buf,
            len: (ck_len + 1 + sc_len) as u8,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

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

/// Extracts a normalized stack-allocated [`ClientKey`] (IPv4 or IPv6 `/64` prefix)
/// with zero heap allocations.
///
/// Security model:
/// - When `trust_proxy_headers` is `false` (default), `X-Real-IP` and `X-Forwarded-For`
///   are strictly ignored so clients cannot spoof arbitrary IPs.
/// - When `trust_proxy_headers` is `true`, checks `X-Real-IP` first, then the rightmost
///   valid IP in `X-Forwarded-For`, falling back to the TCP peer address.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4.
/// - IPv6 addresses are masked to `/64`.
#[inline]
pub fn extract_client_key(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> ClientKey {
    let ip = if trust_proxy_headers {
        header_ip(headers)
            .or_else(|| peer_addr.map(|s| s.ip()))
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else {
        peer_addr
            .map(|s| s.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    };

    normalize_ip(ip)
}

#[inline]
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

#[inline]
fn normalize_ip(ip: IpAddr) -> ClientKey {
    match ip.to_canonical() {
        IpAddr::V4(v4) => ClientKey::from_ipv4(v4),
        IpAddr::V6(v6) => ClientKey::from_ipv6_slash64(v6),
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

        assert_eq!(
            extract_client_key(&headers, Some(peer), false).as_str(),
            "203.0.113.10"
        );
    }

    #[test]
    fn uses_rightmost_xff_or_x_real_ip_when_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("9.9.9.9, 198.51.100.42"),
        );
        let peer: SocketAddr = "10.0.0.1:443".parse().unwrap();

        assert_eq!(
            extract_client_key(&headers, Some(peer), true).as_str(),
            "198.51.100.42"
        );

        headers.insert("x-real-ip", HeaderValue::from_static("203.0.113.7"));
        assert_eq!(
            extract_client_key(&headers, Some(peer), true).as_str(),
            "203.0.113.7"
        );
    }

    #[test]
    fn normalizes_ipv6_to_slash_64_and_unwraps_v4_mapped() {
        let headers = HeaderMap::new();
        let peer_v6_a: SocketAddr = "[2001:db8:abcd:1234::1]:1000".parse().unwrap();
        let peer_v6_b: SocketAddr = "[2001:db8:abcd:1234:ffff:eeee:dddd:cccc]:2000"
            .parse()
            .unwrap();
        assert_eq!(
            extract_client_key(&headers, Some(peer_v6_a), false).as_str(),
            "2001:db8:abcd:1234::/64"
        );
        assert_eq!(
            extract_client_key(&headers, Some(peer_v6_b), false).as_str(),
            "2001:db8:abcd:1234::/64"
        );

        let peer_mapped: SocketAddr = "[::ffff:192.0.2.55]:1234".parse().unwrap();
        assert_eq!(
            extract_client_key(&headers, Some(peer_mapped), false).as_str(),
            "192.0.2.55"
        );
    }
}
