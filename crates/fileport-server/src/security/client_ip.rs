//! Determining the real client address behind reverse proxies.

use std::net::IpAddr;

use axum::http::HeaderMap;
use ipnet::IpNet;

/// Returns the address of the client that issued the request.
///
/// `X-Forwarded-For` is only honoured if the TCP peer is a trusted proxy.
/// The header is then read from right to left, skipping further trusted
/// proxies; the first address that is not a trusted proxy is the client.
/// Everything left of it was supplied by the client and is ignored.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer = peer.to_canonical();
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let mut client = peer;
    let values = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect::<Vec<_>>();
    for part in values.into_iter().rev() {
        let Ok(ip) = part.trim().parse::<IpAddr>() else {
            break;
        };
        client = ip.to_canonical();
        if !is_trusted(&client) {
            break;
        }
    }
    client
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn forwarded_header_is_only_trusted_from_proxies() {
        let trusted: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // Direct connection: header is ignored entirely.
        assert_eq!(
            client_ip(ip("203.0.113.7"), &headers(&["1.2.3.4"]), &trusted),
            ip("203.0.113.7")
        );
        // Through one proxy.
        assert_eq!(
            client_ip(ip("10.0.0.1"), &headers(&["203.0.113.7"]), &trusted),
            ip("203.0.113.7")
        );
        // Client-supplied entries on the left are ignored.
        assert_eq!(
            client_ip(
                ip("10.0.0.1"),
                &headers(&["1.2.3.4, 203.0.113.7, 10.0.0.2"]),
                &trusted
            ),
            ip("203.0.113.7")
        );
        assert_eq!(
            client_ip(
                ip("10.0.0.1"),
                &headers(&["1.2.3.4", "203.0.113.7"]),
                &trusted
            ),
            ip("203.0.113.7")
        );
        // Garbage stops the walk at the last good address.
        assert_eq!(
            client_ip(ip("10.0.0.1"), &headers(&["evil, 10.0.0.2"]), &trusted),
            ip("10.0.0.2")
        );
        // No header: the proxy itself.
        assert_eq!(
            client_ip(ip("10.0.0.1"), &headers(&[]), &trusted),
            ip("10.0.0.1")
        );
        // No trusted proxies configured.
        assert_eq!(
            client_ip(ip("10.0.0.1"), &headers(&["1.2.3.4"]), &[]),
            ip("10.0.0.1")
        );
    }
}
