//! HTTP requests the notary makes itself.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::error::ApiError;

/// Whether an address belongs to the public internet.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (18..20).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // Global unicast only, without the ranges that embed an IPv4 address (6to4,
            // Teredo) and documentation. This also excludes ::1, fc00::/7, fe80::/10,
            // ::ffff:0:0/96 and 64:ff9b::/96.
            (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0) && {
                !(s[0] == 0x2001 && s[1] == 0xdb8)
            }
        }
    }
}

/// The notary POSTs to webhook URLs from its own network, so a party must not be able to aim it
/// at internal services: only https to public hosts, unless explicitly allowed for development.
pub fn check_webhook_url(url: &str, allow_private: bool) -> Result<(), ApiError> {
    let bad = |m: &str| ApiError::bad_request("invalid_webhook_url", m.to_string());
    let parsed = reqwest::Url::parse(url).map_err(|_| bad("webhook url is not a valid URL"))?;
    if allow_private {
        return match parsed.scheme() {
            "http" | "https" => Ok(()),
            _ => Err(bad("webhook url must use http or https")),
        };
    }
    if parsed.scheme() != "https" {
        return Err(bad("webhook url must use https"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(bad("webhook url must not contain credentials"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| bad("webhook url has no host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_public_ip(ip) {
            Ok(())
        } else {
            Err(bad("webhook url must point to a public address"))
        };
    }
    let local_names = [".localhost", ".local", ".internal", ".lan", ".home.arpa"];
    if !host.contains('.') || local_names.iter().any(|s| host.ends_with(s)) {
        return Err(bad("webhook url must point to a public host"));
    }
    Ok(())
}

/// Resolves names to public addresses only. The check runs on the very addresses the request
/// connects to, so a name that changes its answer after registration gains nothing.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let public: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| is_public_ip(a.ip()))
                .collect();
            if public.is_empty() {
                return Err(format!("{} has no public address", name.as_str()).into());
            }
            Ok(Box::new(public.into_iter()) as Addrs)
        })
    }
}

/// A client for URLs chosen by others. It follows no redirects: a public URL must not bounce the
/// notary to an internal address.
pub fn client(timeout: Duration, allow_private: bool) -> Result<reqwest::Client, ApiError> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none());
    if !allow_private {
        builder = builder.no_proxy().dns_resolver(Arc::new(PublicResolver));
    }
    builder
        .build()
        .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))
}

/// The body of a successful response, unless it is larger than `max` bytes.
pub async fn read_body(resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    read_any_body(resp, max).await
}

/// The body of any response, unless it is larger than `max` bytes.
pub async fn read_any_body(mut resp: reqwest::Response, max: usize) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > max {
            return Err(format!("the response is larger than {max} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for ip in ["1.1.1.1", "93.184.216.34", "2606:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_name_that_resolves_to_a_private_address_is_refused() {
        // `localhost` stands for any name whose DNS answer is internal.
        let err = client(Duration::from_secs(2), false)
            .unwrap()
            .get("http://localhost:9/")
            .send()
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("no public address"), "{err:?}");
    }
}
