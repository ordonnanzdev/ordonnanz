//! Shared read-only OS network-map helpers.
//!
//! The collector receives environment-derived proxy inputs from the application boundary
//! instead of reading process environment variables itself, so library code stays hermetic.

/// Proxy values read from the process environment by the application boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnvironment {
    /// HTTP proxy URL.
    pub http_proxy: Option<String>,
    /// HTTPS proxy URL.
    pub https_proxy: Option<String>,
    /// SOCKS/all-protocol proxy URL.
    pub all_proxy: Option<String>,
    /// Comma-separated no-proxy list.
    pub no_proxy: Option<String>,
}

/// Normalized proxy values ready for the shared network map response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalizedProxy {
    /// Trimmed HTTP proxy URL, when present.
    pub http_proxy: Option<String>,
    /// Trimmed HTTPS proxy URL, when present.
    pub https_proxy: Option<String>,
    /// Trimmed SOCKS/all-protocol proxy URL, when present.
    pub socks_proxy: Option<String>,
    /// Trimmed non-empty no-proxy entries.
    pub bypass: Vec<String>,
}

/// Normalize injected proxy environment values without touching the process environment.
#[must_use]
pub fn normalize_proxy_environment(environment: &ProxyEnvironment) -> NormalizedProxy {
    let normalize = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    };
    NormalizedProxy {
        http_proxy: normalize(&environment.http_proxy),
        https_proxy: normalize(&environment.https_proxy),
        socks_proxy: normalize(&environment.all_proxy),
        bypass: normalize(&environment.no_proxy)
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|entry| !entry.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_environment_is_normalized_without_environment_reads() {
        let proxy = normalize_proxy_environment(&ProxyEnvironment {
            http_proxy: Some(" http://127.0.0.1:8080 ".to_string()),
            https_proxy: Some("   ".to_string()),
            all_proxy: Some("socks5://127.0.0.1:1080".to_string()),
            no_proxy: Some("localhost, 127.0.0.1, ".to_string()),
        });
        assert_eq!(proxy.http_proxy.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(proxy.https_proxy, None);
        assert_eq!(
            proxy.socks_proxy.as_deref(),
            Some("socks5://127.0.0.1:1080")
        );
        assert_eq!(proxy.bypass, vec!["localhost", "127.0.0.1"]);
    }
}
