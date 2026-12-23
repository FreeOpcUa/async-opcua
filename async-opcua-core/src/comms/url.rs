// OPCUA for Rust
// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2017-2024 Adam Lock

//! Provides functions for parsing Urls from strings.

use std::fmt::Display;

use tracing::error;
use url::Url;

use opcua_types::status_code::StatusCode;

/// Scheme for OPC-UA TCP.
pub const OPC_TCP_SCHEME: &str = "opc.tcp";

/// Creates a `Url` from the input string, supplying a default port if necessary.
fn opc_url_from_str(s: &str) -> Result<Url, url::ParseError> {
    Url::parse(s)
        .map(|mut url| {
            if url.port().is_none() {
                // If no port is supplied, then treat it as the default port 4840
                let _ = url.set_port(Some(crate::constants::DEFAULT_OPC_UA_SERVER_PORT));
            }
            url
        })
        .inspect_err(|err| {
            error!("Cannot parse url \"{}\", error = {:?}", s, err);
        })
}

/// Replace the hostname in the supplied url and return a new url
pub fn url_with_replaced_hostname(url: &str, hostname: &str) -> Result<String, url::ParseError> {
    let mut url = opc_url_from_str(url)?;
    let _ = url.set_host(Some(hostname));
    Ok(url.into())
}

/// Test if the two urls match except for the hostname. Can be used by a server whose endpoint doesn't
/// exactly match the incoming connection, e.g. 127.0.0.1 vs localhost.
pub fn url_matches_except_host(url1: &str, url2: &str) -> bool {
    if let Ok(url1) = opc_url_from_str(url1) {
        if let Ok(url2) = opc_url_from_str(url2) {
            return url1.scheme() == url2.scheme() // Scheme must match
                && url1.path().trim_end_matches("/") == url2.path().trim_end_matches("/") // Path must match, except for trailing /
                && url1.query() == url2.query() // Scheme and query must match, most OPC-UA endpoints won't have these.
                && url1.fragment() == url2.fragment();
        } else {
            error!("Cannot parse url \"{}\"", url2);
        }
    } else {
        error!("Cannot parse url \"{}\"", url1);
    }
    false
}

/// Takes an endpoint url and strips off the path and args to leave just the protocol, host & port.
pub fn server_url_from_endpoint_url(
    endpoint_url: &str,
) -> std::result::Result<String, url::ParseError> {
    opc_url_from_str(endpoint_url).map(|mut url| {
        url.set_query(None);
        if let Some(port) = url.port() {
            // If the port is the default, strip it so the url string omits it.
            if port == crate::constants::DEFAULT_OPC_UA_SERVER_PORT {
                let _ = url.set_port(None);
            }
        }
        url.into()
    })
}

/// Check if this is a valid OPC-UA TCP URL.
pub fn is_valid_opc_ua_url(url: &str) -> bool {
    is_opc_ua_binary_url(url)
}

/// Check if this is an OPC-UA TCP URL.
pub fn is_opc_ua_binary_url(url: &str) -> bool {
    if let Ok(url) = opc_url_from_str(url) {
        url.scheme() == OPC_TCP_SCHEME
    } else {
        false
    }
}

/// Error returned when getting host name from URL.
pub enum HostnameFromUrlError {
    /// URL failed to parse.
    Parse(url::ParseError),
    /// Host is not present in URL.
    MissingHost,
}

impl Display for HostnameFromUrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostnameFromUrlError::Parse(parse_error) => {
                write!(f, "Failed to parse URL: {parse_error}")
            }
            HostnameFromUrlError::MissingHost => write!(f, "URL missing host"),
        }
    }
}

impl From<url::ParseError> for HostnameFromUrlError {
    fn from(value: url::ParseError) -> Self {
        Self::Parse(value)
    }
}

/// Get the hostname from the given URL.
pub fn hostname_from_url(url: &str) -> Result<String, HostnameFromUrlError> {
    // Validate and split out the endpoint we have
    let url = Url::parse(url)?;
    if let Some(host) = url.host_str() {
        Ok(host.to_string())
    } else {
        Err(HostnameFromUrlError::MissingHost)
    }
}

/// Get the hostname and port from the given URL, defaulting to `default_port`.
pub fn hostname_port_from_url(url: &str, default_port: u16) -> Result<(String, u16), StatusCode> {
    // Validate and split out the endpoint we have
    let url = Url::parse(url).map_err(|_| StatusCode::BadTcpEndpointUrlInvalid)?;

    if url.scheme() != OPC_TCP_SCHEME || !url.has_host() {
        Err(StatusCode::BadTcpEndpointUrlInvalid)
    } else {
        let host = url.host_str().unwrap();
        let port = url.port().unwrap_or(default_port);
        Ok((host.to_string(), port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_scheme() {
        assert!(is_opc_ua_binary_url("opc.tcp://foo/xyz"));
        assert!(is_opc_ua_binary_url(
            "opc.tcp://[FEDC:BA98:7654:3210:FEDC:BA98:7654:3210]:80/xyz"
        ));
        assert!(is_opc_ua_binary_url("OPC.TCP://localhost:4840"));
        assert!(is_valid_opc_ua_url("opc.tcp://localhost:4840/path"));
        assert!(!is_opc_ua_binary_url("http://foo/xyz"));
        assert!(!is_valid_opc_ua_url("http://foo/xyz"));
        assert!(!is_opc_ua_binary_url("not a url"));
        assert!(!is_opc_ua_binary_url(""));
    }

    #[test]
    fn url_matches_test() {
        assert!(url_matches_except_host(
            "opc.tcp://localhost/xyz",
            "opc.tcp://127.0.0.1/xyz"
        ));
        assert!(url_matches_except_host(
            "opc.tcp://foo:4855/",
            "opc.tcp://bar:4855"
        ));
        assert!(url_matches_except_host(
            "opc.tcp://127.0.0.1:4855/",
            "opc.tcp://bar:4855"
        ));
        assert!(url_matches_except_host(
            "opc.tcp://foo:4855/",
            "opc.tcp://127.0.0.1:4855"
        ));
        assert!(url_matches_except_host(
            "opc.tcp://foo:4855/UAServer",
            "opc.tcp://127.0.0.1:4855/UAServer"
        ));
        // Port differences are ignored when matching endpoints.
        assert!(url_matches_except_host(
            "opc.tcp://foo:4855/UAServer/",
            "opc.tcp://127.0.0.1:8888/UAServer"
        ));
        assert!(url_matches_except_host(
            "opc.tcp://foo/xyz?a=1#frag",
            "opc.tcp://bar/xyz?a=1#frag"
        ));

        assert!(!url_matches_except_host(
            "opc.tcp://localhost/xyz",
            "opc.tcp://127.0.0.1/abc"
        ));
        assert!(!url_matches_except_host(
            "opc.tcp://localhost/xyz",
            "http://localhost/xyz"
        ));
        assert!(!url_matches_except_host(
            "opc.tcp://localhost/xyz?a=1",
            "opc.tcp://localhost/xyz?a=2"
        ));
        assert!(!url_matches_except_host(
            "opc.tcp://localhost/xyz#a",
            "opc.tcp://localhost/xyz#b"
        ));
        assert!(!url_matches_except_host(
            "not a url",
            "opc.tcp://localhost/xyz"
        ));
        assert!(!url_matches_except_host(
            "opc.tcp://localhost/xyz",
            "not a url"
        ));
    }

    #[test]
    fn server_url_from_endpoint_url_test() {
        assert_eq!(
            "opc.tcp://localhost",
            server_url_from_endpoint_url("opc.tcp://localhost").unwrap()
        );
        assert_eq!(
            "opc.tcp://localhost",
            server_url_from_endpoint_url("opc.tcp://localhost:4840").unwrap()
        );
        assert_eq!(
            "opc.tcp://localhost:4841",
            server_url_from_endpoint_url("opc.tcp://localhost:4841").unwrap()
        );
        assert_eq!(
            "opc.tcp://localhost/xyz/abc",
            server_url_from_endpoint_url("opc.tcp://localhost/xyz/abc?1").unwrap()
        );
        assert_eq!(
            "opc.tcp://localhost:999/xyz/abc",
            server_url_from_endpoint_url("opc.tcp://localhost:999/xyz/abc?1").unwrap()
        );
        assert!(server_url_from_endpoint_url("not a url").is_err());
    }

    #[test]
    fn url_with_replaced_hostname_test() {
        assert_eq!(
            url_with_replaced_hostname("opc.tcp://foo:123/x", "foo").unwrap(),
            "opc.tcp://foo:123/x"
        );
        assert_eq!(
            url_with_replaced_hostname("opc.tcp://foo:123/x", "bar").unwrap(),
            "opc.tcp://bar:123/x"
        );
        assert_eq!(
            url_with_replaced_hostname("opc.tcp://localhost:123/x", "127.0.0.1").unwrap(),
            "opc.tcp://127.0.0.1:123/x"
        );
        assert_eq!(
            url_with_replaced_hostname("opc.tcp://localhost/x", "example.com").unwrap(),
            "opc.tcp://example.com:4840/x"
        );
        assert_eq!(
            url_with_replaced_hostname("opc.tcp://localhost:123/x", "[::1]").unwrap(),
            "opc.tcp://[::1]:123/x"
        );
        assert!(url_with_replaced_hostname("not a url", "bar").is_err());
    }

    #[test]
    fn hostname_from_url_test() {
        assert_eq!(
            hostname_from_url("opc.tcp://example.com:4840/path")
                .ok()
                .as_deref(),
            Some("example.com")
        );
        assert_eq!(
            hostname_from_url("opc.tcp://[::1]:4840").ok().as_deref(),
            Some("[::1]")
        );

        let err = hostname_from_url("opc.tcp:/only/path").unwrap_err();
        assert!(matches!(err, HostnameFromUrlError::MissingHost));
        assert_eq!(err.to_string(), "URL missing host");

        let err = hostname_from_url("not a url").unwrap_err();
        assert!(matches!(err, HostnameFromUrlError::Parse(_)));
        assert!(err.to_string().starts_with("Failed to parse URL:"));
    }

    #[test]
    fn hostname_port_from_url_test() {
        assert_eq!(
            hostname_port_from_url("opc.tcp://localhost:4855/path", 4840).unwrap(),
            ("localhost".to_string(), 4855)
        );
        assert_eq!(
            hostname_port_from_url("opc.tcp://localhost/path", 4840).unwrap(),
            ("localhost".to_string(), 4840)
        );
        assert_eq!(
            hostname_port_from_url("opc.tcp://[::1]:4855", 4840).unwrap(),
            ("[::1]".to_string(), 4855)
        );
        assert_eq!(
            hostname_port_from_url("http://localhost:4840", 4840).unwrap_err(),
            StatusCode::BadTcpEndpointUrlInvalid
        );
        assert_eq!(
            hostname_port_from_url("opc.tcp:/only/path", 4840).unwrap_err(),
            StatusCode::BadTcpEndpointUrlInvalid
        );
        assert_eq!(
            hostname_port_from_url("not a url", 4840).unwrap_err(),
            StatusCode::BadTcpEndpointUrlInvalid
        );
    }
}
