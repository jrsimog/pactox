//! Validation helpers for MCP HTTP endpoint URLs and request headers.

use std::collections::BTreeMap;

use reqwest::Url;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use crate::error::TransportError;
use crate::protocol::redact_url_credentials;

/// Parses a single `Name: Value` HTTP header while rejecting empty names and CRLF injection.
///
/// # Errors
///
/// Returns [`TransportError::InvalidConfig`] when the header syntax is malformed or contains control characters.
pub fn parse_http_header(raw: &str) -> Result<(String, String), TransportError> {
    if raw.contains('\r') || raw.contains('\n') {
        return Err(TransportError::InvalidConfig(
            "HTTP header must not contain CR or LF characters".to_string(),
        ));
    }
    let Some((name, value)) = raw.split_once(':') else {
        return Err(TransportError::InvalidConfig(
            "HTTP header must use `Name: Value` format".to_string(),
        ));
    };
    let trimmed_name = name.trim();
    let trimmed_value = value.trim();
    validate_header_pair(trimmed_name, trimmed_value)?;
    Ok((trimmed_name.to_string(), trimmed_value.to_string()))
}

/// Validates that `url` is an absolute `http://` or `https://` URL with a host.
///
/// # Errors
///
/// Returns [`TransportError::InvalidConfig`] when the URL cannot be parsed or uses an unsupported scheme.
pub fn validate_http_url(url: &str) -> Result<(), TransportError> {
    let parsed = parse_target_url(url)?;
    if parsed.host_str().is_none() {
        return Err(TransportError::InvalidConfig(format!(
            "HTTP endpoint URL must include a host: {}",
            redact_url_credentials(url)
        )));
    }
    Ok(())
}

pub(super) fn parse_target_url(raw: &str) -> Result<Url, TransportError> {
    let parsed = Url::parse(raw).map_err(|err| {
        TransportError::InvalidConfig(format!(
            "invalid HTTP URL `{}`: {err}",
            redact_url_credentials(raw)
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(TransportError::InvalidConfig(format!(
            "unsupported URL scheme `{}`; expected `http` or `https`",
            parsed.scheme()
        )));
    }
    Ok(parsed)
}

pub(super) fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

pub(super) fn validate_header_pair(
    name: &str,
    value: &str,
) -> Result<(HeaderName, HeaderValue), TransportError> {
    if name.contains('\r') || name.contains('\n') || value.contains('\r') || value.contains('\n') {
        return Err(TransportError::InvalidConfig(
            "HTTP header must not contain CR or LF characters".to_string(),
        ));
    }
    if name.is_empty() {
        return Err(TransportError::InvalidConfig(
            "HTTP header name must not be empty".to_string(),
        ));
    }
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| TransportError::InvalidConfig(format!("invalid HTTP header name `{name}`")))?;
    let header_value = HeaderValue::from_str(value).map_err(|_| {
        TransportError::InvalidConfig(format!("invalid value for HTTP header `{name}`"))
    })?;
    Ok((header_name, header_value))
}

pub(super) fn build_header_map(
    headers: &BTreeMap<String, String>,
) -> Result<HeaderMap, TransportError> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let (header_name, header_value) = validate_header_pair(name.trim(), value.trim())?;
        map.insert(header_name, header_value);
    }
    Ok(map)
}
