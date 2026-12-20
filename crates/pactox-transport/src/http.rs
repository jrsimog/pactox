//! Streamable HTTP and SSE transport configuration.

use std::collections::BTreeMap;
use std::time::Duration;

/// Configuration for connecting to a remote MCP endpoint over Streamable HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    /// Target MCP endpoint URL.
    pub url: String,
    /// Optional HTTP headers such as authorization tokens.
    pub headers: BTreeMap<String, String>,
    /// Request and handshake timeout.
    pub timeout: Duration,
}
