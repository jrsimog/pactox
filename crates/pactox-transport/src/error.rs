//! Error types produced by `pactox-transport`.

use thiserror::Error;

/// Errors returned while configuring or running MCP transports.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TransportError {
    /// Live capture for this transport mode is not supported by this build.
    #[error("live transport `{0}` is not supported")]
    NotImplemented(&'static str),

    /// Caller supplied incompatible transport flags or invalid command syntax.
    #[error("invalid transport configuration: {0}")]
    InvalidConfig(String),

    /// Failed to spawn the MCP server subprocess.
    #[error("failed to spawn MCP command `{command}`: {source}")]
    SpawnFailed {
        /// Executable name or path that failed to spawn.
        command: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Unexpected I/O failure while communicating with the MCP server.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to encode or decode a JSON-RPC 2.0 payload.
    #[error("JSON-RPC serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Server deviated from newline-delimited MCP JSON-RPC 2.0 framing.
    #[error("MCP protocol error: {0}")]
    Protocol(String),

    /// An MCP operation did not finish within the configured timeout.
    #[error("MCP `{operation}` timed out after {timeout_secs}s{}", format_stderr(.stderr))]
    Timeout {
        /// RPC method name that exceeded the deadline.
        operation: &'static str,
        /// Configured timeout in seconds.
        timeout_secs: u64,
        /// Optional excerpt captured from child stderr.
        stderr: Option<String>,
    },

    /// An HTTP or SSE transport operation failed.
    #[error("HTTP transport error for `{url}`: {message}")]
    Http {
        /// Redacted target URL.
        url: String,
        /// Human-readable transport failure message.
        message: String,
    },

    /// Server returned a JSON-RPC error object for an RPC call.
    #[error("MCP `{method}` failed with JSON-RPC error {code}: {message}")]
    RpcError {
        /// RPC method name that returned an error.
        method: &'static str,
        /// JSON-RPC numeric error code.
        code: i64,
        /// Human-readable error message from the server.
        message: String,
    },
}

fn format_stderr(stderr: &Option<String>) -> String {
    match stderr {
        Some(text) if !text.is_empty() => format!("; stderr: {text}"),
        _ => String::new(),
    }
}
