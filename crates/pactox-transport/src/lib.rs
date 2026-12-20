//! Transport boundary for `pactox`.
//!
//! Provides live `stdio` MCP contract capture, Streamable HTTP configuration,
//! credential redaction, and safe read-only smoke tool filtering isolated from
//! `pactox-core`.

pub mod error;
pub mod http;
pub mod smoke;
pub mod stdio;

pub use error::TransportError;
pub use http::HttpConfig;
pub use smoke::select_safe_smoke_tools;
pub use stdio::{
    CaptureOutcome, CaptureTiming, StdioConfig, capture_stdio_snapshot,
    capture_stdio_snapshot_async, parse_stdio_command, redact_argv,
};
