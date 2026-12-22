//! Transport boundary for `pactox`.
//!
//! Provides live `stdio` and Streamable HTTP/SSE MCP contract capture,
//! credential redaction, safe read-only smoke execution, runtime conformance
//! probes (`PX-CONF-001..006`), and opt-in BYOK semantic AI auditing
//! (`PX-AI-001..002`) isolated from `pactox-core`.

pub mod ai;
pub mod error;
pub mod http;
mod protocol;
pub mod smoke;
pub mod stdio;

pub use ai::{AiAuditConfig, AiProvider, run_ai_audit, run_ai_audit_async};
pub use error::TransportError;
pub use http::{
    HttpConfig, capture_http_snapshot, capture_http_snapshot_async, parse_http_header,
    validate_http_url,
};
pub use smoke::{
    SmokeOptions, SmokeReport, SmokeStatus, SmokeToolResult, build_safe_smoke_arguments,
    run_http_smoke, run_http_smoke_async, run_http_smoke_with_options,
    run_http_smoke_with_options_async, run_stdio_smoke, run_stdio_smoke_async,
    run_stdio_smoke_with_options, run_stdio_smoke_with_options_async, select_safe_smoke_tools,
};
pub use stdio::{
    CaptureOutcome, CaptureTiming, StdioConfig, capture_stdio_snapshot,
    capture_stdio_snapshot_async, parse_stdio_command, redact_argv,
};
