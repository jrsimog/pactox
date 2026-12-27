//! Live `stdio` MCP transport capture, configuration, and credential redaction.

mod command;
mod redact;
mod rpc;
mod session;

use std::collections::BTreeMap;
use std::time::Duration;

use pactox_core::ContractSnapshot;

use crate::error::TransportError;

pub use command::parse_stdio_command;
pub use redact::redact_argv;
pub(crate) use session::{StdioSession, attach_stderr};

/// Configuration for launching a `stdio` MCP server subprocess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioConfig {
    /// Executable path or command name.
    pub command: String,
    /// Arguments passed to the executable.
    pub args: Vec<String>,
    /// Explicit environment variables injected into the child process.
    pub env: BTreeMap<String, String>,
    /// Per-request timeout for `initialize`, `tools/list`, `resources/list`, and `prompts/list`.
    pub timeout: Duration,
}

/// Startup and discovery latency metrics captured from a live server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureTiming {
    /// Elapsed time from `initialize` send to response in milliseconds.
    pub initialize_ms: u64,
    /// Elapsed time for full `tools/list` discovery in milliseconds.
    pub tools_list_ms: u64,
}

/// Snapshot and latency metrics produced by a live `stdio` MCP capture.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptureOutcome {
    /// Canonical contract snapshot discovered from the live server.
    pub snapshot: ContractSnapshot,
    /// Measured handshake and discovery timings.
    pub timing: CaptureTiming,
}

/// Captures a live MCP contract snapshot over `stdio` using a dedicated single-threaded runtime.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning fails, the server times out, or JSON-RPC framing is invalid.
pub fn capture_stdio_snapshot(config: &StdioConfig) -> Result<CaptureOutcome, TransportError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(capture_stdio_snapshot_async(config))
}

/// Captures a live MCP contract snapshot over `stdio` asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning fails, the server times out, or JSON-RPC framing is invalid.
pub async fn capture_stdio_snapshot_async(
    config: &StdioConfig,
) -> Result<CaptureOutcome, TransportError> {
    let mut session = StdioSession::spawn(config)?;
    let result = session.discover_contract(config.timeout).await;
    let stderr_excerpt = session.shutdown().await;
    match result {
        Ok(outcome) => Ok(outcome),
        Err(err) => Err(attach_stderr(err, stderr_excerpt.as_deref())),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, duplex};

    use super::rpc::run_mcp_session;
    use super::*;

    #[test]
    fn redacts_flags_equals_headers_and_authority_credentials() {
        let args = vec![
            "--token".to_string(),
            "ghp_secret123".to_string(),
            "--api-key=sk_live_abc".to_string(),
            "https://user:p@ss@example.com/mcp".to_string(),
            "https://api.example.com/users/alice@example.com?email=a@b.com".to_string(),
            "--header".to_string(),
            "Authorization: Bearer eyJhbGciOi".to_string(),
            "-H".to_string(),
            "X-API-Key: supersecret".to_string(),
            "--header=Accept: application/json".to_string(),
            "--header=Authorization: Bearer hidden".to_string(),
            "--timeout".to_string(),
            "10".to_string(),
        ];
        let redacted = redact_argv(&args);
        assert_eq!(redacted[1], "[REDACTED]");
        assert_eq!(redacted[2], "--api-key=[REDACTED]");
        assert_eq!(redacted[3], "https://[REDACTED]@example.com/mcp");
        assert_eq!(
            redacted[4],
            "https://api.example.com/users/alice@example.com?email=a@b.com"
        );
        assert_eq!(redacted[6], "Authorization: [REDACTED]");
        assert_eq!(redacted[8], "X-API-Key: [REDACTED]");
        assert_eq!(redacted[9], "--header=Accept: application/json");
        assert_eq!(redacted[10], "--header=Authorization: [REDACTED]");
        assert_eq!(redacted[12], "10");
    }

    #[test]
    fn parses_stdio_command_with_quotes_and_rejects_invalid() {
        let parsed =
            parse_stdio_command("sb --root \"/tmp/my brain\" 'mcp'", Duration::from_secs(5))
                .unwrap();
        assert_eq!(parsed.command, "sb");
        assert_eq!(parsed.args, vec!["--root", "/tmp/my brain", "mcp"]);

        assert!(parse_stdio_command("   ", Duration::from_secs(5)).is_err());
        assert!(parse_stdio_command("sb \"unterminated", Duration::from_secs(5)).is_err());
    }

    #[test]
    fn captures_paginated_mcp_session_over_duplex() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (client_io, server_io) = duplex(16 * 1024);
            let (client_read, mut client_write) = tokio::io::split(client_io);
            let (server_read, mut server_write) = tokio::io::split(server_io);

            let server = tokio::spawn(async move {
                let mut reader = BufReader::new(server_read);
                let mut line = String::new();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let init: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(init["method"], "initialize");
                let notif = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"text": "booting"}});
                server_write.write_all(format!("{notif}\n").as_bytes()).await.unwrap();
                let init_resp = json!({
                    "jsonrpc": "2.0",
                    "id": init["id"],
                    "result": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
                        "serverInfo": { "name": "mock-mcp", "version": "1.2.3" }
                    }
                });
                server_write.write_all(format!("{init_resp}\n").as_bytes()).await.unwrap();
                server_write.flush().await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let initialized: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(initialized["method"], "notifications/initialized");

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let tools_p1: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(tools_p1["method"], "tools/list");
                let tools_resp_1 = json!({
                    "jsonrpc": "2.0",
                    "id": tools_p1["id"],
                    "result": {
                        "tools": [{
                            "name": "read_note",
                            "description": "Read a note",
                            "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
                            "annotations": {"readOnlyHint": true}
                        }],
                        "nextCursor": "page2"
                    }
                });
                server_write.write_all(format!("{tools_resp_1}\n").as_bytes()).await.unwrap();
                server_write.flush().await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let tools_p2: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(tools_p2["params"]["cursor"], "page2");
                let tools_resp_2 = json!({
                    "jsonrpc": "2.0",
                    "id": tools_p2["id"],
                    "result": {
                        "tools": [{
                            "name": "search_notes",
                            "description": "Search notes",
                            "inputSchema": {"type": "object", "properties": {}}
                        }]
                    }
                });
                server_write.write_all(format!("{tools_resp_2}\n").as_bytes()).await.unwrap();
                server_write.flush().await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let res_req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(res_req["method"], "resources/list");
                let res_resp = json!({
                    "jsonrpc": "2.0",
                    "id": res_req["id"],
                    "result": {
                        "resources": [{
                            "uri": "mem://index",
                            "name": "index",
                            "mimeType": "text/markdown"
                        }]
                    }
                });
                server_write.write_all(format!("{res_resp}\n").as_bytes()).await.unwrap();
                server_write.flush().await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let prompt_req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(prompt_req["method"], "prompts/list");
                let prompt_resp = json!({
                    "jsonrpc": "2.0",
                    "id": prompt_req["id"],
                    "result": {
                        "prompts": [{
                            "name": "summarize",
                            "description": "Summarize text",
                            "arguments": [
                                {"name": "topic", "required": true},
                                {"name": "tone", "required": false}
                            ]
                        }]
                    }
                });
                server_write.write_all(format!("{prompt_resp}\n").as_bytes()).await.unwrap();
                server_write.flush().await.unwrap();
            });

            let mut reader = BufReader::new(client_read);
            let outcome = run_mcp_session(&mut reader, &mut client_write, Duration::from_secs(2))
                .await
                .unwrap();
            server.await.unwrap();

            assert_eq!(outcome.snapshot.server.name, "mock-mcp");
            assert_eq!(outcome.snapshot.server.version, "1.2.3");
            assert_eq!(outcome.snapshot.tools.len(), 2);
            assert_eq!(outcome.snapshot.tools[0].name, "read_note");
            assert_eq!(outcome.snapshot.tools[1].name, "search_notes");
            assert_eq!(outcome.snapshot.resources.len(), 1);
            assert_eq!(outcome.snapshot.resources[0].uri, "mem://index");
            assert_eq!(outcome.snapshot.prompts.len(), 1);
            assert_eq!(outcome.snapshot.prompts[0].required_arguments, vec!["topic"]);
        });
    }

    #[test]
    fn mcp_session_times_out_when_server_is_silent() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (client_io, _server_io) = duplex(1024);
            let (client_read, mut client_write) = tokio::io::split(client_io);
            let mut reader = BufReader::new(client_read);
            let err = run_mcp_session(&mut reader, &mut client_write, Duration::from_millis(80))
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                TransportError::Timeout {
                    operation: "initialize",
                    ..
                }
            ));
        });
    }

    #[test]
    fn redact_argv_masks_url_authority_and_query_secrets() {
        let args = vec![
            "https://alice:mypass@mcp.example.com/mcp?token=abc".to_string(),
            "https://mcp.example.com/sse?key=AIzaSecret".to_string(),
            "https://mcp.example.com/sse?v=1&token=secret123".to_string(),
            "--url=https://alice:mypass@mcp.example.com/mcp?token=abc".to_string(),
        ];
        let redacted = redact_argv(&args);
        assert_eq!(
            redacted,
            vec![
                "https://[REDACTED]@mcp.example.com/mcp?token=[REDACTED]",
                "https://mcp.example.com/sse?key=[REDACTED]",
                "https://mcp.example.com/sse?v=1&token=[REDACTED]",
                "--url=https://[REDACTED]@mcp.example.com/mcp?token=[REDACTED]",
            ]
        );
    }
}
