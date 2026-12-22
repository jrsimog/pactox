//! Live `stdio` MCP transport capture, configuration, and credential redaction.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::{Duration, Instant};

use pactox_core::{ContractSnapshot, InitConformanceMeta};
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::error::TransportError;
use crate::protocol::{
    MAX_LINE_BYTES, MAX_PAGES, build_initialize_params, extract_jsonrpc_result,
    parse_init_conformance_meta, parse_prompt_contract, parse_resource_contract,
    parse_server_identity, parse_tool_contract, redact_header_value, redact_url_credentials,
};

const MAX_STDERR_BYTES: usize = 2048;

const SENSITIVE_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api-key",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
];

const HEADER_FLAGS: &[&str] = &["-H", "--header", "--headers"];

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

/// Splits a raw command string into executable and arguments using POSIX-style quoting.
///
/// # Errors
///
/// Returns [`TransportError::InvalidConfig`] when the command is empty or contains an unterminated quote.
pub fn parse_stdio_command(raw: &str, timeout: Duration) -> Result<StdioConfig, TransportError> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\'
                    && let Some(&next) = chars.peek()
                {
                    if matches!(next, '"' | '\\' | '$' | '`') {
                        current.push(next);
                        let _ = chars.next();
                    } else {
                        current.push(ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(ch);
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err(TransportError::InvalidConfig(
                            "dangling escape character in stdio command".to_string(),
                        ));
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        parts.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c => {
                    in_token = true;
                    current.push(c);
                }
            },
            Some(_) => {}
        }
    }

    if quote.is_some() {
        return Err(TransportError::InvalidConfig(
            "unterminated quote in stdio command".to_string(),
        ));
    }
    if in_token {
        parts.push(current);
    }

    let mut iter = parts.into_iter();
    let Some(command) = iter.next() else {
        return Err(TransportError::InvalidConfig(
            "stdio command must not be empty".to_string(),
        ));
    };

    Ok(StdioConfig {
        command,
        args: iter.collect(),
        env: BTreeMap::new(),
        timeout,
    })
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

/// Live `stdio` MCP session supporting contract discovery and read-only tool invocation.
pub(crate) struct StdioSession {
    child: Child,
    stdin: Option<ChildStdin>,
    reader: Option<BufReader<ChildStdout>>,
    stderr_task: Option<JoinHandle<String>>,
    next_id: i64,
    last_init_meta: InitConformanceMeta,
    poisoned: bool,
}

impl Drop for StdioSession {
    fn drop(&mut self) {
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }
}

impl StdioSession {
    /// Spawns the configured MCP server subprocess with bounded stderr draining.
    pub(crate) fn spawn(config: &StdioConfig) -> Result<Self, TransportError> {
        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .envs(&config.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|source| TransportError::SpawnFailed {
            command: format_redacted_command(&config.command, &config.args),
            source,
        })?;

        let Some(stdin) = child.stdin.take() else {
            return Err(TransportError::Protocol(
                "child stdin pipe was unavailable".to_string(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            return Err(TransportError::Protocol(
                "child stdout pipe was unavailable".to_string(),
            ));
        };
        let stderr_task = child.stderr.take().map(|mut stderr| {
            tokio::spawn(async move {
                let mut captured = Vec::new();
                let mut buf = [0u8; 512];
                while let Ok(read) = stderr.read(&mut buf).await {
                    if read == 0 {
                        break;
                    }
                    let remaining = MAX_STDERR_BYTES.saturating_sub(captured.len());
                    if remaining > 0 {
                        let take = remaining.min(read);
                        captured.extend_from_slice(&buf[..take]);
                    }
                }
                String::from_utf8_lossy(&captured).trim().to_string()
            })
        });

        Ok(Self {
            child,
            stdin: Some(stdin),
            reader: Some(BufReader::new(stdout)),
            stderr_task,
            next_id: 1,
            last_init_meta: InitConformanceMeta::default(),
            poisoned: false,
        })
    }

    /// Runs `initialize`, `notifications/initialized`, and paginated discovery on this session.
    pub(crate) async fn discover_contract(
        &mut self,
        timeout: Duration,
    ) -> Result<CaptureOutcome, TransportError> {
        let Some(reader) = self.reader.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio reader was already closed".to_string(),
            ));
        };
        let Some(writer) = self.stdin.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio writer was already closed".to_string(),
            ));
        };
        let (outcome, init_meta) =
            run_mcp_session_with_id(reader, writer, &mut self.next_id, timeout).await?;
        self.last_init_meta = init_meta;
        Ok(outcome)
    }

    /// Returns conformance metadata observed during the last `initialize` handshake.
    pub(crate) fn init_meta(&self) -> InitConformanceMeta {
        self.last_init_meta.clone()
    }

    /// Sends an MCP `ping` liveness probe on an initialized session.
    pub(crate) async fn ping(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Value>, TransportError> {
        if self.poisoned {
            return Err(TransportError::Protocol(
                "stdio session closed after previous timeout".to_string(),
            ));
        }
        let Some(reader) = self.reader.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio reader was already closed".to_string(),
            ));
        };
        let Some(writer) = self.stdin.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio writer was already closed".to_string(),
            ));
        };
        let res = send_rpc(
            reader,
            writer,
            &mut self.next_id,
            "ping",
            json!({}),
            timeout,
        )
        .await;
        if matches!(res, Err(TransportError::Timeout { .. }))
            || matches!(&res, Err(TransportError::Protocol(msg)) if msg.contains("exceeded"))
        {
            self.poisoned = true;
            drop(self.stdin.take());
            drop(self.reader.take());
        }
        res
    }

    /// Calls a single tool via `tools/call` on an initialized session.
    pub(crate) async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> Result<Option<Value>, TransportError> {
        if self.poisoned {
            return Err(TransportError::Protocol(
                "stdio session closed after previous timeout".to_string(),
            ));
        }
        let Some(reader) = self.reader.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio reader was already closed".to_string(),
            ));
        };
        let Some(writer) = self.stdin.as_mut() else {
            return Err(TransportError::Protocol(
                "stdio writer was already closed".to_string(),
            ));
        };
        let params = json!({
            "name": name,
            "arguments": arguments
        });
        let res = send_rpc(
            reader,
            writer,
            &mut self.next_id,
            "tools/call",
            params,
            timeout,
        )
        .await;
        if matches!(res, Err(TransportError::Timeout { .. }))
            || matches!(&res, Err(TransportError::Protocol(msg)) if msg.contains("exceeded"))
        {
            self.poisoned = true;
            drop(self.stdin.take());
            drop(self.reader.take());
        }
        res
    }

    /// Closes stdio pipes, waits briefly for clean exit, kills if stalled, and returns stderr.
    pub(crate) async fn shutdown(mut self) -> Option<String> {
        drop(self.stdin.take());
        drop(self.reader.take());
        if tokio::time::timeout(Duration::from_millis(250), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = tokio::time::timeout(Duration::from_millis(250), self.child.wait()).await;
        }
        match self.stderr_task.take() {
            Some(mut handle) => {
                match tokio::time::timeout(Duration::from_millis(150), &mut handle).await {
                    Ok(Ok(text)) if !text.is_empty() => Some(text),
                    Ok(_) => None,
                    Err(_) => {
                        handle.abort();
                        None
                    }
                }
            }
            None => None,
        }
    }
}

#[cfg(test)]
pub(crate) async fn run_mcp_session<R, W>(
    reader: &mut R,
    writer: &mut W,
    timeout: Duration,
) -> Result<CaptureOutcome, TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut next_id = 1;
    let (outcome, _) = run_mcp_session_with_id(reader, writer, &mut next_id, timeout).await?;
    Ok(outcome)
}

async fn run_mcp_session_with_id<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    timeout: Duration,
) -> Result<(CaptureOutcome, InitConformanceMeta), TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let init_start = Instant::now();
    let init_result = send_rpc(
        reader,
        writer,
        next_id,
        "initialize",
        build_initialize_params(),
        timeout,
    )
    .await?
    .ok_or_else(|| {
        TransportError::Protocol("server does not implement `initialize`".to_string())
    })?;
    let initialize_ms = u64::try_from(init_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let server = parse_server_identity(&init_result);
    let capabilities = init_result.get("capabilities");

    send_notification(writer, "notifications/initialized", timeout).await?;

    let tools_start = Instant::now();
    let tool_values =
        fetch_paginated_list(reader, writer, next_id, "tools/list", "tools", timeout).await?;
    let tools_list_ms = u64::try_from(tools_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let tools: Vec<_> = tool_values.iter().filter_map(parse_tool_contract).collect();
    let init_meta = parse_init_conformance_meta(&init_result, tools.len());

    let resources = if capabilities
        .and_then(|c| c.get("resources"))
        .is_some_and(Value::is_object)
    {
        fetch_paginated_list(
            reader,
            writer,
            next_id,
            "resources/list",
            "resources",
            timeout,
        )
        .await?
        .iter()
        .filter_map(parse_resource_contract)
        .collect()
    } else {
        Vec::new()
    };

    let prompts = if capabilities
        .and_then(|c| c.get("prompts"))
        .is_some_and(Value::is_object)
    {
        fetch_paginated_list(reader, writer, next_id, "prompts/list", "prompts", timeout)
            .await?
            .iter()
            .filter_map(parse_prompt_contract)
            .collect()
    } else {
        Vec::new()
    };

    Ok((
        CaptureOutcome {
            snapshot: ContractSnapshot {
                schema_version: "1".to_string(),
                server,
                tools,
                resources,
                prompts,
            },
            timing: CaptureTiming {
                initialize_ms,
                tools_list_ms,
            },
        },
        init_meta,
    ))
}

async fn fetch_paginated_list<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    method: &'static str,
    list_key: &str,
    timeout: Duration,
) -> Result<Vec<Value>, TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut all_items = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_PAGES {
        let params = match &cursor {
            Some(c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let Some(result) = send_rpc(reader, writer, next_id, method, params, timeout).await? else {
            return Ok(Vec::new());
        };
        if let Some(items) = result.get(list_key).and_then(Value::as_array) {
            all_items.extend(items.iter().cloned());
        }
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(next) if !next.is_empty() => cursor = Some(next.to_string()),
            _ => return Ok(all_items),
        }
    }

    Err(TransportError::Protocol(format!(
        "`{method}` exceeded pagination limit of {MAX_PAGES} pages"
    )))
}

async fn send_notification<W>(
    writer: &mut W,
    method: &'static str,
    timeout: Duration,
) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin,
{
    let payload = json!({
        "jsonrpc": "2.0",
        "method": method
    });
    let mut line = serde_json::to_vec(&payload)?;
    line.push(b'\n');

    tokio::time::timeout(timeout, async {
        writer.write_all(&line).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| TransportError::Timeout {
        operation: method,
        timeout_secs: timeout.as_secs(),
        stderr: None,
    })??;
    Ok(())
}

async fn send_rpc<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    method: &'static str,
    params: Value,
    timeout: Duration,
) -> Result<Option<Value>, TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let id = *next_id;
    *next_id = next_id.saturating_add(1);

    let payload = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    });
    let mut line = serde_json::to_vec(&payload)?;
    line.push(b'\n');

    tokio::time::timeout(timeout, async {
        writer.write_all(&line).await?;
        writer.flush().await?;
        loop {
            let Some(raw) = read_bounded_line(reader, MAX_LINE_BYTES).await? else {
                return Err(TransportError::Protocol(format!(
                    "MCP server closed stdout while waiting for `{method}`"
                )));
            };
            let trimmed = raw.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = serde_json::from_slice(trimmed)?;
            if let Some(outcome) = extract_jsonrpc_result(&msg, id, method)? {
                return Ok(outcome);
            }
        }
    })
    .await
    .map_err(|_| TransportError::Timeout {
        operation: method,
        timeout_secs: timeout.as_secs(),
        stderr: None,
    })?
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos) > max_bytes {
                reader.consume(pos + 1);
                return Err(TransportError::Protocol(format!(
                    "MCP response line exceeded {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            return Ok(Some(out));
        }
        let len = buf.len();
        if out.len().saturating_add(len) > max_bytes {
            reader.consume(len);
            return Err(TransportError::Protocol(format!(
                "MCP response line exceeded {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
}

fn format_redacted_command(command: &str, args: &[String]) -> String {
    let redacted = redact_argv(args);
    if redacted.is_empty() {
        command.to_string()
    } else {
        format!("{command} {}", redacted.join(" "))
    }
}

pub(crate) fn attach_stderr(err: TransportError, stderr: Option<&str>) -> TransportError {
    let Some(text) = stderr else {
        return err;
    };
    match err {
        TransportError::Protocol(msg) => TransportError::Protocol(format!("{msg}; stderr: {text}")),
        TransportError::Timeout {
            operation,
            timeout_secs,
            ..
        } => TransportError::Timeout {
            operation,
            timeout_secs,
            stderr: Some(text.to_string()),
        },
        TransportError::Serialization(e) => {
            TransportError::Protocol(format!("invalid JSON-RPC response ({e}); stderr: {text}"))
        }
        other => other,
    }
}

/// Returns a redacted copy of `argv` masking secret flags, headers, and URL credentials.
#[must_use]
pub fn redact_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(argv.len());
    let mut pending = PendingValue::None;

    for arg in argv {
        match pending {
            PendingValue::Secret => {
                out.push("[REDACTED]".to_string());
                pending = PendingValue::None;
                continue;
            }
            PendingValue::Header => {
                out.push(redact_header_value(arg));
                pending = PendingValue::None;
                continue;
            }
            PendingValue::None => {}
        }

        if arg.starts_with('-')
            && let Some((key, val)) = arg.split_once('=')
        {
            if is_header_flag(key) {
                out.push(format!("{key}={}", redact_header_value(val)));
                continue;
            }
            if is_sensitive_flag(key) {
                out.push(format!("{key}=[REDACTED]"));
                continue;
            }
            if val.contains("://") {
                out.push(format!("{key}={}", redact_url_credentials(val)));
                continue;
            }
        }

        if arg.contains("://") {
            out.push(redact_url_credentials(arg));
            continue;
        }

        if let Some((key, val)) = arg.split_once('=') {
            if is_header_flag(key) {
                out.push(format!("{key}={}", redact_header_value(val)));
                continue;
            }
            if is_sensitive_flag(key) {
                out.push(format!("{key}=[REDACTED]"));
                continue;
            }
        }

        if is_header_flag(arg) {
            out.push(arg.clone());
            pending = PendingValue::Header;
            continue;
        }

        if is_sensitive_flag(arg) {
            out.push(arg.clone());
            pending = PendingValue::Secret;
            continue;
        }

        if arg.contains(':') && !arg.contains("://") {
            let redacted = redact_header_value(arg);
            if redacted != *arg {
                out.push(redacted);
                continue;
            }
        }

        out.push(arg.clone());
    }

    out
}

enum PendingValue {
    None,
    Secret,
    Header,
}

fn is_header_flag(flag: &str) -> bool {
    HEADER_FLAGS.contains(&flag)
}

fn is_sensitive_flag(flag: &str) -> bool {
    let lower = flag.trim_start_matches('-').to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|key| lower.contains(key))
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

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
