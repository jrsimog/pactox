//! Managed subprocess lifecycle for live `stdio` MCP sessions.

use std::process::Stdio;
use std::time::Duration;

use pactox_core::InitConformanceMeta;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::error::TransportError;

use super::redact::format_redacted_command;
use super::rpc::{run_mcp_session_with_id, send_rpc};
use super::{CaptureOutcome, StdioConfig};

const MAX_STDERR_BYTES: usize = 2048;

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
        let stderr_task = child.stderr.take().map(spawn_stderr_drain);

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
        self.call_active_rpc("ping", json!({}), timeout).await
    }

    /// Calls a single tool via `tools/call` on an initialized session.
    pub(crate) async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
        timeout: Duration,
    ) -> Result<Option<Value>, TransportError> {
        let params = json!({
            "name": name,
            "arguments": arguments
        });
        self.call_active_rpc("tools/call", params, timeout).await
    }

    /// Closes stdio pipes, waits briefly for clean exit, kills if stalled, and returns stderr.
    pub(crate) async fn shutdown(mut self) -> Option<String> {
        drop(self.stdin.take());
        drop(self.reader.take());
        if tokio::time::timeout(Duration::from_millis(250), self.child.wait())
            .await
            .is_err()
        {
            drop(self.child.start_kill());
            drop(tokio::time::timeout(Duration::from_millis(250), self.child.wait()).await);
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

    async fn call_active_rpc(
        &mut self,
        method: &'static str,
        params: Value,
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
        let res = send_rpc(reader, writer, &mut self.next_id, method, params, timeout).await;
        if matches!(res, Err(TransportError::Timeout { .. }))
            || matches!(&res, Err(TransportError::Protocol(msg)) if msg.contains("exceeded"))
        {
            self.poisoned = true;
            drop(self.stdin.take());
            drop(self.reader.take());
        }
        res
    }
}

fn spawn_stderr_drain(mut stderr: ChildStderr) -> JoinHandle<String> {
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
