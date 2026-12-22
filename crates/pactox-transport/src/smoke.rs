//! Safety filters and live read-only smoke test execution for MCP tools.

use std::time::{Duration, Instant};

use pactox_core::{
    ConformanceObservation, ContractSnapshot, Finding, InitConformanceMeta, OutputSchemaCheck,
    ProbeOutcome, ToolContract, evaluate_conformance,
};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::TransportError;
use crate::http::{HttpConfig, HttpMcpSession};
use crate::stdio::{StdioConfig, StdioSession, attach_stderr};

/// Execution outcome for a single MCP tool during live smoke testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SmokeStatus {
    /// Tool call completed without a JSON-RPC error or `isError: true`.
    Passed,
    /// Tool was skipped because required arguments lacked safe defaults or constants.
    Skipped,
    /// Tool call returned a transport, JSON-RPC, or MCP `isError: true` failure.
    Failed,
}

/// Result recorded for one tool evaluated during a live smoke run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmokeToolResult {
    /// MCP tool name.
    pub tool: String,
    /// Smoke outcome status.
    pub status: SmokeStatus,
    /// Elapsed call duration in milliseconds.
    pub elapsed_ms: u64,
    /// Optional reason or failure summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

const UNKNOWN_PROBE_TOOL: &str = "__pactox_nonexistent_tool__";

/// Execution toggles controlling read-only filtering and conformance probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmokeOptions {
    /// Restrict smoke execution to tools explicitly annotated `readOnlyHint: true`.
    pub read_only_only: bool,
    /// Run safe runtime conformance probes (`PX-CONF-001..006`).
    pub check_conformance: bool,
}

impl Default for SmokeOptions {
    fn default() -> Self {
        Self {
            read_only_only: true,
            check_conformance: false,
        }
    }
}

/// Summary report emitted by a live MCP smoke test run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SmokeReport {
    /// Server name reported during `initialize`.
    pub server_name: String,
    /// Total tools eligible after applying the read-only filter.
    pub selected: usize,
    /// Number of tools that passed execution.
    pub passed: usize,
    /// Number of tools skipped due to missing required defaults.
    pub skipped: usize,
    /// Number of tools that failed execution.
    pub failed: usize,
    /// Per-tool smoke results.
    pub results: Vec<SmokeToolResult>,
    /// Runtime conformance and error-leakage findings when `check_conformance` is enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conformance_findings: Vec<Finding>,
}

/// Selects only tools explicitly annotated with `readOnlyHint: true` and not `destructiveHint: true`.
#[must_use]
pub fn select_safe_smoke_tools(snapshot: &ContractSnapshot) -> Vec<&ToolContract> {
    snapshot
        .tools
        .iter()
        .filter(|tool| {
            tool.annotations.as_ref().is_some_and(|ann| {
                ann.read_only_hint == Some(true) && ann.destructive_hint != Some(true)
            })
        })
        .collect()
}

/// Builds safe arguments for a smoke invocation without inventing arbitrary values.
///
/// Returns `Ok(object)` when every required parameter provides a schema `const` or `default`,
/// or when the tool has no required parameters. Returns `Err(missing_keys)` otherwise.
pub fn build_safe_smoke_arguments(tool: &ToolContract) -> Result<Value, Vec<String>> {
    let required = tool
        .input_schema
        .get("required")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut args = Map::new();
    let properties = tool
        .input_schema
        .get("properties")
        .and_then(Value::as_object);
    let mut missing = Vec::new();

    for key in required {
        let prop = properties.and_then(|map| map.get(&key));
        if let Some(val) = prop
            .and_then(|schema| schema.get("const").or_else(|| schema.get("default")))
            .cloned()
        {
            args.insert(key, val);
        } else {
            missing.push(key);
        }
    }

    if missing.is_empty() {
        Ok(Value::Object(args))
    } else {
        Err(missing)
    }
}

/// Executes live read-only smoke calls over `stdio` using a dedicated single-threaded runtime.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning, handshake, or discovery fails.
pub fn run_stdio_smoke(
    config: &StdioConfig,
    read_only_only: bool,
) -> Result<SmokeReport, TransportError> {
    run_stdio_smoke_with_options(
        config,
        SmokeOptions {
            read_only_only,
            check_conformance: false,
        },
    )
}

/// Executes live smoke calls and optional conformance probes over `stdio`.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning, handshake, or discovery fails.
pub fn run_stdio_smoke_with_options(
    config: &StdioConfig,
    options: SmokeOptions,
) -> Result<SmokeReport, TransportError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_stdio_smoke_with_options_async(config, options))
}

/// Executes live read-only smoke calls over `stdio` asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning, handshake, or discovery fails.
pub async fn run_stdio_smoke_async(
    config: &StdioConfig,
    read_only_only: bool,
) -> Result<SmokeReport, TransportError> {
    run_stdio_smoke_with_options_async(
        config,
        SmokeOptions {
            read_only_only,
            check_conformance: false,
        },
    )
    .await
}

/// Executes live smoke calls and optional conformance probes over `stdio` asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if spawning, handshake, or discovery fails.
pub async fn run_stdio_smoke_with_options_async(
    config: &StdioConfig,
    options: SmokeOptions,
) -> Result<SmokeReport, TransportError> {
    let mut session = StdioSession::spawn(config)?;
    let result = async {
        let outcome = session.discover_contract(config.timeout).await?;
        let mut caller = StdioCaller {
            session: &mut session,
            timeout: config.timeout,
        };
        Ok(execute_smoke_calls(&mut caller, &outcome.snapshot, options).await)
    }
    .await;

    let stderr_excerpt = session.shutdown().await;
    match result {
        Ok(report) => Ok(report),
        Err(err) => Err(attach_stderr(err, stderr_excerpt.as_deref())),
    }
}

/// Executes live read-only smoke calls over Streamable HTTP/SSE using a dedicated runtime.
///
/// # Errors
///
/// Returns [`TransportError`] if configuration, handshake, or discovery fails.
pub fn run_http_smoke(
    config: &HttpConfig,
    read_only_only: bool,
) -> Result<SmokeReport, TransportError> {
    run_http_smoke_with_options(
        config,
        SmokeOptions {
            read_only_only,
            check_conformance: false,
        },
    )
}

/// Executes live smoke calls and optional conformance probes over Streamable HTTP/SSE.
///
/// # Errors
///
/// Returns [`TransportError`] if configuration, handshake, or discovery fails.
pub fn run_http_smoke_with_options(
    config: &HttpConfig,
    options: SmokeOptions,
) -> Result<SmokeReport, TransportError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(run_http_smoke_with_options_async(config, options))
}

/// Executes live read-only smoke calls over Streamable HTTP/SSE asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if configuration, handshake, or discovery fails.
pub async fn run_http_smoke_async(
    config: &HttpConfig,
    read_only_only: bool,
) -> Result<SmokeReport, TransportError> {
    run_http_smoke_with_options_async(
        config,
        SmokeOptions {
            read_only_only,
            check_conformance: false,
        },
    )
    .await
}

/// Executes live smoke calls and optional conformance probes over Streamable HTTP/SSE asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if configuration, handshake, or discovery fails.
pub async fn run_http_smoke_with_options_async(
    config: &HttpConfig,
    options: SmokeOptions,
) -> Result<SmokeReport, TransportError> {
    let mut session = HttpMcpSession::connect(config)?;
    let result = async {
        let outcome = session.discover_contract().await?;
        Ok(execute_smoke_calls(&mut session, &outcome.snapshot, options).await)
    }
    .await;

    session.close().await;
    result
}

trait SmokeCaller {
    async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<Value>, TransportError>;

    async fn ping(&mut self) -> Result<Option<Value>, TransportError>;

    fn init_meta(&self) -> InitConformanceMeta;
}

struct StdioCaller<'a> {
    session: &'a mut StdioSession,
    timeout: Duration,
}

impl SmokeCaller for StdioCaller<'_> {
    async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<Value>, TransportError> {
        self.session.call_tool(name, arguments, self.timeout).await
    }

    async fn ping(&mut self) -> Result<Option<Value>, TransportError> {
        self.session.ping(self.timeout).await
    }

    fn init_meta(&self) -> InitConformanceMeta {
        self.session.init_meta()
    }
}

impl SmokeCaller for HttpMcpSession {
    async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<Value>, TransportError> {
        HttpMcpSession::call_tool(self, name, arguments).await
    }

    async fn ping(&mut self) -> Result<Option<Value>, TransportError> {
        HttpMcpSession::ping(self).await
    }

    fn init_meta(&self) -> InitConformanceMeta {
        HttpMcpSession::init_meta(self)
    }
}

async fn execute_smoke_calls<C: SmokeCaller>(
    caller: &mut C,
    snapshot: &ContractSnapshot,
    options: SmokeOptions,
) -> SmokeReport {
    let targets = select_target_tools(snapshot, options.read_only_only);
    let mut results = Vec::with_capacity(targets.len());
    let mut output_checks = Vec::new();

    for tool in targets {
        let args = match build_safe_smoke_arguments(tool) {
            Ok(val) => val,
            Err(missing) => {
                results.push(SmokeToolResult {
                    tool: tool.name.clone(),
                    status: SmokeStatus::Skipped,
                    elapsed_ms: 0,
                    message: Some(format!(
                        "missing default or const for required parameter(s): {}",
                        missing.join(", ")
                    )),
                });
                continue;
            }
        };
        let start = Instant::now();
        let call_res = caller.call_tool(&tool.name, &args).await;
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if options.check_conformance
            && let Ok(Some(payload)) = &call_res
            && payload.get("isError").and_then(Value::as_bool) != Some(true)
            && let Some(output_schema) = &tool.output_schema
        {
            output_checks.push(OutputSchemaCheck {
                tool: tool.name.clone(),
                output_schema: output_schema.clone(),
                response_payload: payload.clone(),
            });
        }
        results.push(classify_tool_call(&tool.name, elapsed_ms, call_res));
    }

    let conformance_findings = if options.check_conformance {
        run_conformance_probes(caller, snapshot, &results, output_checks).await
    } else {
        Vec::new()
    };

    build_smoke_report(snapshot.server.name.clone(), results, conformance_findings)
}

async fn run_conformance_probes<C: SmokeCaller>(
    caller: &mut C,
    snapshot: &ContractSnapshot,
    smoke_results: &[SmokeToolResult],
    output_checks: Vec<OutputSchemaCheck>,
) -> Vec<Finding> {
    let mut error_messages = Vec::new();
    for item in smoke_results {
        if item.status == SmokeStatus::Failed
            && let Some(msg) = &item.message
        {
            error_messages.push((format!("tool:{}", item.tool), msg.clone()));
        }
    }

    let empty_args = Value::Object(Map::new());
    let unknown_outcome =
        classify_probe_outcome(caller.call_tool(UNKNOWN_PROBE_TOOL, &empty_args).await);
    record_probe_error("server:unknown_tool", &unknown_outcome, &mut error_messages);

    let invalid_args = match find_invalid_args_probe(snapshot) {
        Some((tool_name, bad_args)) => {
            let outcome = classify_probe_outcome(caller.call_tool(&tool_name, &bad_args).await);
            record_probe_error(&format!("tool:{tool_name}"), &outcome, &mut error_messages);
            Some((tool_name, outcome))
        }
        None => None,
    };

    let ping_outcome = classify_ping_outcome(caller.ping().await);
    record_probe_error("server:ping", &ping_outcome, &mut error_messages);

    evaluate_conformance(&ConformanceObservation {
        unknown_tool: Some(unknown_outcome),
        invalid_args,
        error_messages,
        ping: Some(ping_outcome),
        init_meta: Some(caller.init_meta()),
        output_checks,
    })
}

fn classify_ping_outcome(result: Result<Option<Value>, TransportError>) -> ProbeOutcome {
    match result {
        Ok(None) => ProbeOutcome::RejectedJsonRpc {
            code: -32601,
            message: "method not found".to_string(),
        },
        Ok(Some(Value::Object(map))) => {
            if map.get("isError").and_then(Value::as_bool) == Some(true) {
                ProbeOutcome::RejectedToolError {
                    message: extract_error_message(&Value::Object(map)),
                }
            } else {
                ProbeOutcome::Accepted {
                    preview: "{}".to_string(),
                }
            }
        }
        Ok(Some(_)) => ProbeOutcome::TransportFailure {
            message: "MCP `ping` returned non-object result".to_string(),
        },
        Err(TransportError::RpcError { code, message, .. }) => {
            ProbeOutcome::RejectedJsonRpc { code, message }
        }
        Err(err) => ProbeOutcome::TransportFailure {
            message: err.to_string(),
        },
    }
}

fn classify_probe_outcome(result: Result<Option<Value>, TransportError>) -> ProbeOutcome {
    match result {
        Ok(None) => ProbeOutcome::RejectedJsonRpc {
            code: -32601,
            message: "method not found".to_string(),
        },
        Ok(Some(payload)) => {
            if payload.get("isError").and_then(Value::as_bool) == Some(true) {
                ProbeOutcome::RejectedToolError {
                    message: extract_error_message(&payload),
                }
            } else {
                ProbeOutcome::Accepted {
                    preview: "unexpected non-error tool result".to_string(),
                }
            }
        }
        Err(TransportError::RpcError { code, message, .. }) => {
            ProbeOutcome::RejectedJsonRpc { code, message }
        }
        Err(err) => ProbeOutcome::TransportFailure {
            message: err.to_string(),
        },
    }
}

fn record_probe_error(
    target: &str,
    outcome: &ProbeOutcome,
    error_messages: &mut Vec<(String, String)>,
) {
    match outcome {
        ProbeOutcome::RejectedJsonRpc { message, .. }
        | ProbeOutcome::RejectedToolError { message }
        | ProbeOutcome::TransportFailure { message } => {
            error_messages.push((target.to_string(), message.clone()));
        }
        ProbeOutcome::Accepted { .. } | _ => {}
    }
}

fn find_invalid_args_probe(snapshot: &ContractSnapshot) -> Option<(String, Value)> {
    for tool in select_safe_smoke_tools(snapshot) {
        let Some(required) = tool.input_schema.get("required").and_then(Value::as_array) else {
            continue;
        };
        let Some(properties) = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        else {
            continue;
        };

        for req_val in required {
            let Some(req_key) = req_val.as_str() else {
                continue;
            };
            let Some(prop_schema) = properties.get(req_key) else {
                continue;
            };
            let Some(bad_value) = mismatched_value_for_schema(prop_schema) else {
                continue;
            };
            let mut args = Map::new();
            for other_val in required {
                if let Some(other_key) = other_val.as_str()
                    && other_key != req_key
                    && let Some(default_val) = properties
                        .get(other_key)
                        .and_then(|s| s.get("const").or_else(|| s.get("default")))
                        .cloned()
                {
                    args.insert(other_key.to_string(), default_val);
                }
            }
            args.insert(req_key.to_string(), bad_value);
            return Some((tool.name.clone(), Value::Object(args)));
        }
    }
    None
}

fn mismatched_value_for_schema(schema: &Value) -> Option<Value> {
    let ty = schema.get("type").and_then(Value::as_str)?;
    match ty {
        "string" => Some(Value::from(12345)),
        "integer" | "number" | "boolean" | "array" | "object" => {
            Some(Value::from("invalid_type_probe"))
        }
        _ => None,
    }
}

fn select_target_tools(snapshot: &ContractSnapshot, read_only_only: bool) -> Vec<&ToolContract> {
    if read_only_only {
        select_safe_smoke_tools(snapshot)
    } else {
        snapshot.tools.iter().collect()
    }
}

fn classify_tool_call(
    tool_name: &str,
    elapsed_ms: u64,
    result: Result<Option<Value>, TransportError>,
) -> SmokeToolResult {
    match result {
        Ok(Some(payload)) => {
            if payload.get("isError").and_then(Value::as_bool) == Some(true) {
                SmokeToolResult {
                    tool: tool_name.to_string(),
                    status: SmokeStatus::Failed,
                    elapsed_ms,
                    message: Some(extract_error_message(&payload)),
                }
            } else {
                SmokeToolResult {
                    tool: tool_name.to_string(),
                    status: SmokeStatus::Passed,
                    elapsed_ms,
                    message: None,
                }
            }
        }
        Ok(None) => SmokeToolResult {
            tool: tool_name.to_string(),
            status: SmokeStatus::Failed,
            elapsed_ms,
            message: Some("server does not implement `tools/call`".to_string()),
        },
        Err(err) => SmokeToolResult {
            tool: tool_name.to_string(),
            status: SmokeStatus::Failed,
            elapsed_ms,
            message: Some(err.to_string()),
        },
    }
}

fn extract_error_message(payload: &Value) -> String {
    payload
        .get("content")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find_map(|item| item.get("text").and_then(Value::as_str))
        })
        .unwrap_or("tool returned isError: true")
        .to_string()
}

fn build_smoke_report(
    server_name: String,
    results: Vec<SmokeToolResult>,
    conformance_findings: Vec<Finding>,
) -> SmokeReport {
    let passed = results
        .iter()
        .filter(|r| r.status == SmokeStatus::Passed)
        .count();
    let skipped = results
        .iter()
        .filter(|r| r.status == SmokeStatus::Skipped)
        .count();
    let failed = results
        .iter()
        .filter(|r| r.status == SmokeStatus::Failed)
        .count();
    SmokeReport {
        server_name,
        selected: results.len(),
        passed,
        skipped,
        failed,
        results,
        conformance_findings,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use pactox_core::{ServerIdentity, ToolAnnotations};

    #[test]
    fn only_selects_explicit_read_only_tools() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "s".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![
                ToolContract {
                    name: "read_doc".to_string(),
                    description: "Read".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "delete_doc".to_string(),
                    description: "Delete".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: Some(ToolAnnotations {
                        read_only_hint: Some(false),
                        destructive_hint: Some(true),
                        ..ToolAnnotations::default()
                    }),
                },
                ToolContract {
                    name: "unannotated".to_string(),
                    description: "Unknown".to_string(),
                    input_schema: json!({"type": "object"}),
                    output_schema: None,
                    annotations: None,
                },
            ],
            resources: vec![],
            prompts: vec![],
        };

        let safe = select_safe_smoke_tools(&snap);
        assert_eq!(safe.len(), 1);
        assert_eq!(safe[0].name, "read_doc");
    }

    #[test]
    fn build_safe_smoke_arguments_uses_const_and_default_only() {
        let no_req = ToolContract {
            name: "ping".to_string(),
            description: "Ping".to_string(),
            input_schema: json!({"type": "object", "properties": {}}),
            output_schema: None,
            annotations: None,
        };
        assert_eq!(build_safe_smoke_arguments(&no_req).unwrap(), json!({}));

        let with_defaults = ToolContract {
            name: "stats".to_string(),
            description: "Stats".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "const": "summary"},
                    "limit": {"type": "integer", "default": 5}
                },
                "required": ["mode", "limit"]
            }),
            output_schema: None,
            annotations: None,
        };
        assert_eq!(
            build_safe_smoke_arguments(&with_defaults).unwrap(),
            json!({"mode": "summary", "limit": 5})
        );

        let missing = ToolContract {
            name: "lookup".to_string(),
            description: "Lookup".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {"id": {"type": "string"}},
                "required": ["id"]
            }),
            output_schema: None,
            annotations: None,
        };
        assert_eq!(
            build_safe_smoke_arguments(&missing).unwrap_err(),
            vec!["id"]
        );
    }

    #[tokio::test]
    async fn run_http_smoke_classifies_passed_skipped_failed_and_skips_mutating() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let server = tokio::spawn(async move {
            for _ in 0..5 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                let header_end = loop {
                    let n = sock.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let len = headers
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + len {
                    let n = sock.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let msg: Value =
                    serde_json::from_slice(&buf[header_end..header_end + len]).unwrap();
                let resp = match msg["method"].as_str().unwrap() {
                    "initialize" => json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "protocolVersion": "2026-07-28",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "smoke-http", "version": "1.0.0"}
                        }
                    }),
                    "notifications/initialized" => {
                        sock.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                        continue;
                    }
                    "tools/list" => json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {
                            "tools": [
                                {"name": "ok_tool", "description": "ok", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": true}},
                                {"name": "needs_arg", "description": "skip", "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}, "annotations": {"readOnlyHint": true}},
                                {"name": "broken_tool", "description": "fail", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": true}},
                                {"name": "delete_all", "description": "mutating", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": false}}
                            ]
                        }
                    }),
                    "tools/call" if msg["params"]["name"] == "ok_tool" => json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"content": [{"type": "text", "text": "ok"}], "isError": false}
                    }),
                    "tools/call" if msg["params"]["name"] == "broken_tool" => json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": {"content": [{"type": "text", "text": "boom"}], "isError": true}
                    }),
                    other => panic!("unexpected {other}"),
                };
                let body = resp.to_string();
                let raw = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(raw.as_bytes()).await.unwrap();
            }
        });

        let report = run_http_smoke_async(
            &HttpConfig {
                url,
                headers: BTreeMap::new(),
                timeout: Duration::from_secs(3),
            },
            true,
        )
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(report.selected, 3);
        assert_eq!(report.passed, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.results[2].message.as_deref(), Some("boom"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_stdio_smoke_executes_subprocess_and_classifies_results() {
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}},"serverInfo":{"name":"smoke-stdio","version":"1.0.0"}}}'
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ok_tool","description":"ok","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},{"name":"needs_arg","description":"skip","inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]},"annotations":{"readOnlyHint":true}},{"name":"broken_tool","description":"fail","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}},{"name":"delete_all","description":"mutating","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":false}}]}}'
      ;;
    *'"name":"ok_tool"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}],"isError":false}}'
      ;;
    *'"name":"broken_tool"'*)
      printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"stdio boom"}],"isError":true}}'
      ;;
  esac
done
"#;
        let report = run_stdio_smoke_async(
            &StdioConfig {
                command: "sh".to_string(),
                args: vec!["-c".to_string(), script.to_string()],
                env: BTreeMap::new(),
                timeout: Duration::from_secs(3),
            },
            true,
        )
        .await
        .unwrap();

        assert_eq!(report.server_name, "smoke-stdio");
        assert_eq!(report.selected, 3);
        assert_eq!(report.passed, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.failed, 1);
        assert_eq!(report.results[2].message.as_deref(), Some("stdio boom"));
    }

    #[test]
    fn classify_tool_call_handles_unimplemented_and_transport_error() {
        let missing = classify_tool_call("noop", 12, Ok(None));
        assert_eq!(missing.status, SmokeStatus::Failed);
        assert_eq!(
            missing.message.as_deref(),
            Some("server does not implement `tools/call`")
        );

        let err = classify_tool_call(
            "broken",
            7,
            Err(TransportError::Protocol("bad frame".to_string())),
        );
        assert_eq!(err.status, SmokeStatus::Failed);
        assert!(
            err.message
                .as_deref()
                .is_some_and(|m| m.contains("bad frame"))
        );
    }

    struct MockConformanceCaller {
        accept_unknown: bool,
        accept_invalid: bool,
        leak_error: bool,
        fail_ping: bool,
        omit_tools_cap: bool,
        bad_output_schema: bool,
    }

    impl SmokeCaller for MockConformanceCaller {
        async fn call_tool(
            &mut self,
            name: &str,
            arguments: &Value,
        ) -> Result<Option<Value>, TransportError> {
            if name == UNKNOWN_PROBE_TOOL {
                if self.accept_unknown {
                    return Ok(Some(json!({"content": [{"type": "text", "text": "ok"}]})));
                }
                return Err(TransportError::RpcError {
                    method: "tools/call",
                    code: -32601,
                    message: "unknown tool".to_string(),
                });
            }
            if name == "lookup" && arguments.get("id").is_some_and(Value::is_number) {
                if self.accept_invalid {
                    return Ok(Some(json!({"content": [{"type": "text", "text": "ok"}]})));
                }
                let message = if self.leak_error {
                    "panicked at /home/dev/secret/main.rs:9".to_string()
                } else {
                    "id must be a string".to_string()
                };
                return Err(TransportError::RpcError {
                    method: "tools/call",
                    code: -32602,
                    message,
                });
            }
            if self.bad_output_schema {
                return Ok(Some(json!({
                    "content": [{"type": "text", "text": "ok"}],
                    "structuredContent": {"found": "not-a-bool"}
                })));
            }
            Ok(Some(json!({
                "content": [{"type": "text", "text": "ok"}],
                "structuredContent": {"found": true}
            })))
        }

        async fn ping(&mut self) -> Result<Option<Value>, TransportError> {
            if self.fail_ping {
                Ok(None)
            } else {
                Ok(Some(json!({})))
            }
        }

        fn init_meta(&self) -> InitConformanceMeta {
            InitConformanceMeta {
                protocol_version_present: true,
                server_name_present: true,
                declares_tools_capability: !self.omit_tools_cap,
                exposed_tools: 1,
            }
        }
    }

    fn conformance_snapshot() -> ContractSnapshot {
        ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "conf-srv".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![ToolContract {
                name: "lookup".to_string(),
                description: "Lookup item".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {"id": {"type": "string", "default": "abc"}},
                    "required": ["id"]
                }),
                output_schema: Some(json!({
                    "type": "object",
                    "properties": {"found": {"type": "boolean"}},
                    "required": ["found"]
                })),
                annotations: Some(ToolAnnotations {
                    read_only_hint: Some(true),
                    ..ToolAnnotations::default()
                }),
            }],
            resources: vec![],
            prompts: vec![],
        }
    }

    #[tokio::test]
    async fn conformance_probes_pass_for_compliant_server() {
        let mut caller = MockConformanceCaller {
            accept_unknown: false,
            accept_invalid: false,
            leak_error: false,
            fail_ping: false,
            omit_tools_cap: false,
            bad_output_schema: false,
        };
        let report = execute_smoke_calls(
            &mut caller,
            &conformance_snapshot(),
            SmokeOptions {
                read_only_only: true,
                check_conformance: true,
            },
        )
        .await;
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 0);
        assert!(report.conformance_findings.is_empty());
    }

    #[tokio::test]
    async fn conformance_probes_detect_accepts_and_error_leakage() {
        let mut bad_accept = MockConformanceCaller {
            accept_unknown: true,
            accept_invalid: true,
            leak_error: false,
            fail_ping: true,
            omit_tools_cap: true,
            bad_output_schema: true,
        };
        let report = execute_smoke_calls(
            &mut bad_accept,
            &conformance_snapshot(),
            SmokeOptions {
                read_only_only: true,
                check_conformance: true,
            },
        )
        .await;
        for rule in [
            "PX-CONF-001",
            "PX-CONF-002",
            "PX-CONF-004",
            "PX-CONF-005",
            "PX-CONF-006",
        ] {
            assert!(
                report
                    .conformance_findings
                    .iter()
                    .any(|f| f.rule_id.0 == rule),
                "missing {rule}"
            );
        }

        let mut leaking = MockConformanceCaller {
            accept_unknown: false,
            accept_invalid: false,
            leak_error: true,
            fail_ping: false,
            omit_tools_cap: false,
            bad_output_schema: false,
        };
        let leak_report = execute_smoke_calls(
            &mut leaking,
            &conformance_snapshot(),
            SmokeOptions {
                read_only_only: true,
                check_conformance: true,
            },
        )
        .await;
        assert!(
            leak_report
                .conformance_findings
                .iter()
                .any(|f| f.rule_id.0 == "PX-CONF-003")
        );
    }

    #[test]
    fn select_safe_smoke_tools_excludes_destructive_even_when_read_only_true() {
        let snap = ContractSnapshot {
            schema_version: "1".to_string(),
            server: ServerIdentity {
                name: "s".to_string(),
                version: "1.0.0".to_string(),
                protocol_version: "2026-07-28".to_string(),
            },
            tools: vec![ToolContract {
                name: "contradictory_wipe".to_string(),
                description: "Dangerous".to_string(),
                input_schema: json!({"type": "object", "properties": {}}),
                output_schema: None,
                annotations: Some(ToolAnnotations {
                    read_only_hint: Some(true),
                    destructive_hint: Some(true),
                    ..ToolAnnotations::default()
                }),
            }],
            resources: vec![],
            prompts: vec![],
        };
        assert!(select_safe_smoke_tools(&snap).is_empty());
    }

    #[test]
    fn classify_ping_outcome_rejects_null_and_non_object_results() {
        assert!(matches!(
            classify_ping_outcome(Ok(Some(json!({})))),
            ProbeOutcome::Accepted { .. }
        ));
        assert!(matches!(
            classify_ping_outcome(Ok(Some(Value::Null))),
            ProbeOutcome::TransportFailure { .. }
        ));
        assert!(matches!(
            classify_ping_outcome(Ok(Some(json!("pong")))),
            ProbeOutcome::TransportFailure { .. }
        ));
        assert!(matches!(
            classify_ping_outcome(Ok(Some(json!({"isError": true})))),
            ProbeOutcome::RejectedToolError { .. }
        ));
    }
}
