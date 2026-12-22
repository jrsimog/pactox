//! Streamable HTTP and legacy HTTP+SSE MCP transport client.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use pactox_core::{ContractSnapshot, InitConformanceMeta};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url};
use serde_json::{Value, json};

use crate::error::TransportError;
use crate::protocol::{
    MAX_LINE_BYTES, MAX_PAGES, PROTOCOL_VERSION, build_initialize_params, extract_jsonrpc_result,
    parse_init_conformance_meta, parse_prompt_contract, parse_resource_contract,
    parse_server_identity, parse_tool_contract, redact_url_credentials,
};
use crate::stdio::{CaptureOutcome, CaptureTiming};

const SESSION_ID_HEADER: &str = "mcp-session-id";
const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";

/// Configuration for connecting to a remote MCP endpoint over Streamable HTTP or legacy SSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    /// Target MCP endpoint URL.
    pub url: String,
    /// Optional HTTP headers such as authorization tokens.
    pub headers: BTreeMap<String, String>,
    /// Request and handshake timeout.
    pub timeout: Duration,
}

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

/// Captures a live MCP contract snapshot over Streamable HTTP (with legacy SSE fallback).
///
/// # Errors
///
/// Returns [`TransportError`] if the URL or headers are invalid, requests fail or time out,
/// or responses violate MCP JSON-RPC 2.0 / SSE framing.
pub fn capture_http_snapshot(config: &HttpConfig) -> Result<CaptureOutcome, TransportError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(capture_http_snapshot_async(config))
}

/// Captures a live MCP contract snapshot over Streamable HTTP asynchronously.
///
/// # Errors
///
/// Returns [`TransportError`] if the URL or headers are invalid, requests fail or time out,
/// or responses violate MCP JSON-RPC 2.0 / SSE framing.
pub async fn capture_http_snapshot_async(
    config: &HttpConfig,
) -> Result<CaptureOutcome, TransportError> {
    let mut session = HttpMcpSession::connect(config)?;
    let outcome = session.discover_contract().await;
    session.close().await;
    outcome
}

/// Reusable MCP session speaking Streamable HTTP with automatic fallback to legacy HTTP+SSE.
pub(crate) struct HttpMcpSession {
    client: Client,
    endpoint_url: Url,
    base_url: Url,
    redacted_url: String,
    custom_headers: HeaderMap,
    session_id: Option<String>,
    protocol_version: Option<String>,
    timeout: Duration,
    next_id: i64,
    mode: TransportMode,
    last_init_meta: InitConformanceMeta,
}

enum TransportMode {
    Streamable,
    LegacySse { stream: Box<SseReader> },
}

impl HttpMcpSession {
    /// Validates configuration and constructs a reusable HTTP client for the session.
    pub(crate) fn connect(config: &HttpConfig) -> Result<Self, TransportError> {
        let base_url = parse_target_url(&config.url)?;
        if base_url.host_str().is_none() {
            return Err(TransportError::InvalidConfig(format!(
                "HTTP endpoint URL must include a host: {}",
                redact_url_credentials(&config.url)
            )));
        }
        let custom_headers = build_header_map(&config.headers)?;
        let client = Client::builder()
            .connect_timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("pactox/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| TransportError::Http {
                url: redact_url_credentials(&config.url),
                message: err.without_url().to_string(),
            })?;

        Ok(Self {
            redacted_url: redact_url_credentials(&config.url),
            endpoint_url: base_url.clone(),
            base_url,
            client,
            custom_headers,
            session_id: None,
            protocol_version: None,
            timeout: config.timeout,
            next_id: 1,
            mode: TransportMode::Streamable,
            last_init_meta: InitConformanceMeta::default(),
        })
    }

    /// Runs `initialize`, `notifications/initialized`, and paginated discovery.
    pub(crate) async fn discover_contract(&mut self) -> Result<CaptureOutcome, TransportError> {
        let init_start = Instant::now();
        let init_result = self.initialize().await?;
        let initialize_ms = u64::try_from(init_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        let server = parse_server_identity(&init_result);
        self.protocol_version = Some(server.protocol_version.clone());
        let capabilities = init_result.get("capabilities");

        self.send_notification("notifications/initialized").await?;

        let tools_start = Instant::now();
        let tool_values = self.fetch_paginated_list("tools/list", "tools").await?;
        let tools_list_ms = u64::try_from(tools_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let tools: Vec<_> = tool_values.iter().filter_map(parse_tool_contract).collect();
        self.last_init_meta = parse_init_conformance_meta(&init_result, tools.len());

        let resources = if capabilities
            .and_then(|c| c.get("resources"))
            .is_some_and(Value::is_object)
        {
            self.fetch_paginated_list("resources/list", "resources")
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
            self.fetch_paginated_list("prompts/list", "prompts")
                .await?
                .iter()
                .filter_map(parse_prompt_contract)
                .collect()
        } else {
            Vec::new()
        };

        Ok(CaptureOutcome {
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
        })
    }

    /// Calls a single tool via `tools/call` on an initialized session.
    pub(crate) async fn call_tool(
        &mut self,
        name: &str,
        arguments: &Value,
    ) -> Result<Option<Value>, TransportError> {
        let params = json!({
            "name": name,
            "arguments": arguments
        });
        self.send_rpc("tools/call", params).await
    }

    /// Sends an MCP `ping` liveness probe on an initialized session.
    pub(crate) async fn ping(&mut self) -> Result<Option<Value>, TransportError> {
        self.send_rpc("ping", json!({})).await
    }

    /// Returns conformance metadata observed during the last `initialize` handshake.
    pub(crate) fn init_meta(&self) -> InitConformanceMeta {
        self.last_init_meta.clone()
    }

    /// Performs best-effort Streamable HTTP session termination.
    pub(crate) async fn close(self) {
        if matches!(self.mode, TransportMode::Streamable)
            && let Some(session_id) = self.session_id
        {
            let mut headers = self.custom_headers;
            if let Ok(val) = HeaderValue::from_str(&session_id) {
                headers.insert(HeaderName::from_static(SESSION_ID_HEADER), val);
            }
            if let Some(proto) = self.protocol_version
                && let Ok(val) = HeaderValue::from_str(&proto)
            {
                headers.insert(HeaderName::from_static(PROTOCOL_VERSION_HEADER), val);
            }
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                self.client
                    .delete(self.endpoint_url)
                    .headers(headers)
                    .send(),
            )
            .await;
        }
    }

    async fn initialize(&mut self) -> Result<Value, TransportError> {
        let id = self.take_id();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": build_initialize_params()
        });
        let headers = self.request_headers(true);
        let resp = self
            .send_post(&self.base_url.clone(), headers, &payload, "initialize")
            .await?;

        if matches!(
            resp.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            self.switch_to_legacy_sse().await?;
            return self
                .send_rpc("initialize", build_initialize_params())
                .await?
                .ok_or_else(|| {
                    TransportError::Protocol("server does not implement `initialize`".to_string())
                });
        }

        if let Some(sid) = resp
            .headers()
            .get(SESSION_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            && !sid.is_empty()
        {
            self.session_id = Some(sid.to_string());
        }

        self.parse_post_rpc_response(resp, id, "initialize")
            .await?
            .ok_or_else(|| {
                TransportError::Protocol("server does not implement `initialize`".to_string())
            })
    }

    async fn switch_to_legacy_sse(&mut self) -> Result<(), TransportError> {
        let mut headers = self.custom_headers.clone();
        headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        let resp = tokio::time::timeout(
            self.timeout,
            self.client
                .get(self.base_url.clone())
                .headers(headers)
                .send(),
        )
        .await
        .map_err(|_| TransportError::Timeout {
            operation: "sse/connect",
            timeout_secs: self.timeout.as_secs(),
            stderr: None,
        })?
        .map_err(|err| {
            if err.is_timeout() {
                TransportError::Timeout {
                    operation: "sse/connect",
                    timeout_secs: self.timeout.as_secs(),
                    stderr: None,
                }
            } else {
                TransportError::Http {
                    url: self.redacted_url.clone(),
                    message: err.without_url().to_string(),
                }
            }
        })?;

        if !resp.status().is_success() {
            return Err(TransportError::Http {
                url: self.redacted_url.clone(),
                message: format!("legacy SSE endpoint returned HTTP {}", resp.status()),
            });
        }

        let mut stream = SseReader::new(resp, MAX_LINE_BYTES, self.timeout.as_secs());
        let endpoint_data = tokio::time::timeout(self.timeout, async {
            loop {
                let Some(event) = stream.next_event().await? else {
                    return Err(TransportError::Protocol(
                        "SSE stream closed before emitting `endpoint` event".to_string(),
                    ));
                };
                if event.event_type == "endpoint" {
                    return Ok(event.data);
                }
            }
        })
        .await
        .map_err(|_| TransportError::Timeout {
            operation: "sse/endpoint",
            timeout_secs: self.timeout.as_secs(),
            stderr: None,
        })??;

        let trimmed = endpoint_data.trim();
        let resolved = self.base_url.join(trimmed).map_err(|err| {
            TransportError::Protocol(format!("invalid SSE endpoint URI `{trimmed}`: {err}"))
        })?;
        if !matches!(resolved.scheme(), "http" | "https") {
            return Err(TransportError::Protocol(format!(
                "unsupported SSE endpoint scheme `{}`",
                resolved.scheme()
            )));
        }
        if !same_origin(&self.base_url, &resolved) {
            return Err(TransportError::Protocol(format!(
                "legacy SSE `endpoint` event points to a different origin: {}",
                redact_url_credentials(resolved.as_str())
            )));
        }

        self.endpoint_url = resolved;
        self.redacted_url = redact_url_credentials(self.endpoint_url.as_str());
        self.mode = TransportMode::LegacySse {
            stream: Box::new(stream),
        };
        Ok(())
    }

    async fn fetch_paginated_list(
        &mut self,
        method: &'static str,
        list_key: &str,
    ) -> Result<Vec<Value>, TransportError> {
        let mut all_items = Vec::new();
        let mut cursor: Option<String> = None;

        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let Some(result) = self.send_rpc(method, params).await? else {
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

    async fn send_notification(&mut self, method: &'static str) -> Result<(), TransportError> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method
        });
        let headers = self.request_headers(matches!(self.mode, TransportMode::Streamable));
        let target = self.endpoint_url.clone();
        let resp = self.send_post(&target, headers, &payload, method).await?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        Err(TransportError::Http {
            url: self.redacted_url.clone(),
            message: format!("notification `{method}` returned HTTP {status}"),
        })
    }

    async fn send_rpc(
        &mut self,
        method: &'static str,
        params: Value,
    ) -> Result<Option<Value>, TransportError> {
        let id = self.take_id();
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let is_streamable = matches!(self.mode, TransportMode::Streamable);
        let headers = self.request_headers(is_streamable);
        let target = self.endpoint_url.clone();
        let resp = self.send_post(&target, headers, &payload, method).await?;

        if resp.status() == StatusCode::ACCEPTED {
            if !is_streamable {
                return self.read_legacy_sse_response(id, method).await;
            }
            return Err(TransportError::Protocol(format!(
                "`{method}` returned HTTP 202 Accepted without a JSON-RPC response body"
            )));
        }
        self.parse_post_rpc_response(resp, id, method).await
    }

    async fn read_legacy_sse_response(
        &mut self,
        expected_id: i64,
        method: &'static str,
    ) -> Result<Option<Value>, TransportError> {
        let TransportMode::LegacySse { stream } = &mut self.mode else {
            return Err(TransportError::Protocol(
                "SSE stream unavailable for accepted request".to_string(),
            ));
        };
        let res = tokio::time::timeout(self.timeout, async {
            loop {
                let Some(event) = stream.next_event().await? else {
                    return Err(TransportError::Protocol(format!(
                        "SSE stream closed while waiting for `{method}`"
                    )));
                };
                if event.event_type != "message" && !event.event_type.is_empty() {
                    continue;
                }
                let trimmed = event.data.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let msg: Value = serde_json::from_str(trimmed)?;
                if let Some(outcome) = extract_jsonrpc_result(&msg, expected_id, method)? {
                    return Ok(outcome);
                }
            }
        })
        .await;
        match res {
            Ok(inner) => inner,
            Err(_) => {
                stream.eof = true;
                stream.buffer.clear();
                Err(TransportError::Timeout {
                    operation: method,
                    timeout_secs: self.timeout.as_secs(),
                    stderr: None,
                })
            }
        }
    }

    async fn parse_post_rpc_response(
        &self,
        resp: Response,
        expected_id: i64,
        method: &'static str,
    ) -> Result<Option<Value>, TransportError> {
        let status = resp.status();
        if !status.is_success() {
            return Err(TransportError::Http {
                url: self.redacted_url.clone(),
                message: format!("`{method}` returned HTTP {status}"),
            });
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.contains("text/event-stream") {
            let mut stream = SseReader::new(resp, MAX_LINE_BYTES, self.timeout.as_secs());
            return tokio::time::timeout(self.timeout, async {
                loop {
                    let Some(event) = stream.next_event().await? else {
                        return Err(TransportError::Protocol(format!(
                            "SSE response ended before `{method}` result"
                        )));
                    };
                    if event.event_type != "message" && !event.event_type.is_empty() {
                        continue;
                    }
                    let trimmed = event.data.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let msg: Value = serde_json::from_str(trimmed)?;
                    if let Some(outcome) = extract_jsonrpc_result(&msg, expected_id, method)? {
                        return Ok(outcome);
                    }
                }
            })
            .await
            .map_err(|_| TransportError::Timeout {
                operation: method,
                timeout_secs: self.timeout.as_secs(),
                stderr: None,
            })?;
        }

        let bytes = read_bounded_body(resp, MAX_LINE_BYTES, method, self.timeout).await?;
        let msg: Value = serde_json::from_slice(&bytes)?;
        match extract_jsonrpc_result(&msg, expected_id, method)? {
            Some(outcome) => Ok(outcome),
            None => Err(TransportError::Protocol(format!(
                "JSON-RPC response ID mismatch while waiting for `{method}`"
            ))),
        }
    }

    async fn send_post(
        &self,
        url: &Url,
        headers: HeaderMap,
        payload: &Value,
        operation: &'static str,
    ) -> Result<Response, TransportError> {
        tokio::time::timeout(
            self.timeout,
            self.client
                .post(url.clone())
                .headers(headers)
                .json(payload)
                .send(),
        )
        .await
        .map_err(|_| TransportError::Timeout {
            operation,
            timeout_secs: self.timeout.as_secs(),
            stderr: None,
        })?
        .map_err(|err| {
            if err.is_timeout() {
                TransportError::Timeout {
                    operation,
                    timeout_secs: self.timeout.as_secs(),
                    stderr: None,
                }
            } else {
                TransportError::Http {
                    url: self.redacted_url.clone(),
                    message: err.without_url().to_string(),
                }
            }
        })
    }

    fn request_headers(&self, include_streamable_headers: bool) -> HeaderMap {
        let mut headers = self.custom_headers.clone();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if include_streamable_headers {
            let version = self.protocol_version.as_deref().unwrap_or(PROTOCOL_VERSION);
            if let Ok(val) = HeaderValue::from_str(version) {
                headers.insert(HeaderName::from_static(PROTOCOL_VERSION_HEADER), val);
            }
            if let Some(session_id) = &self.session_id
                && let Ok(val) = HeaderValue::from_str(session_id)
            {
                headers.insert(HeaderName::from_static(SESSION_ID_HEADER), val);
            }
        }
        headers
    }

    fn take_id(&mut self) -> i64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }
}

struct SseEvent {
    event_type: String,
    data: String,
}

struct SseReader {
    response: Response,
    buffer: Vec<u8>,
    max_bytes: usize,
    timeout_secs: u64,
    eof: bool,
}

impl SseReader {
    fn new(response: Response, max_bytes: usize, timeout_secs: u64) -> Self {
        Self {
            response,
            buffer: Vec::new(),
            max_bytes,
            timeout_secs,
            eof: false,
        }
    }

    async fn next_event(&mut self) -> Result<Option<SseEvent>, TransportError> {
        let mut event_type = String::new();
        let mut data_lines: Vec<String> = Vec::new();

        loop {
            let Some(raw_line) = self.next_line().await? else {
                if !data_lines.is_empty() {
                    return Ok(Some(SseEvent {
                        event_type,
                        data: data_lines.join("\n"),
                    }));
                }
                return Ok(None);
            };
            let line = raw_line.strip_suffix('\r').unwrap_or(&raw_line);
            if line.is_empty() {
                if !data_lines.is_empty() {
                    return Ok(Some(SseEvent {
                        event_type,
                        data: data_lines.join("\n"),
                    }));
                }
                event_type.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(val) = line.strip_prefix("event:") {
                event_type = val.strip_prefix(' ').unwrap_or(val).to_string();
            } else if let Some(val) = line.strip_prefix("data:") {
                data_lines.push(val.strip_prefix(' ').unwrap_or(val).to_string());
            }
        }
    }

    async fn next_line(&mut self) -> Result<Option<String>, TransportError> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = self.buffer.drain(..=pos).collect();
                let line = &line_bytes[..line_bytes.len().saturating_sub(1)];
                return Ok(Some(String::from_utf8_lossy(line).into_owned()));
            }
            if self.eof {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                let remaining = std::mem::take(&mut self.buffer);
                return Ok(Some(String::from_utf8_lossy(&remaining).into_owned()));
            }
            match self.response.chunk().await.map_err(|err| {
                if err.is_timeout() {
                    TransportError::Timeout {
                        operation: "sse/read",
                        timeout_secs: self.timeout_secs,
                        stderr: None,
                    }
                } else {
                    TransportError::Protocol(format!("SSE read error: {}", err.without_url()))
                }
            })? {
                Some(chunk) => {
                    if self.buffer.len().saturating_add(chunk.len()) > self.max_bytes {
                        return Err(TransportError::Protocol(format!(
                            "SSE event buffer exceeded {} bytes",
                            self.max_bytes
                        )));
                    }
                    self.buffer.extend_from_slice(&chunk);
                }
                None => self.eof = true,
            }
        }
    }
}

pub(crate) async fn read_bounded_body(
    mut resp: Response,
    max_bytes: usize,
    operation: &'static str,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    if resp
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(TransportError::Protocol(format!(
            "HTTP response body exceeded {max_bytes} bytes"
        )));
    }
    tokio::time::timeout(timeout, async {
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            if err.is_timeout() {
                TransportError::Timeout {
                    operation,
                    timeout_secs: timeout.as_secs(),
                    stderr: None,
                }
            } else {
                TransportError::Protocol(format!("HTTP body read error: {}", err.without_url()))
            }
        })? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(TransportError::Protocol(format!(
                    "HTTP response body exceeded {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    })
    .await
    .map_err(|_| TransportError::Timeout {
        operation,
        timeout_secs: timeout.as_secs(),
        stderr: None,
    })?
}

fn parse_target_url(raw: &str) -> Result<Url, TransportError> {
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

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn validate_header_pair(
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

fn build_header_map(headers: &BTreeMap<String, String>) -> Result<HeaderMap, TransportError> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let (header_name, header_value) = validate_header_pair(name.trim(), value.trim())?;
        map.insert(header_name, header_value);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, String, String) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
            }
        }
        .unwrap();

        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_length = header_text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);

        while buf.len() < header_end + content_length {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let first_line = header_text.lines().next().unwrap_or("").to_string();
        let body =
            String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();
        (first_line, header_text, body)
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) {
        let mut resp = format!("HTTP/1.1 {status}\r\n");
        for (k, v) in extra_headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[test]
    fn parse_http_header_validates_format_and_crlf() {
        let (name, value) = parse_http_header("Authorization: Bearer secret").unwrap();
        assert_eq!(name, "Authorization");
        assert_eq!(value, "Bearer secret");
        assert!(parse_http_header("invalid").is_err());
        assert!(parse_http_header(": value").is_err());
        assert!(parse_http_header("X-Test: a\r\nb").is_err());
        assert!(validate_http_url("ftp://example.com/mcp").is_err());
        assert!(validate_http_url("http://127.0.0.1:8080/mcp").is_ok());
    }

    #[tokio::test]
    async fn captures_streamable_http_json_with_session_and_pagination() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let server = tokio::spawn(async move {
            for step in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (req_line, headers, body) = read_http_request(&mut sock).await;
                if req_line.starts_with("DELETE ") {
                    assert!(
                        headers
                            .to_ascii_lowercase()
                            .contains("mcp-session-id: sess-42")
                    );
                    write_http_response(&mut sock, "204 No Content", &[], "").await;
                    break;
                }
                let msg: Value = serde_json::from_str(&body).unwrap();
                let method = msg["method"].as_str().unwrap();
                match (step, method) {
                    (0, "initialize") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                                "serverInfo": {"name": "http-mcp", "version": "2.0.0"}
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[
                                ("Content-Type", "application/json"),
                                ("Mcp-Session-Id", "sess-42"),
                            ],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "notifications/initialized") => {
                        assert!(
                            headers
                                .to_ascii_lowercase()
                                .contains("mcp-session-id: sess-42")
                        );
                        write_http_response(&mut sock, "202 Accepted", &[], "").await;
                    }
                    (_, "tools/list") if msg["params"].get("cursor").is_none() => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "tools": [{"name": "get_item", "description": "Get item", "inputSchema": {"type": "object", "properties": {}}, "annotations": {"readOnlyHint": true}}],
                                "nextCursor": "p2"
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "tools/list") => {
                        assert_eq!(msg["params"]["cursor"], "p2");
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "tools": [{"name": "list_items", "description": "List items", "inputSchema": {"type": "object", "properties": {}}}]
                            }
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "resources/list") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"resources": [{"uri": "mcp://doc", "name": "doc"}]}
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    (_, "prompts/list") => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"prompts": [{"name": "help", "arguments": []}]}
                        });
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "application/json")],
                            &resp.to_string(),
                        )
                        .await;
                    }
                    _ => panic!("unexpected request: {method}"),
                }
            }
        });

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_string(), "Bearer tok".to_string());
        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers,
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "http-mcp");
        assert_eq!(outcome.snapshot.tools.len(), 2);
        assert_eq!(outcome.snapshot.resources.len(), 1);
        assert_eq!(outcome.snapshot.prompts.len(), 1);
    }

    #[tokio::test]
    async fn captures_streamable_http_sse_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (_line, _headers, body) = read_http_request(&mut sock).await;
                let msg: Value = serde_json::from_str(&body).unwrap();
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        let data = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "sse-post-mcp", "version": "1.0.0"}
                            }
                        });
                        let sse = format!(": keepalive\n\nevent: message\ndata: {data}\n\n");
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "text/event-stream")],
                            &sse,
                        )
                        .await;
                    }
                    "notifications/initialized" => {
                        write_http_response(&mut sock, "202 Accepted", &[], "").await;
                    }
                    "tools/list" => {
                        let data = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "ping", "description": "Ping", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let sse = format!("data: {data}\n\n");
                        write_http_response(
                            &mut sock,
                            "200 OK",
                            &[("Content-Type", "text/event-stream")],
                            &sse,
                        )
                        .await;
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "sse-post-mcp");
        assert_eq!(outcome.snapshot.tools[0].name, "ping");
    }

    #[tokio::test]
    async fn falls_back_to_legacy_http_sse_on_405() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let (line0, _, _) = read_http_request(&mut sock0).await;
            assert!(line0.starts_with("POST /sse"));
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let (line1, _, _) = read_http_request(&mut sse_sock).await;
            assert!(line1.starts_with("GET /sse"));
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sse_sock.write_all(headers.as_bytes()).await.unwrap();
            let ep = "event: endpoint\ndata: /messages\n\n";
            let ep_chunk = format!("{:x}\r\n{ep}\r\n", ep.len());
            sse_sock.write_all(ep_chunk.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();

            for _ in 0..3 {
                let (mut msg_sock, _) = listener.accept().await.unwrap();
                let (line, _, body) = read_http_request(&mut msg_sock).await;
                assert!(line.starts_with("POST /messages"));
                let msg: Value = serde_json::from_str(&body).unwrap();
                write_http_response(&mut msg_sock, "202 Accepted", &[], "").await;
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "legacy-sse", "version": "0.9.0"}
                            }
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    "notifications/initialized" => {}
                    "tools/list" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "status", "description": "Status", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.write_all(b"0\r\n\r\n").await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(3),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "legacy-sse");
        assert_eq!(outcome.snapshot.tools[0].name, "status");
    }

    #[tokio::test]
    async fn redacts_url_credentials_in_http_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://alice:supersecret@{addr}/mcp");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock).await;
            write_http_response(&mut sock, "500 Internal Server Error", &[], "").await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        let rendered = err.to_string();
        assert!(!rendered.contains("supersecret"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn http_capture_times_out_when_server_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");

        let _server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_millis(120),
        })
        .await
        .unwrap_err();
        assert!(matches!(err, TransportError::Timeout { .. }));
    }

    #[tokio::test]
    async fn redacts_url_credentials_in_connection_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let url = format!("http://alice:supersecret@{addr}/mcp");

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();

        let rendered = err.to_string();
        assert!(!rendered.contains("supersecret"));
        assert!(!rendered.contains("alice"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn rejects_cross_origin_legacy_sse_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock0).await;
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sse_sock).await;
            let ep = "event: endpoint\ndata: http://evil.example.com/steal\n\n";
            write_http_response(
                &mut sse_sock,
                "200 OK",
                &[("Content-Type", "text/event-stream")],
                ep,
            )
            .await;
        });

        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_secs(10),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        match err {
            TransportError::Protocol(msg) => assert!(msg.contains("different origin")),
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn does_not_follow_http_redirects() {
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/mcp");
        let location = format!("http://{trap_addr}/steal");

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock).await;
            write_http_response(&mut sock, "302 Found", &[("Location", &location)], "").await;
        });

        let mut headers = BTreeMap::new();
        headers.insert("X-API-Key".to_string(), "secret".to_string());
        let err = capture_http_snapshot_async(&HttpConfig {
            url,
            headers,
            timeout: Duration::from_secs(2),
        })
        .await
        .unwrap_err();
        server.await.unwrap();

        match err {
            TransportError::Http { message, .. } => assert!(message.contains("302")),
            other => panic!("expected Http 302 error, got {other:?}"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(80), trap.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn legacy_sse_session_survives_beyond_single_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/sse");

        let server = tokio::spawn(async move {
            let (mut sock0, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sock0).await;
            write_http_response(&mut sock0, "405 Method Not Allowed", &[], "").await;

            let (mut sse_sock, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut sse_sock).await;
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            sse_sock.write_all(headers.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            let ep = "event: endpoint\ndata: /messages\n\n";
            let ep_chunk = format!("{:x}\r\n{ep}\r\n", ep.len());
            sse_sock.write_all(ep_chunk.as_bytes()).await.unwrap();
            sse_sock.flush().await.unwrap();

            for _ in 0..3 {
                let (mut msg_sock, _) = listener.accept().await.unwrap();
                let (_line, _hdrs, body) = read_http_request(&mut msg_sock).await;
                let msg: Value = serde_json::from_str(&body).unwrap();
                write_http_response(&mut msg_sock, "202 Accepted", &[], "").await;
                match msg["method"].as_str().unwrap() {
                    "initialize" => {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {
                                "protocolVersion": "2026-07-28",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "slow-legacy-sse", "version": "1.0.0"}
                            }
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    "notifications/initialized" => {}
                    "tools/list" => {
                        tokio::time::sleep(Duration::from_millis(90)).await;
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "result": {"tools": [{"name": "status", "description": "Status", "inputSchema": {"type": "object", "properties": {}}}]}
                        });
                        let evt = format!("event: message\ndata: {resp}\n\n");
                        let chunk = format!("{:x}\r\n{evt}\r\n", evt.len());
                        sse_sock.write_all(chunk.as_bytes()).await.unwrap();
                        sse_sock.write_all(b"0\r\n\r\n").await.unwrap();
                        sse_sock.flush().await.unwrap();
                    }
                    other => panic!("unexpected {other}"),
                }
            }
        });

        let outcome = capture_http_snapshot_async(&HttpConfig {
            url,
            headers: BTreeMap::new(),
            timeout: Duration::from_millis(200),
        })
        .await
        .unwrap();
        server.await.unwrap();

        assert_eq!(outcome.snapshot.server.name, "slow-legacy-sse");
        assert_eq!(outcome.snapshot.tools[0].name, "status");
    }
}
