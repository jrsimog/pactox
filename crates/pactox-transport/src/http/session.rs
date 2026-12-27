//! Reusable MCP HTTP session speaking Streamable HTTP with legacy HTTP+SSE fallback.

use std::time::{Duration, Instant};

use pactox_core::{ContractSnapshot, InitConformanceMeta};
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url};
use serde_json::{Value, json};

use crate::error::TransportError;
use crate::protocol::{
    MAX_PAGES, PROTOCOL_VERSION, build_initialize_params, parse_init_conformance_meta,
    parse_prompt_contract, parse_resource_contract, parse_server_identity, parse_tool_contract,
    redact_url_credentials,
};
use crate::stdio::{CaptureOutcome, CaptureTiming};

use super::HttpConfig;
use super::sse::{SseReader, connect_legacy_sse, parse_rpc_response, read_sse_rpc_response};
use super::validation::{build_header_map, parse_target_url};

const SESSION_ID_HEADER: &str = "mcp-session-id";
const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";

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

        let resources = self
            .fetch_optional_list(capabilities, "resources", "resources/list")
            .await?
            .iter()
            .filter_map(parse_resource_contract)
            .collect();
        let prompts = self
            .fetch_optional_list(capabilities, "prompts", "prompts/list")
            .await?
            .iter()
            .filter_map(parse_prompt_contract)
            .collect();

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
            if let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_millis(250),
                self.client
                    .delete(self.endpoint_url)
                    .headers(headers)
                    .send(),
            )
            .await
            {
                drop(resp);
            }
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
        let (endpoint_url, redacted_url, stream) = connect_legacy_sse(
            &self.client,
            &self.base_url,
            &self.custom_headers,
            self.timeout,
            &self.redacted_url,
        )
        .await?;
        self.endpoint_url = endpoint_url;
        self.redacted_url = redacted_url;
        self.mode = TransportMode::LegacySse {
            stream: Box::new(stream),
        };
        Ok(())
    }

    async fn fetch_optional_list(
        &mut self,
        capabilities: Option<&Value>,
        list_key: &'static str,
        method: &'static str,
    ) -> Result<Vec<Value>, TransportError> {
        if capabilities
            .and_then(|c| c.get(list_key))
            .is_some_and(Value::is_object)
        {
            self.fetch_paginated_list(method, list_key).await
        } else {
            Ok(Vec::new())
        }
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
        read_sse_rpc_response(
            stream,
            expected_id,
            method,
            self.timeout,
            format!("SSE stream closed while waiting for `{method}`"),
            true,
        )
        .await
    }

    async fn parse_post_rpc_response(
        &self,
        resp: Response,
        expected_id: i64,
        method: &'static str,
    ) -> Result<Option<Value>, TransportError> {
        parse_rpc_response(resp, expected_id, method, self.timeout, &self.redacted_url).await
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
