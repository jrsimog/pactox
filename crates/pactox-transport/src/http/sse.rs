//! Server-Sent Events framing and bounded HTTP response reading.

use std::time::Duration;

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Client, Response, Url};
use serde_json::Value;

use crate::error::TransportError;
use crate::protocol::{MAX_LINE_BYTES, extract_jsonrpc_result, redact_url_credentials};

use super::validation::same_origin;

pub(super) struct SseEvent {
    pub(super) event_type: String,
    pub(super) data: String,
}

pub(super) struct SseReader {
    response: Response,
    buffer: Vec<u8>,
    max_bytes: usize,
    timeout_secs: u64,
    eof: bool,
}

impl SseReader {
    pub(super) fn new(response: Response, max_bytes: usize, timeout_secs: u64) -> Self {
        Self {
            response,
            buffer: Vec::new(),
            max_bytes,
            timeout_secs,
            eof: false,
        }
    }

    pub(super) fn mark_eof_and_clear(&mut self) {
        self.eof = true;
        self.buffer.clear();
    }

    pub(super) async fn next_event(&mut self) -> Result<Option<SseEvent>, TransportError> {
        let mut event_type = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        let mut event_bytes: usize = 0;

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
                event_bytes = 0;
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(val) = line.strip_prefix("event:") {
                let parsed = val.strip_prefix(' ').unwrap_or(val);
                if parsed.len() > self.max_bytes {
                    return Err(TransportError::Protocol(format!(
                        "SSE event type exceeded maximum frame size of {} bytes",
                        self.max_bytes
                    )));
                }
                event_type = parsed.to_string();
            } else if let Some(val) = line.strip_prefix("data:") {
                let parsed = val.strip_prefix(' ').unwrap_or(val);
                event_bytes = event_bytes.saturating_add(parsed.len().saturating_add(1));
                if event_bytes > self.max_bytes {
                    return Err(TransportError::Protocol(format!(
                        "SSE multi-line event exceeded maximum frame size of {} bytes",
                        self.max_bytes
                    )));
                }
                data_lines.push(parsed.to_string());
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

pub(super) async fn connect_legacy_sse(
    client: &Client,
    base_url: &Url,
    custom_headers: &HeaderMap,
    timeout: Duration,
    redacted_url: &str,
) -> Result<(Url, String, SseReader), TransportError> {
    let mut headers = custom_headers.clone();
    headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
    let resp = tokio::time::timeout(
        timeout,
        client.get(base_url.clone()).headers(headers).send(),
    )
    .await
    .map_err(|_| TransportError::Timeout {
        operation: "sse/connect",
        timeout_secs: timeout.as_secs(),
        stderr: None,
    })?
    .map_err(|err| {
        if err.is_timeout() {
            TransportError::Timeout {
                operation: "sse/connect",
                timeout_secs: timeout.as_secs(),
                stderr: None,
            }
        } else {
            TransportError::Http {
                url: redacted_url.to_string(),
                message: err.without_url().to_string(),
            }
        }
    })?;

    if !resp.status().is_success() {
        return Err(TransportError::Http {
            url: redacted_url.to_string(),
            message: format!("legacy SSE endpoint returned HTTP {}", resp.status()),
        });
    }

    let mut stream = SseReader::new(resp, MAX_LINE_BYTES, timeout.as_secs());
    let endpoint_data = await_sse_endpoint(&mut stream, timeout).await?;
    let resolved = resolve_sse_endpoint(base_url, &endpoint_data)?;
    let resolved_redacted = redact_url_credentials(resolved.as_str());
    Ok((resolved, resolved_redacted, stream))
}

async fn await_sse_endpoint(
    stream: &mut SseReader,
    timeout: Duration,
) -> Result<String, TransportError> {
    tokio::time::timeout(timeout, async {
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
        timeout_secs: timeout.as_secs(),
        stderr: None,
    })?
}

fn resolve_sse_endpoint(base_url: &Url, endpoint_data: &str) -> Result<Url, TransportError> {
    let trimmed = endpoint_data.trim();
    let resolved = base_url.join(trimmed).map_err(|err| {
        TransportError::Protocol(format!("invalid SSE endpoint URI `{trimmed}`: {err}"))
    })?;
    if !matches!(resolved.scheme(), "http" | "https") {
        return Err(TransportError::Protocol(format!(
            "unsupported SSE endpoint scheme `{}`",
            resolved.scheme()
        )));
    }
    if !same_origin(base_url, &resolved) {
        return Err(TransportError::Protocol(format!(
            "legacy SSE `endpoint` event points to a different origin: {}",
            redact_url_credentials(resolved.as_str())
        )));
    }
    Ok(resolved)
}

pub(super) async fn read_sse_rpc_response(
    stream: &mut SseReader,
    expected_id: i64,
    method: &'static str,
    timeout: Duration,
    eof_message: String,
    poison_on_timeout: bool,
) -> Result<Option<Value>, TransportError> {
    let res = tokio::time::timeout(timeout, async {
        loop {
            let Some(event) = stream.next_event().await? else {
                return Err(TransportError::Protocol(eof_message));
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
            if poison_on_timeout {
                stream.mark_eof_and_clear();
            }
            Err(TransportError::Timeout {
                operation: method,
                timeout_secs: timeout.as_secs(),
                stderr: None,
            })
        }
    }
}

pub(super) async fn parse_rpc_response(
    resp: Response,
    expected_id: i64,
    method: &'static str,
    timeout: Duration,
    redacted_url: &str,
) -> Result<Option<Value>, TransportError> {
    let status = resp.status();
    if !status.is_success() {
        return Err(TransportError::Http {
            url: redacted_url.to_string(),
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
        let mut stream = SseReader::new(resp, MAX_LINE_BYTES, timeout.as_secs());
        return read_sse_rpc_response(
            &mut stream,
            expected_id,
            method,
            timeout,
            format!("SSE response ended before `{method}` result"),
            false,
        )
        .await;
    }

    let bytes = read_bounded_body(resp, MAX_LINE_BYTES, method, timeout).await?;
    let msg: Value = serde_json::from_slice(&bytes)?;
    match extract_jsonrpc_result(&msg, expected_id, method)? {
        Some(outcome) => Ok(outcome),
        None => Err(TransportError::Protocol(format!(
            "JSON-RPC response ID mismatch while waiting for `{method}`"
        ))),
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
