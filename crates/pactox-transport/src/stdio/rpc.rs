//! Line-delimited JSON-RPC 2.0 framing over async `stdio` streams.

use std::time::{Duration, Instant};

use pactox_core::{ContractSnapshot, InitConformanceMeta};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::TransportError;
use crate::protocol::{
    MAX_LINE_BYTES, MAX_PAGES, build_initialize_params, extract_jsonrpc_result,
    parse_init_conformance_meta, parse_prompt_contract, parse_resource_contract,
    parse_server_identity, parse_tool_contract,
};

use super::{CaptureOutcome, CaptureTiming};

#[cfg(test)]
pub(super) async fn run_mcp_session<R, W>(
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

async fn initialize_session<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    timeout: Duration,
) -> Result<(Value, u64), TransportError>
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
    Ok((init_result, initialize_ms))
}

pub(super) async fn run_mcp_session_with_id<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    timeout: Duration,
) -> Result<(CaptureOutcome, InitConformanceMeta), TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (init_result, initialize_ms) = initialize_session(reader, writer, next_id, timeout).await?;
    let server = parse_server_identity(&init_result);
    let capabilities = init_result.get("capabilities");

    send_notification(writer, "notifications/initialized", timeout).await?;

    let tools_start = Instant::now();
    let tool_values =
        fetch_paginated_list(reader, writer, next_id, "tools/list", "tools", timeout).await?;
    let tools_list_ms = u64::try_from(tools_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let tools: Vec<_> = tool_values.iter().filter_map(parse_tool_contract).collect();
    let init_meta = parse_init_conformance_meta(&init_result, tools.len());

    let resources = fetch_optional_list(
        reader,
        writer,
        next_id,
        capabilities,
        "resources",
        "resources/list",
        timeout,
    )
    .await?
    .iter()
    .filter_map(parse_resource_contract)
    .collect();

    let prompts = fetch_optional_list(
        reader,
        writer,
        next_id,
        capabilities,
        "prompts",
        "prompts/list",
        timeout,
    )
    .await?
    .iter()
    .filter_map(parse_prompt_contract)
    .collect();

    let snapshot = ContractSnapshot {
        schema_version: "1".to_string(),
        server,
        tools,
        resources,
        prompts,
    };
    let timing = CaptureTiming {
        initialize_ms,
        tools_list_ms,
    };
    Ok((CaptureOutcome { snapshot, timing }, init_meta))
}

async fn fetch_optional_list<R, W>(
    reader: &mut R,
    writer: &mut W,
    next_id: &mut i64,
    capabilities: Option<&Value>,
    list_key: &'static str,
    method: &'static str,
    timeout: Duration,
) -> Result<Vec<Value>, TransportError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if capabilities
        .and_then(|c| c.get(list_key))
        .is_some_and(Value::is_object)
    {
        fetch_paginated_list(reader, writer, next_id, method, list_key, timeout).await
    } else {
        Ok(Vec::new())
    }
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

pub(super) async fn send_rpc<R, W>(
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
