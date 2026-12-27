//! Bounded NDJSON framing and JSON-RPC response builders for the `pactox` MCP server.

use std::io::{self, BufRead, Write};

use anyhow::Result;
use serde_json::{Value, json};

/// Result of reading a bounded NDJSON line from an MCP client stream.
pub(crate) enum LineRead {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

/// Reads one newline-delimited frame, draining oversized lines to keep framing aligned.
pub(crate) fn read_bounded_line_bytes<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<LineRead> {
    let mut out = Vec::new();
    let mut too_large = false;
    loop {
        let buf = loop {
            match reader.fill_buf() {
                Ok(b) => break b,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        };
        if buf.is_empty() {
            if too_large {
                return Ok(LineRead::TooLarge);
            }
            if out.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line(out));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !too_large {
                if out.len().saturating_add(take) > max_bytes {
                    too_large = true;
                } else {
                    out.extend_from_slice(&buf[..take]);
                }
            }
            reader.consume(take);
            return Ok(if too_large {
                LineRead::TooLarge
            } else {
                LineRead::Line(out)
            });
        }
        let len = buf.len();
        if !too_large {
            if out.len().saturating_add(len) > max_bytes {
                too_large = true;
                out.clear();
            } else {
                out.extend_from_slice(buf);
            }
        }
        reader.consume(len);
    }
}

/// Serializes `value` as a single JSON line and flushes the writer.
pub(crate) fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let encoded = serde_json::to_string(value)?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

/// Builds a JSON-RPC 2.0 success response object.
pub(crate) fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

/// Builds a JSON-RPC 2.0 error response object.
pub(crate) fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

/// Builds a successful MCP `tools/call` text result payload.
pub(crate) fn rpc_tool_ok(id: Value, text: String) -> Value {
    rpc_result(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
    )
}

/// Builds a failed MCP `tools/call` text result payload with `isError: true`.
pub(crate) fn rpc_tool_error(id: Value, message: impl Into<String>) -> Value {
    rpc_result(
        id,
        json!({
            "content": [{ "type": "text", "text": message.into() }],
            "isError": true
        }),
    )
}
