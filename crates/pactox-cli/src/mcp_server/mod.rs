//! Read-only MCP `stdio` server exposing `pactox` contract audit tools.

mod framing;
mod tools;

use std::io::{self, BufRead, Write};

use anyhow::Result;
use serde_json::{Value, json};

use self::framing::{LineRead, read_bounded_line_bytes, rpc_error, rpc_result, write_json_line};
use self::tools::{handle_tool_call, tool_definitions};

const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const PROTOCOL_VERSION: &str = "2026-07-28";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;

/// Runs the synchronous read-only `pactox` MCP server over standard input and output.
pub(crate) fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve(stdin.lock(), stdout.lock())
}

pub(crate) fn serve<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> Result<()> {
    loop {
        let raw = match read_bounded_line_bytes(&mut reader, MAX_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLarge => {
                let err = rpc_error(Value::Null, ERR_INVALID_REQUEST, "request frame too large");
                write_json_line(&mut writer, &err)?;
                continue;
            }
            LineRead::Line(bytes) => bytes,
        };
        let Ok(line) = std::str::from_utf8(&raw) else {
            let err = rpc_error(Value::Null, ERR_PARSE, "request frame is not valid UTF-8");
            write_json_line(&mut writer, &err)?;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = rpc_error(Value::Null, ERR_PARSE, "invalid JSON payload");
                write_json_line(&mut writer, &err)?;
                continue;
            }
        };
        if let Some(resp) = handle_message(&msg) {
            write_json_line(&mut writer, &resp)?;
        }
    }
    Ok(())
}

fn is_valid_rpc_id(val: &Value) -> bool {
    val.is_string() || val.is_number()
}

fn handle_message(msg: &Value) -> Option<Value> {
    let Some(obj) = msg.as_object() else {
        return Some(rpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };
    if let Some(raw_id) = obj.get("id")
        && !is_valid_rpc_id(raw_id)
    {
        return Some(rpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "`id` must be a string or number",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        let id = obj
            .get("id")
            .filter(|v| is_valid_rpc_id(v))
            .cloned()
            .unwrap_or(Value::Null);
        return Some(rpc_error(
            id,
            ERR_INVALID_REQUEST,
            "missing string `method` field",
        ));
    };
    let id = obj.get("id")?.clone();
    let params = obj.get("params").unwrap_or(&Value::Null);

    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = requested
                .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(PROTOCOL_VERSION);
            Some(rpc_result(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "pactox",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(rpc_result(id, json!({}))),
        "resources/list" => Some(rpc_result(id, json!({ "resources": [] }))),
        "prompts/list" => Some(rpc_result(id, json!({ "prompts": [] }))),
        "tools/list" => Some(rpc_result(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => Some(handle_tool_call(id, params)),
        _ => Some(rpc_error(
            id,
            ERR_METHOD_NOT_FOUND,
            format!("method `{method}` not found"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::tools::ERR_INVALID_PARAMS;
    use super::*;

    fn run_lines(lines: &[Value]) -> Vec<Value> {
        let mut input = String::new();
        for l in lines {
            input.push_str(&l.to_string());
            input.push('\n');
        }
        let mut out = Vec::new();
        serve(Cursor::new(input.as_bytes()), &mut out).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn handles_initialize_list_explain_and_error_codes() {
        let responses = run_lines(&[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "explain_rule", "arguments": {"rule_id": "PX-SEC-004"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "missing_tool", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "audit_snapshot", "arguments": {"snapshot_json": 123}}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "unknown/method"}),
        ]);

        assert_eq!(responses.len(), 6);
        assert_eq!(responses[0]["result"]["serverInfo"]["name"], "pactox");
        assert_eq!(responses[1]["result"]["tools"].as_array().unwrap().len(), 4);
        assert_eq!(responses[2]["result"]["isError"], false);
        assert!(
            responses[2]["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PX-SEC-004")
        );
        assert_eq!(responses[3]["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(responses[4]["error"]["code"], ERR_INVALID_PARAMS);
        assert_eq!(responses[5]["error"]["code"], ERR_METHOD_NOT_FOUND);
    }

    #[test]
    fn negotiates_protocol_version_rejects_empty_object_and_drains_oversized_lines() {
        let responses = run_lines(&[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
            json!({}),
            json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": true, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"}),
            json!({"id": {"x": 1}}),
        ]);
        assert_eq!(responses.len(), 6);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(responses[1]["error"]["code"], ERR_INVALID_REQUEST);
        for resp in &responses[2..] {
            assert_eq!(resp["error"]["code"], ERR_INVALID_REQUEST);
            assert!(resp["id"].is_null());
        }

        let mut reader = Cursor::new(b"1234567890\n{\"ok\":true}\n");
        assert!(matches!(
            read_bounded_line_bytes(&mut reader, 4).unwrap(),
            LineRead::TooLarge
        ));
        match read_bounded_line_bytes(&mut reader, 64).unwrap() {
            LineRead::Line(bytes) => assert_eq!(bytes, b"{\"ok\":true}\n"),
            _ => panic!("expected next line intact after oversized line drain"),
        }
    }

    #[test]
    fn invalid_json_emits_parse_error() {
        let mut out = Vec::new();
        serve(Cursor::new(b"{not-json\n"), &mut out).unwrap();
        let resp: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(resp["error"]["code"], ERR_PARSE);
    }
}
