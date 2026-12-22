//! Read-only MCP `stdio` server exposing `pactox` contract audit tools.

use std::io::{self, BufRead, Write};

use anyhow::Result;
use pactox_core::{
    ContractSnapshot, DiffOptions, Provider, SecurityOptions, TokenBudget, check_compatibility,
    compute_scorecard, diff_snapshots_with_options, evaluate_budget, find_rule, render_diff_json,
    render_json, scan_security_with_options,
};
use serde_json::{Value, json};

const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROVIDERS_ARG: usize = 32;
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
const ERR_INVALID_PARAMS: i64 = -32602;

/// Runs the synchronous read-only `pactox` MCP server over standard input and output.
pub(crate) fn run_stdio_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve(stdin.lock(), stdout.lock())
}

enum LineRead {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

fn read_bounded_line_bytes<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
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

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> Result<()> {
    let encoded = serde_json::to_string(value)?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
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

fn tool_definitions() -> Value {
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!([
        {
            "name": "audit_snapshot",
            "description": "Audit an MCP snapshot JSON for diffs, compat, tokens, and security.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_json": {
                        "type": "string",
                        "description": "Head MCP contract snapshot JSON."
                    },
                    "baseline_json": {
                        "type": "string",
                        "description": "Optional baseline lockfile JSON."
                    },
                    "providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional provider profiles."
                    },
                    "max_tokens": {
                        "type": "integer",
                        "description": "Optional max catalog tokens."
                    },
                    "max_delta": {
                        "type": "integer",
                        "description": "Optional max token delta."
                    }
                },
                "required": ["snapshot_json"]
            },
            "annotations": read_only
        },
        {
            "name": "diff_contracts",
            "description": "Diff two MCP contract snapshots and infer the SemVer bump.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_json": {
                        "type": "string",
                        "description": "Baseline MCP contract snapshot JSON."
                    },
                    "head_json": {
                        "type": "string",
                        "description": "Head MCP contract snapshot JSON."
                    }
                },
                "required": ["base_json", "head_json"]
            },
            "annotations": read_only
        },
        {
            "name": "check_compat",
            "description": "Check tool schemas against multi-LLM provider profiles.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "snapshot_json": {
                        "type": "string",
                        "description": "MCP contract snapshot JSON."
                    },
                    "providers": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional provider profiles."
                    }
                },
                "required": ["snapshot_json"]
            },
            "annotations": read_only
        },
        {
            "name": "explain_rule",
            "description": "Explain a pactox rule ID, rationale, and remediation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Rule identifier such as PX-CMP-001.",
                        "default": "PX-CMP-001"
                    }
                },
                "required": ["rule_id"]
            },
            "annotations": read_only
        }
    ])
}

fn handle_tool_call(id: Value, params: &Value) -> Value {
    let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, ERR_INVALID_PARAMS, "missing string `name` parameter");
    };
    let args = params.get("arguments").unwrap_or(&Value::Null);
    if !args.is_null() && !args.is_object() {
        return rpc_error(id, ERR_INVALID_PARAMS, "`arguments` must be a JSON object");
    }

    match tool_name {
        "audit_snapshot" => tool_audit_snapshot(id, args),
        "diff_contracts" => tool_diff_contracts(id, args),
        "check_compat" => tool_check_compat(id, args),
        "explain_rule" => tool_explain_rule(id, args),
        _ => rpc_error(
            id,
            ERR_INVALID_PARAMS,
            format!("unknown tool `{tool_name}`"),
        ),
    }
}

fn tool_audit_snapshot(id: Value, args: &Value) -> Value {
    let snap_raw = match require_string(args, "snapshot_json") {
        Ok(s) => s,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let head = match parse_snapshot(snap_raw, "snapshot_json") {
        Ok(s) => s,
        Err(msg) => return rpc_tool_error(id, msg),
    };
    let base = match optional_string(args, "baseline_json") {
        Ok(Some(raw)) => match parse_snapshot(raw, "baseline_json") {
            Ok(s) => Some(s),
            Err(msg) => return rpc_tool_error(id, msg),
        },
        Ok(None) => None,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let providers = match parse_optional_providers(args) {
        Ok(p) => p,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let max_tokens = match optional_usize(args, "max_tokens") {
        Ok(v) => v.unwrap_or(4_000),
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let max_delta = match optional_isize(args, "max_delta") {
        Ok(v) => v.unwrap_or(300),
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };

    let mut findings = Vec::new();
    if let Some(base_snap) = &base {
        let diff = diff_snapshots_with_options(base_snap, &head, &DiffOptions::default());
        findings.extend(diff.findings);
    }
    findings.extend(check_compatibility(&head, &providers));
    findings.extend(scan_security_with_options(
        &head,
        &SecurityOptions::default(),
    ));
    let budget = TokenBudget {
        max_total: max_tokens,
        max_delta,
        warn_per_tool: Some(350),
    };
    let tokens = evaluate_budget(&head, base.as_ref(), &budget);
    findings.extend(tokens.findings.clone());
    let scorecard = compute_scorecard(&findings);
    match render_json(scorecard, &tokens, &findings) {
        Ok(payload) => rpc_tool_ok(id, payload),
        Err(_) => rpc_tool_error(id, "failed to serialize audit report"),
    }
}

fn tool_diff_contracts(id: Value, args: &Value) -> Value {
    let base_raw = match require_string(args, "base_json") {
        Ok(s) => s,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let head_raw = match require_string(args, "head_json") {
        Ok(s) => s,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let base = match parse_snapshot(base_raw, "base_json") {
        Ok(s) => s,
        Err(msg) => return rpc_tool_error(id, msg),
    };
    let head = match parse_snapshot(head_raw, "head_json") {
        Ok(s) => s,
        Err(msg) => return rpc_tool_error(id, msg),
    };
    let diff = diff_snapshots_with_options(&base, &head, &DiffOptions::default());
    let tokens = evaluate_budget(&head, Some(&base), &TokenBudget::default());
    let scorecard = compute_scorecard(&diff.findings);
    match render_diff_json(&diff, scorecard, &tokens) {
        Ok(payload) => rpc_tool_ok(id, payload),
        Err(_) => rpc_tool_error(id, "failed to serialize diff report"),
    }
}

fn tool_check_compat(id: Value, args: &Value) -> Value {
    let snap_raw = match require_string(args, "snapshot_json") {
        Ok(s) => s,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let providers = match parse_optional_providers(args) {
        Ok(p) => p,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let snap = match parse_snapshot(snap_raw, "snapshot_json") {
        Ok(s) => s,
        Err(msg) => return rpc_tool_error(id, msg),
    };
    let findings = check_compatibility(&snap, &providers);
    let tokens = evaluate_budget(&snap, None, &TokenBudget::default());
    let scorecard = compute_scorecard(&findings);
    match render_json(scorecard, &tokens, &findings) {
        Ok(payload) => rpc_tool_ok(id, payload),
        Err(_) => rpc_tool_error(id, "failed to serialize compatibility report"),
    }
}

fn tool_explain_rule(id: Value, args: &Value) -> Value {
    let rule_id = match require_string(args, "rule_id") {
        Ok(s) => s,
        Err(msg) => return rpc_error(id, ERR_INVALID_PARAMS, msg),
    };
    let Some(spec) = find_rule(rule_id) else {
        return rpc_tool_error(id, format!("unknown rule ID `{rule_id}`"));
    };
    let payload = json!({
        "id": spec.id,
        "category": spec.category,
        "severity": spec.severity,
        "title": spec.title,
        "rationale": spec.rationale,
        "remediation": spec.remediation
    });
    match serde_json::to_string_pretty(&payload) {
        Ok(text) => rpc_tool_ok(id, text),
        Err(_) => rpc_tool_error(id, "failed to serialize rule details"),
    }
}

fn require_string<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    let Some(val) = args.get(key) else {
        return Err(format!("missing required parameter `{key}`"));
    };
    val.as_str()
        .ok_or_else(|| format!("parameter `{key}` must be a string"))
}

fn optional_string<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str()
        .map(Some)
        .ok_or_else(|| format!("parameter `{key}` must be a string"))
}

fn optional_usize(args: &Value, key: &str) -> Result<Option<usize>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(raw) = val.as_u64() else {
        return Err(format!("parameter `{key}` must be a non-negative integer"));
    };
    usize::try_from(raw)
        .map(Some)
        .map_err(|_| format!("parameter `{key}` is out of range"))
}

fn optional_isize(args: &Value, key: &str) -> Result<Option<isize>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(raw) = val.as_i64() else {
        return Err(format!("parameter `{key}` must be an integer"));
    };
    isize::try_from(raw)
        .map(Some)
        .map_err(|_| format!("parameter `{key}` is out of range"))
}

fn parse_optional_providers(args: &Value) -> Result<Vec<Provider>, String> {
    let Some(val) = args.get("providers") else {
        return Ok(Provider::default_profiles().to_vec());
    };
    if val.is_null() {
        return Ok(Provider::default_profiles().to_vec());
    }
    let Some(items) = val.as_array() else {
        return Err("parameter `providers` must be an array of strings".to_string());
    };
    if items.is_empty() {
        return Ok(Provider::default_profiles().to_vec());
    }
    if items.len() > MAX_PROVIDERS_ARG {
        return Err(format!(
            "parameter `providers` exceeds maximum of {MAX_PROVIDERS_ARG} entries"
        ));
    }
    let mut providers = Vec::with_capacity(items.len());
    for item in items {
        let Some(name) = item.as_str() else {
            return Err("every entry in `providers` must be a string".to_string());
        };
        let parsed: Provider = name
            .parse()
            .map_err(|_| format!("unknown provider profile `{name}`"))?;
        if !providers.contains(&parsed) {
            providers.push(parsed);
        }
    }
    Ok(providers)
}

fn parse_snapshot(raw: &str, field: &str) -> Result<ContractSnapshot, String> {
    serde_json::from_str::<ContractSnapshot>(raw)
        .map_err(|_| format!("parameter `{field}` is not a valid MCP contract snapshot JSON"))
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn rpc_tool_ok(id: Value, text: String) -> Value {
    rpc_result(
        id,
        json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
    )
}

fn rpc_tool_error(id: Value, message: impl Into<String>) -> Value {
    rpc_result(
        id,
        json!({
            "content": [{ "type": "text", "text": message.into() }],
            "isError": true
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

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
