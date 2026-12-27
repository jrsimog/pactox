//! Tool definitions and read-only execution handlers for the `pactox` MCP server.

use pactox_core::{
    ContractSnapshot, DiffOptions, Provider, SecurityOptions, TokenBudget, check_compatibility,
    compute_scorecard, diff_snapshots_with_options, evaluate_budget, find_rule, render_diff_json,
    render_json, scan_security_with_options,
};
use serde_json::{Value, json};

use crate::mcp_server::framing::{rpc_error, rpc_tool_error, rpc_tool_ok};

const MAX_PROVIDERS_ARG: usize = 32;
pub(crate) const ERR_INVALID_PARAMS: i64 = -32602;

/// Returns the static MCP `tools/list` schema definitions.
pub(crate) fn tool_definitions() -> Value {
    let read_only = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });

    json!([
        audit_snapshot_definition(&read_only),
        diff_contracts_definition(&read_only),
        check_compat_definition(&read_only),
        explain_rule_definition(&read_only),
    ])
}

fn audit_snapshot_definition(read_only: &Value) -> Value {
    json!({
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
    })
}

fn diff_contracts_definition(read_only: &Value) -> Value {
    json!({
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
    })
}

fn check_compat_definition(read_only: &Value) -> Value {
    json!({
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
    })
}

fn explain_rule_definition(read_only: &Value) -> Value {
    json!({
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
    })
}

/// Dispatches an MCP `tools/call` invocation to the matching read-only tool handler.
pub(crate) fn handle_tool_call(id: Value, params: &Value) -> Value {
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
