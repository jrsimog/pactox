//! LSP hover tooltips and deterministic autofix code actions.

use std::collections::BTreeMap;

use pactox_core::{ContractSnapshot, Provider, autofix_snapshot, find_rule};
use serde_json::{Value, json};

/// Returns markdown hover documentation when the cursor sits on a `PX-*` rule ID.
pub(crate) fn handle_hover(documents: &BTreeMap<String, String>, params: &Value) -> Value {
    let Some(uri) = params
        .get("textDocument")
        .and_then(|t| t.get("uri"))
        .and_then(Value::as_str)
    else {
        return Value::Null;
    };
    let Some(text) = documents.get(uri) else {
        return Value::Null;
    };
    let line_idx = params
        .get("position")
        .and_then(|p| p.get("line"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);
    let col_idx = params
        .get("position")
        .and_then(|p| p.get("character"))
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);

    let Some(line_str) = text.lines().nth(line_idx) else {
        return Value::Null;
    };
    let Some(token) = rule_token_at_column(line_str, col_idx) else {
        return Value::Null;
    };
    let Some(spec) = find_rule(&token) else {
        return Value::Null;
    };
    json!({
        "contents": {
            "kind": "markdown",
            "value": format!(
                "**{}** ({}, {})\n\n{}\n\n**Remediation:** {}",
                spec.id, spec.category, spec.severity, spec.rationale, spec.remediation
            )
        }
    })
}

/// Returns a single quick-fix code action applying deterministic `pactox` autofixes.
pub(crate) fn handle_code_action(documents: &BTreeMap<String, String>, params: &Value) -> Value {
    let Some(uri) = params
        .get("textDocument")
        .and_then(|t| t.get("uri"))
        .and_then(Value::as_str)
    else {
        return json!([]);
    };
    let Some(text) = documents.get(uri) else {
        return json!([]);
    };
    let Ok(snap) = serde_json::from_str::<ContractSnapshot>(text) else {
        return json!([]);
    };
    let report = autofix_snapshot(&snap, Provider::default_profiles());
    if report.fixes.is_empty() {
        return json!([]);
    }
    let Ok(fixed_json) = serde_json::to_string_pretty(&report.snapshot) else {
        return json!([]);
    };
    let (end_line, end_char) = document_end_position(text);
    json!([{
        "title": format!("Apply pactox autofix ({} fix(es))", report.fixes.len()),
        "kind": "quickfix",
        "edit": {
            "changes": {
                uri: [{
                    "range": {
                        "start": { "line": 0, "character": 0 },
                        "end": { "line": end_line, "character": end_char }
                    },
                    "newText": format!("{fixed_json}\n")
                }]
            }
        }
    }])
}

/// Extracts the `PX-*` rule token spanning a UTF-16 column offset on `line`.
pub(crate) fn rule_token_at_column(line: &str, col: usize) -> Option<String> {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let pos = utf16_col_to_byte_offset(line, col)?;
    let is_id_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    if !is_id_char(bytes[pos]) {
        return None;
    }
    let mut start = pos;
    while start > 0 && is_id_char(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = pos + 1;
    while end < bytes.len() && is_id_char(bytes[end]) {
        end += 1;
    }
    let candidate = &line[start..end];
    if candidate.starts_with("PX-") {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn document_end_position(text: &str) -> (usize, usize) {
    if text.is_empty() {
        return (0, 0);
    }
    let mut line = 0usize;
    let mut last_start = 0usize;
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            line += 1;
            last_start = idx + 1;
        }
    }
    let tail = text[last_start..].trim_end_matches('\r');
    let end_char = tail.encode_utf16().count();
    (line, end_char)
}

fn utf16_col_to_byte_offset(line: &str, col: usize) -> Option<usize> {
    let mut utf16_acc = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if utf16_acc == col {
            return Some(byte_idx);
        }
        let next = utf16_acc + ch.len_utf16();
        if col < next {
            return Some(byte_idx);
        }
        utf16_acc = next;
    }
    None
}
